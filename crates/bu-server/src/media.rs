//! Chunked encrypted media uploads and Range downloads backed by `object_store`
//! (`BU_STORAGE=local` or `s3`).

use std::collections::HashMap;
use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Json;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Extension, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bu_proto::ErrorBody;
use bu_proto::media::{Blob, BlobPurpose, StartUpload, UploadStarted};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use object_store::aws::AmazonS3Builder;
use object_store::local::LocalFileSystem;
use object_store::path::Path as ObjectPath;
use object_store::signer::{Method as SignMethod, Signer};
use object_store::{
    GetOptions, GetRange, MultipartUpload, ObjectStore, ObjectStoreExt, PutPayload,
};
use tokio::sync::Mutex;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::config::{Config, Storage};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

/// 8 MiB chunk size: fits Cloudflare Tunnel limits and satisfies S3/R2 5 MiB minimum part size.
pub const CHUNK_SIZE: i64 = 8 * 1024 * 1024;

/// Maximum age of an unfinished in-memory multipart upload before reaping.
const UPLOAD_TTL: Duration = Duration::from_secs(2 * 60 * 60);

/// Lifetime of S3 presigned download URLs when `S3_PRESIGNED_DOWNLOADS=true`.
const PRESIGNED_TTL: Duration = Duration::from_secs(5 * 60);

struct ActiveUpload {
    uploader_id: Uuid,
    expected_size: i64,
    total_chunks: i64,
    next_chunk: i64,
    bytes_received: i64,
    upload: Box<dyn MultipartUpload>,
    created_at: Instant,
}

pub struct MediaStore {
    store: Arc<dyn ObjectStore>,
    signer: Option<Arc<dyn Signer>>,
    uploads: Mutex<HashMap<Uuid, Arc<Mutex<ActiveUpload>>>>,
}

impl MediaStore {
    pub fn from_config(cfg: &Config) -> anyhow::Result<Self> {
        let (store, signer): (Arc<dyn ObjectStore>, Option<Arc<dyn Signer>>) = match &cfg.storage {
            Storage::Local { dir } => {
                std::fs::create_dir_all(dir)?;
                let fs = LocalFileSystem::new_with_prefix(dir)?;
                (Arc::new(fs), None)
            }
            Storage::S3(s3) => {
                let mut builder = AmazonS3Builder::new()
                    .with_region(&s3.region)
                    .with_bucket_name(&s3.bucket)
                    .with_access_key_id(&s3.access_key_id)
                    .with_secret_access_key(&s3.secret_access_key)
                    .with_virtual_hosted_style_request(!s3.force_path_style);
                if let Some(endpoint) = &s3.endpoint {
                    builder = builder.with_endpoint(endpoint);
                    if endpoint.starts_with("http://") {
                        builder = builder.with_allow_http(true);
                    }
                }
                let client = Arc::new(builder.build()?);
                let signer = s3
                    .presigned_downloads
                    .then(|| client.clone() as Arc<dyn Signer>);
                (client as Arc<dyn ObjectStore>, signer)
            }
        };
        Ok(Self {
            store,
            signer,
            uploads: Mutex::new(HashMap::new()),
        })
    }

    async fn reap_stale(&self) {
        let now = Instant::now();
        let stale: Vec<Arc<Mutex<ActiveUpload>>> = {
            let mut map = self.uploads.lock().await;
            let mut expired_ids = Vec::new();
            for (id, entry) in map.iter() {
                if let Ok(guard) = entry.try_lock()
                    && now.duration_since(guard.created_at) > UPLOAD_TTL
                {
                    expired_ids.push(*id);
                }
            }
            expired_ids
                .into_iter()
                .filter_map(|id| map.remove(&id))
                .collect()
        };
        if !stale.is_empty() {
            tokio::spawn(async move {
                for entry in stale {
                    let mut guard = entry.lock().await;
                    let _ = guard.upload.abort().await;
                }
            });
        }
    }
}

fn blob_path(id: Uuid) -> ObjectPath {
    let s = id.to_string();
    ObjectPath::from(format!("{}/{s}", &s[..2]))
}

pub fn router(cfg: &Config) -> OpenApiRouter<AppState> {
    let store = Arc::new(MediaStore::from_config(cfg).expect("initialize media object_store"));
    let chunk_route = OpenApiRouter::new()
        .routes(routes!(upload_chunk))
        .layer(DefaultBodyLimit::max(CHUNK_SIZE as usize + 1024));

    OpenApiRouter::new()
        .routes(routes!(start_upload))
        .merge(chunk_route)
        .routes(routes!(complete_upload))
        .routes(routes!(download_blob))
        .layer(Extension(store))
}

/// Start a chunked encrypted upload. Returns the blob id and 8 MiB chunk layout.
#[utoipa::path(
    post,
    path = "/api/media/uploads",
    tag = "media",
    security(("bearer" = [])),
    request_body = StartUpload,
    responses(
        (status = 200, body = UploadStarted),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 413, body = ErrorBody),
    )
)]
async fn start_upload(
    State(state): State<AppState>,
    Extension(media): Extension<Arc<MediaStore>>,
    auth: AuthUser,
    Json(req): Json<StartUpload>,
) -> ApiResult<Json<UploadStarted>> {
    if req.size <= 0 {
        return Err(ApiError::bad_request(
            "invalid_size",
            "size must be greater than 0",
        ));
    }
    let max_bytes = state.cfg.max_upload_mib.saturating_mul(1024 * 1024);
    if req.size > max_bytes {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "file_too_large",
            format!(
                "size exceeds maximum upload limit of {} MiB",
                state.cfg.max_upload_mib
            ),
        ));
    }

    let purpose = req.purpose.unwrap_or(BlobPurpose::Attachment);
    let id = Uuid::now_v7();
    let chunks = ((req.size as u64).div_ceil(CHUNK_SIZE as u64)) as i64;
    let path = blob_path(id);

    let mut upload = media
        .store
        .put_multipart(&path)
        .await
        .map_err(ApiError::internal)?;

    if let Err(err) = sqlx::query(
        "INSERT INTO attachments (id, uploader_id, purpose, size, complete)
         VALUES ($1, $2, $3, $4, false)",
    )
    .bind(id)
    .bind(auth.id())
    .bind(purpose.as_str())
    .bind(req.size)
    .execute(&state.db)
    .await
    {
        let _ = upload.abort().await;
        return Err(err.into());
    }

    media.reap_stale().await;
    media.uploads.lock().await.insert(
        id,
        Arc::new(Mutex::new(ActiveUpload {
            uploader_id: auth.id(),
            expected_size: req.size,
            total_chunks: chunks,
            next_chunk: 0,
            bytes_received: 0,
            upload,
            created_at: Instant::now(),
        })),
    );

    Ok(Json(UploadStarted {
        id,
        chunk_size: CHUNK_SIZE,
        chunks,
    }))
}

/// Upload chunk `n` (0-based, in order, at most 8 MiB).
#[utoipa::path(
    put,
    path = "/api/media/uploads/{id}/{n}",
    tag = "media",
    security(("bearer" = [])),
    params(
        ("id" = Uuid, Path, description = "Upload id"),
        ("n" = i64, Path, description = "Zero-based chunk index"),
    ),
    request_body(content = Vec<u8>, content_type = "application/octet-stream"),
    responses(
        (status = 204),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody),
        (status = 413, body = ErrorBody),
    )
)]
async fn upload_chunk(
    Extension(media): Extension<Arc<MediaStore>>,
    auth: AuthUser,
    Path((id, n)): Path<(Uuid, i64)>,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let entry = media
        .uploads
        .lock()
        .await
        .get(&id)
        .cloned()
        .ok_or_else(|| ApiError::not_found("upload"))?;

    let mut active = entry.lock().await;
    if active.uploader_id != auth.id() {
        return Err(ApiError::forbidden("forbidden", "not the upload owner"));
    }
    if n < 0 || n >= active.total_chunks {
        return Err(ApiError::bad_request(
            "invalid_chunk",
            "chunk index out of range",
        ));
    }
    if n != active.next_chunk {
        return Err(ApiError::conflict(
            "chunk_out_of_order",
            format!("expected chunk {}, got {n}", active.next_chunk),
        ));
    }

    let body_len = body.len() as i64;
    if body_len > CHUNK_SIZE {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "chunk_too_large",
            "chunk exceeds 8 MiB limit",
        ));
    }
    let expected_len = if n < active.total_chunks - 1 {
        CHUNK_SIZE
    } else {
        active.expected_size - active.bytes_received
    };
    if body_len != expected_len {
        return Err(ApiError::bad_request(
            "invalid_chunk_size",
            format!("expected {expected_len} bytes for chunk {n}, got {body_len}"),
        ));
    }

    active
        .upload
        .put_part(PutPayload::from(body))
        .await
        .map_err(ApiError::internal)?;

    active.next_chunk += 1;
    active.bytes_received += body_len;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(sqlx::FromRow)]
struct AttachmentRow {
    id: Uuid,
    uploader_id: Option<Uuid>,
    purpose: String,
    size: i64,
    complete: bool,
    message_id: Option<Uuid>,
    created_at: DateTime<Utc>,
}

/// Complete a chunked upload once all chunks have been sent.
#[utoipa::path(
    post,
    path = "/api/media/uploads/{id}/complete",
    tag = "media",
    security(("bearer" = [])),
    params(("id" = Uuid, Path, description = "Upload id")),
    responses(
        (status = 200, body = Blob),
        (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
    )
)]
async fn complete_upload(
    State(state): State<AppState>,
    Extension(media): Extension<Arc<MediaStore>>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Blob>> {
    let entry = media
        .uploads
        .lock()
        .await
        .get(&id)
        .cloned()
        .ok_or_else(|| ApiError::not_found("upload"))?;

    let mut active = entry.lock().await;
    if active.uploader_id != auth.id() {
        return Err(ApiError::forbidden("forbidden", "not the upload owner"));
    }
    if active.next_chunk != active.total_chunks || active.bytes_received != active.expected_size {
        return Err(ApiError::bad_request(
            "upload_incomplete",
            format!(
                "received {}/{} chunks ({}/{} bytes)",
                active.next_chunk, active.total_chunks, active.bytes_received, active.expected_size
            ),
        ));
    }

    // Remove before completing so a concurrent complete request cannot run twice.
    media.uploads.lock().await.remove(&id);

    active.upload.complete().await.map_err(ApiError::internal)?;

    let row: AttachmentRow = sqlx::query_as(
        "UPDATE attachments SET complete = true
         WHERE id = $1 AND uploader_id = $2
         RETURNING id, uploader_id, purpose, size, complete, message_id, created_at",
    )
    .bind(id)
    .bind(auth.id())
    .fetch_one(&state.db)
    .await?;

    let purpose = BlobPurpose::parse(&row.purpose).unwrap_or(BlobPurpose::Attachment);
    Ok(Json(Blob {
        id: row.id,
        size: row.size,
        purpose,
        created_at: row.created_at,
    }))
}

/// Download a completed blob. Supports HTTP `Range` requests (`206 Partial Content`).
#[utoipa::path(
    get,
    path = "/api/media/{blob}",
    tag = "media",
    security(("bearer" = [])),
    params(("blob" = Uuid, Path, description = "Blob id")),
    responses(
        (status = 200, content_type = "application/octet-stream"),
        (status = 206, content_type = "application/octet-stream"),
        (status = 302, description = "Redirect to presigned S3 URL"),
        (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 416, body = ErrorBody),
    )
)]
async fn download_blob(
    State(state): State<AppState>,
    Extension(media): Extension<Arc<MediaStore>>,
    auth: AuthUser,
    Path(blob): Path<Uuid>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let row: AttachmentRow = sqlx::query_as(
        "SELECT id, uploader_id, purpose, size, complete, message_id, created_at
         FROM attachments WHERE id = $1",
    )
    .bind(blob)
    .fetch_optional(&state.db)
    .await?
    .filter(|r: &AttachmentRow| r.complete)
    .ok_or_else(|| ApiError::not_found("blob"))?;

    let purpose = BlobPurpose::parse(&row.purpose).unwrap_or(BlobPurpose::Attachment);
    if purpose == BlobPurpose::Attachment && row.uploader_id != Some(auth.id()) {
        let Some(message_id) = row.message_id else {
            return Err(ApiError::forbidden(
                "forbidden",
                "cannot access this attachment",
            ));
        };
        let allowed: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1
                FROM messages msg
                JOIN channels c ON c.id = msg.channel_id
                WHERE msg.id = $1
                  AND (
                      (c.guild_id IS NOT NULL AND EXISTS (
                          SELECT 1 FROM members m
                          WHERE m.guild_id = c.guild_id AND m.user_id = $2
                      ))
                      OR
                      (c.guild_id IS NULL AND EXISTS (
                          SELECT 1 FROM channel_recipients cr
                          WHERE cr.channel_id = c.id AND cr.user_id = $2
                      ))
                  )
            )",
        )
        .bind(message_id)
        .bind(auth.id())
        .fetch_one(&state.db)
        .await?;
        if !allowed {
            return Err(ApiError::forbidden(
                "forbidden",
                "not a member of this channel",
            ));
        }
    }

    let path = blob_path(row.id);

    if let Some(signer) = &media.signer {
        let url = signer
            .signed_url(SignMethod::GET, &path, PRESIGNED_TTL)
            .await
            .map_err(ApiError::internal)?;
        let loc = HeaderValue::from_str(url.as_str()).map_err(ApiError::internal)?;
        return Ok((
            StatusCode::FOUND,
            [
                (header::LOCATION, loc),
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("private, no-store"),
                ),
            ],
        )
            .into_response());
    }

    let total_size = row.size as u64;
    if let Some(range_val) = headers.get(header::RANGE) {
        let range_str = range_val
            .to_str()
            .map_err(|_| ApiError::bad_request("invalid_range", "invalid Range header"))?;
        let range = match parse_byte_range(range_str, total_size) {
            Ok(r) => r,
            Err(RangeError::Syntax) => {
                return Err(ApiError::bad_request(
                    "invalid_range",
                    "invalid Range header",
                ));
            }
            Err(RangeError::Unsatisfiable) => {
                let cr = HeaderValue::from_str(&format!("bytes */{total_size}"))
                    .map_err(ApiError::internal)?;
                let err = ApiError::new(
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    "range_not_satisfiable",
                    "requested byte range is not satisfiable",
                );
                let mut res = err.into_response();
                res.headers_mut().insert(header::CONTENT_RANGE, cr);
                return Ok(res);
            }
        };

        let result = media
            .store
            .get_opts(
                &path,
                GetOptions {
                    range: Some(GetRange::Bounded(range.clone())),
                    ..Default::default()
                },
            )
            .await
            .map_err(map_store_err)?;

        let content_len = range.end - range.start;
        let content_range = format!("bytes {}-{}/{}", range.start, range.end - 1, total_size);
        return Ok((
            StatusCode::PARTIAL_CONTENT,
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/octet-stream"),
                ),
                (header::ACCEPT_RANGES, HeaderValue::from_static("bytes")),
                (
                    header::CONTENT_LENGTH,
                    HeaderValue::from_str(&content_len.to_string()).map_err(ApiError::internal)?,
                ),
                (
                    header::CONTENT_RANGE,
                    HeaderValue::from_str(&content_range).map_err(ApiError::internal)?,
                ),
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("private, max-age=31536000, immutable"),
                ),
            ],
            Body::from_stream(result.into_stream()),
        )
            .into_response());
    }

    let result = media.store.get(&path).await.map_err(map_store_err)?;
    Ok((
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            ),
            (header::ACCEPT_RANGES, HeaderValue::from_static("bytes")),
            (
                header::CONTENT_LENGTH,
                HeaderValue::from_str(&total_size.to_string()).map_err(ApiError::internal)?,
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, max-age=31536000, immutable"),
            ),
        ],
        Body::from_stream(result.into_stream()),
    )
        .into_response())
}

fn map_store_err(err: object_store::Error) -> ApiError {
    match err {
        object_store::Error::NotFound { .. } => ApiError::not_found("blob"),
        other => ApiError::internal(other),
    }
}

enum RangeError {
    Syntax,
    Unsatisfiable,
}

/// Parses a single RFC 9110 `bytes=...` range header against `total_size`.
fn parse_byte_range(header: &str, total_size: u64) -> Result<Range<u64>, RangeError> {
    let spec = header
        .trim()
        .strip_prefix("bytes=")
        .ok_or(RangeError::Syntax)?;
    // Multi-range requests are not supported; reject cleanly.
    if spec.contains(',') {
        return Err(RangeError::Syntax);
    }
    let (start_s, end_s) = spec.split_once('-').ok_or(RangeError::Syntax)?;
    let start_s = start_s.trim();
    let end_s = end_s.trim();

    if total_size == 0 {
        return Err(RangeError::Unsatisfiable);
    }

    match (start_s.is_empty(), end_s.is_empty()) {
        (true, true) => Err(RangeError::Syntax),
        (true, false) => {
            // Suffix range: bytes=-N
            let suffix: u64 = end_s.parse().map_err(|_| RangeError::Syntax)?;
            if suffix == 0 {
                return Err(RangeError::Unsatisfiable);
            }
            let start = total_size.saturating_sub(suffix);
            Ok(start..total_size)
        }
        (false, true) => {
            // Open-ended range: bytes=N-
            let start: u64 = start_s.parse().map_err(|_| RangeError::Syntax)?;
            if start >= total_size {
                return Err(RangeError::Unsatisfiable);
            }
            Ok(start..total_size)
        }
        (false, false) => {
            // Closed range: bytes=M-N
            let start: u64 = start_s.parse().map_err(|_| RangeError::Syntax)?;
            let end: u64 = end_s.parse().map_err(|_| RangeError::Syntax)?;
            if start > end || start >= total_size {
                return Err(RangeError::Unsatisfiable);
            }
            let clamped_end = end.min(total_size - 1);
            Ok(start..(clamped_end + 1))
        }
    }
}
