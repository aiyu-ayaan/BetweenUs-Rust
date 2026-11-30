mod common;

use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use bu_server::media::CHUNK_SIZE;
use common::TestApp;
use http_body_util::BodyExt;
use serde_json::json;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

async fn send_bytes(
    app: &TestApp,
    method: Method,
    path: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Vec<u8>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut req = Request::builder().method(method).uri(path);
    if let Some(t) = token {
        req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    for (k, v) in extra_headers {
        req = req.header(*k, *v);
    }
    let req = req.body(Body::from(body)).unwrap();
    let res = app.router.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = res.into_body().collect().await.unwrap().to_bytes().to_vec();
    (status, headers, bytes)
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn single_chunk_upload_and_full_download(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let (ada, _) = app.user("ada").await;

    let payload = b"encrypted-ciphertext-payload-0123456789".to_vec();
    let started = app
        .post(
            "/api/media/uploads",
            Some(&ada),
            json!({"size": payload.len()}),
        )
        .await
        .ok();
    let id = started["id"].as_str().unwrap();
    assert_eq!(started["chunk_size"], CHUNK_SIZE);
    assert_eq!(started["chunks"], 1);

    // Incomplete blob cannot be downloaded or completed yet.
    app.get(&format!("/api/media/{id}"), Some(&ada))
        .await
        .status(404);
    let incomplete = app
        .post(
            &format!("/api/media/uploads/{id}/complete"),
            Some(&ada),
            json!({}),
        )
        .await
        .status(400);
    assert_eq!(incomplete["code"], "upload_incomplete");

    // Upload chunk 0.
    let (status, _, _) = send_bytes(
        &app,
        Method::PUT,
        &format!("/api/media/uploads/{id}/0"),
        Some(&ada),
        &[],
        payload.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Complete upload.
    let blob = app
        .post(
            &format!("/api/media/uploads/{id}/complete"),
            Some(&ada),
            json!({}),
        )
        .await
        .ok();
    assert_eq!(blob["id"], id);
    assert_eq!(blob["size"], payload.len() as i64);
    assert_eq!(blob["purpose"], "attachment");
    assert!(blob["created_at"].is_string());

    // Completing a second time returns 404.
    app.post(
        &format!("/api/media/uploads/{id}/complete"),
        Some(&ada),
        json!({}),
    )
    .await
    .status(404);

    // Full download returns exact bytes and headers.
    let (status, headers, body) = send_bytes(
        &app,
        Method::GET,
        &format!("/api/media/{id}"),
        Some(&ada),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get(header::CONTENT_TYPE).unwrap(),
        "application/octet-stream"
    );
    assert_eq!(headers.get(header::ACCEPT_RANGES).unwrap(), "bytes");
    assert_eq!(
        headers.get(header::CONTENT_LENGTH).unwrap(),
        &payload.len().to_string()
    );
    assert_eq!(body, payload);
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn multi_chunk_8mib_upload_and_range_downloads(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let (ada, _) = app.user("ada").await;

    let chunk_size = CHUNK_SIZE as usize;
    let tail_len = 1234usize;
    let total_len = chunk_size + tail_len;

    // Deterministic pattern so every byte offset is verifiable.
    let mut full = vec![0u8; total_len];
    for (i, b) in full.iter_mut().enumerate() {
        *b = ((i * 31 + 17) & 0xff) as u8;
    }

    let started = app
        .post(
            "/api/media/uploads",
            Some(&ada),
            json!({"size": total_len as i64, "purpose": "attachment"}),
        )
        .await
        .ok();
    let id = started["id"].as_str().unwrap();
    assert_eq!(started["chunk_size"], CHUNK_SIZE);
    assert_eq!(started["chunks"], 2);

    // Out-of-order chunk is rejected with 409.
    let (status, _, _) = send_bytes(
        &app,
        Method::PUT,
        &format!("/api/media/uploads/{id}/1"),
        Some(&ada),
        &[],
        full[chunk_size..].to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Wrong size for non-final chunk is rejected with 400.
    let (status, _, _) = send_bytes(
        &app,
        Method::PUT,
        &format!("/api/media/uploads/{id}/0"),
        Some(&ada),
        &[],
        vec![1u8; 64],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Upload chunk 0 (exact 8 MiB).
    let (status, _, _) = send_bytes(
        &app,
        Method::PUT,
        &format!("/api/media/uploads/{id}/0"),
        Some(&ada),
        &[],
        full[..chunk_size].to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // Upload chunk 1 (remainder).
    let (status, _, _) = send_bytes(
        &app,
        Method::PUT,
        &format!("/api/media/uploads/{id}/1"),
        Some(&ada),
        &[],
        full[chunk_size..].to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    app.post(
        &format!("/api/media/uploads/{id}/complete"),
        Some(&ada),
        json!({}),
    )
    .await
    .ok();

    // Full download matches.
    let (status, _, body) = send_bytes(
        &app,
        Method::GET,
        &format!("/api/media/{id}"),
        Some(&ada),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.len(), total_len);
    assert_eq!(body, full);

    // Closed Range crossing the 8 MiB chunk boundary.
    let start = chunk_size - 8;
    let end = chunk_size + 11;
    let (status, headers, body) = send_bytes(
        &app,
        Method::GET,
        &format!("/api/media/{id}"),
        Some(&ada),
        &[("range", &format!("bytes={start}-{end}"))],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        headers.get(header::CONTENT_RANGE).unwrap(),
        &format!("bytes {start}-{end}/{total_len}")
    );
    assert_eq!(headers.get(header::CONTENT_LENGTH).unwrap(), "20");
    assert_eq!(body, full[start..=end]);

    // Open-ended Range from start of chunk 1.
    let (status, headers, body) = send_bytes(
        &app,
        Method::GET,
        &format!("/api/media/{id}"),
        Some(&ada),
        &[("range", &format!("bytes={chunk_size}-"))],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        headers.get(header::CONTENT_RANGE).unwrap(),
        &format!("bytes {chunk_size}-{}/{total_len}", total_len - 1)
    );
    assert_eq!(body, full[chunk_size..]);

    // Suffix Range (last 100 bytes).
    let (status, headers, body) = send_bytes(
        &app,
        Method::GET,
        &format!("/api/media/{id}"),
        Some(&ada),
        &[("range", "bytes=-100")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        headers.get(header::CONTENT_RANGE).unwrap(),
        &format!("bytes {}-{}/{total_len}", total_len - 100, total_len - 1)
    );
    assert_eq!(body, full[total_len - 100..]);

    // Clamped end Range.
    let clamp_start = total_len - 10;
    let (status, headers, body) = send_bytes(
        &app,
        Method::GET,
        &format!("/api/media/{id}"),
        Some(&ada),
        &[("range", &format!("bytes={clamp_start}-999999999"))],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        headers.get(header::CONTENT_RANGE).unwrap(),
        &format!("bytes {clamp_start}-{}/{total_len}", total_len - 1)
    );
    assert_eq!(body, full[clamp_start..]);

    // Unsatisfiable Range returns 416 with Content-Range: bytes */total.
    let (status, headers, _) = send_bytes(
        &app,
        Method::GET,
        &format!("/api/media/{id}"),
        Some(&ada),
        &[("range", &format!("bytes={total_len}-"))],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(
        headers.get(header::CONTENT_RANGE).unwrap(),
        &format!("bytes */{total_len}")
    );

    // Malformed Range returns 400.
    let (status, _, _) = send_bytes(
        &app,
        Method::GET,
        &format!("/api/media/{id}"),
        Some(&ada),
        &[("range", "items=0-10")],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn size_limits_and_auth_required(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let (ada, _) = app.user("ada").await;

    // Unauthenticated requests are rejected.
    app.post("/api/media/uploads", None, json!({"size": 10}))
        .await
        .status(401);
    app.get(&format!("/api/media/{}", Uuid::now_v7()), None)
        .await
        .status(401);

    // Zero / negative size rejected with 400.
    let r = app
        .post("/api/media/uploads", Some(&ada), json!({"size": 0}))
        .await
        .status(400);
    assert_eq!(r["code"], "invalid_size");
    app.post("/api/media/uploads", Some(&ada), json!({"size": -1}))
        .await
        .status(400);

    // Exceeding Config::for_tests max_upload_mib (50 MiB) rejected with 413.
    let too_big = 51i64 * 1024 * 1024;
    let r = app
        .post("/api/media/uploads", Some(&ada), json!({"size": too_big}))
        .await
        .status(413);
    assert_eq!(r["code"], "file_too_large");
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn authorization_for_uploads_and_downloads(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let (ada, ada_id) = app.user("ada").await;
    let (bob, bob_id) = app.user("bob").await;
    let (carol, carol_id) = app.user("carol").await;

    let ada_uuid = Uuid::parse_str(&ada_id).unwrap();
    let bob_uuid = Uuid::parse_str(&bob_id).unwrap();
    let carol_uuid = Uuid::parse_str(&carol_id).unwrap();

    // Ada starts an attachment upload.
    let payload = b"secret-attachment-bytes".to_vec();
    let started = app
        .post(
            "/api/media/uploads",
            Some(&ada),
            json!({"size": payload.len(), "purpose": "attachment"}),
        )
        .await
        .ok();
    let att_id = started["id"].as_str().unwrap();

    // Bob cannot upload chunks or complete Ada's upload.
    let (status, _, _) = send_bytes(
        &app,
        Method::PUT,
        &format!("/api/media/uploads/{att_id}/0"),
        Some(&bob),
        &[],
        payload.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    app.post(
        &format!("/api/media/uploads/{att_id}/complete"),
        Some(&bob),
        json!({}),
    )
    .await
    .status(403);

    // Ada finishes the upload.
    let (status, _, _) = send_bytes(
        &app,
        Method::PUT,
        &format!("/api/media/uploads/{att_id}/0"),
        Some(&ada),
        &[],
        payload.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    app.post(
        &format!("/api/media/uploads/{att_id}/complete"),
        Some(&ada),
        json!({}),
    )
    .await
    .ok();

    // Before attaching to a message, only the uploader can download.
    let (status, _, _) = send_bytes(
        &app,
        Method::GET,
        &format!("/api/media/{att_id}"),
        Some(&ada),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    app.get(&format!("/api/media/{att_id}"), Some(&bob))
        .await
        .status(403);

    // Link attachment to a guild channel message where Ada and Bob are members, Carol is not.
    let guild_id = Uuid::now_v7();
    let chan_id = Uuid::now_v7();
    let msg_id = Uuid::now_v7();
    sqlx::query("INSERT INTO guilds (id, name, owner_id) VALUES ($1, 'Test Guild', $2)")
        .bind(guild_id)
        .bind(ada_uuid)
        .execute(&app.state.db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO members (guild_id, user_id) VALUES ($1, $2), ($1, $3)")
        .bind(guild_id)
        .bind(ada_uuid)
        .bind(bob_uuid)
        .execute(&app.state.db)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO channels (id, guild_id, kind, name) VALUES ($1, $2, 'text', 'general')",
    )
    .bind(chan_id)
    .bind(guild_id)
    .execute(&app.state.db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO messages (id, channel_id, author_id, content) VALUES ($1, $2, $3, '{}')",
    )
    .bind(msg_id)
    .bind(chan_id)
    .bind(ada_uuid)
    .execute(&app.state.db)
    .await
    .unwrap();
    sqlx::query("UPDATE attachments SET message_id = $1 WHERE id = $2")
        .bind(msg_id)
        .bind(Uuid::parse_str(att_id).unwrap())
        .execute(&app.state.db)
        .await
        .unwrap();

    // Bob (guild member) can download; Carol (outsider) gets 403.
    let (status, _, body) = send_bytes(
        &app,
        Method::GET,
        &format!("/api/media/{att_id}"),
        Some(&bob),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, payload);
    app.get(&format!("/api/media/{att_id}"), Some(&carol))
        .await
        .status(403);

    // DM attachment: Ada uploads another blob and links it to a DM with Carol.
    let dm_payload = b"dm-secret-bytes".to_vec();
    let dm_started = app
        .post(
            "/api/media/uploads",
            Some(&ada),
            json!({"size": dm_payload.len(), "purpose": "attachment"}),
        )
        .await
        .ok();
    let dm_att_id = dm_started["id"].as_str().unwrap();
    send_bytes(
        &app,
        Method::PUT,
        &format!("/api/media/uploads/{dm_att_id}/0"),
        Some(&ada),
        &[],
        dm_payload.clone(),
    )
    .await;
    app.post(
        &format!("/api/media/uploads/{dm_att_id}/complete"),
        Some(&ada),
        json!({}),
    )
    .await
    .ok();

    let dm_chan = Uuid::now_v7();
    let dm_msg = Uuid::now_v7();
    sqlx::query("INSERT INTO channels (id, guild_id, kind) VALUES ($1, NULL, 'dm')")
        .bind(dm_chan)
        .execute(&app.state.db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO channel_recipients (channel_id, user_id) VALUES ($1, $2), ($1, $3)")
        .bind(dm_chan)
        .bind(ada_uuid)
        .bind(carol_uuid)
        .execute(&app.state.db)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO messages (id, channel_id, author_id, content) VALUES ($1, $2, $3, '{}')",
    )
    .bind(dm_msg)
    .bind(dm_chan)
    .bind(ada_uuid)
    .execute(&app.state.db)
    .await
    .unwrap();
    sqlx::query("UPDATE attachments SET message_id = $1 WHERE id = $2")
        .bind(dm_msg)
        .bind(Uuid::parse_str(dm_att_id).unwrap())
        .execute(&app.state.db)
        .await
        .unwrap();

    // Carol (DM recipient) can download; Bob gets 403.
    let (status, _, body) = send_bytes(
        &app,
        Method::GET,
        &format!("/api/media/{dm_att_id}"),
        Some(&carol),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, dm_payload);
    app.get(&format!("/api/media/{dm_att_id}"), Some(&bob))
        .await
        .status(403);

    // Avatar blobs are readable by any signed-in user and usable in PATCH /api/users/@me.
    let avatar_bytes = b"fake-png-avatar".to_vec();
    let av = app
        .post(
            "/api/media/uploads",
            Some(&ada),
            json!({"size": avatar_bytes.len(), "purpose": "avatar"}),
        )
        .await
        .ok();
    let av_id = av["id"].as_str().unwrap();
    send_bytes(
        &app,
        Method::PUT,
        &format!("/api/media/uploads/{av_id}/0"),
        Some(&ada),
        &[],
        avatar_bytes.clone(),
    )
    .await;
    app.post(
        &format!("/api/media/uploads/{av_id}/complete"),
        Some(&ada),
        json!({}),
    )
    .await
    .ok();

    let (status, _, body) = send_bytes(
        &app,
        Method::GET,
        &format!("/api/media/{av_id}"),
        Some(&carol),
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, avatar_bytes);

    let me = app
        .patch("/api/users/@me", Some(&ada), json!({"avatar_blob": av_id}))
        .await
        .ok();
    assert_eq!(me["avatar_blob"], av_id);
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn openapi_documents_media_endpoints(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let spec = app.get("/api/openapi.json", None).await.ok();
    let paths = spec["paths"].as_object().unwrap();
    assert!(paths.contains_key("/api/media/uploads"));
    assert!(paths.contains_key("/api/media/uploads/{id}/{n}"));
    assert!(paths.contains_key("/api/media/uploads/{id}/complete"));
    assert!(paths.contains_key("/api/media/{blob}"));
}
