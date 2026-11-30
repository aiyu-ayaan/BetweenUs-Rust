//! Account vault, escrow, factors, device grants, and channel key directory
//! (`development/docs/ENCRYPTION.md` §4–§8, `PROTOCOL.md` §2).
//!
//! The server never sees channel keys; it sees an account's master key only
//! through escrow (`BU_ESCROW_KEY`).

use std::collections::{HashMap, HashSet};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use bu_proto::ErrorBody;
use bu_proto::e2ee::{
    ChannelKeys, CreateVault, EscrowResponse, FactorKind, GrantRequest, KeyGap, KeyWrap,
    PublishKeys, PublishKeysResult, PutEscrow, Recipient, RecipientsQuery, RegisterDeviceKey,
    RotateVault, Vault, VaultFactor,
};
use bu_proto::gateway::{ChannelKeysUpdate, ServerEvent, VaultGrantRequestEvent};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{FromRow, PgExecutor};
use utoipa::IntoParams;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::bus::Audience;
use crate::crypto::{b64, open, seal, unb64};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

const KEY_LEN: usize = 32;
/// XChaCha20-Poly1305: 24-byte nonce + 16-byte tag.
const MIN_SEALED_LEN: usize = 24 + 16;
/// Channel key wrap: 32-byte ephemeral X25519 pub + 24-byte nonce + 16-byte tag.
const MIN_WRAP_LEN: usize = 32 + 24 + 16;
const MAX_KEYRING_BYTES: usize = 256 * 1024;
const MAX_FACTOR_BYTES: usize = 16 * 1024;
const MAX_WRAP_BYTES: usize = 4 * 1024;
const MAX_WRAPS_PER_PUBLISH: usize = 10_000;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(register_device_key))
        .routes(routes!(get_vault, create_vault))
        .routes(routes!(get_escrow, put_escrow))
        .routes(routes!(reset_vault))
        .routes(routes!(rotate_vault))
        .routes(routes!(put_factor, delete_factor))
        .routes(routes!(list_grants, request_grant))
        .routes(routes!(recipients))
        .routes(routes!(channel_keys))
        .routes(routes!(publish_keys))
}

// ---------- validation & helpers ----------

fn no_vault() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "no_vault", "account has no vault")
}

fn valid_x25519_key(s: &str, field: &str) -> ApiResult<String> {
    let bytes = unb64(s).ok_or_else(|| {
        ApiError::bad_request("invalid_key", format!("{field} must be valid base64"))
    })?;
    if bytes.len() != KEY_LEN {
        return Err(ApiError::bad_request(
            "invalid_key",
            format!("{field} must decode to {KEY_LEN} bytes"),
        ));
    }
    Ok(s.to_owned())
}

fn valid_keyring_ct(s: &str) -> ApiResult<String> {
    let bytes = unb64(s)
        .ok_or_else(|| ApiError::bad_request("invalid_keyring", "keyring_ct must be base64"))?;
    if bytes.len() < MIN_SEALED_LEN || bytes.len() > MAX_KEYRING_BYTES {
        return Err(ApiError::bad_request(
            "invalid_keyring",
            "keyring_ct has an invalid length",
        ));
    }
    Ok(s.to_owned())
}

fn valid_master_key(s: &str) -> ApiResult<[u8; 32]> {
    let bytes = unb64(s).ok_or_else(|| {
        ApiError::bad_request("wrong_master_key", "master key must be 32 bytes base64")
    })?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
        ApiError::bad_request("wrong_master_key", "master key must be 32 bytes base64")
    })
}

fn valid_factor_data(data: &Value) -> ApiResult<()> {
    if !data.is_object() {
        return Err(ApiError::bad_request(
            "invalid_factor",
            "factor data must be a JSON object",
        ));
    }
    let size = serde_json::to_string(data)
        .map_err(ApiError::internal)?
        .len();
    if size > MAX_FACTOR_BYTES {
        return Err(ApiError::bad_request(
            "invalid_factor",
            "factor data exceeds maximum size",
        ));
    }
    Ok(())
}

fn valid_wrap_ct(s: &str) -> ApiResult<String> {
    let bytes = unb64(s)
        .ok_or_else(|| ApiError::bad_request("invalid_wrap", "ciphertext must be base64"))?;
    if bytes.len() < MIN_WRAP_LEN || bytes.len() > MAX_WRAP_BYTES {
        return Err(ApiError::bad_request(
            "invalid_wrap",
            "ciphertext has an invalid length",
        ));
    }
    Ok(s.to_owned())
}

fn verify_escrow_opens_keyring(master_key_b64: &str, keyring_ct: &str) -> ApiResult<[u8; 32]> {
    let mk = valid_master_key(master_key_b64)?;
    if open(&mk, keyring_ct).is_none() {
        return Err(ApiError::bad_request(
            "wrong_master_key",
            "master key does not open keyring",
        ));
    }
    Ok(mk)
}

#[derive(FromRow)]
struct VaultRow {
    generation: i32,
    public_key: String,
    keyring_ct: String,
    created_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct FactorRow {
    kind: String,
    device_key: String,
    data: Value,
    created_at: DateTime<Utc>,
}

async fn load_vault(db: impl PgExecutor<'_> + Copy, user_id: Uuid) -> ApiResult<Vault> {
    let row: VaultRow = sqlx::query_as(
        "SELECT generation, public_key, keyring_ct, created_at
         FROM account_vaults WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_optional(db)
    .await?
    .ok_or_else(no_vault)?;

    let factor_rows: Vec<FactorRow> = sqlx::query_as(
        "SELECT kind, device_key, data, created_at
         FROM vault_factors WHERE user_id = $1
         ORDER BY kind, device_key",
    )
    .bind(user_id)
    .fetch_all(db)
    .await?;

    let mut escrowed = false;
    let mut factors = Vec::with_capacity(factor_rows.len());
    for f in factor_rows {
        let Some(kind) = FactorKind::parse(&f.kind) else {
            continue;
        };
        if kind == FactorKind::Escrow {
            escrowed = true;
            // Escrow contents are never returned from GET /api/e2ee/vault.
            factors.push(VaultFactor {
                kind,
                device_id: None,
                data: json!({}),
                created_at: Some(f.created_at),
            });
        } else {
            let device_id = if kind == FactorKind::Device {
                Uuid::parse_str(&f.device_key).ok()
            } else {
                None
            };
            factors.push(VaultFactor {
                kind,
                device_id,
                data: f.data,
                created_at: Some(f.created_at),
            });
        }
    }

    Ok(Vault {
        generation: row.generation,
        public_key: row.public_key,
        keyring_ct: row.keyring_ct,
        factors,
        escrowed,
        created_at: row.created_at,
    })
}

async fn check_grantable_device(
    db: impl PgExecutor<'_>,
    user_id: Uuid,
    device_id: Uuid,
) -> ApiResult<()> {
    let revoked: Option<Option<DateTime<Utc>>> =
        sqlx::query_scalar("SELECT revoked_at FROM devices WHERE id = $1 AND user_id = $2")
            .bind(device_id)
            .bind(user_id)
            .fetch_optional(db)
            .await?;
    match revoked {
        None => Err(ApiError::not_found("device")),
        Some(Some(_)) => Err(ApiError::conflict(
            "device_revoked",
            "cannot grant a revoked device",
        )),
        Some(None) => Ok(()),
    }
}

#[derive(FromRow)]
struct ChannelMeta {
    guild_id: Option<Uuid>,
    kind: String,
    key_epoch: i32,
}

async fn require_channel_member(
    db: impl PgExecutor<'_> + Copy,
    channel_id: Uuid,
    user_id: Uuid,
) -> ApiResult<ChannelMeta> {
    let channel: ChannelMeta =
        sqlx::query_as("SELECT guild_id, kind, key_epoch FROM channels WHERE id = $1")
            .bind(channel_id)
            .fetch_optional(db)
            .await?
            .ok_or_else(|| ApiError::not_found("channel"))?;

    if channel.kind == "category" {
        return Err(ApiError::bad_request(
            "invalid_channel",
            "categories do not have encryption keys",
        ));
    }

    let is_member: bool = match channel.guild_id {
        Some(guild_id) => {
            sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM members WHERE guild_id = $1 AND user_id = $2)",
            )
            .bind(guild_id)
            .bind(user_id)
            .fetch_one(db)
            .await?
        }
        None => {
            sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM channel_recipients WHERE channel_id = $1 AND user_id = $2)",
            )
            .bind(channel_id)
            .bind(user_id)
            .fetch_one(db)
            .await?
        }
    };

    if !is_member {
        return Err(ApiError::forbidden(
            "not_channel_member",
            "not a member of this channel",
        ));
    }

    Ok(channel)
}

// ---------- device keys ----------

/// Register this device's X25519 public key (used to receive vault grants).
#[utoipa::path(post, path = "/api/e2ee/devices", tag = "e2ee", security(("bearer" = [])),
    request_body = RegisterDeviceKey,
    responses((status = 204), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody)))]
async fn register_device_key(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<RegisterDeviceKey>,
) -> ApiResult<StatusCode> {
    let public_key = valid_x25519_key(&req.public_key, "public_key")?;
    let res = sqlx::query(
        "UPDATE devices SET public_key = $3, last_seen_at = now()
         WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(auth.device_id)
    .bind(auth.id())
    .bind(public_key)
    .execute(&state.db)
    .await?;

    if res.rows_affected() == 0 {
        return Err(ApiError::unauthorized("session ended"));
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---------- account vault ----------

/// Own account vault: generation, public key, sealed keyring, and factor metadata.
/// Returns `404 no_vault` only when the account has no vault yet.
#[utoipa::path(get, path = "/api/e2ee/vault", tag = "e2ee", security(("bearer" = [])),
    responses((status = 200, body = Vault), (status = 404, body = ErrorBody)))]
async fn get_vault(State(state): State<AppState>, auth: AuthUser) -> ApiResult<Json<Vault>> {
    Ok(Json(load_vault(&state.db, auth.id()).await?))
}

/// Create the account vault (`409` if one already stands).
#[utoipa::path(post, path = "/api/e2ee/vault", tag = "e2ee", security(("bearer" = [])),
    request_body = CreateVault,
    responses((status = 201, body = Vault), (status = 400, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn create_vault(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<CreateVault>,
) -> ApiResult<(StatusCode, Json<Vault>)> {
    let public_key = valid_x25519_key(&req.public_key, "public_key")?;
    let keyring_ct = valid_keyring_ct(&req.keyring_ct)?;

    let sealed_escrow = match req.escrow.as_deref() {
        Some(mk_b64) => {
            let mk = verify_escrow_opens_keyring(mk_b64, &keyring_ct)?;
            Some(seal(&state.cfg.escrow_key, &mk))
        }
        None => None,
    };

    let has_portable = req.factors.iter().any(|f| f.kind.is_portable());
    if sealed_escrow.is_none() && !has_portable {
        return Err(ApiError::bad_request(
            "no_unlock_factor",
            "provide an escrow master key or at least one portable factor",
        ));
    }

    let mut seen = HashSet::new();
    let mut normalized_factors: Vec<(FactorKind, String, Value)> =
        Vec::with_capacity(req.factors.len());
    for f in req.factors {
        if f.kind == FactorKind::Escrow {
            return Err(ApiError::bad_request(
                "invalid_factor_kind",
                "pass escrow via the top-level escrow field",
            ));
        }
        valid_factor_data(&f.data)?;
        let device_key = match f.kind {
            FactorKind::Device => {
                let did = f.device_id.ok_or_else(|| {
                    ApiError::bad_request("invalid_factor", "device factor requires device_id")
                })?;
                check_grantable_device(&state.db, auth.id(), did).await?;
                did.to_string()
            }
            _ => {
                if f.device_id.is_some() {
                    return Err(ApiError::bad_request(
                        "invalid_factor",
                        "non-device factor must not set device_id",
                    ));
                }
                String::new()
            }
        };
        if !seen.insert((f.kind, device_key.clone())) {
            return Err(ApiError::bad_request(
                "duplicate_factor",
                "duplicate factor in request",
            ));
        }
        normalized_factors.push((f.kind, device_key, f.data));
    }

    let mut tx = state.db.begin().await?;
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM account_vaults WHERE user_id = $1)")
            .bind(auth.id())
            .fetch_one(&mut *tx)
            .await?;
    if exists {
        return Err(ApiError::conflict("vault_exists", "vault already exists"));
    }

    sqlx::query(
        "INSERT INTO account_vaults (user_id, generation, public_key, keyring_ct)
         VALUES ($1, 1, $2, $3)",
    )
    .bind(auth.id())
    .bind(&public_key)
    .bind(&keyring_ct)
    .execute(&mut *tx)
    .await
    .map_err(|err| match &err {
        sqlx::Error::Database(db) if db.code().as_deref() == Some("23505") => {
            ApiError::conflict("vault_exists", "vault already exists")
        }
        _ => ApiError::from(err),
    })?;

    if let Some(ct) = sealed_escrow {
        sqlx::query(
            "INSERT INTO vault_factors (user_id, kind, device_key, data)
             VALUES ($1, 'escrow', '', $2)",
        )
        .bind(auth.id())
        .bind(json!({"ct": ct}))
        .execute(&mut *tx)
        .await?;
    }

    for (kind, device_key, data) in normalized_factors {
        sqlx::query(
            "INSERT INTO vault_factors (user_id, kind, device_key, data)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(auth.id())
        .bind(kind.as_str())
        .bind(&device_key)
        .bind(&data)
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    let vault = load_vault(&state.db, auth.id()).await?;
    Ok((StatusCode::CREATED, Json(vault)))
}

// ---------- escrow ----------

/// Retrieve the server-held master key for this account, or `null` if none is held.
#[utoipa::path(get, path = "/api/e2ee/vault/escrow", tag = "e2ee", security(("bearer" = [])),
    responses((status = 200, body = EscrowResponse), (status = 404, body = ErrorBody)))]
async fn get_escrow(
    State(state): State<AppState>,
    auth: AuthUser,
) -> ApiResult<Json<EscrowResponse>> {
    let keyring_ct: String =
        sqlx::query_scalar("SELECT keyring_ct FROM account_vaults WHERE user_id = $1")
            .bind(auth.id())
            .fetch_optional(&state.db)
            .await?
            .ok_or_else(no_vault)?;

    let data: Option<Value> = sqlx::query_scalar(
        "SELECT data FROM vault_factors WHERE user_id = $1 AND kind = 'escrow' AND device_key = ''",
    )
    .bind(auth.id())
    .fetch_optional(&state.db)
    .await?;

    let master_key = data
        .and_then(|d| d.get("ct").and_then(Value::as_str).map(str::to_owned))
        .and_then(|ct| open(&state.cfg.escrow_key, &ct))
        .filter(|mk| mk.len() == KEY_LEN && open(mk, &keyring_ct).is_some())
        .map(|mk| b64(&mk));

    Ok(Json(EscrowResponse { master_key }))
}

/// Hand over the master key for the server to escrow. Must open the account's keyring.
#[utoipa::path(put, path = "/api/e2ee/vault/escrow", tag = "e2ee", security(("bearer" = [])),
    request_body = PutEscrow,
    responses((status = 204), (status = 400, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn put_escrow(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<PutEscrow>,
) -> ApiResult<StatusCode> {
    let keyring_ct: String =
        sqlx::query_scalar("SELECT keyring_ct FROM account_vaults WHERE user_id = $1")
            .bind(auth.id())
            .fetch_optional(&state.db)
            .await?
            .ok_or_else(no_vault)?;

    let mk = verify_escrow_opens_keyring(&req.master_key, &keyring_ct)?;
    let sealed = seal(&state.cfg.escrow_key, &mk);

    sqlx::query(
        "INSERT INTO vault_factors (user_id, kind, device_key, data)
         VALUES ($1, 'escrow', '', $2)
         ON CONFLICT (user_id, kind, device_key)
         DO UPDATE SET data = EXCLUDED.data, created_at = now()",
    )
    .bind(auth.id())
    .bind(json!({"ct": sealed}))
    .execute(&state.db)
    .await?;

    Ok(StatusCode::NO_CONTENT)
}

// ---------- vault reset & rotation ----------

/// Drop a vault that nobody can open. Refused while escrow still opens it.
#[utoipa::path(post, path = "/api/e2ee/vault/reset", tag = "e2ee", security(("bearer" = [])),
    responses((status = 204), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn reset_vault(State(state): State<AppState>, auth: AuthUser) -> ApiResult<StatusCode> {
    let mut tx = state.db.begin().await?;
    let keyring_ct: String =
        sqlx::query_scalar("SELECT keyring_ct FROM account_vaults WHERE user_id = $1 FOR UPDATE")
            .bind(auth.id())
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(no_vault)?;

    let escrow_data: Option<Value> = sqlx::query_scalar(
        "SELECT data FROM vault_factors WHERE user_id = $1 AND kind = 'escrow' AND device_key = ''",
    )
    .bind(auth.id())
    .fetch_optional(&mut *tx)
    .await?;

    let escrow_opens = escrow_data
        .and_then(|d| d.get("ct").and_then(Value::as_str).map(str::to_owned))
        .and_then(|ct| open(&state.cfg.escrow_key, &ct))
        .is_some_and(|mk| mk.len() == KEY_LEN && open(&mk, &keyring_ct).is_some());

    if escrow_opens {
        return Err(ApiError::conflict(
            "escrow_available",
            "vault can still be opened via escrow",
        ));
    }

    sqlx::query("DELETE FROM vault_grant_requests WHERE user_id = $1")
        .bind(auth.id())
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM vault_factors WHERE user_id = $1")
        .bind(auth.id())
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM channel_keys WHERE recipient_id = $1")
        .bind(auth.id())
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM account_vaults WHERE user_id = $1")
        .bind(auth.id())
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Rotate the account identity keyring to generation `n + 1`.
#[utoipa::path(post, path = "/api/e2ee/vault/rotate", tag = "e2ee", security(("bearer" = [])),
    request_body = RotateVault,
    responses((status = 200, body = Vault), (status = 400, body = ErrorBody), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn rotate_vault(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<RotateVault>,
) -> ApiResult<Json<Vault>> {
    let public_key = valid_x25519_key(&req.public_key, "public_key")?;
    let keyring_ct = valid_keyring_ct(&req.keyring_ct)?;

    let mut tx = state.db.begin().await?;
    let current_gen: i32 =
        sqlx::query_scalar("SELECT generation FROM account_vaults WHERE user_id = $1 FOR UPDATE")
            .bind(auth.id())
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(no_vault)?;

    if req.generation != current_gen + 1 {
        return Err(ApiError::conflict(
            "invalid_generation",
            format!("expected generation {}", current_gen + 1),
        ));
    }

    // If escrow holds a valid master key, verify the rotated keyring still opens under it.
    let escrow_data: Option<Value> = sqlx::query_scalar(
        "SELECT data FROM vault_factors WHERE user_id = $1 AND kind = 'escrow' AND device_key = ''",
    )
    .bind(auth.id())
    .fetch_optional(&mut *tx)
    .await?;

    if let Some(mk) = escrow_data
        .and_then(|d| d.get("ct").and_then(Value::as_str).map(str::to_owned))
        .and_then(|ct| open(&state.cfg.escrow_key, &ct))
        .filter(|mk| mk.len() == KEY_LEN)
        && open(&mk, &keyring_ct).is_none()
    {
        return Err(ApiError::bad_request(
            "wrong_master_key",
            "escrowed master key does not open new keyring",
        ));
    }

    sqlx::query(
        "UPDATE account_vaults SET generation = $2, public_key = $3, keyring_ct = $4, updated_at = now()
         WHERE user_id = $1",
    )
    .bind(auth.id())
    .bind(req.generation)
    .bind(&public_key)
    .bind(&keyring_ct)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(Json(load_vault(&state.db, auth.id()).await?))
}

// ---------- vault factors ----------

fn parse_factor_path_kind(kind: &str) -> ApiResult<FactorKind> {
    let parsed = FactorKind::parse(kind).ok_or_else(|| {
        ApiError::bad_request(
            "invalid_factor_kind",
            format!("unknown factor kind {kind:?}"),
        )
    })?;
    if parsed == FactorKind::Escrow {
        return Err(ApiError::bad_request(
            "invalid_factor_kind",
            "use /api/e2ee/vault/escrow for escrow",
        ));
    }
    Ok(parsed)
}

/// Add or replace a vault factor (`password`, `passphrase`, `recovery_code`, or `device`).
#[utoipa::path(put, path = "/api/e2ee/vault/factors/{kind}", tag = "e2ee", security(("bearer" = [])),
    params(("kind" = String, Path)),
    request_body = VaultFactor,
    responses((status = 204), (status = 400, body = ErrorBody), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn put_factor(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(kind_str): Path<String>,
    Json(req): Json<VaultFactor>,
) -> ApiResult<StatusCode> {
    let kind = parse_factor_path_kind(&kind_str)?;
    if req.kind != kind {
        return Err(ApiError::bad_request(
            "factor_kind_mismatch",
            "body kind does not match path",
        ));
    }
    valid_factor_data(&req.data)?;

    let has_vault: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM account_vaults WHERE user_id = $1)")
            .bind(auth.id())
            .fetch_one(&state.db)
            .await?;
    if !has_vault {
        return Err(no_vault());
    }

    let (device_key, target_device) = match kind {
        FactorKind::Device => {
            let did = req.device_id.ok_or_else(|| {
                ApiError::bad_request("invalid_factor", "device factor requires device_id")
            })?;
            check_grantable_device(&state.db, auth.id(), did).await?;
            (did.to_string(), Some(did))
        }
        _ => {
            if req.device_id.is_some() {
                return Err(ApiError::bad_request(
                    "invalid_factor",
                    "non-device factor must not set device_id",
                ));
            }
            (String::new(), None)
        }
    };

    let mut tx = state.db.begin().await?;
    sqlx::query(
        "INSERT INTO vault_factors (user_id, kind, device_key, data)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (user_id, kind, device_key)
         DO UPDATE SET data = EXCLUDED.data, created_at = now()",
    )
    .bind(auth.id())
    .bind(kind.as_str())
    .bind(&device_key)
    .bind(&req.data)
    .execute(&mut *tx)
    .await?;

    if let Some(did) = target_device {
        sqlx::query("DELETE FROM vault_grant_requests WHERE user_id = $1 AND device_id = $2")
            .bind(auth.id())
            .bind(did)
            .execute(&mut *tx)
            .await?;
    }

    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug, Deserialize, IntoParams)]
struct DeleteFactorQuery {
    /// Target device id when deleting a `device` factor; defaults to the calling device.
    device_id: Option<Uuid>,
}

/// Remove a vault factor. Refuses removing the last portable factor unless escrow holds the key.
#[utoipa::path(delete, path = "/api/e2ee/vault/factors/{kind}", tag = "e2ee", security(("bearer" = [])),
    params(("kind" = String, Path), DeleteFactorQuery),
    responses((status = 204), (status = 400, body = ErrorBody), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn delete_factor(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(kind_str): Path<String>,
    Query(query): Query<DeleteFactorQuery>,
) -> ApiResult<StatusCode> {
    let kind = parse_factor_path_kind(&kind_str)?;
    let device_key = match kind {
        FactorKind::Device => query.device_id.unwrap_or(auth.device_id).to_string(),
        _ => String::new(),
    };

    let mut tx = state.db.begin().await?;
    let has_vault: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM account_vaults WHERE user_id = $1)")
            .bind(auth.id())
            .fetch_one(&mut *tx)
            .await?;
    if !has_vault {
        return Err(no_vault());
    }

    let existing: Vec<(String, String)> =
        sqlx::query_as("SELECT kind, device_key FROM vault_factors WHERE user_id = $1 FOR UPDATE")
            .bind(auth.id())
            .fetch_all(&mut *tx)
            .await?;

    let target_present = existing
        .iter()
        .any(|(k, dk)| k == kind.as_str() && dk == &device_key);
    if !target_present {
        return Err(ApiError::not_found("factor"));
    }

    if kind.is_portable() {
        let has_escrow = existing.iter().any(|(k, _)| k == "escrow");
        let other_portable = existing.iter().any(|(k, dk)| {
            FactorKind::parse(k).is_some_and(FactorKind::is_portable)
                && !(k == kind.as_str() && dk == &device_key)
        });
        if !has_escrow && !other_portable {
            return Err(ApiError::conflict(
                "last_factor",
                "cannot delete the last portable factor while vault is not escrowed",
            ));
        }
    }

    sqlx::query("DELETE FROM vault_factors WHERE user_id = $1 AND kind = $2 AND device_key = $3")
        .bind(auth.id())
        .bind(kind.as_str())
        .bind(&device_key)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------- device vault grants ----------

#[derive(FromRow)]
struct GrantRow {
    device_id: Uuid,
    device_name: String,
    public_key: Option<String>,
    created_at: DateTime<Utc>,
}

/// Pending device vault grant requests for this account.
#[utoipa::path(get, path = "/api/e2ee/vault/grants", tag = "e2ee", security(("bearer" = [])),
    responses((status = 200, body = Vec<GrantRequest>)))]
async fn list_grants(
    State(state): State<AppState>,
    auth: AuthUser,
) -> ApiResult<Json<Vec<GrantRequest>>> {
    let rows: Vec<GrantRow> = sqlx::query_as(
        "SELECT r.device_id, d.name AS device_name, d.public_key, r.created_at
         FROM vault_grant_requests r
         JOIN devices d ON d.id = r.device_id AND d.user_id = r.user_id
         WHERE r.user_id = $1 AND d.revoked_at IS NULL
         ORDER BY r.created_at ASC",
    )
    .bind(auth.id())
    .fetch_all(&state.db)
    .await?;

    Ok(Json(
        rows.into_iter()
            .map(|r| GrantRequest {
                device_id: r.device_id,
                device_name: r.device_name,
                public_key: r.public_key,
                created_at: r.created_at,
            })
            .collect(),
    ))
}

/// Ask another device of this account to grant this device access to the vault.
#[utoipa::path(post, path = "/api/e2ee/vault/grants", tag = "e2ee", security(("bearer" = [])),
    responses((status = 201, body = GrantRequest), (status = 404, body = ErrorBody)))]
async fn request_grant(
    State(state): State<AppState>,
    auth: AuthUser,
) -> ApiResult<(StatusCode, Json<GrantRequest>)> {
    let has_vault: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM account_vaults WHERE user_id = $1)")
            .bind(auth.id())
            .fetch_one(&state.db)
            .await?;
    if !has_vault {
        return Err(no_vault());
    }

    let (device_name, public_key): (String, Option<String>) = sqlx::query_as(
        "SELECT name, public_key FROM devices WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(auth.device_id)
    .bind(auth.id())
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::unauthorized("session ended"))?;

    let created_at: DateTime<Utc> = sqlx::query_scalar(
        "INSERT INTO vault_grant_requests (user_id, device_id)
         VALUES ($1, $2)
         ON CONFLICT (user_id, device_id)
         DO UPDATE SET created_at = now()
         RETURNING created_at",
    )
    .bind(auth.id())
    .bind(auth.device_id)
    .fetch_one(&state.db)
    .await?;

    state
        .emit(
            Audience::User(auth.id()),
            ServerEvent::VaultGrantRequest(VaultGrantRequestEvent {
                device_id: auth.device_id,
                device_name: device_name.clone(),
            }),
        )
        .await;

    Ok((
        StatusCode::CREATED,
        Json(GrantRequest {
            device_id: auth.device_id,
            device_name,
            public_key,
            created_at,
        }),
    ))
}

// ---------- channel key directory ----------

#[derive(FromRow)]
struct RecipientRow {
    user_id: Uuid,
    generation: Option<i32>,
    public_key: Option<String>,
}

/// Member accounts of a channel and their current identity public keys.
#[utoipa::path(get, path = "/api/e2ee/recipients", tag = "e2ee", security(("bearer" = [])),
    params(RecipientsQuery),
    responses((status = 200, body = Vec<Recipient>), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn recipients(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(query): Query<RecipientsQuery>,
) -> ApiResult<Json<Vec<Recipient>>> {
    let channel = require_channel_member(&state.db, query.channel_id, auth.id()).await?;

    let rows: Vec<RecipientRow> = match channel.guild_id {
        Some(guild_id) => {
            sqlx::query_as(
                "SELECT m.user_id, v.generation, v.public_key
                 FROM members m
                 LEFT JOIN account_vaults v ON v.user_id = m.user_id
                 WHERE m.guild_id = $1
                 ORDER BY m.user_id",
            )
            .bind(guild_id)
            .fetch_all(&state.db)
            .await?
        }
        None => {
            sqlx::query_as(
                "SELECT r.user_id, v.generation, v.public_key
                 FROM channel_recipients r
                 LEFT JOIN account_vaults v ON v.user_id = r.user_id
                 WHERE r.channel_id = $1
                 ORDER BY r.user_id",
            )
            .bind(query.channel_id)
            .fetch_all(&state.db)
            .await?
        }
    };

    Ok(Json(
        rows.into_iter()
            .map(|r| Recipient {
                user_id: r.user_id,
                generation: r.generation,
                public_key: r.public_key,
            })
            .collect(),
    ))
}

#[derive(FromRow)]
struct KeyWrapRow {
    epoch: i32,
    generation: i32,
    ciphertext: String,
    sealer_id: Option<Uuid>,
    created_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct KeyGapRow {
    user_id: Uuid,
    epoch: i32,
}

/// Channel key wraps for this account, current epoch, `missing_recipients`, and `gaps`.
#[utoipa::path(get, path = "/api/e2ee/keys/{channel}", tag = "e2ee", security(("bearer" = [])),
    params(("channel" = Uuid, Path)),
    responses((status = 200, body = ChannelKeys), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn channel_keys(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(channel_id): Path<Uuid>,
) -> ApiResult<Json<ChannelKeys>> {
    let channel = require_channel_member(&state.db, channel_id, auth.id()).await?;

    let wrap_rows: Vec<KeyWrapRow> = sqlx::query_as(
        "SELECT epoch, generation, ciphertext, sealer_id, created_at
         FROM channel_keys
         WHERE channel_id = $1 AND recipient_id = $2
         ORDER BY epoch ASC",
    )
    .bind(channel_id)
    .bind(auth.id())
    .fetch_all(&state.db)
    .await?;

    let missing_recipients: Vec<Uuid> = if channel.key_epoch == 0 {
        Vec::new()
    } else {
        match channel.guild_id {
            Some(guild_id) => {
                sqlx::query_scalar(
                    "SELECT m.user_id
                     FROM members m
                     JOIN account_vaults v ON v.user_id = m.user_id
                     WHERE m.guild_id = $1
                       AND NOT EXISTS (
                           SELECT 1 FROM channel_keys k
                           WHERE k.channel_id = $2 AND k.epoch = $3 AND k.recipient_id = m.user_id
                       )
                     ORDER BY m.user_id",
                )
                .bind(guild_id)
                .bind(channel_id)
                .bind(channel.key_epoch)
                .fetch_all(&state.db)
                .await?
            }
            None => {
                sqlx::query_scalar(
                    "SELECT r.user_id
                     FROM channel_recipients r
                     JOIN account_vaults v ON v.user_id = r.user_id
                     WHERE r.channel_id = $1
                       AND NOT EXISTS (
                           SELECT 1 FROM channel_keys k
                           WHERE k.channel_id = $1 AND k.epoch = $2 AND k.recipient_id = r.user_id
                       )
                     ORDER BY r.user_id",
                )
                .bind(channel_id)
                .bind(channel.key_epoch)
                .fetch_all(&state.db)
                .await?
            }
        }
    };

    let gap_rows: Vec<KeyGapRow> = if channel.key_epoch <= 1 || wrap_rows.is_empty() {
        Vec::new()
    } else {
        match channel.guild_id {
            Some(guild_id) => {
                sqlx::query_as(
                    "WITH my_epochs AS (
                         SELECT k.epoch,
                                (SELECT MIN(created_at) FROM channel_keys e
                                 WHERE e.channel_id = $2 AND e.epoch = k.epoch) AS epoch_at
                         FROM channel_keys k
                         WHERE k.channel_id = $2 AND k.recipient_id = $3 AND k.epoch < $4
                     )
                     SELECT m.user_id, me.epoch
                     FROM members m
                     JOIN account_vaults v ON v.user_id = m.user_id
                     CROSS JOIN my_epochs me
                     WHERE m.guild_id = $1
                       AND (m.share_history = true OR m.joined_at <= me.epoch_at)
                       AND NOT EXISTS (
                           SELECT 1 FROM channel_keys k
                           WHERE k.channel_id = $2 AND k.epoch = me.epoch AND k.recipient_id = m.user_id
                       )
                     ORDER BY me.epoch ASC, m.user_id ASC",
                )
                .bind(guild_id)
                .bind(channel_id)
                .bind(auth.id())
                .bind(channel.key_epoch)
                .fetch_all(&state.db)
                .await?
            }
            None => {
                sqlx::query_as(
                    "WITH my_epochs AS (
                         SELECT k.epoch,
                                (SELECT MIN(created_at) FROM channel_keys e
                                 WHERE e.channel_id = $1 AND e.epoch = k.epoch) AS epoch_at
                         FROM channel_keys k
                         WHERE k.channel_id = $1 AND k.recipient_id = $2 AND k.epoch < $3
                     )
                     SELECT r.user_id, me.epoch
                     FROM channel_recipients r
                     JOIN account_vaults v ON v.user_id = r.user_id
                     CROSS JOIN my_epochs me
                     WHERE r.channel_id = $1
                       AND r.joined_at <= me.epoch_at
                       AND NOT EXISTS (
                           SELECT 1 FROM channel_keys k
                           WHERE k.channel_id = $1 AND k.epoch = me.epoch AND k.recipient_id = r.user_id
                       )
                     ORDER BY me.epoch ASC, r.user_id ASC",
                )
                .bind(channel_id)
                .bind(auth.id())
                .bind(channel.key_epoch)
                .fetch_all(&state.db)
                .await?
            }
        }
    };

    // Worked out from the rows, so it holds however the member left and
    // whether or not any client was online.
    let stale: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM channel_keys k
             WHERE k.channel_id = $1 AND k.epoch = $2
               AND NOT EXISTS (
                   SELECT 1 FROM channels c JOIN members m ON m.guild_id = c.guild_id
                   WHERE c.id = $1 AND m.user_id = k.recipient_id)
               AND NOT EXISTS (
                   SELECT 1 FROM channel_recipients r
                   WHERE r.channel_id = $1 AND r.user_id = k.recipient_id))",
    )
    .bind(channel_id)
    .bind(channel.key_epoch)
    .fetch_one(&state.db)
    .await?;

    Ok(Json(ChannelKeys {
        stale,
        channel_id,
        current_epoch: channel.key_epoch,
        wraps: wrap_rows
            .into_iter()
            .map(|w| KeyWrap {
                epoch: w.epoch,
                generation: w.generation,
                ciphertext: w.ciphertext,
                sealer_id: w.sealer_id,
                created_at: w.created_at,
            })
            .collect(),
        missing_recipients,
        gaps: gap_rows
            .into_iter()
            .map(|g| KeyGap {
                user_id: g.user_id,
                epoch: g.epoch,
            })
            .collect(),
    }))
}

/// Publish wrapped channel keys for a new epoch (`current + 1`) or an existing epoch
/// that the caller already holds. Existing wraps are never overwritten.
#[utoipa::path(post, path = "/api/e2ee/keys", tag = "e2ee", security(("bearer" = [])),
    request_body = PublishKeys,
    responses((status = 200, body = PublishKeysResult), (status = 400, body = ErrorBody), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn publish_keys(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<PublishKeys>,
) -> ApiResult<Json<PublishKeysResult>> {
    if req.epoch < 1 {
        return Err(ApiError::bad_request("invalid_epoch", "epoch must be >= 1"));
    }
    if req.wraps.is_empty() || req.wraps.len() > MAX_WRAPS_PER_PUBLISH {
        return Err(ApiError::bad_request(
            "invalid_wraps",
            format!("wraps must contain 1-{MAX_WRAPS_PER_PUBLISH} entries"),
        ));
    }
    for w in &req.wraps {
        valid_wrap_ct(&w.ciphertext)?;
    }

    let mut tx = state.db.begin().await?;
    let channel: ChannelMeta =
        sqlx::query_as("SELECT guild_id, kind, key_epoch FROM channels WHERE id = $1 FOR UPDATE")
            .bind(req.channel_id)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| ApiError::not_found("channel"))?;

    if channel.kind == "category" {
        return Err(ApiError::bad_request(
            "invalid_channel",
            "categories do not have encryption keys",
        ));
    }

    let is_member: bool = match channel.guild_id {
        Some(guild_id) => {
            sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM members WHERE guild_id = $1 AND user_id = $2)",
            )
            .bind(guild_id)
            .bind(auth.id())
            .fetch_one(&mut *tx)
            .await?
        }
        None => {
            sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM channel_recipients WHERE channel_id = $1 AND user_id = $2)",
            )
            .bind(req.channel_id)
            .bind(auth.id())
            .fetch_one(&mut *tx)
            .await?
        }
    };
    if !is_member {
        return Err(ApiError::forbidden(
            "not_channel_member",
            "not a member of this channel",
        ));
    }

    if req.mint && req.epoch != channel.key_epoch + 1 {
        return Err(ApiError::conflict(
            "invalid_epoch",
            "this epoch was already created",
        ));
    }

    let minting_new = if req.epoch == channel.key_epoch + 1 {
        true
    } else if req.epoch <= channel.key_epoch {
        let holds_epoch: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM channel_keys
                 WHERE channel_id = $1 AND epoch = $2 AND recipient_id = $3
             )",
        )
        .bind(req.channel_id)
        .bind(req.epoch)
        .bind(auth.id())
        .fetch_one(&mut *tx)
        .await?;
        if !holds_epoch {
            return Err(ApiError::forbidden(
                "missing_epoch_key",
                "you do not hold this epoch's key",
            ));
        }
        false
    } else {
        return Err(ApiError::conflict(
            "invalid_epoch",
            format!("epoch must be <= {}", channel.key_epoch + 1),
        ));
    };

    // Load eligible recipients (channel members who have a vault) and their vault generation.
    let eligible_rows: Vec<(Uuid, i32)> = match channel.guild_id {
        Some(guild_id) => {
            sqlx::query_as(
                "SELECT m.user_id, v.generation
                 FROM members m
                 JOIN account_vaults v ON v.user_id = m.user_id
                 WHERE m.guild_id = $1",
            )
            .bind(guild_id)
            .fetch_all(&mut *tx)
            .await?
        }
        None => {
            sqlx::query_as(
                "SELECT r.user_id, v.generation
                 FROM channel_recipients r
                 JOIN account_vaults v ON v.user_id = r.user_id
                 WHERE r.channel_id = $1",
            )
            .bind(req.channel_id)
            .fetch_all(&mut *tx)
            .await?
        }
    };
    let eligible: HashMap<Uuid, i32> = eligible_rows.into_iter().collect();

    for w in &req.wraps {
        let Some(&vault_gen) = eligible.get(&w.user_id) else {
            return Err(ApiError::bad_request(
                "invalid_recipient",
                "recipient must be a channel member with a vault",
            ));
        };
        if w.generation < 1 || w.generation > vault_gen {
            return Err(ApiError::bad_request(
                "invalid_generation",
                "wrap generation does not match recipient vault",
            ));
        }
    }

    if minting_new {
        sqlx::query("UPDATE channels SET key_epoch = $2 WHERE id = $1")
            .bind(req.channel_id)
            .bind(req.epoch)
            .execute(&mut *tx)
            .await?;
    }

    let mut stored: usize = 0;
    for w in &req.wraps {
        let res = sqlx::query(
            "INSERT INTO channel_keys (channel_id, epoch, recipient_id, generation, sealer_id, sealer_device, ciphertext)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (channel_id, epoch, recipient_id) DO NOTHING",
        )
        .bind(req.channel_id)
        .bind(req.epoch)
        .bind(w.user_id)
        .bind(w.generation)
        .bind(auth.id())
        .bind(auth.device_id)
        .bind(&w.ciphertext)
        .execute(&mut *tx)
        .await?;
        stored += res.rows_affected() as usize;
    }

    tx.commit().await?;

    if stored > 0 {
        state
            .emit(
                Audience::Channel(req.channel_id),
                ServerEvent::ChannelKeysUpdate(ChannelKeysUpdate {
                    channel_id: req.channel_id,
                    epoch: req.epoch,
                }),
            )
            .await;
    }

    Ok(Json(PublishKeysResult {
        epoch: req.epoch,
        stored,
    }))
}
