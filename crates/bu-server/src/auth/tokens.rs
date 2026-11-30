//! Access JWTs, refresh token rotation, devices.

use bu_proto::auth::TokenResponse;
use bu_proto::gateway::ServerEvent;
use chrono::{Duration, Utc};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use sqlx::PgExecutor;
use uuid::Uuid;

use crate::bus::{Audience, Payload};
use crate::crypto::{random_token, sha256};
use crate::db::{UserRow, user_by_id};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

#[derive(Debug, Serialize, Deserialize)]
pub struct Claims {
    /// User id.
    pub sub: Uuid,
    /// Device id.
    pub did: Uuid,
    pub iat: i64,
    pub exp: i64,
}

pub fn sign_access(state: &AppState, user: Uuid, device: Uuid) -> ApiResult<String> {
    let now = Utc::now().timestamp();
    let claims = Claims {
        sub: user,
        did: device,
        iat: now,
        exp: now + state.cfg.access_ttl_secs,
    };
    let key = EncodingKey::from_secret(&state.cfg.jwt_secret).map_err(ApiError::internal)?;
    jsonwebtoken::encode(&Header::new(Algorithm::HS256), &claims, &key).map_err(ApiError::internal)
}

pub fn verify_access(state: &AppState, token: &str) -> Option<Claims> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.leeway = 5;
    let key = DecodingKey::from_secret(&state.cfg.jwt_secret).ok()?;
    jsonwebtoken::decode::<Claims>(token, &key, &validation)
        .ok()
        .map(|d| d.claims)
}

pub fn device_name(name: Option<&str>) -> String {
    name.map(str::trim)
        .filter(|n| !n.is_empty())
        .map(|n| n.chars().take(64).collect())
        .unwrap_or_else(|| "Unknown device".into())
}

pub async fn create_device(db: impl PgExecutor<'_>, user: Uuid, name: &str) -> sqlx::Result<Uuid> {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO devices (id, user_id, name) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(user)
        .bind(name)
        .execute(db)
        .await?;
    Ok(id)
}

/// New refresh session for a device; returns the raw refresh token.
async fn create_session(state: &AppState, user: Uuid, device: Uuid) -> ApiResult<String> {
    let token = random_token();
    sqlx::query(
        "INSERT INTO sessions (id, user_id, device_id, token_hash, expires_at) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(Uuid::now_v7())
    .bind(user)
    .bind(device)
    .bind(sha256(token.as_bytes()))
    .bind(Utc::now() + Duration::days(state.cfg.refresh_ttl_days))
    .execute(&state.db)
    .await?;
    Ok(token)
}

/// Signs in `user` on `device`: new refresh session + access token.
pub async fn issue(state: &AppState, user: &UserRow, device: Uuid) -> ApiResult<TokenResponse> {
    let refresh_token = create_session(state, user.id, device).await?;
    Ok(TokenResponse {
        access_token: sign_access(state, user.id, device)?,
        refresh_token,
        expires_in: state.cfg.access_ttl_secs,
        device_id: device,
        user: user.current(),
        must_change_password: user.must_change_password,
    })
}

/// New device + tokens. Refuses disabled accounts.
pub async fn sign_in(
    state: &AppState,
    user: &UserRow,
    device_label: Option<&str>,
) -> ApiResult<TokenResponse> {
    if user.disabled {
        return Err(ApiError::forbidden(
            "account_disabled",
            "this account is disabled",
        ));
    }
    let device = create_device(&state.db, user.id, &device_name(device_label)).await?;
    sqlx::query("UPDATE users SET last_seen_at = now() WHERE id = $1")
        .bind(user.id)
        .execute(&state.db)
        .await?;
    let response = issue(state, user, device).await?;
    state
        .emit(Audience::User(user.id), ServerEvent::DevicesUpdate)
        .await;
    Ok(response)
}

#[derive(sqlx::FromRow)]
struct SessionRow {
    id: Uuid,
    user_id: Uuid,
    device_id: Uuid,
    expired: bool,
    rotated: bool,
    revoked: bool,
}

/// Rotates a refresh token. A rotated token used again revokes its device.
pub async fn refresh(state: &AppState, token: &str) -> ApiResult<TokenResponse> {
    let invalid = || ApiError::unauthorized("invalid refresh token");
    let row: SessionRow = sqlx::query_as(
        "SELECT s.id, s.user_id, s.device_id, s.expires_at < now() AS expired,
                s.rotated_at IS NOT NULL AS rotated, d.revoked_at IS NOT NULL AS revoked
         FROM sessions s JOIN devices d ON d.id = s.device_id WHERE s.token_hash = $1",
    )
    .bind(sha256(token.as_bytes()))
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(invalid)?;

    if row.rotated {
        tracing::warn!(user = %row.user_id, device = %row.device_id, "refresh token reuse; revoking device");
        revoke_device(state, row.user_id, row.device_id).await?;
        return Err(invalid());
    }
    if row.expired || row.revoked {
        return Err(invalid());
    }
    // Only one concurrent rotation wins.
    let claimed =
        sqlx::query("UPDATE sessions SET rotated_at = now() WHERE id = $1 AND rotated_at IS NULL")
            .bind(row.id)
            .execute(&state.db)
            .await?
            .rows_affected();
    if claimed == 0 {
        return Err(invalid());
    }
    let user = user_by_id(&state.db, row.user_id)
        .await?
        .ok_or_else(invalid)?;
    if user.disabled {
        return Err(ApiError::forbidden(
            "account_disabled",
            "this account is disabled",
        ));
    }
    sqlx::query("UPDATE devices SET last_seen_at = now() WHERE id = $1")
        .bind(row.device_id)
        .execute(&state.db)
        .await?;
    issue(state, &user, row.device_id).await
}

/// Ends every session of a device, marks it revoked, closes its sockets.
pub async fn revoke_device(state: &AppState, user: Uuid, device: Uuid) -> ApiResult<()> {
    let mut tx = state.db.begin().await?;
    sqlx::query("DELETE FROM sessions WHERE device_id = $1")
        .bind(device)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE devices SET revoked_at = COALESCE(revoked_at, now()) WHERE id = $1 AND user_id = $2")
        .bind(device)
        .bind(user)
        .execute(&mut *tx)
        .await?;
    // A revoked device is no longer granted the vault (ENCRYPTION.md §9).
    sqlx::query(
        "DELETE FROM vault_factors WHERE user_id = $1 AND kind = 'device' AND device_key = $2",
    )
    .bind(user)
    .bind(device.to_string())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    state
        .bus
        .publish(
            &state.db,
            Audience::Device { user, device },
            Payload::Disconnect,
        )
        .await;
    state
        .emit(Audience::User(user), ServerEvent::DevicesUpdate)
        .await;
    Ok(())
}

/// Revokes every device of a user except `keep`.
pub async fn revoke_other_devices(
    state: &AppState,
    user: Uuid,
    keep: Option<Uuid>,
) -> ApiResult<()> {
    let devices: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM devices WHERE user_id = $1 AND revoked_at IS NULL AND id IS DISTINCT FROM $2",
    )
    .bind(user)
    .bind(keep)
    .fetch_all(&state.db)
    .await?;
    for device in devices {
        revoke_device(state, user, device).await?;
    }
    Ok(())
}
