//! Request authentication. Every request reloads the user and device, so a
//! disable, delete or device revoke takes effect at once.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use sqlx::FromRow;
use uuid::Uuid;

use crate::db::UserRow;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

use super::tokens::verify_access;

/// A signed-in user. With `ALLOW_RESET = false` (the default, [`AuthUser`]),
/// accounts that must change their password get `403 password_change_required`.
pub struct Auth<const ALLOW_RESET: bool> {
    pub user: UserRow,
    pub device_id: Uuid,
}

pub type AuthUser = Auth<false>;
/// Also lets through accounts that still must change their password.
pub type AuthAny = Auth<true>;

impl<const A: bool> Auth<A> {
    pub fn id(&self) -> Uuid {
        self.user.id
    }
}

/// Server admin.
pub struct AdminUser(pub AuthUser);

pub fn bearer(parts: &Parts) -> Option<&str> {
    parts
        .headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
}

#[derive(FromRow)]
struct Row {
    #[sqlx(flatten)]
    user: UserRow,
    device_revoked: bool,
}

/// Validates a token and loads its user (also used by the gateway `identify`).
pub async fn authenticate(state: &AppState, token: &str) -> ApiResult<(UserRow, Uuid)> {
    let claims = verify_access(state, token)
        .ok_or_else(|| ApiError::unauthorized("invalid or expired token"))?;
    let row: Row = sqlx::query_as(concat!(
        "SELECT ",
        crate::user_cols_u!(),
        ", d.revoked_at IS NOT NULL AS device_revoked
         FROM users u JOIN devices d ON d.user_id = u.id AND d.id = $2 WHERE u.id = $1"
    ))
    .bind(claims.sub)
    .bind(claims.did)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::unauthorized("session ended"))?;
    if row.device_revoked {
        return Err(ApiError::unauthorized("session ended"));
    }
    if row.user.disabled {
        return Err(ApiError::forbidden(
            "account_disabled",
            "this account is disabled",
        ));
    }
    Ok((row.user, claims.did))
}

impl<const A: bool> FromRequestParts<AppState> for Auth<A> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let token = bearer(parts).ok_or_else(|| ApiError::unauthorized("missing bearer token"))?;
        let (user, device_id) = authenticate(state, token).await?;
        if !A && user.must_change_password {
            return Err(ApiError::forbidden(
                "password_change_required",
                "set a new password first (POST /api/auth/set-password)",
            ));
        }
        Ok(Self { user, device_id })
    }
}

impl FromRequestParts<AppState> for AdminUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let auth = AuthUser::from_request_parts(parts, state).await?;
        if !auth.user.is_admin {
            return Err(ApiError::forbidden("not_admin", "server admin only"));
        }
        Ok(Self(auth))
    }
}
