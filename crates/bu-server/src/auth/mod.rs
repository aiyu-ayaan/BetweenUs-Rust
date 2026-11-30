//! auth service: password sign-in, refresh, logout, forced password change,
//! OAuth (GitHub, Google). See `development/docs/AUTH.md`.

pub mod extract;
pub mod oauth;
pub mod settings;
pub mod tokens;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use bu_proto::ErrorBody;
use bu_proto::auth::{
    AuthProviders, LoginRequest, RefreshRequest, RegisterRequest, RegistrationMode,
    SetPasswordRequest, TokenResponse, UsernameAvailability, UsernameProblem, UsernameQuery,
};
use sqlx::{Postgres, Transaction};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::crypto::{hash_password, verify_password};
use crate::db::UserRow;
use crate::error::{ApiError, ApiResult, text};
use crate::state::AppState;

pub use extract::{AdminUser, AuthAny, AuthUser};

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(providers))
        .routes(routes!(username_available))
        .routes(routes!(register))
        .routes(routes!(login))
        .routes(routes!(refresh))
        .routes(routes!(logout))
        .routes(routes!(set_password))
        .merge(oauth::router())
}

// ---------- validation ----------

/// Trims and lower-cases: usernames are unique and lower case.
pub fn valid_username(name: &str) -> ApiResult<String> {
    let name = text("username", name, 2, 32)?.to_ascii_lowercase();
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        return Err(ApiError::bad_request(
            "invalid_username",
            "username may use letters, digits, _ . and - only",
        ));
    }
    Ok(name)
}

pub fn valid_password(pw: &str) -> ApiResult<()> {
    let len = pw.chars().count();
    if !(8..=128).contains(&len) {
        return Err(ApiError::bad_request(
            "weak_password",
            "password must be 8-128 characters",
        ));
    }
    Ok(())
}

pub fn valid_email(email: &str) -> ApiResult<String> {
    let email = email.trim().to_owned();
    let ok = email.len() <= 254
        && !email.contains(char::is_whitespace)
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && domain.contains('.') && !domain.contains('@')
        });
    if !ok {
        return Err(ApiError::bad_request(
            "invalid_email",
            "not a valid email address",
        ));
    }
    Ok(email)
}

// ---------- shared account helpers ----------

pub struct NewUser<'a> {
    pub username: &'a str,
    pub email: Option<&'a str>,
    pub email_verified: bool,
    pub password_hash: Option<String>,
    pub display_name: Option<String>,
}

/// Inserts a user. The first account on a fresh server becomes admin.
pub async fn create_user(
    tx: &mut Transaction<'_, Postgres>,
    new: NewUser<'_>,
) -> ApiResult<UserRow> {
    // Serialises "first user" checks across concurrent sign-ups.
    sqlx::query("SELECT pg_advisory_xact_lock(7461001)")
        .execute(&mut **tx)
        .await?;
    let first: bool = sqlx::query_scalar("SELECT NOT EXISTS (SELECT 1 FROM users)")
        .fetch_one(&mut **tx)
        .await?;
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM users WHERE lower(username) = lower($1))
             OR EXISTS (SELECT 1 FROM users WHERE $2::text IS NOT NULL AND lower(email) = lower($2))",
    )
    .bind(new.username)
    .bind(new.email)
    .fetch_one(&mut **tx)
    .await?;
    if taken {
        return Err(ApiError::conflict(
            "account_exists",
            "username or email already in use",
        ));
    }
    let user: UserRow = sqlx::query_as(concat!("INSERT INTO users (id, username, email, email_verified, password_hash, display_name, is_admin)
         VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING ", crate::user_cols!(), ""))
    .bind(Uuid::now_v7())
    .bind(new.username)
    .bind(new.email)
    .bind(new.email_verified)
    .bind(new.password_hash)
    .bind(new.display_name)
    .bind(first)
    .fetch_one(&mut **tx)
    .await?;
    Ok(user)
}

/// Validates an invite and adds the user to its guild. Returns the guild id
/// and whether the user was newly added.
pub async fn redeem_invite(
    tx: &mut Transaction<'_, Postgres>,
    code: &str,
    user: Uuid,
) -> ApiResult<(Uuid, bool)> {
    let row: Option<(Uuid, bool)> = sqlx::query_as(
        "SELECT guild_id, EXISTS (SELECT 1 FROM members m WHERE m.guild_id = i.guild_id AND m.user_id = $2)
         FROM invites i
         WHERE code = $1 AND (expires_at IS NULL OR expires_at > now())
           AND (max_uses IS NULL OR uses < max_uses)
         FOR UPDATE",
    )
    .bind(code.trim())
    .bind(user)
    .fetch_optional(&mut **tx)
    .await?;
    let (guild, already) =
        row.ok_or_else(|| ApiError::bad_request("invalid_invite", "invite is invalid or expired"))?;
    if already {
        return Ok((guild, false));
    }
    sqlx::query("UPDATE invites SET uses = uses + 1 WHERE code = $1")
        .bind(code.trim())
        .execute(&mut **tx)
        .await?;
    sqlx::query("INSERT INTO members (guild_id, user_id) VALUES ($1, $2)")
        .bind(guild)
        .bind(user)
        .execute(&mut **tx)
        .await?;
    Ok((guild, true))
}

// ---------- handlers ----------

/// Enabled sign-in methods, for the login screen.
#[utoipa::path(get, path = "/api/auth/providers", tag = "auth",
    responses((status = 200, body = AuthProviders)))]
async fn providers(State(state): State<AppState>) -> ApiResult<Json<AuthProviders>> {
    Ok(Json(settings::load(&state).await?.public()))
}

/// Whether a username can be taken, for the sign-up and rename forms.
#[utoipa::path(get, path = "/api/auth/username-available", tag = "auth",
    params(UsernameQuery),
    responses((status = 200, body = UsernameAvailability)))]
async fn username_available(
    State(state): State<AppState>,
    Query(query): Query<UsernameQuery>,
) -> ApiResult<Json<UsernameAvailability>> {
    let typed = query.username.trim().to_ascii_lowercase();
    let Ok(username) = valid_username(&typed) else {
        return Ok(Json(UsernameAvailability {
            username: typed,
            available: false,
            reason: Some(UsernameProblem::Invalid),
        }));
    };
    let taken: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE lower(username) = $1)")
            .bind(&username)
            .fetch_one(&state.db)
            .await?;
    Ok(Json(UsernameAvailability {
        username,
        available: !taken,
        reason: taken.then_some(UsernameProblem::Taken),
    }))
}

/// Create an account with username + password. The first account becomes server admin.
#[utoipa::path(post, path = "/api/auth/register", tag = "auth", request_body = RegisterRequest,
    responses(
        (status = 200, body = TokenResponse),
        (status = 400, body = ErrorBody, description = "invalid field, invite or email domain"),
        (status = 403, body = ErrorBody, description = "registration closed or password sign-in disabled"),
        (status = 409, body = ErrorBody, description = "username or email taken"),
    ))]
async fn register(
    State(state): State<AppState>,
    Json(req): Json<RegisterRequest>,
) -> ApiResult<Json<TokenResponse>> {
    let auth = settings::load(&state).await?;
    let username = valid_username(&req.username)?;
    valid_password(&req.password)?;
    let email = req.email.as_deref().map(valid_email).transpose()?;
    let display_name = req
        .display_name
        .as_deref()
        .map(|d| text("display_name", d, 1, 64))
        .transpose()?;

    let first: bool = sqlx::query_scalar("SELECT NOT EXISTS (SELECT 1 FROM users)")
        .fetch_one(&state.db)
        .await?;
    // The very first account (the operator) is always allowed in.
    if !first {
        if !auth.password_enabled {
            return Err(ApiError::forbidden(
                "provider_disabled",
                "password sign-up is disabled",
            ));
        }
        match auth.registration {
            RegistrationMode::Closed => {
                return Err(ApiError::forbidden(
                    "registration_closed",
                    "registration is closed",
                ));
            }
            RegistrationMode::InviteOnly if req.invite.is_none() => {
                return Err(ApiError::forbidden(
                    "invite_required",
                    "this server needs an invite to sign up",
                ));
            }
            _ => {}
        }
        if !auth.allowed_email_domains.is_empty()
            && !email.as_deref().is_some_and(|e| auth.domain_allowed(e))
        {
            return Err(ApiError::bad_request(
                "domain_not_allowed",
                "sign-up needs an email in an allowed domain",
            ));
        }
    }

    let hash = hash_password(req.password.clone()).await?;
    let mut tx = state.db.begin().await?;
    let user = create_user(
        &mut tx,
        NewUser {
            username: &username,
            email: email.as_deref(),
            email_verified: false,
            password_hash: Some(hash),
            display_name,
        },
    )
    .await?;
    if let Some(code) = &req.invite {
        redeem_invite(&mut tx, code, user.id).await?;
    }
    tx.commit().await?;
    tracing::info!(user = %user.id, admin = user.is_admin, "account registered");
    Ok(Json(
        tokens::sign_in(&state, &user, req.device_name.as_deref()).await?,
    ))
}

/// Sign in with username or email + password. Creates a new device.
#[utoipa::path(post, path = "/api/auth/login", tag = "auth", request_body = LoginRequest,
    responses(
        (status = 200, body = TokenResponse),
        (status = 401, body = ErrorBody, description = "wrong credentials"),
        (status = 403, body = ErrorBody, description = "account disabled or password sign-in off"),
    ))]
async fn login(
    State(state): State<AppState>,
    Json(req): Json<LoginRequest>,
) -> ApiResult<Json<TokenResponse>> {
    let user: Option<UserRow> = sqlx::query_as(concat!(
        "SELECT ",
        crate::user_cols!(),
        " FROM users WHERE lower(username) = lower($1) OR lower(email) = lower($1) LIMIT 1"
    ))
    .bind(req.login.trim())
    .fetch_optional(&state.db)
    .await?;
    let ok = match user.as_ref().and_then(|u| u.password_hash.clone()) {
        Some(hash) => verify_password(req.password, hash).await,
        None => {
            // Same Argon2 cost for unknown users, so timing does not reveal accounts.
            let _ = hash_password(req.password).await;
            false
        }
    };
    let user = match user {
        Some(u) if ok => u,
        _ => return Err(ApiError::unauthorized("wrong username or password")),
    };
    if !user.is_admin && !settings::load(&state).await?.password_enabled {
        return Err(ApiError::forbidden(
            "provider_disabled",
            "password sign-in is disabled",
        ));
    }
    Ok(Json(
        tokens::sign_in(&state, &user, req.device_name.as_deref()).await?,
    ))
}

/// Exchange a refresh token for a new pair. The old token stops working;
/// presenting it again signs the device out.
#[utoipa::path(post, path = "/api/auth/refresh", tag = "auth", request_body = RefreshRequest,
    responses((status = 200, body = TokenResponse), (status = 401, body = ErrorBody)))]
async fn refresh(
    State(state): State<AppState>,
    Json(req): Json<RefreshRequest>,
) -> ApiResult<Json<TokenResponse>> {
    Ok(Json(tokens::refresh(&state, &req.refresh_token).await?))
}

/// Sign out this device.
#[utoipa::path(post, path = "/api/auth/logout", tag = "auth", security(("bearer" = [])),
    responses((status = 204), (status = 401, body = ErrorBody)))]
async fn logout(State(state): State<AppState>, auth: AuthAny) -> ApiResult<StatusCode> {
    tokens::revoke_device(&state, auth.id(), auth.device_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Forced after an admin reset: replace the temporary password. Other devices
/// are signed out; this device gets fresh tokens. The client then re-seals the
/// vault password factor (ENCRYPTION.md §5).
#[utoipa::path(post, path = "/api/auth/set-password", tag = "auth", security(("bearer" = [])),
    request_body = SetPasswordRequest,
    responses((status = 200, body = TokenResponse), (status = 400, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn set_password(
    State(state): State<AppState>,
    auth: AuthAny,
    Json(req): Json<SetPasswordRequest>,
) -> ApiResult<Json<TokenResponse>> {
    if !auth.user.must_change_password {
        return Err(ApiError::conflict(
            "not_required",
            "no password change pending; use PUT /api/users/@me/password",
        ));
    }
    valid_password(&req.new_password)?;
    let hash = hash_password(req.new_password).await?;
    let user: UserRow = sqlx::query_as(concat!(
        "UPDATE users SET password_hash = $2, must_change_password = false, updated_at = now()
         WHERE id = $1 RETURNING ",
        crate::user_cols!(),
        ""
    ))
    .bind(auth.id())
    .bind(hash)
    .fetch_one(&state.db)
    .await?;
    tokens::revoke_other_devices(&state, user.id, Some(auth.device_id)).await?;
    sqlx::query("DELETE FROM sessions WHERE device_id = $1")
        .bind(auth.device_id)
        .execute(&state.db)
        .await?;
    Ok(Json(tokens::issue(&state, &user, auth.device_id).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_rules() {
        assert!(valid_username("ada_l.ove-1").is_ok());
        assert!(valid_username("a").is_err());
        assert!(valid_username("has space").is_err());
        assert!(valid_username("emoji😀").is_err());
    }

    #[test]
    fn email_rules() {
        assert!(valid_email("a@b.co").is_ok());
        assert!(valid_email("nope").is_err());
        assert!(valid_email("a@b").is_err());
        assert!(valid_email("a b@c.de").is_err());
    }
}
