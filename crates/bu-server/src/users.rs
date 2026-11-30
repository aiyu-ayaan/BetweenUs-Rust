//! Account self-service: profile, password, delete, public profiles, devices.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use bu_proto::ErrorBody;
use bu_proto::gateway::{GuildRef, MemberRemove, ServerEvent, UserRef};
use bu_proto::users::{
    ChangePassword, CurrentUser, DeleteAccount, Device, RelationshipKind, UpdateProfile,
    UserProfile,
};
use chrono::{DateTime, Utc};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::auth::tokens::{revoke_device, revoke_other_devices};
use crate::auth::{AuthAny, AuthUser, valid_email, valid_password, valid_username};
use crate::bus::{Audience, Payload};
use crate::crypto::{hash_password, verify_password};
use crate::db::{UserRow, user_by_id};
use crate::error::{ApiError, ApiResult, text};
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(me, update_me, delete_me))
        .routes(routes!(change_password))
        .routes(routes!(profile))
        .routes(routes!(devices))
        .routes(routes!(delete_device))
}

/// Own profile.
#[utoipa::path(get, path = "/api/users/@me", tag = "users", security(("bearer" = [])),
    responses((status = 200, body = CurrentUser), (status = 401, body = ErrorBody)))]
async fn me(auth: AuthAny) -> Json<CurrentUser> {
    Json(auth.user.current())
}

/// Edit own profile. Absent fields are kept; `null` clears.
#[utoipa::path(patch, path = "/api/users/@me", tag = "users", security(("bearer" = [])),
    request_body = UpdateProfile,
    responses((status = 200, body = CurrentUser), (status = 400, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn update_me(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<UpdateProfile>,
) -> ApiResult<Json<CurrentUser>> {
    let mut u = auth.user;
    if let Some(name) = req.username {
        u.username = valid_username(&name)?;
    }
    if let Some(v) = req.display_name {
        u.display_name = v.map(|d| text("display_name", &d, 1, 64)).transpose()?;
    }
    if let Some(v) = req.email {
        let email = v.map(|e| valid_email(&e)).transpose()?;
        if email.as_deref().map(str::to_lowercase) != u.email.as_deref().map(str::to_lowercase) {
            u.email_verified = false;
        }
        u.email = email;
    }
    if let Some(v) = req.avatar_blob {
        if let Some(blob) = v {
            let mine: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM attachments WHERE id = $1 AND uploader_id = $2 AND complete)",
            )
            .bind(blob)
            .bind(u.id)
            .fetch_one(&state.db)
            .await?;
            if !mine {
                return Err(ApiError::bad_request(
                    "invalid_blob",
                    "upload the avatar first",
                ));
            }
        }
        u.avatar_blob = v;
    }
    if let Some(v) = req.banner_color {
        if v.is_some_and(|c| !(0..=0xFF_FFFF).contains(&c)) {
            return Err(ApiError::bad_request(
                "invalid_field",
                "banner_color must be 0x000000-0xFFFFFF",
            ));
        }
        u.banner_color = v;
    }
    if let Some(bio) = req.bio {
        u.bio = text("bio", &bio, 0, 190)?;
    }
    if let Some(v) = req.custom_status {
        u.custom_status = v.map(|s| text("custom_status", &s, 1, 128)).transpose()?;
    }

    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM users WHERE id <> $1 AND
            (lower(username) = lower($2) OR ($3::text IS NOT NULL AND lower(email) = lower($3))))",
    )
    .bind(u.id)
    .bind(&u.username)
    .bind(&u.email)
    .fetch_one(&state.db)
    .await?;
    if taken {
        return Err(ApiError::conflict(
            "account_exists",
            "username or email already in use",
        ));
    }
    let u: UserRow = sqlx::query_as(concat!(
        "UPDATE users SET username = $2, display_name = $3, email = $4, email_verified = $5,
            avatar_blob = $6, banner_color = $7, bio = $8, custom_status = $9, updated_at = now()
         WHERE id = $1 RETURNING ",
        crate::user_cols!(),
        ""
    ))
    .bind(u.id)
    .bind(&u.username)
    .bind(&u.display_name)
    .bind(&u.email)
    .bind(u.email_verified)
    .bind(u.avatar_blob)
    .bind(u.banner_color)
    .bind(&u.bio)
    .bind(&u.custom_status)
    .fetch_one(&state.db)
    .await?;
    state
        .emit(Audience::Related(u.id), ServerEvent::UserUpdate(u.public()))
        .await;
    state
        .emit(
            Audience::User(u.id),
            ServerEvent::AccountUpdate(Box::new(u.current())),
        )
        .await;
    Ok(Json(u.current()))
}

/// Change password (or set the first one on an OAuth-only account). Signs out
/// every other device. The client re-seals the vault password factor.
#[utoipa::path(put, path = "/api/users/@me/password", tag = "users", security(("bearer" = [])),
    request_body = ChangePassword,
    responses((status = 204), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody)))]
async fn change_password(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<ChangePassword>,
) -> ApiResult<StatusCode> {
    if let Some(hash) = &auth.user.password_hash {
        let current = req.current_password.ok_or_else(|| {
            ApiError::bad_request("current_password_required", "current_password is required")
        })?;
        if !verify_password(current, hash.clone()).await {
            return Err(ApiError::unauthorized("current password is wrong"));
        }
    }
    valid_password(&req.new_password)?;
    let hash = hash_password(req.new_password).await?;
    sqlx::query("UPDATE users SET password_hash = $2, updated_at = now() WHERE id = $1")
        .bind(auth.id())
        .bind(hash)
        .execute(&state.db)
        .await?;
    revoke_other_devices(&state, auth.id(), Some(auth.device_id)).await?;
    announce_account(&state, auth.id()).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Delete own account. Transfer or delete owned servers first.
#[utoipa::path(delete, path = "/api/users/@me", tag = "users", security(("bearer" = [])),
    request_body = DeleteAccount,
    responses((status = 204), (status = 401, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn delete_me(
    State(state): State<AppState>,
    auth: AuthAny,
    body: Option<Json<DeleteAccount>>,
) -> ApiResult<StatusCode> {
    if let Some(hash) = &auth.user.password_hash {
        let pw = body.and_then(|b| b.0.password).unwrap_or_default();
        if !verify_password(pw, hash.clone()).await {
            return Err(ApiError::unauthorized("password is wrong"));
        }
    }
    let owns: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM guilds WHERE owner_id = $1)")
        .bind(auth.id())
        .fetch_one(&state.db)
        .await?;
    if owns {
        return Err(ApiError::conflict(
            "owns_guilds",
            "transfer or delete the servers you own first",
        ));
    }
    delete_account(&state, auth.id()).await?;
    tracing::info!(user = %auth.id(), "account deleted");
    Ok(StatusCode::NO_CONTENT)
}

/// Tells every device of an account that the account itself changed.
pub(crate) async fn announce_account(state: &AppState, id: Uuid) -> ApiResult<()> {
    if let Some(user) = user_by_id(&state.db, id).await? {
        state
            .emit(
                Audience::User(id),
                ServerEvent::AccountUpdate(Box::new(user.current())),
            )
            .await;
    }
    Ok(())
}

/// Deletes an account and everything that cascades from it, and tells everyone
/// who could see it.
pub(crate) async fn delete_account(state: &AppState, id: Uuid) -> ApiResult<()> {
    let mut related = crate::bus::related_users(&state.db, id).await?;
    // Everyone who lists this account: pending requests and blocks too.
    let listed_by: Vec<Uuid> =
        sqlx::query_scalar("SELECT user_id FROM relationships WHERE target_id = $1")
            .bind(id)
            .fetch_all(&state.db)
            .await?;
    related.extend(listed_by);
    related.sort_unstable();
    related.dedup();
    let conversations: Vec<Uuid> =
        sqlx::query_scalar("SELECT channel_id FROM channel_recipients WHERE user_id = $1")
            .bind(id)
            .fetch_all(&state.db)
            .await?;
    // Read before the cascade removes the rows that name the audiences.
    let memberships: Vec<(Uuid, bool, Vec<Uuid>)> = sqlx::query_as(
        "SELECT g.id, g.owner_id = $1,
                ARRAY(SELECT user_id FROM members WHERE guild_id = g.id AND user_id <> $1)
         FROM guilds g JOIN members m ON m.guild_id = g.id AND m.user_id = $1",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await?;
    // After the delete, so a reconnect in between cannot authenticate.
    state
        .bus
        .publish(&state.db, Audience::User(id), Payload::Disconnect)
        .await;
    crate::chat::announce_departure(state, &conversations).await?;
    for (guild_id, owned, members) in memberships {
        let event = if owned {
            ServerEvent::GuildDelete(GuildRef { id: guild_id })
        } else {
            ServerEvent::MemberRemove(MemberRemove {
                guild_id,
                user_id: id,
            })
        };
        state.emit(Audience::Users(members), event).await;
    }
    let gone = ServerEvent::RelationshipRemove(UserRef { user_id: id });
    state.emit(Audience::Users(related), gone).await;
    Ok(())
}

/// Another user's public profile, your relationship with them, mutual servers.
#[utoipa::path(get, path = "/api/users/{id}", tag = "users", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    responses((status = 200, body = UserProfile), (status = 404, body = ErrorBody)))]
async fn profile(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<UserProfile>> {
    let user = user_by_id(&state.db, id)
        .await?
        .ok_or_else(|| ApiError::not_found("user"))?;
    let relationship: Option<String> =
        sqlx::query_scalar("SELECT kind FROM relationships WHERE user_id = $1 AND target_id = $2")
            .bind(auth.id())
            .bind(id)
            .fetch_optional(&state.db)
            .await?;
    let mutual_guilds: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM members a JOIN members b ON a.guild_id = b.guild_id
         WHERE a.user_id = $1 AND b.user_id = $2",
    )
    .bind(auth.id())
    .bind(id)
    .fetch_one(&state.db)
    .await?;
    Ok(Json(UserProfile {
        user: user.public(),
        relationship: relationship.as_deref().and_then(RelationshipKind::parse),
        mutual_guilds,
    }))
}

#[derive(sqlx::FromRow)]
struct DeviceRow {
    id: Uuid,
    name: String,
    public_key: Option<String>,
    vault_granted: bool,
    revoked_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    last_seen_at: DateTime<Utc>,
}

/// Devices signed in to this account (newest first), including revoked ones.
#[utoipa::path(get, path = "/api/devices", tag = "users", security(("bearer" = [])),
    responses((status = 200, body = Vec<Device>)))]
async fn devices(State(state): State<AppState>, auth: AuthUser) -> ApiResult<Json<Vec<Device>>> {
    let rows: Vec<DeviceRow> = sqlx::query_as(
        "SELECT d.id, d.name, d.public_key, d.revoked_at, d.created_at, d.last_seen_at,
            EXISTS (SELECT 1 FROM vault_factors f WHERE f.user_id = d.user_id AND f.kind = 'device'
                    AND f.device_key = d.id::text) AS vault_granted
         FROM devices d WHERE d.user_id = $1 ORDER BY d.id DESC LIMIT 200",
    )
    .bind(auth.id())
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|d| Device {
                current: d.id == auth.device_id,
                id: d.id,
                name: d.name,
                public_key: d.public_key,
                vault_granted: d.vault_granted,
                revoked_at: d.revoked_at,
                created_at: d.created_at,
                last_seen_at: d.last_seen_at,
            })
            .collect(),
    ))
}

/// Sign out a device remotely. For a lost device, also rotate the vault
/// (`POST /api/e2ee/vault/rotate`).
#[utoipa::path(delete, path = "/api/devices/{id}", tag = "users", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    responses((status = 204), (status = 404, body = ErrorBody)))]
async fn delete_device(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM devices WHERE id = $1 AND user_id = $2)")
            .bind(id)
            .bind(auth.id())
            .fetch_one(&state.db)
            .await?;
    if !exists {
        return Err(ApiError::not_found("device"));
    }
    revoke_device(&state, auth.id(), id).await?;
    Ok(StatusCode::NO_CONTENT)
}
