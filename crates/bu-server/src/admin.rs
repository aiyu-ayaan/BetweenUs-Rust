//! Server admin panel API: sign-in providers, users, password reset, audit.
//! Every route needs `is_admin` ([`AdminUser`]).

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use bu_proto::ErrorBody;
use bu_proto::admin::{
    AdminResetPassword, AdminUser as AdminUserView, AdminUserQuery, AuditEntry, AuthSettings,
    PutAuthSettings, SetAdmin, Stats,
};
use chrono::{DateTime, Utc};
use serde_json::json;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::auth::tokens::revoke_other_devices;
use crate::auth::{AdminUser, settings, valid_password};
use crate::bus::{Audience, Payload};
use crate::crypto::hash_password;
use crate::db::{audit, user_by_id};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_auth, put_auth))
        .routes(routes!(list_users))
        .routes(routes!(reset_password))
        .routes(routes!(disable_user))
        .routes(routes!(enable_user))
        .routes(routes!(delete_user))
        .routes(routes!(set_admin))
        .routes(routes!(stats))
        .routes(routes!(audit_log))
}

/// Sign-in settings: password, GitHub, Google, email domains, registration mode.
#[utoipa::path(get, path = "/api/admin/auth", tag = "admin", security(("bearer" = [])),
    responses((status = 200, body = AuthSettings), (status = 403, body = ErrorBody)))]
async fn get_auth(
    State(state): State<AppState>,
    _admin: AdminUser,
) -> ApiResult<Json<AuthSettings>> {
    Ok(Json(settings::load(&state).await?.admin_view(&state)))
}

/// Update sign-in settings. Client secrets are write-only; an empty string clears one.
/// A provider can only be enabled once it has a client id and secret.
#[utoipa::path(put, path = "/api/admin/auth", tag = "admin", security(("bearer" = [])),
    request_body = PutAuthSettings,
    responses((status = 200, body = AuthSettings), (status = 400, body = ErrorBody), (status = 403, body = ErrorBody)))]
async fn put_auth(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Json(req): Json<PutAuthSettings>,
) -> ApiResult<Json<AuthSettings>> {
    let saved = settings::update(&state, req).await?;
    let view = saved.admin_view(&state);
    // Secrets never reach the audit log: the view only says whether one is set.
    audit(
        &state.db,
        admin.id(),
        "auth_settings.update",
        None,
        serde_json::to_value(&view).unwrap_or_default(),
    )
    .await?;
    Ok(Json(view))
}

#[derive(sqlx::FromRow)]
struct UserListRow {
    id: Uuid,
    username: String,
    display_name: Option<String>,
    email: Option<String>,
    is_admin: bool,
    disabled: bool,
    must_change_password: bool,
    has_password: bool,
    oauth_providers: Vec<String>,
    device_count: i64,
    created_at: DateTime<Utc>,
    last_seen_at: Option<DateTime<Utc>>,
}

/// List and search users.
#[utoipa::path(get, path = "/api/admin/users", tag = "admin", security(("bearer" = [])),
    params(AdminUserQuery),
    responses((status = 200, body = Vec<AdminUserView>), (status = 403, body = ErrorBody)))]
async fn list_users(
    State(state): State<AppState>,
    _admin: AdminUser,
    Query(q): Query<AdminUserQuery>,
) -> ApiResult<Json<Vec<AdminUserView>>> {
    let pattern =
        q.q.as_deref()
            .map(|s| format!("%{}%", s.trim().replace(['%', '_'], "")));
    let rows: Vec<UserListRow> = sqlx::query_as(
        "SELECT u.id, u.username, u.display_name, u.email, u.is_admin, u.disabled,
            u.must_change_password, u.password_hash IS NOT NULL AS has_password,
            COALESCE((SELECT array_agg(provider ORDER BY provider) FROM oauth_identities o WHERE o.user_id = u.id),
                     '{}') AS oauth_providers,
            (SELECT count(*) FROM devices d WHERE d.user_id = u.id AND d.revoked_at IS NULL) AS device_count,
            u.created_at, u.last_seen_at
         FROM users u
         WHERE $1::text IS NULL OR u.username ILIKE $1 OR u.display_name ILIKE $1 OR u.email ILIKE $1
         ORDER BY u.created_at
         LIMIT $2 OFFSET $3",
    )
    .bind(pattern)
    .bind(q.limit.unwrap_or(50).clamp(1, 200))
    .bind(q.offset.unwrap_or(0).max(0))
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.into_iter()
            .map(|r| AdminUserView {
                id: r.id,
                username: r.username,
                display_name: r.display_name,
                email: r.email,
                is_admin: r.is_admin,
                disabled: r.disabled,
                must_change_password: r.must_change_password,
                has_password: r.has_password,
                oauth_providers: r.oauth_providers,
                device_count: r.device_count,
                created_at: r.created_at,
                last_seen_at: r.last_seen_at,
            })
            .collect(),
    ))
}

async fn target(state: &AppState, admin: Uuid, id: Uuid) -> ApiResult<()> {
    if id == admin {
        return Err(ApiError::bad_request(
            "self_target",
            "use your own account settings instead",
        ));
    }
    user_by_id(&state.db, id)
        .await?
        .ok_or_else(|| ApiError::not_found("user"))?;
    Ok(())
}

/// Set a temporary password. The user is signed out everywhere and must set a
/// new password at next sign-in; their history stays readable through the
/// vault escrow (ENCRYPTION.md §5).
#[utoipa::path(post, path = "/api/admin/users/{id}/reset-password", tag = "admin", security(("bearer" = [])),
    params(("id" = Uuid, Path)), request_body = AdminResetPassword,
    responses((status = 204), (status = 400, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn reset_password(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<Uuid>,
    Json(req): Json<AdminResetPassword>,
) -> ApiResult<StatusCode> {
    target(&state, admin.id(), id).await?;
    valid_password(&req.temporary_password)?;
    let hash = hash_password(req.temporary_password).await?;
    sqlx::query("UPDATE users SET password_hash = $2, must_change_password = true, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(hash)
        .execute(&state.db)
        .await?;
    revoke_other_devices(&state, id, None).await?;
    audit(
        &state.db,
        admin.id(),
        "user.reset_password",
        Some(id),
        json!({}),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Block sign-in and drop every live session.
#[utoipa::path(post, path = "/api/admin/users/{id}/disable", tag = "admin", security(("bearer" = [])),
    params(("id" = Uuid, Path)), responses((status = 204), (status = 404, body = ErrorBody)))]
async fn disable_user(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    target(&state, admin.id(), id).await?;
    sqlx::query("UPDATE users SET disabled = true, updated_at = now() WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await?;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1")
        .bind(id)
        .execute(&state.db)
        .await?;
    state
        .bus
        .publish(&state.db, Audience::User(id), Payload::Disconnect)
        .await;
    audit(&state.db, admin.id(), "user.disable", Some(id), json!({})).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Allow sign-in again.
#[utoipa::path(post, path = "/api/admin/users/{id}/enable", tag = "admin", security(("bearer" = [])),
    params(("id" = Uuid, Path)), responses((status = 204), (status = 404, body = ErrorBody)))]
async fn enable_user(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    target(&state, admin.id(), id).await?;
    sqlx::query("UPDATE users SET disabled = false, updated_at = now() WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await?;
    audit(&state.db, admin.id(), "user.enable", Some(id), json!({})).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Delete an account and its servers.
#[utoipa::path(delete, path = "/api/admin/users/{id}", tag = "admin", security(("bearer" = [])),
    params(("id" = Uuid, Path)), responses((status = 204), (status = 404, body = ErrorBody)))]
async fn delete_user(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    target(&state, admin.id(), id).await?;
    state
        .bus
        .publish(&state.db, Audience::User(id), Payload::Disconnect)
        .await;
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await?;
    audit(&state.db, admin.id(), "user.delete", Some(id), json!({})).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Grant or revoke server admin.
#[utoipa::path(put, path = "/api/admin/users/{id}/admin", tag = "admin", security(("bearer" = [])),
    params(("id" = Uuid, Path)), request_body = SetAdmin,
    responses((status = 204), (status = 404, body = ErrorBody)))]
async fn set_admin(
    State(state): State<AppState>,
    AdminUser(admin): AdminUser,
    Path(id): Path<Uuid>,
    Json(req): Json<SetAdmin>,
) -> ApiResult<StatusCode> {
    target(&state, admin.id(), id).await?;
    sqlx::query("UPDATE users SET is_admin = $2, updated_at = now() WHERE id = $1")
        .bind(id)
        .bind(req.is_admin)
        .execute(&state.db)
        .await?;
    audit(
        &state.db,
        admin.id(),
        "user.set_admin",
        Some(id),
        json!({ "is_admin": req.is_admin }),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Counts for the dashboard.
#[utoipa::path(get, path = "/api/admin/stats", tag = "admin", security(("bearer" = [])),
    responses((status = 200, body = Stats)))]
async fn stats(State(state): State<AppState>, _admin: AdminUser) -> ApiResult<Json<Stats>> {
    let (users, guilds, channels, messages, blobs, blob_bytes, db_bytes): (i64, i64, i64, i64, i64, i64, i64) =
        sqlx::query_as(
            "SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM guilds), (SELECT count(*) FROM channels),
                    (SELECT count(*) FROM messages), (SELECT count(*) FROM attachments WHERE complete),
                    (SELECT COALESCE(sum(size), 0)::bigint FROM attachments WHERE complete),
                    pg_database_size(current_database())",
        )
        .fetch_one(&state.db)
        .await?;
    Ok(Json(Stats {
        users,
        guilds,
        channels,
        messages,
        blobs,
        blob_bytes,
        db_bytes,
        online_users: state.presence.online_count().await as i64,
    }))
}

#[derive(sqlx::FromRow)]
struct AuditRow {
    id: Uuid,
    actor_id: Option<Uuid>,
    action: String,
    target_id: Option<Uuid>,
    details: serde_json::Value,
    created_at: DateTime<Utc>,
}

/// Admin action log, newest first (last 200).
#[utoipa::path(get, path = "/api/admin/audit", tag = "admin", security(("bearer" = [])),
    responses((status = 200, body = Vec<AuditEntry>)))]
async fn audit_log(
    State(state): State<AppState>,
    _admin: AdminUser,
) -> ApiResult<Json<Vec<AuditEntry>>> {
    let rows: Vec<AuditRow> =
        sqlx::query_as("SELECT id, actor_id, action, target_id, details, created_at FROM audit_log ORDER BY created_at DESC LIMIT 200")
            .fetch_all(&state.db)
            .await?;
    Ok(Json(
        rows.into_iter()
            .map(|r| AuditEntry {
                id: r.id,
                actor_id: r.actor_id,
                action: r.action,
                target_id: r.target_id,
                details: r.details,
                created_at: r.created_at,
            })
            .collect(),
    ))
}
