//! Guild invites: list, create, preview, join, revoke.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bu_proto::ErrorBody;
use bu_proto::chat::{CreateInvite, Guild, Invite, InvitePreview};
use bu_proto::gateway::ServerEvent;
use chrono::{DateTime, Duration, Utc};
use sqlx::FromRow;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::bus::Audience;
use crate::chat::members::load_member;
use crate::chat::{guild_by_id, load_guild_with_channels, require_guild_member};
use crate::crypto::random_bytes;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_invites, create_invite))
        .routes(routes!(preview_invite, accept_invite, delete_invite))
}

#[derive(FromRow)]
struct InviteRow {
    code: String,
    guild_id: Uuid,
    inviter_id: Option<Uuid>,
    max_uses: Option<i32>,
    uses: i32,
    expires_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

impl InviteRow {
    fn into_proto(self) -> Invite {
        Invite {
            code: self.code,
            guild_id: self.guild_id,
            inviter_id: self.inviter_id,
            max_uses: self.max_uses,
            uses: self.uses,
            expires_at: self.expires_at,
            created_at: self.created_at,
        }
    }
}

macro_rules! invite_cols {
    () => {
        "code, guild_id, inviter_id, max_uses, uses, expires_at, created_at"
    };
}

fn generate_code() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<6>())
}

/// List invites for a guild.
#[utoipa::path(get, path = "/api/guilds/{id}/invites", tag = "guilds", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    responses((status = 200, body = Vec<Invite>), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn list_invites(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(guild_id): Path<Uuid>,
) -> ApiResult<Json<Vec<Invite>>> {
    require_guild_member(&state.db, guild_id, auth.id()).await?;
    let rows: Vec<InviteRow> = sqlx::query_as(concat!(
        "SELECT ",
        invite_cols!(),
        " FROM invites WHERE guild_id = $1 ORDER BY created_at DESC"
    ))
    .bind(guild_id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows.into_iter().map(InviteRow::into_proto).collect()))
}

/// Create a guild invite (optional max uses and expiry in seconds).
#[utoipa::path(post, path = "/api/guilds/{id}/invites", tag = "guilds", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    request_body = CreateInvite,
    responses((status = 201, body = Invite), (status = 400, body = ErrorBody), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn create_invite(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(guild_id): Path<Uuid>,
    body: Option<Json<CreateInvite>>,
) -> ApiResult<(StatusCode, Json<Invite>)> {
    require_guild_member(&state.db, guild_id, auth.id()).await?;
    let req = body.map(|b| b.0).unwrap_or_default();

    if let Some(m) = req.max_uses
        && m < 1
    {
        return Err(ApiError::bad_request(
            "invalid_field",
            "max_uses must be at least 1",
        ));
    }
    let expires_at = match req.max_age_secs {
        Some(secs) if secs < 1 => {
            return Err(ApiError::bad_request(
                "invalid_field",
                "max_age_secs must be at least 1",
            ));
        }
        Some(secs) => Some(Utc::now() + Duration::seconds(secs)),
        None => None,
    };

    let code = generate_code();
    let row: InviteRow = sqlx::query_as(concat!(
        "INSERT INTO invites (code, guild_id, inviter_id, max_uses, expires_at)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING ",
        invite_cols!()
    ))
    .bind(&code)
    .bind(guild_id)
    .bind(auth.id())
    .bind(req.max_uses)
    .bind(expires_at)
    .fetch_one(&state.db)
    .await?;

    Ok((StatusCode::CREATED, Json(row.into_proto())))
}

#[derive(FromRow)]
struct PreviewRow {
    code: String,
    guild_id: Uuid,
    guild_name: String,
    guild_icon: Option<Uuid>,
    member_count: i64,
    max_uses: Option<i32>,
    uses: i32,
    expires_at: Option<DateTime<Utc>>,
}

/// Preview an invite (guild name, icon, member count).
#[utoipa::path(get, path = "/api/invites/{code}", tag = "guilds",
    params(("code" = String, Path)),
    responses((status = 200, body = InvitePreview), (status = 404, body = ErrorBody), (status = 410, body = ErrorBody)))]
async fn preview_invite(
    State(state): State<AppState>,
    Path(code): Path<String>,
) -> ApiResult<Json<InvitePreview>> {
    let row: PreviewRow = sqlx::query_as(
        "SELECT i.code, i.guild_id, g.name AS guild_name, g.icon_blob AS guild_icon,
                (SELECT count(*) FROM members m WHERE m.guild_id = g.id) AS member_count,
                i.max_uses, i.uses, i.expires_at
         FROM invites i
         JOIN guilds g ON g.id = i.guild_id
         WHERE i.code = $1",
    )
    .bind(&code)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("invite"))?;

    check_invite_usable(row.expires_at, row.max_uses, row.uses)?;

    Ok(Json(InvitePreview {
        code: row.code,
        guild_id: row.guild_id,
        guild_name: row.guild_name,
        guild_icon: row.guild_icon,
        member_count: row.member_count,
        expires_at: row.expires_at,
    }))
}

/// Join a guild using an invite code.
#[utoipa::path(post, path = "/api/invites/{code}", tag = "guilds", security(("bearer" = [])),
    params(("code" = String, Path)),
    responses((status = 200, body = Guild), (status = 404, body = ErrorBody), (status = 410, body = ErrorBody)))]
async fn accept_invite(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(code): Path<String>,
) -> ApiResult<Json<Guild>> {
    let mut tx = state.db.begin().await?;
    let invite: InviteRow = sqlx::query_as(concat!(
        "SELECT ",
        invite_cols!(),
        " FROM invites WHERE code = $1 FOR UPDATE"
    ))
    .bind(&code)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| ApiError::not_found("invite"))?;

    check_invite_usable(invite.expires_at, invite.max_uses, invite.uses)?;

    let already_member: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM members WHERE guild_id = $1 AND user_id = $2)",
    )
    .bind(invite.guild_id)
    .bind(auth.id())
    .fetch_one(&mut *tx)
    .await?;

    if !already_member {
        sqlx::query("INSERT INTO members (guild_id, user_id) VALUES ($1, $2)")
            .bind(invite.guild_id)
            .bind(auth.id())
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE invites SET uses = uses + 1 WHERE code = $1")
            .bind(&code)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;

    let guild = guild_by_id(&state.db, invite.guild_id)
        .await?
        .ok_or_else(|| ApiError::not_found("guild"))?
        .into_proto();

    if !already_member {
        if let Some(member) = load_member(&state.db, guild.id, auth.id()).await? {
            state
                .emit(
                    Audience::Guild(guild.id),
                    ServerEvent::MemberAdd(Box::new(member)),
                )
                .await;
        }
        let gwc = load_guild_with_channels(&state.db, guild.clone()).await?;
        state
            .emit(
                Audience::User(auth.id()),
                ServerEvent::GuildCreate(Box::new(gwc)),
            )
            .await;
    }

    if !already_member {
        let members: Vec<Uuid> =
            sqlx::query_scalar("SELECT user_id FROM members WHERE guild_id = $1")
                .bind(guild.id)
                .fetch_all(&state.db)
                .await?;
        state.introduce_newcomer(auth.id(), &members).await;
    }

    Ok(Json(guild))
}

/// Revoke an invite (guild owner or invite creator).
#[utoipa::path(delete, path = "/api/invites/{code}", tag = "guilds", security(("bearer" = [])),
    params(("code" = String, Path)),
    responses((status = 204), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn delete_invite(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(code): Path<String>,
) -> ApiResult<StatusCode> {
    let row: Option<(Option<Uuid>, Uuid)> = sqlx::query_as(
        "SELECT i.inviter_id, g.owner_id
         FROM invites i
         JOIN guilds g ON g.id = i.guild_id
         WHERE i.code = $1",
    )
    .bind(&code)
    .fetch_optional(&state.db)
    .await?;

    let (inviter_id, owner_id) = row.ok_or_else(|| ApiError::not_found("invite"))?;
    if auth.id() != owner_id && inviter_id != Some(auth.id()) {
        return Err(ApiError::forbidden(
            "forbidden",
            "only the guild owner or invite creator can revoke this invite",
        ));
    }

    sqlx::query("DELETE FROM invites WHERE code = $1")
        .bind(&code)
        .execute(&state.db)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

fn check_invite_usable(
    expires_at: Option<DateTime<Utc>>,
    max_uses: Option<i32>,
    uses: i32,
) -> ApiResult<()> {
    if expires_at.is_some_and(|e| e <= Utc::now()) {
        return Err(ApiError::new(
            StatusCode::GONE,
            "invite_expired",
            "invite has expired",
        ));
    }
    if max_uses.is_some_and(|m| uses >= m) {
        return Err(ApiError::new(
            StatusCode::GONE,
            "invite_exhausted",
            "invite has reached its maximum uses",
        ));
    }
    Ok(())
}
