//! Guild members: list, edit nickname / share_history, leave or kick.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use bu_proto::ErrorBody;
use bu_proto::chat::{Member, UpdateMember};
use bu_proto::gateway::{GuildRef, MemberRemove, ServerEvent};
use bu_proto::users::PublicUser;
use chrono::{DateTime, Utc};
use sqlx::FromRow;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::bus::Audience;
use crate::chat::require_guild_member;
use crate::error::{ApiError, ApiResult, text};
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_members))
        .routes(routes!(update_member, remove_member))
}

#[derive(FromRow)]
pub(crate) struct MemberRow {
    pub guild_id: Uuid,
    pub nickname: Option<String>,
    pub share_history: bool,
    pub joined_at: DateTime<Utc>,
    pub user_id: Uuid,
    pub username: String,
    pub display_name: Option<String>,
    pub avatar_blob: Option<Uuid>,
    pub banner_color: Option<i32>,
    pub bio: String,
    pub custom_status: Option<String>,
}

impl MemberRow {
    pub fn into_proto(self) -> Member {
        Member {
            guild_id: self.guild_id,
            user: PublicUser {
                id: self.user_id,
                username: self.username,
                display_name: self.display_name,
                avatar_blob: self.avatar_blob,
                banner_color: self.banner_color,
                bio: self.bio,
                custom_status: self.custom_status,
            },
            nickname: self.nickname,
            share_history: self.share_history,
            joined_at: self.joined_at,
        }
    }
}

macro_rules! member_select {
    () => {
        "SELECT m.guild_id, m.nickname, m.share_history, m.joined_at,
            u.id AS user_id, u.username, u.display_name, u.avatar_blob, u.banner_color, u.bio, u.custom_status
         FROM members m
         JOIN users u ON u.id = m.user_id"
    };
}

pub(crate) async fn load_member(
    db: &sqlx::PgPool,
    guild_id: Uuid,
    user_id: Uuid,
) -> ApiResult<Option<Member>> {
    let row: Option<MemberRow> = sqlx::query_as(concat!(
        member_select!(),
        " WHERE m.guild_id = $1 AND m.user_id = $2"
    ))
    .bind(guild_id)
    .bind(user_id)
    .fetch_optional(db)
    .await?;
    Ok(row.map(MemberRow::into_proto))
}

/// List members of a guild.
#[utoipa::path(get, path = "/api/guilds/{id}/members", tag = "guilds", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    responses((status = 200, body = Vec<Member>), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn list_members(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Vec<Member>>> {
    require_guild_member(&state.db, id, auth.id()).await?;
    let rows: Vec<MemberRow> = sqlx::query_as(concat!(
        member_select!(),
        " WHERE m.guild_id = $1 ORDER BY m.joined_at ASC, m.user_id ASC"
    ))
    .bind(id)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows.into_iter().map(MemberRow::into_proto).collect()))
}

/// Update a guild member: nickname (self or owner) or `share_history` (owner only).
#[utoipa::path(patch, path = "/api/guilds/{id}/members/{user}", tag = "guilds", security(("bearer" = [])),
    params(("id" = Uuid, Path), ("user" = Uuid, Path)),
    request_body = UpdateMember,
    responses((status = 200, body = Member), (status = 400, body = ErrorBody), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn update_member(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((guild_id, target_id)): Path<(Uuid, Uuid)>,
    Json(req): Json<UpdateMember>,
) -> ApiResult<Json<Member>> {
    let guild = require_guild_member(&state.db, guild_id, auth.id()).await?;
    let is_owner = guild.owner_id == auth.id();
    let is_self = target_id == auth.id();

    if req.nickname.is_some() && !is_self && !is_owner {
        return Err(ApiError::forbidden(
            "forbidden",
            "only the member or guild owner can change nicknames",
        ));
    }
    if req.share_history.is_some() && !is_owner {
        return Err(ApiError::forbidden(
            "forbidden",
            "only the guild owner can change share_history",
        ));
    }

    let mut current = load_member(&state.db, guild_id, target_id)
        .await?
        .ok_or_else(|| ApiError::not_found("member"))?;

    if let Some(nick) = req.nickname {
        current.nickname = nick.map(|n| text("nickname", &n, 1, 64)).transpose()?;
    }
    if let Some(sh) = req.share_history {
        current.share_history = sh;
    }

    sqlx::query(
        "UPDATE members SET nickname = $3, share_history = $4 WHERE guild_id = $1 AND user_id = $2",
    )
    .bind(guild_id)
    .bind(target_id)
    .bind(&current.nickname)
    .bind(current.share_history)
    .execute(&state.db)
    .await?;

    state
        .emit(
            Audience::Guild(guild_id),
            ServerEvent::MemberUpdate(Box::new(current.clone())),
        )
        .await;
    Ok(Json(current))
}

/// Leave a guild (self) or kick a member (owner only).
#[utoipa::path(delete, path = "/api/guilds/{id}/members/{user}", tag = "guilds", security(("bearer" = [])),
    params(("id" = Uuid, Path), ("user" = Uuid, Path)),
    responses((status = 204), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn remove_member(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((guild_id, target_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let guild = require_guild_member(&state.db, guild_id, auth.id()).await?;
    let is_owner = guild.owner_id == auth.id();
    let is_self = target_id == auth.id();

    if !is_self && !is_owner {
        return Err(ApiError::forbidden(
            "forbidden",
            "only the guild owner can kick members",
        ));
    }
    if target_id == guild.owner_id {
        return Err(ApiError::conflict(
            "owner_cannot_leave",
            "transfer ownership or delete the guild first",
        ));
    }

    let audience: Vec<Uuid> = sqlx::query_scalar("SELECT user_id FROM members WHERE guild_id = $1")
        .bind(guild_id)
        .fetch_all(&state.db)
        .await?;

    let deleted = sqlx::query("DELETE FROM members WHERE guild_id = $1 AND user_id = $2")
        .bind(guild_id)
        .bind(target_id)
        .execute(&state.db)
        .await?;
    if deleted.rows_affected() == 0 {
        return Err(ApiError::not_found("member"));
    }

    state
        .emit(
            Audience::Users(audience),
            ServerEvent::MemberRemove(MemberRemove {
                guild_id,
                user_id: target_id,
            }),
        )
        .await;
    state
        .emit(
            Audience::User(target_id),
            ServerEvent::GuildDelete(GuildRef { id: guild_id }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}
