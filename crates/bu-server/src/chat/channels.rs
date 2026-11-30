//! Guild and private channels: list, create, read, edit, delete.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use bu_proto::ErrorBody;
use bu_proto::chat::{Channel, ChannelKind, CreateChannel, UpdateChannel};
use bu_proto::gateway::ServerEvent;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::bus::{Audience, channel_audience};
use crate::chat::{
    ChannelRow, channel_cols, hydrate_channel, load_guild_channels, require_channel_access,
    require_guild_member, require_guild_owner,
};
use crate::error::{ApiError, ApiResult, text};
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_guild_channels, create_channel))
        .routes(routes!(get_channel, update_channel, delete_channel))
}

/// List channels of a guild (categories, text, voice).
#[utoipa::path(get, path = "/api/guilds/{id}/channels", tag = "guilds", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    responses((status = 200, body = Vec<Channel>), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn list_guild_channels(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Vec<Channel>>> {
    require_guild_member(&state.db, id, auth.id()).await?;
    let channels = load_guild_channels(&state.db, id).await?;
    Ok(Json(channels))
}

/// Create a text, voice, or category channel in a guild (owner only).
#[utoipa::path(post, path = "/api/guilds/{id}/channels", tag = "guilds", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    request_body = CreateChannel,
    responses((status = 201, body = Channel), (status = 400, body = ErrorBody), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn create_channel(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(guild_id): Path<Uuid>,
    Json(req): Json<CreateChannel>,
) -> ApiResult<(StatusCode, Json<Channel>)> {
    require_guild_owner(&state.db, guild_id, auth.id()).await?;

    if req.kind.is_private() {
        return Err(ApiError::bad_request(
            "invalid_field",
            "guild channels must be text, voice, or category",
        ));
    }
    let name = text("name", &req.name, 1, 100)?;
    let topic = req
        .topic
        .map(|t| text("topic", &t, 0, 1024))
        .transpose()?
        .filter(|t| !t.is_empty());

    if let Some(pid) = req.parent_id {
        if req.kind == ChannelKind::Category {
            return Err(ApiError::bad_request(
                "invalid_parent",
                "categories cannot have a parent category",
            ));
        }
        verify_category(&state.db, guild_id, pid).await?;
    }

    let position = match req.position {
        Some(p) => p,
        None => {
            sqlx::query_scalar(
                "SELECT COALESCE(MAX(position) + 1, 0) FROM channels WHERE guild_id = $1",
            )
            .bind(guild_id)
            .fetch_one(&state.db)
            .await?
        }
    };

    let row: ChannelRow = sqlx::query_as(concat!(
        "INSERT INTO channels (id, guild_id, kind, name, topic, parent_id, position)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         RETURNING ",
        channel_cols!()
    ))
    .bind(Uuid::now_v7())
    .bind(guild_id)
    .bind(req.kind.as_str())
    .bind(&name)
    .bind(&topic)
    .bind(req.parent_id)
    .bind(position)
    .fetch_one(&state.db)
    .await?;

    let channel = hydrate_channel(&state.db, row).await?;
    state
        .emit(
            Audience::Guild(guild_id),
            ServerEvent::ChannelCreate(Box::new(channel.clone())),
        )
        .await;
    Ok((StatusCode::CREATED, Json(channel)))
}

/// Read a channel (guild channel, DM, or group DM).
#[utoipa::path(get, path = "/api/channels/{id}", tag = "guilds", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    responses((status = 200, body = Channel), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn get_channel(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Channel>> {
    let row = require_channel_access(&state.db, id, auth.id()).await?;
    Ok(Json(hydrate_channel(&state.db, row).await?))
}

/// Edit a channel (guild owner for guild channels; group DM owner for group DMs).
#[utoipa::path(patch, path = "/api/channels/{id}", tag = "guilds", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    request_body = UpdateChannel,
    responses((status = 200, body = Channel), (status = 400, body = ErrorBody), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn update_channel(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateChannel>,
) -> ApiResult<Json<Channel>> {
    let mut row = require_channel_access(&state.db, id, auth.id()).await?;
    let kind = row.parsed_kind()?;

    match row.guild_id {
        Some(guild_id) => {
            require_guild_owner(&state.db, guild_id, auth.id()).await?;
        }
        None if kind == ChannelKind::GroupDm => {
            if row.owner_id != Some(auth.id()) {
                return Err(ApiError::forbidden("forbidden", "group DM owner only"));
            }
        }
        None => {
            return Err(ApiError::forbidden(
                "forbidden",
                "direct messages cannot be edited",
            ));
        }
    }

    if let Some(name) = req.name {
        row.name = Some(text("name", &name, 1, 100)?);
    }
    if let Some(topic) = req.topic {
        row.topic = topic
            .map(|t| text("topic", &t, 0, 1024))
            .transpose()?
            .filter(|t| !t.is_empty());
    }
    if let Some(parent) = req.parent_id {
        if let Some(pid) = parent {
            let guild_id = row.guild_id.ok_or_else(|| {
                ApiError::bad_request("invalid_parent", "private channels cannot have a parent")
            })?;
            if kind == ChannelKind::Category {
                return Err(ApiError::bad_request(
                    "invalid_parent",
                    "categories cannot have a parent category",
                ));
            }
            verify_category(&state.db, guild_id, pid).await?;
        }
        row.parent_id = parent;
    }
    if let Some(pos) = req.position {
        row.position = pos;
    }

    let updated: ChannelRow = sqlx::query_as(concat!(
        "UPDATE channels SET name = $2, topic = $3, parent_id = $4, position = $5
         WHERE id = $1
         RETURNING ",
        channel_cols!()
    ))
    .bind(id)
    .bind(&row.name)
    .bind(&row.topic)
    .bind(row.parent_id)
    .bind(row.position)
    .fetch_one(&state.db)
    .await?;

    let channel = hydrate_channel(&state.db, updated).await?;
    state
        .emit(
            Audience::Channel(id),
            ServerEvent::ChannelUpdate(Box::new(channel.clone())),
        )
        .await;
    Ok(Json(channel))
}

/// Delete a channel (guild owner for guild channels; group DM owner for group DMs).
#[utoipa::path(delete, path = "/api/channels/{id}", tag = "guilds", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    responses((status = 204), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn delete_channel(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    let row = require_channel_access(&state.db, id, auth.id()).await?;
    let kind = row.parsed_kind()?;

    match row.guild_id {
        Some(guild_id) => {
            require_guild_owner(&state.db, guild_id, auth.id()).await?;
        }
        None if kind == ChannelKind::GroupDm => {
            if row.owner_id != Some(auth.id()) {
                return Err(ApiError::forbidden("forbidden", "group DM owner only"));
            }
        }
        None => {
            return Err(ApiError::forbidden(
                "forbidden",
                "direct messages cannot be deleted",
            ));
        }
    }

    let audience = channel_audience(&state.db, id).await?;
    let channel = hydrate_channel(&state.db, row).await?;

    sqlx::query("DELETE FROM channels WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await?;

    state
        .emit(
            Audience::Users(audience),
            ServerEvent::ChannelDelete(Box::new(channel)),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn verify_category(db: &sqlx::PgPool, guild_id: Uuid, parent_id: Uuid) -> ApiResult<()> {
    let valid: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM channels WHERE id = $1 AND guild_id = $2 AND kind = 'category')",
    )
    .bind(parent_id)
    .bind(guild_id)
    .fetch_one(db)
    .await?;
    if !valid {
        return Err(ApiError::bad_request(
            "invalid_parent",
            "parent_id must be a category in the same guild",
        ));
    }
    Ok(())
}
