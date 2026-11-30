//! Guilds (servers): list, create with default channels, read, edit, delete.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use bu_proto::ErrorBody;
use bu_proto::chat::{CreateGuild, Guild, GuildWithChannels, UpdateGuild};
use bu_proto::gateway::{GuildRef, ServerEvent};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::bus::Audience;
use crate::chat::{
    ChannelRow, GuildRow, channel_cols, guild_cols, hydrate_channels, is_guild_member,
    require_guild_member, require_guild_owner, verify_blob_owned,
};
use crate::error::{ApiError, ApiResult, text};
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_guilds, create_guild))
        .routes(routes!(get_guild, update_guild, delete_guild))
}

/// Guilds of the current user.
#[utoipa::path(get, path = "/api/guilds", tag = "guilds", security(("bearer" = [])),
    responses((status = 200, body = Vec<Guild>)))]
async fn list_guilds(State(state): State<AppState>, auth: AuthUser) -> ApiResult<Json<Vec<Guild>>> {
    let rows: Vec<GuildRow> = sqlx::query_as(
        "SELECT g.id, g.name, g.icon_blob, g.owner_id, g.created_at
         FROM guilds g
         JOIN members m ON m.guild_id = g.id
         WHERE m.user_id = $1
         ORDER BY m.joined_at ASC, g.id ASC",
    )
    .bind(auth.id())
    .fetch_all(&state.db)
    .await?;
    Ok(Json(rows.into_iter().map(GuildRow::into_proto).collect()))
}

/// Create a guild with default `Text Channels` / `general` and `Voice Channels` / `Lounge`.
#[utoipa::path(post, path = "/api/guilds", tag = "guilds", security(("bearer" = [])),
    request_body = CreateGuild,
    responses((status = 201, body = Guild), (status = 400, body = ErrorBody)))]
async fn create_guild(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<CreateGuild>,
) -> ApiResult<(StatusCode, Json<Guild>)> {
    let name = text("name", &req.name, 1, 100)?;
    if let Some(blob) = req.icon_blob {
        verify_blob_owned(&state.db, auth.id(), blob).await?;
    }

    let guild_id = Uuid::now_v7();
    let text_cat_id = Uuid::now_v7();
    let general_id = Uuid::now_v7();
    let voice_cat_id = Uuid::now_v7();
    let lounge_id = Uuid::now_v7();

    let mut tx = state.db.begin().await?;
    let guild_row: GuildRow = sqlx::query_as(concat!(
        "INSERT INTO guilds (id, name, icon_blob, owner_id)
         VALUES ($1, $2, $3, $4)
         RETURNING ",
        guild_cols!()
    ))
    .bind(guild_id)
    .bind(&name)
    .bind(req.icon_blob)
    .bind(auth.id())
    .fetch_one(&mut *tx)
    .await?;

    sqlx::query("INSERT INTO members (guild_id, user_id) VALUES ($1, $2)")
        .bind(guild_id)
        .bind(auth.id())
        .execute(&mut *tx)
        .await?;

    let defaults: [(Uuid, &str, &str, Option<Uuid>, i32); 4] = [
        (text_cat_id, "category", "Text Channels", None, 0),
        (general_id, "text", "general", Some(text_cat_id), 0),
        (voice_cat_id, "category", "Voice Channels", None, 1),
        (lounge_id, "voice", "Lounge", Some(voice_cat_id), 0),
    ];

    let mut channel_rows = Vec::with_capacity(defaults.len());
    for (cid, kind, cname, parent_id, position) in defaults {
        let row: ChannelRow = sqlx::query_as(concat!(
            "INSERT INTO channels (id, guild_id, kind, name, parent_id, position)
             VALUES ($1, $2, $3, $4, $5, $6)
             RETURNING ",
            channel_cols!()
        ))
        .bind(cid)
        .bind(guild_id)
        .bind(kind)
        .bind(cname)
        .bind(parent_id)
        .bind(position)
        .fetch_one(&mut *tx)
        .await?;
        channel_rows.push(row);
    }

    tx.commit().await?;

    let guild = guild_row.into_proto();
    let channels = hydrate_channels(&state.db, channel_rows).await?;
    state
        .emit(
            Audience::User(auth.id()),
            ServerEvent::GuildCreate(Box::new(GuildWithChannels {
                guild: guild.clone(),
                channels,
            })),
        )
        .await;
    Ok((StatusCode::CREATED, Json(guild)))
}

/// Read a guild.
#[utoipa::path(get, path = "/api/guilds/{id}", tag = "guilds", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    responses((status = 200, body = Guild), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn get_guild(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<Json<Guild>> {
    let guild = require_guild_member(&state.db, id, auth.id()).await?;
    Ok(Json(guild.into_proto()))
}

/// Edit a guild (owner only). Can transfer ownership to another member.
#[utoipa::path(patch, path = "/api/guilds/{id}", tag = "guilds", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    request_body = UpdateGuild,
    responses((status = 200, body = Guild), (status = 400, body = ErrorBody), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn update_guild(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
    Json(req): Json<UpdateGuild>,
) -> ApiResult<Json<Guild>> {
    let mut g = require_guild_owner(&state.db, id, auth.id()).await?;

    if let Some(name) = req.name {
        g.name = text("name", &name, 1, 100)?;
    }
    if let Some(icon) = req.icon_blob {
        if let Some(blob) = icon {
            verify_blob_owned(&state.db, auth.id(), blob).await?;
        }
        g.icon_blob = icon;
    }
    if let Some(new_owner) = req.owner_id {
        if !is_guild_member(&state.db, id, new_owner).await? {
            return Err(ApiError::bad_request(
                "invalid_owner",
                "new owner must be a member of the guild",
            ));
        }
        g.owner_id = new_owner;
    }

    let updated: GuildRow = sqlx::query_as(concat!(
        "UPDATE guilds SET name = $2, icon_blob = $3, owner_id = $4
         WHERE id = $1
         RETURNING ",
        guild_cols!()
    ))
    .bind(id)
    .bind(&g.name)
    .bind(g.icon_blob)
    .bind(g.owner_id)
    .fetch_one(&state.db)
    .await?;

    let guild = updated.into_proto();
    state
        .emit(Audience::Guild(id), ServerEvent::GuildUpdate(guild.clone()))
        .await;
    Ok(Json(guild))
}

/// Delete a guild (owner only).
#[utoipa::path(delete, path = "/api/guilds/{id}", tag = "guilds", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    responses((status = 204), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn delete_guild(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> ApiResult<StatusCode> {
    require_guild_owner(&state.db, id, auth.id()).await?;

    let members: Vec<Uuid> = sqlx::query_scalar("SELECT user_id FROM members WHERE guild_id = $1")
        .bind(id)
        .fetch_all(&state.db)
        .await?;

    sqlx::query("DELETE FROM guilds WHERE id = $1")
        .bind(id)
        .execute(&state.db)
        .await?;

    state
        .emit(
            Audience::Users(members),
            ServerEvent::GuildDelete(GuildRef { id }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}
