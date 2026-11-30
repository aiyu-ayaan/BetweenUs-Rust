//! Direct messages and group DMs: list, open/create, add/remove recipients.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use bu_proto::ErrorBody;
use bu_proto::chat::{Channel, ChannelKind, CreateDm};
use bu_proto::gateway::ServerEvent;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::bus::Audience;
use crate::chat::{
    ChannelRow, channel_cols, hydrate_channel, load_user_dm_channels, require_channel_access,
};
use crate::error::{ApiError, ApiResult, text};
use crate::state::AppState;

const MAX_GROUP_DM_MEMBERS: usize = 10;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(my_channels))
        .routes(routes!(create_dm))
        .routes(routes!(add_recipient, remove_recipient))
}

/// DMs and group DMs of the current user, ordered by last message.
#[utoipa::path(get, path = "/api/users/@me/channels", tag = "users", security(("bearer" = [])),
    responses((status = 200, body = Vec<Channel>)))]
async fn my_channels(
    State(state): State<AppState>,
    auth: AuthUser,
) -> ApiResult<Json<Vec<Channel>>> {
    let channels = load_user_dm_channels(&state.db, auth.id()).await?;
    Ok(Json(channels))
}

/// Open a 1:1 DM (reuses existing) or create a group DM (2-9 other users).
#[utoipa::path(post, path = "/api/dms", tag = "dms", security(("bearer" = [])),
    request_body = CreateDm,
    responses((status = 200, body = Channel), (status = 201, body = Channel), (status = 400, body = ErrorBody), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn create_dm(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(req): Json<CreateDm>,
) -> ApiResult<(StatusCode, Json<Channel>)> {
    let me = auth.id();
    let mut others = Vec::new();
    for uid in req.recipients {
        if uid != me && !others.contains(&uid) {
            others.push(uid);
        }
    }
    if others.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_field",
            "at least one other recipient is required",
        ));
    }
    if others.len() > MAX_GROUP_DM_MEMBERS - 1 {
        return Err(ApiError::bad_request(
            "invalid_field",
            "at most 9 other recipients are allowed",
        ));
    }

    // Verify all recipients exist.
    let existing_count: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE id = ANY($1)")
        .bind(&others)
        .fetch_one(&state.db)
        .await?;
    if existing_count as usize != others.len() {
        return Err(ApiError::not_found("user"));
    }

    // Refuse if any recipient has a block relationship with the caller.
    let blocked: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM relationships
            WHERE kind = 'blocked'
              AND ((user_id = $1 AND target_id = ANY($2))
                OR (target_id = $1 AND user_id = ANY($2)))
        )",
    )
    .bind(me)
    .bind(&others)
    .fetch_one(&state.db)
    .await?;
    if blocked {
        return Err(ApiError::forbidden(
            "blocked",
            "cannot open a DM with a blocked user",
        ));
    }

    if others.len() == 1 {
        let other = others[0];
        let existing: Option<ChannelRow> = sqlx::query_as(
            "SELECT c.id, c.guild_id, c.kind, c.name, c.topic, c.parent_id, c.position,
                    c.owner_id, c.key_epoch, c.last_message_id, c.created_at
             FROM channels c
             JOIN channel_recipients r1 ON r1.channel_id = c.id AND r1.user_id = $1
             JOIN channel_recipients r2 ON r2.channel_id = c.id AND r2.user_id = $2
             WHERE c.kind = 'dm'
             LIMIT 1",
        )
        .bind(me)
        .bind(other)
        .fetch_optional(&state.db)
        .await?;

        if let Some(row) = existing {
            let channel = hydrate_channel(&state.db, row).await?;
            return Ok((StatusCode::OK, Json(channel)));
        }

        let channel_id = Uuid::now_v7();
        let mut tx = state.db.begin().await?;
        let row: ChannelRow = sqlx::query_as(concat!(
            "INSERT INTO channels (id, kind) VALUES ($1, 'dm') RETURNING ",
            channel_cols!()
        ))
        .bind(channel_id)
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query(
            "INSERT INTO channel_recipients (channel_id, user_id) VALUES ($1, $2), ($1, $3)",
        )
        .bind(channel_id)
        .bind(me)
        .bind(other)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        let channel = hydrate_channel(&state.db, row).await?;
        state
            .emit(
                Audience::Channel(channel.id),
                ServerEvent::ChannelCreate(Box::new(channel.clone())),
            )
            .await;
        state.introduce(&[me, other]).await;
        return Ok((StatusCode::CREATED, Json(channel)));
    }

    // Group DM (2-9 other users).
    let name = req.name.map(|n| text("name", &n, 1, 100)).transpose()?;

    let channel_id = Uuid::now_v7();
    let mut tx = state.db.begin().await?;
    let row: ChannelRow = sqlx::query_as(concat!(
        "INSERT INTO channels (id, kind, name, owner_id)
         VALUES ($1, 'group_dm', $2, $3)
         RETURNING ",
        channel_cols!()
    ))
    .bind(channel_id)
    .bind(&name)
    .bind(me)
    .fetch_one(&mut *tx)
    .await?;

    let mut all_members = Vec::with_capacity(others.len() + 1);
    all_members.push(me);
    all_members.extend_from_slice(&others);

    sqlx::query(
        "INSERT INTO channel_recipients (channel_id, user_id)
         SELECT $1, unnest($2::uuid[])",
    )
    .bind(channel_id)
    .bind(&all_members)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let channel = hydrate_channel(&state.db, row).await?;
    state
        .emit(
            Audience::Channel(channel.id),
            ServerEvent::ChannelCreate(Box::new(channel.clone())),
        )
        .await;
    let everyone: Vec<Uuid> = channel.recipients.iter().map(|u| u.id).collect();
    state.introduce(&everyone).await;
    Ok((StatusCode::CREATED, Json(channel)))
}

/// Add a user to a group DM (owner only).
#[utoipa::path(put, path = "/api/channels/{id}/recipients/{user}", tag = "dms", security(("bearer" = [])),
    params(("id" = Uuid, Path), ("user" = Uuid, Path)),
    responses((status = 200, body = Channel), (status = 400, body = ErrorBody), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn add_recipient(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((channel_id, target_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Channel>> {
    let row = require_channel_access(&state.db, channel_id, auth.id()).await?;
    if row.parsed_kind()? != ChannelKind::GroupDm {
        return Err(ApiError::bad_request(
            "not_group_dm",
            "recipients can only be added to group DMs",
        ));
    }
    if row.owner_id != Some(auth.id()) {
        return Err(ApiError::forbidden("forbidden", "group DM owner only"));
    }

    let user_exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)")
        .bind(target_id)
        .fetch_one(&state.db)
        .await?;
    if !user_exists {
        return Err(ApiError::not_found("user"));
    }

    let blocked: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM relationships
            WHERE kind = 'blocked'
              AND ((user_id = $1 AND target_id = $2) OR (target_id = $1 AND user_id = $2))
        )",
    )
    .bind(auth.id())
    .bind(target_id)
    .fetch_one(&state.db)
    .await?;
    if blocked {
        return Err(ApiError::forbidden(
            "blocked",
            "cannot add a blocked user to a group DM",
        ));
    }

    let already: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM channel_recipients WHERE channel_id = $1 AND user_id = $2)",
    )
    .bind(channel_id)
    .bind(target_id)
    .fetch_one(&state.db)
    .await?;

    if !already {
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM channel_recipients WHERE channel_id = $1")
                .bind(channel_id)
                .fetch_one(&state.db)
                .await?;
        if count as usize >= MAX_GROUP_DM_MEMBERS {
            return Err(ApiError::bad_request(
                "group_full",
                "group DM has reached the maximum number of members",
            ));
        }

        sqlx::query(
            "INSERT INTO channel_recipients (channel_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
        )
        .bind(channel_id)
        .bind(target_id)
        .execute(&state.db)
        .await?;
    }

    let channel = hydrate_channel(&state.db, row).await?;
    if !already {
        state
            .emit(
                Audience::User(target_id),
                ServerEvent::ChannelCreate(Box::new(channel.clone())),
            )
            .await;
        state
            .emit(
                Audience::Channel(channel_id),
                ServerEvent::ChannelUpdate(Box::new(channel.clone())),
            )
            .await;
    }
    if !already {
        let everyone: Vec<Uuid> = channel.recipients.iter().map(|u| u.id).collect();
        state.introduce(&everyone).await;
    }
    Ok(Json(channel))
}

/// Remove a user from a group DM (owner, or self to leave).
#[utoipa::path(delete, path = "/api/channels/{id}/recipients/{user}", tag = "dms", security(("bearer" = [])),
    params(("id" = Uuid, Path), ("user" = Uuid, Path)),
    responses((status = 204), (status = 400, body = ErrorBody), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn remove_recipient(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((channel_id, target_id)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let row = require_channel_access(&state.db, channel_id, auth.id()).await?;
    if row.parsed_kind()? != ChannelKind::GroupDm {
        return Err(ApiError::bad_request(
            "not_group_dm",
            "recipients can only be removed from group DMs",
        ));
    }
    let is_owner = row.owner_id == Some(auth.id());
    if target_id != auth.id() && !is_owner {
        return Err(ApiError::forbidden(
            "forbidden",
            "only the group DM owner can remove other recipients",
        ));
    }

    let old_channel = hydrate_channel(&state.db, row.clone()).await?;

    let mut tx = state.db.begin().await?;
    let deleted =
        sqlx::query("DELETE FROM channel_recipients WHERE channel_id = $1 AND user_id = $2")
            .bind(channel_id)
            .bind(target_id)
            .execute(&mut *tx)
            .await?;
    if deleted.rows_affected() == 0 {
        return Err(ApiError::not_found("recipient"));
    }

    let next_owner: Option<Uuid> = sqlx::query_scalar(
        "SELECT user_id FROM channel_recipients WHERE channel_id = $1 ORDER BY joined_at ASC, user_id ASC LIMIT 1",
    )
    .bind(channel_id)
    .fetch_optional(&mut *tx)
    .await?;

    let updated_row = match next_owner {
        None => {
            sqlx::query("DELETE FROM channels WHERE id = $1")
                .bind(channel_id)
                .execute(&mut *tx)
                .await?;
            None
        }
        Some(new_owner) if row.owner_id == Some(target_id) => {
            let r: ChannelRow = sqlx::query_as(concat!(
                "UPDATE channels SET owner_id = $2 WHERE id = $1 RETURNING ",
                channel_cols!()
            ))
            .bind(channel_id)
            .bind(new_owner)
            .fetch_one(&mut *tx)
            .await?;
            Some(r)
        }
        Some(_) => Some(row),
    };
    tx.commit().await?;

    state
        .emit(
            Audience::User(target_id),
            ServerEvent::ChannelDelete(Box::new(old_channel)),
        )
        .await;
    if let Some(updated_row) = updated_row {
        let updated = hydrate_channel(&state.db, updated_row).await?;
        state
            .emit(
                Audience::Channel(channel_id),
                ServerEvent::ChannelUpdate(Box::new(updated)),
            )
            .await;
    }

    Ok(StatusCode::NO_CONTENT)
}
