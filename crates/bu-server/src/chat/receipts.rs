//! Read states and per-message read receipts ("seen by", "seen at").

use std::collections::HashMap;

use axum::Json;
use axum::extract::{Path, State};
use bu_proto::ErrorBody;
use bu_proto::chat::{MarkRead, ReadState, Receipt, Receipts};
use bu_proto::gateway::ServerEvent;
use chrono::{DateTime, Utc};
use sqlx::FromRow;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::bus::{Audience, channel_audience};
use crate::chat::messages::ensure_message_in_channel;
use crate::chat::require_channel_access;
use crate::db::public_users;
use crate::error::ApiResult;
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(mark_read))
        .routes(routes!(channel_read_states))
        .routes(routes!(message_receipts))
}

#[derive(FromRow)]
struct ReadStateRow {
    channel_id: Uuid,
    user_id: Uuid,
    last_message_id: Uuid,
    seen_at: DateTime<Utc>,
}

impl ReadStateRow {
    fn into_proto(self) -> ReadState {
        ReadState {
            channel_id: self.channel_id,
            user_id: self.user_id,
            last_message_id: self.last_message_id,
            seen_at: self.seen_at,
        }
    }
}

/// Core mark-read logic, shared by REST `PUT /api/channels/{id}/read` and the gateway `ack` op.
pub async fn mark_read_inner(
    state: &AppState,
    user_id: Uuid,
    channel_id: Uuid,
    message_id: Uuid,
) -> ApiResult<ReadState> {
    require_channel_access(&state.db, channel_id, user_id).await?;
    ensure_message_in_channel(&state.db, channel_id, message_id).await?;

    let updated: Option<ReadStateRow> = sqlx::query_as(
        "INSERT INTO read_states (user_id, channel_id, last_message_id, seen_at)
         VALUES ($1, $2, $3, now())
         ON CONFLICT (user_id, channel_id) DO UPDATE
           SET last_message_id = EXCLUDED.last_message_id,
               seen_at = now()
           WHERE read_states.last_message_id < EXCLUDED.last_message_id
         RETURNING channel_id, user_id, last_message_id, seen_at",
    )
    .bind(user_id)
    .bind(channel_id)
    .bind(message_id)
    .fetch_optional(&state.db)
    .await?;

    if let Some(row) = updated {
        let rs = row.into_proto();
        state
            .emit(
                Audience::Channel(channel_id),
                ServerEvent::ReadStateUpdate(rs.clone()),
            )
            .await;
        return Ok(rs);
    }

    // Already at or ahead of `message_id`; return current state without re-emitting.
    let existing: ReadStateRow = sqlx::query_as(
        "SELECT channel_id, user_id, last_message_id, seen_at
         FROM read_states
         WHERE user_id = $1 AND channel_id = $2",
    )
    .bind(user_id)
    .bind(channel_id)
    .fetch_one(&state.db)
    .await?;
    Ok(existing.into_proto())
}

/// Mark a channel read up to `message_id`. Only moves forward.
#[utoipa::path(put, path = "/api/channels/{id}/read", tag = "messages", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    request_body = MarkRead,
    responses((status = 200, body = ReadState), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn mark_read(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(channel_id): Path<Uuid>,
    Json(req): Json<MarkRead>,
) -> ApiResult<Json<ReadState>> {
    let rs = mark_read_inner(&state, auth.id(), channel_id, req.message_id).await?;
    Ok(Json(rs))
}

/// Every member's last read message and time in this channel.
#[utoipa::path(get, path = "/api/channels/{id}/read-states", tag = "messages", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    responses((status = 200, body = Vec<ReadState>), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn channel_read_states(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(channel_id): Path<Uuid>,
) -> ApiResult<Json<Vec<ReadState>>> {
    require_channel_access(&state.db, channel_id, auth.id()).await?;
    let members = channel_audience(&state.db, channel_id).await?;
    let rows: Vec<ReadStateRow> = sqlx::query_as(
        "SELECT channel_id, user_id, last_message_id, seen_at
         FROM read_states
         WHERE channel_id = $1 AND user_id = ANY($2)
         ORDER BY seen_at ASC, user_id ASC",
    )
    .bind(channel_id)
    .bind(&members)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        rows.into_iter().map(ReadStateRow::into_proto).collect(),
    ))
}

/// Who has seen a specific message and when, plus members who have not seen it yet.
#[utoipa::path(get, path = "/api/channels/{id}/messages/{mid}/receipts", tag = "messages", security(("bearer" = [])),
    params(("id" = Uuid, Path), ("mid" = Uuid, Path)),
    responses((status = 200, body = Receipts), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn message_receipts(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((channel_id, mid)): Path<(Uuid, Uuid)>,
) -> ApiResult<Json<Receipts>> {
    require_channel_access(&state.db, channel_id, auth.id()).await?;
    ensure_message_in_channel(&state.db, channel_id, mid).await?;

    let member_ids = channel_audience(&state.db, channel_id).await?;
    let users = public_users(&state.db, &member_ids).await?;

    let states: Vec<ReadStateRow> = sqlx::query_as(
        "SELECT channel_id, user_id, last_message_id, seen_at
         FROM read_states
         WHERE channel_id = $1 AND user_id = ANY($2)",
    )
    .bind(channel_id)
    .bind(&member_ids)
    .fetch_all(&state.db)
    .await?;

    let state_map: HashMap<Uuid, ReadStateRow> =
        states.into_iter().map(|s| (s.user_id, s)).collect();

    let mut seen_by = Vec::new();
    let mut not_seen = Vec::new();
    for uid in member_ids {
        let Some(user) = users.get(&uid).cloned() else {
            continue;
        };
        match state_map.get(&uid) {
            Some(rs) if rs.last_message_id >= mid => seen_by.push(Receipt {
                user,
                seen_at: rs.seen_at,
            }),
            _ => not_seen.push(user),
        }
    }
    seen_by.sort_by_key(|r| (r.seen_at, r.user.id));
    not_seen.sort_by_key(|u| u.id);

    Ok(Json(Receipts {
        message_id: mid,
        seen_by,
        not_seen,
    }))
}
