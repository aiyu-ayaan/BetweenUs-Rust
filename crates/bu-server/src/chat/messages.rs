//! Messages: history cursor pagination, ciphertext send, edit, delete,
//! reactions, and pins (PROTOCOL.md §2 `messages`).

use std::collections::HashMap;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use bu_proto::ErrorBody;
use bu_proto::chat::{
    ChannelKind, EditMessage, Envelope, HistoryQuery, Message, MessageKind, ReactionCount,
    SendMessage,
};
use bu_proto::gateway::{ChannelRef, MessageRef, ReactionEvent, ServerEvent};
use chrono::{DateTime, Utc};
use sqlx::FromRow;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::auth::AuthUser;
use crate::bus::Audience;
use crate::chat::{guild_by_id, require_channel_access};
use crate::crypto::unb64;
use crate::db::{UserRow, public_users};
use crate::error::{ApiError, ApiResult, text};
use crate::state::AppState;

const MAX_ENVELOPE_BYTES: usize = 32_000;
const MAX_ATTACHMENTS: usize = 10;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_messages, send_message))
        .routes(routes!(edit_message, delete_message))
        .routes(routes!(add_reaction, remove_reaction))
        .routes(routes!(list_pins))
        .routes(routes!(pin_message, unpin_message))
}

#[derive(FromRow)]
struct MessageRow {
    id: Uuid,
    channel_id: Uuid,
    author_id: Option<Uuid>,
    kind: String,
    content: String,
    epoch: Option<i32>,
    reply_to: Option<Uuid>,
    pinned: bool,
    edited_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
}

macro_rules! message_cols {
    () => {
        "id, channel_id, author_id, kind, content, epoch, reply_to, pinned, edited_at, created_at"
    };
}

fn parse_message_kind(s: &str) -> ApiResult<MessageKind> {
    match s {
        "user" => Ok(MessageKind::User),
        "system" => Ok(MessageKind::System),
        other => Err(ApiError::internal(format!(
            "unknown message kind {other:?}"
        ))),
    }
}

pub(crate) fn validate_envelope(content: &str) -> ApiResult<Envelope> {
    if content.is_empty() || content.len() > MAX_ENVELOPE_BYTES {
        return Err(ApiError::bad_request(
            "invalid_envelope",
            format!("content must be 1-{MAX_ENVELOPE_BYTES} bytes"),
        ));
    }
    let env: Envelope = serde_json::from_str(content).map_err(|_| {
        ApiError::bad_request(
            "invalid_envelope",
            "content must be a valid ciphertext envelope JSON",
        )
    })?;
    if env.v != 1 {
        return Err(ApiError::bad_request(
            "invalid_envelope",
            "unsupported envelope version",
        ));
    }
    if env.epoch < 1 {
        return Err(ApiError::bad_request(
            "invalid_envelope",
            "envelope epoch must be >= 1",
        ));
    }
    let nonce = unb64(&env.nonce).ok_or_else(|| {
        ApiError::bad_request("invalid_envelope", "envelope nonce must be valid base64")
    })?;
    if nonce.len() != 24 {
        return Err(ApiError::bad_request(
            "invalid_envelope",
            "envelope nonce must be 24 bytes",
        ));
    }
    let ct = unb64(&env.ct).ok_or_else(|| {
        ApiError::bad_request("invalid_envelope", "envelope ct must be valid base64")
    })?;
    if ct.len() < 16 {
        return Err(ApiError::bad_request(
            "invalid_envelope",
            "envelope ct must be at least 16 bytes",
        ));
    }
    Ok(env)
}

#[derive(FromRow)]
struct ReactionAggRow {
    message_id: Uuid,
    emoji: String,
    count: i64,
    me: bool,
}

async fn hydrate_messages(
    db: &sqlx::PgPool,
    rows: Vec<MessageRow>,
    viewer_id: Uuid,
) -> ApiResult<Vec<Message>> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }

    let message_ids: Vec<Uuid> = rows.iter().map(|r| r.id).collect();
    let mut author_ids: Vec<Uuid> = rows.iter().filter_map(|r| r.author_id).collect();
    author_ids.sort_unstable();
    author_ids.dedup();

    let authors = if author_ids.is_empty() {
        HashMap::new()
    } else {
        public_users(db, &author_ids).await?
    };

    let att_rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT message_id, id FROM attachments
         WHERE message_id = ANY($1)
         ORDER BY created_at ASC, id ASC",
    )
    .bind(&message_ids)
    .fetch_all(db)
    .await?;
    let mut att_map: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for (mid, bid) in att_rows {
        att_map.entry(mid).or_default().push(bid);
    }

    let rx_rows: Vec<ReactionAggRow> = sqlx::query_as(
        "SELECT message_id, emoji, count(*) AS count, bool_or(user_id = $2) AS me
         FROM reactions
         WHERE message_id = ANY($1)
         GROUP BY message_id, emoji
         ORDER BY min(created_at) ASC, emoji ASC",
    )
    .bind(&message_ids)
    .bind(viewer_id)
    .fetch_all(db)
    .await?;
    let mut rx_map: HashMap<Uuid, Vec<ReactionCount>> = HashMap::new();
    for rx in rx_rows {
        rx_map
            .entry(rx.message_id)
            .or_default()
            .push(ReactionCount {
                emoji: rx.emoji,
                count: rx.count,
                me: rx.me,
            });
    }

    rows.into_iter()
        .map(|row| {
            let kind = parse_message_kind(&row.kind)?;
            Ok(Message {
                id: row.id,
                channel_id: row.channel_id,
                author: row.author_id.and_then(|uid| authors.get(&uid).cloned()),
                kind,
                content: row.content,
                epoch: row.epoch,
                attachments: att_map.remove(&row.id).unwrap_or_default(),
                reply_to: row.reply_to,
                reactions: rx_map.remove(&row.id).unwrap_or_default(),
                pinned: row.pinned,
                edited_at: row.edited_at,
                created_at: row.created_at,
                nonce: None,
            })
        })
        .collect()
}

/// Message history page (newest first; cursor pagination via `before` or `after`).
#[utoipa::path(get, path = "/api/channels/{id}/messages", tag = "messages", security(("bearer" = [])),
    params(("id" = Uuid, Path), HistoryQuery),
    responses((status = 200, body = Vec<Message>), (status = 400, body = ErrorBody), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn list_messages(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(channel_id): Path<Uuid>,
    Query(q): Query<HistoryQuery>,
) -> ApiResult<Json<Vec<Message>>> {
    require_channel_access(&state.db, channel_id, auth.id()).await?;
    if q.before.is_some() && q.after.is_some() {
        return Err(ApiError::bad_request(
            "invalid_query",
            "before and after cannot be used together",
        ));
    }
    let limit = q.limit.unwrap_or(50).clamp(1, 100);

    let mut rows: Vec<MessageRow> = if let Some(before) = q.before {
        sqlx::query_as(concat!(
            "SELECT ",
            message_cols!(),
            " FROM messages
             WHERE channel_id = $1 AND id < $2
             ORDER BY id DESC LIMIT $3"
        ))
        .bind(channel_id)
        .bind(before)
        .bind(limit)
        .fetch_all(&state.db)
        .await?
    } else if let Some(after) = q.after {
        let mut asc: Vec<MessageRow> = sqlx::query_as(concat!(
            "SELECT ",
            message_cols!(),
            " FROM messages
             WHERE channel_id = $1 AND id > $2
             ORDER BY id ASC LIMIT $3"
        ))
        .bind(channel_id)
        .bind(after)
        .bind(limit)
        .fetch_all(&state.db)
        .await?;
        asc.reverse();
        asc
    } else {
        sqlx::query_as(concat!(
            "SELECT ",
            message_cols!(),
            " FROM messages
             WHERE channel_id = $1
             ORDER BY id DESC LIMIT $2"
        ))
        .bind(channel_id)
        .bind(limit)
        .fetch_all(&state.db)
        .await?
    };

    // Defensive: ensure empty or hydrated in order returned.
    rows.shrink_to_fit();
    let messages = hydrate_messages(&state.db, rows, auth.id()).await?;
    Ok(Json(messages))
}

/// Core send logic, shared by REST `POST /api/channels/{id}/messages` and the gateway `send_message` op.
pub async fn send_message_inner(
    state: &AppState,
    user: &UserRow,
    channel_id: Uuid,
    req: SendMessage,
) -> ApiResult<Message> {
    let channel = require_channel_access(&state.db, channel_id, user.id).await?;
    if channel.parsed_kind()? == ChannelKind::Category {
        return Err(ApiError::bad_request(
            "invalid_channel_kind",
            "cannot send messages to a category",
        ));
    }

    if channel.parsed_kind()? == ChannelKind::Dm {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM channel_recipients c
                 JOIN relationships r ON r.kind = 'blocked'
                  AND ((r.user_id = $2 AND r.target_id = c.user_id)
                    OR (r.user_id = c.user_id AND r.target_id = $2))
                 WHERE c.channel_id = $1)",
        )
        .bind(channel_id)
        .bind(user.id)
        .fetch_one(&state.db)
        .await?;
        if blocked {
            return Err(ApiError::forbidden(
                "blocked",
                "you cannot send messages to this account",
            ));
        }
    }

    let env = validate_envelope(&req.content)?;
    if env.epoch != channel.key_epoch {
        return Err(ApiError::conflict(
            "epoch_mismatch",
            format!(
                "channel key epoch is {}, got {}",
                channel.key_epoch, env.epoch
            ),
        ));
    }

    if let Some(ref nonce) = req.nonce
        && nonce.len() > 128
    {
        return Err(ApiError::bad_request(
            "invalid_field",
            "nonce must be at most 128 bytes",
        ));
    }

    let mut attachments = Vec::new();
    for bid in req.attachments {
        if !attachments.contains(&bid) {
            attachments.push(bid);
        }
    }
    if attachments.len() > MAX_ATTACHMENTS {
        return Err(ApiError::bad_request(
            "too_many_attachments",
            format!("at most {MAX_ATTACHMENTS} attachments per message"),
        ));
    }

    if let Some(reply_id) = req.reply_to {
        let valid_reply: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM messages WHERE id = $1 AND channel_id = $2)",
        )
        .bind(reply_id)
        .bind(channel_id)
        .fetch_one(&state.db)
        .await?;
        if !valid_reply {
            return Err(ApiError::bad_request(
                "invalid_reply",
                "reply_to must reference a message in the same channel",
            ));
        }
    }

    let msg_id = Uuid::now_v7();
    let mut tx = state.db.begin().await?;
    let row: MessageRow = sqlx::query_as(concat!(
        "INSERT INTO messages (id, channel_id, author_id, kind, content, epoch, reply_to)
         VALUES ($1, $2, $3, 'user', $4, $5, $6)
         RETURNING ",
        message_cols!()
    ))
    .bind(msg_id)
    .bind(channel_id)
    .bind(user.id)
    .bind(&req.content)
    .bind(env.epoch)
    .bind(req.reply_to)
    .fetch_one(&mut *tx)
    .await?;

    if !attachments.is_empty() {
        let updated = sqlx::query(
            "UPDATE attachments
             SET message_id = $1
             WHERE id = ANY($2) AND uploader_id = $3 AND complete AND message_id IS NULL",
        )
        .bind(msg_id)
        .bind(&attachments)
        .bind(user.id)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() != attachments.len() as u64 {
            return Err(ApiError::bad_request(
                "invalid_blob",
                "every attachment must be an uploaded, unattached blob owned by you",
            ));
        }
    }

    sqlx::query("UPDATE channels SET last_message_id = $2 WHERE id = $1")
        .bind(channel_id)
        .bind(msg_id)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;

    let msg = Message {
        id: row.id,
        channel_id: row.channel_id,
        author: Some(user.public()),
        kind: MessageKind::User,
        content: row.content,
        epoch: row.epoch,
        attachments,
        reply_to: row.reply_to,
        reactions: Vec::new(),
        pinned: row.pinned,
        edited_at: row.edited_at,
        created_at: row.created_at,
        nonce: req.nonce,
    };

    state
        .emit(
            Audience::Channel(channel_id),
            ServerEvent::MessageCreate(Box::new(msg.clone())),
        )
        .await;
    Ok(msg)
}

/// Send an encrypted message. Refused (`409 epoch_mismatch`) if `content.epoch` is not the channel's current epoch.
#[utoipa::path(post, path = "/api/channels/{id}/messages", tag = "messages", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    request_body = SendMessage,
    responses((status = 201, body = Message), (status = 400, body = ErrorBody), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn send_message(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(channel_id): Path<Uuid>,
    Json(req): Json<SendMessage>,
) -> ApiResult<(StatusCode, Json<Message>)> {
    let msg = send_message_inner(&state, &auth.user, channel_id, req).await?;
    Ok((StatusCode::CREATED, Json(msg)))
}

/// Edit own message with a new ciphertext envelope.
#[utoipa::path(patch, path = "/api/channels/{id}/messages/{mid}", tag = "messages", security(("bearer" = [])),
    params(("id" = Uuid, Path), ("mid" = Uuid, Path)),
    request_body = EditMessage,
    responses((status = 200, body = Message), (status = 400, body = ErrorBody), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn edit_message(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((channel_id, mid)): Path<(Uuid, Uuid)>,
    Json(req): Json<EditMessage>,
) -> ApiResult<Json<Message>> {
    let channel = require_channel_access(&state.db, channel_id, auth.id()).await?;
    let existing: MessageRow = sqlx::query_as(concat!(
        "SELECT ",
        message_cols!(),
        " FROM messages WHERE id = $1 AND channel_id = $2"
    ))
    .bind(mid)
    .bind(channel_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("message"))?;

    if existing.author_id != Some(auth.id()) {
        return Err(ApiError::forbidden(
            "forbidden",
            "only the author can edit this message",
        ));
    }
    if existing.kind != "user" {
        return Err(ApiError::forbidden(
            "forbidden",
            "system messages cannot be edited",
        ));
    }

    let env = validate_envelope(&req.content)?;
    if env.epoch > channel.key_epoch {
        return Err(ApiError::conflict(
            "epoch_mismatch",
            format!(
                "channel key epoch is {}, got {}",
                channel.key_epoch, env.epoch
            ),
        ));
    }

    let updated: MessageRow = sqlx::query_as(concat!(
        "UPDATE messages SET content = $2, epoch = $3, edited_at = now()
         WHERE id = $1
         RETURNING ",
        message_cols!()
    ))
    .bind(mid)
    .bind(&req.content)
    .bind(env.epoch)
    .fetch_one(&state.db)
    .await?;

    let mut hydrated = hydrate_messages(&state.db, vec![updated], auth.id()).await?;
    let msg = hydrated.pop().expect("single message");
    state
        .emit(
            Audience::Channel(channel_id),
            ServerEvent::MessageUpdate(Box::new(msg.clone())),
        )
        .await;
    Ok(Json(msg))
}

/// Delete a message (author, guild owner, or group DM owner).
#[utoipa::path(delete, path = "/api/channels/{id}/messages/{mid}", tag = "messages", security(("bearer" = [])),
    params(("id" = Uuid, Path), ("mid" = Uuid, Path)),
    responses((status = 204), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn delete_message(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((channel_id, mid)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    let channel = require_channel_access(&state.db, channel_id, auth.id()).await?;
    let existing: MessageRow = sqlx::query_as(concat!(
        "SELECT ",
        message_cols!(),
        " FROM messages WHERE id = $1 AND channel_id = $2"
    ))
    .bind(mid)
    .bind(channel_id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(|| ApiError::not_found("message"))?;

    let can_delete = if existing.author_id == Some(auth.id()) {
        true
    } else if let Some(guild_id) = channel.guild_id {
        guild_by_id(&state.db, guild_id)
            .await?
            .is_some_and(|g| g.owner_id == auth.id())
    } else {
        channel.owner_id == Some(auth.id())
    };
    if !can_delete {
        return Err(ApiError::forbidden(
            "forbidden",
            "only the author or owner can delete this message",
        ));
    }

    let mut tx = state.db.begin().await?;
    sqlx::query("DELETE FROM messages WHERE id = $1")
        .bind(mid)
        .execute(&mut *tx)
        .await?;
    if channel.last_message_id == Some(mid) {
        sqlx::query(
            "UPDATE channels
             SET last_message_id = (SELECT id FROM messages WHERE channel_id = $1 ORDER BY id DESC LIMIT 1)
             WHERE id = $1",
        )
        .bind(channel_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;

    state
        .emit(
            Audience::Channel(channel_id),
            ServerEvent::MessageDelete(MessageRef {
                id: mid,
                channel_id,
            }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Add own reaction to a message.
#[utoipa::path(put, path = "/api/channels/{id}/messages/{mid}/reactions/{emoji}", tag = "messages", security(("bearer" = [])),
    params(("id" = Uuid, Path), ("mid" = Uuid, Path), ("emoji" = String, Path)),
    responses((status = 204), (status = 400, body = ErrorBody), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn add_reaction(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((channel_id, mid, emoji)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<StatusCode> {
    require_channel_access(&state.db, channel_id, auth.id()).await?;
    ensure_message_in_channel(&state.db, channel_id, mid).await?;
    let emoji = text("emoji", &emoji, 1, 64)?;

    let res = sqlx::query(
        "INSERT INTO reactions (message_id, user_id, emoji) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(mid)
    .bind(auth.id())
    .bind(&emoji)
    .execute(&state.db)
    .await?;

    if res.rows_affected() > 0 {
        state
            .emit(
                Audience::Channel(channel_id),
                ServerEvent::ReactionAdd(ReactionEvent {
                    channel_id,
                    message_id: mid,
                    user_id: auth.id(),
                    emoji,
                }),
            )
            .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Remove own reaction from a message.
#[utoipa::path(delete, path = "/api/channels/{id}/messages/{mid}/reactions/{emoji}", tag = "messages", security(("bearer" = [])),
    params(("id" = Uuid, Path), ("mid" = Uuid, Path), ("emoji" = String, Path)),
    responses((status = 204), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn remove_reaction(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((channel_id, mid, emoji)): Path<(Uuid, Uuid, String)>,
) -> ApiResult<StatusCode> {
    require_channel_access(&state.db, channel_id, auth.id()).await?;
    ensure_message_in_channel(&state.db, channel_id, mid).await?;

    let res =
        sqlx::query("DELETE FROM reactions WHERE message_id = $1 AND user_id = $2 AND emoji = $3")
            .bind(mid)
            .bind(auth.id())
            .bind(&emoji)
            .execute(&state.db)
            .await?;

    if res.rows_affected() > 0 {
        state
            .emit(
                Audience::Channel(channel_id),
                ServerEvent::ReactionRemove(ReactionEvent {
                    channel_id,
                    message_id: mid,
                    user_id: auth.id(),
                    emoji,
                }),
            )
            .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// List pinned messages in a channel (newest first).
#[utoipa::path(get, path = "/api/channels/{id}/pins", tag = "messages", security(("bearer" = [])),
    params(("id" = Uuid, Path)),
    responses((status = 200, body = Vec<Message>), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn list_pins(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(channel_id): Path<Uuid>,
) -> ApiResult<Json<Vec<Message>>> {
    require_channel_access(&state.db, channel_id, auth.id()).await?;
    let rows: Vec<MessageRow> = sqlx::query_as(concat!(
        "SELECT ",
        message_cols!(),
        " FROM messages
         WHERE channel_id = $1 AND pinned
         ORDER BY id DESC LIMIT 100"
    ))
    .bind(channel_id)
    .fetch_all(&state.db)
    .await?;
    let messages = hydrate_messages(&state.db, rows, auth.id()).await?;
    Ok(Json(messages))
}

/// Pin a message in a channel.
#[utoipa::path(put, path = "/api/channels/{id}/pins/{mid}", tag = "messages", security(("bearer" = [])),
    params(("id" = Uuid, Path), ("mid" = Uuid, Path)),
    responses((status = 204), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn pin_message(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((channel_id, mid)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    require_channel_access(&state.db, channel_id, auth.id()).await?;
    ensure_message_in_channel(&state.db, channel_id, mid).await?;

    let res = sqlx::query(
        "UPDATE messages SET pinned = true WHERE id = $1 AND channel_id = $2 AND NOT pinned",
    )
    .bind(mid)
    .bind(channel_id)
    .execute(&state.db)
    .await?;
    if res.rows_affected() > 0 {
        state
            .emit(
                Audience::Channel(channel_id),
                ServerEvent::PinsUpdate(ChannelRef { channel_id }),
            )
            .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Unpin a message in a channel.
#[utoipa::path(delete, path = "/api/channels/{id}/pins/{mid}", tag = "messages", security(("bearer" = [])),
    params(("id" = Uuid, Path), ("mid" = Uuid, Path)),
    responses((status = 204), (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn unpin_message(
    State(state): State<AppState>,
    auth: AuthUser,
    Path((channel_id, mid)): Path<(Uuid, Uuid)>,
) -> ApiResult<StatusCode> {
    require_channel_access(&state.db, channel_id, auth.id()).await?;
    ensure_message_in_channel(&state.db, channel_id, mid).await?;

    let res = sqlx::query(
        "UPDATE messages SET pinned = false WHERE id = $1 AND channel_id = $2 AND pinned",
    )
    .bind(mid)
    .bind(channel_id)
    .execute(&state.db)
    .await?;
    if res.rows_affected() > 0 {
        state
            .emit(
                Audience::Channel(channel_id),
                ServerEvent::PinsUpdate(ChannelRef { channel_id }),
            )
            .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn ensure_message_in_channel(
    db: &sqlx::PgPool,
    channel_id: Uuid,
    mid: Uuid,
) -> ApiResult<()> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM messages WHERE id = $1 AND channel_id = $2)",
    )
    .bind(mid)
    .bind(channel_id)
    .fetch_one(db)
    .await?;
    if !exists {
        return Err(ApiError::not_found("message"));
    }
    Ok(())
}
