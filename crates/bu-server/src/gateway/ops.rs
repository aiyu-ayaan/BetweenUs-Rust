//! Client-to-server gateway frame handlers: presence, typing, send_message, ack,
//! P2P call signaling relay (`signal`), and voice state.

use bu_proto::chat::{ReadState, SendMessage};
use bu_proto::gateway::{
    GatewayError, Presence, PresenceStatus, ServerEvent, SignalEvent, TypingStart, VoiceState,
};
use chrono::{DateTime, Utc};
use sqlx::FromRow;
use uuid::Uuid;

use crate::bus::{Audience, related_users};
use crate::chat::{refuse_blocked_dm, send_message_inner};
use crate::db::UserRow;
use crate::state::AppState;

const MAX_SIGNAL_PAYLOAD_BYTES: usize = 64 * 1024;

fn gw_err(code: &str, message: impl Into<String>, nonce: Option<String>) -> ServerEvent {
    ServerEvent::Error(GatewayError {
        code: code.to_owned(),
        message: message.into(),
        nonce,
    })
}

#[derive(FromRow)]
struct ChannelAccess {
    kind: String,
}

/// Checks if `user_id` is a member of `channel_id` (guild member or DM recipient).
async fn channel_access(
    state: &AppState,
    channel_id: Uuid,
    user_id: Uuid,
) -> sqlx::Result<Option<ChannelAccess>> {
    sqlx::query_as(
        "SELECT c.kind
         FROM channels c
         WHERE c.id = $1
           AND (
               EXISTS (SELECT 1 FROM members m WHERE m.guild_id = c.guild_id AND m.user_id = $2)
               OR EXISTS (SELECT 1 FROM channel_recipients r WHERE r.channel_id = c.id AND r.user_id = $2)
           )",
    )
    .bind(channel_id)
    .bind(user_id)
    .fetch_optional(&state.db)
    .await
}

pub async fn presence(
    state: &AppState,
    user_id: Uuid,
    status: PresenceStatus,
) -> Option<ServerEvent> {
    if status == PresenceStatus::Offline {
        return Some(gw_err(
            "invalid_status",
            "cannot set status to offline directly",
            None,
        ));
    }

    state.presence.set_status(user_id, status).await;

    if status == PresenceStatus::Invisible {
        // Other users see Invisible as Offline; the user's own devices see Invisible.
        match related_users(&state.db, user_id).await {
            Ok(related) => {
                let others: Vec<Uuid> = related.into_iter().filter(|&id| id != user_id).collect();
                if !others.is_empty() {
                    state
                        .emit(
                            Audience::Users(others),
                            ServerEvent::PresenceUpdate(Presence {
                                user_id,
                                status: PresenceStatus::Offline,
                            }),
                        )
                        .await;
                }
            }
            Err(err) => {
                tracing::warn!(user = %user_id, error = %err, "presence: related_users lookup failed");
            }
        }
        state
            .emit(
                Audience::User(user_id),
                ServerEvent::PresenceUpdate(Presence { user_id, status }),
            )
            .await;
    } else {
        state
            .emit(
                Audience::Related(user_id),
                ServerEvent::PresenceUpdate(Presence { user_id, status }),
            )
            .await;
    }

    None
}

pub async fn typing(state: &AppState, user_id: Uuid, channel_id: Uuid) -> Option<ServerEvent> {
    let access = match channel_access(state, channel_id, user_id).await {
        Ok(Some(a)) if a.kind != "category" => a,
        Ok(_) => return Some(gw_err("forbidden", "not a member of this channel", None)),
        Err(err) => {
            tracing::error!(error = %err, "typing: channel lookup failed");
            return Some(gw_err("internal", "internal server error", None));
        }
    };
    let _ = access;
    if let Err(err) = refuse_blocked_dm(&state.db, channel_id, user_id).await {
        return Some(gw_err(err.code, err.message, None));
    }

    state
        .emit(
            Audience::Channel(channel_id),
            ServerEvent::TypingStart(TypingStart {
                channel_id,
                user_id,
                at: Utc::now(),
            }),
        )
        .await;
    None
}

pub async fn send_message(
    state: &AppState,
    user: &UserRow,
    channel_id: Uuid,
    content: String,
    attachments: Vec<Uuid>,
    reply_to: Option<Uuid>,
    nonce: Option<String>,
) -> Option<ServerEvent> {
    // The REST handler's checks, so the two ways in cannot drift apart.
    let request = SendMessage {
        content,
        attachments,
        reply_to,
        nonce: nonce.clone(),
    };
    match send_message_inner(state, user, channel_id, request).await {
        Ok(_) => None,
        Err(err) => {
            let code = match err.code {
                "epoch_mismatch" => "stale_epoch",
                "not_member" => "forbidden",
                other => other,
            };
            Some(gw_err(code, err.message, nonce))
        }
    }
}

pub async fn ack(
    state: &AppState,
    user_id: Uuid,
    channel_id: Uuid,
    message_id: Uuid,
) -> Option<ServerEvent> {
    match channel_access(state, channel_id, user_id).await {
        Ok(Some(a)) if a.kind != "category" => {}
        Ok(_) => return Some(gw_err("forbidden", "not a member of this channel", None)),
        Err(err) => {
            tracing::error!(error = %err, "ack: channel lookup failed");
            return Some(gw_err("internal", "internal server error", None));
        }
    }

    let msg_exists: bool = match sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM messages WHERE id = $1 AND channel_id = $2)",
    )
    .bind(message_id)
    .bind(channel_id)
    .fetch_one(&state.db)
    .await
    {
        Ok(e) => e,
        Err(err) => {
            tracing::error!(error = %err, "ack: message lookup failed");
            return Some(gw_err("internal", "internal server error", None));
        }
    };
    if !msg_exists {
        return Some(gw_err(
            "not_found",
            "message not found in this channel",
            None,
        ));
    }

    let seen_at: Option<DateTime<Utc>> = match sqlx::query_scalar(
        "INSERT INTO read_states (user_id, channel_id, last_message_id, seen_at)
         VALUES ($1, $2, $3, now())
         ON CONFLICT (user_id, channel_id) DO UPDATE
           SET last_message_id = EXCLUDED.last_message_id,
               seen_at = now()
         WHERE read_states.last_message_id < EXCLUDED.last_message_id
         RETURNING seen_at",
    )
    .bind(user_id)
    .bind(channel_id)
    .bind(message_id)
    .fetch_optional(&state.db)
    .await
    {
        Ok(ts) => ts,
        Err(err) => {
            tracing::error!(error = %err, "ack: upsert read_states failed");
            return Some(gw_err("internal", "internal server error", None));
        }
    };

    if let Some(seen_at) = seen_at {
        state
            .emit(
                Audience::Channel(channel_id),
                ServerEvent::ReadStateUpdate(ReadState {
                    channel_id,
                    user_id,
                    last_message_id: message_id,
                    seen_at,
                }),
            )
            .await;
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub async fn signal(
    state: &AppState,
    from_user: Uuid,
    from_device: Uuid,
    to_user: Uuid,
    to_device: Option<Uuid>,
    channel_id: Uuid,
    call_id: Uuid,
    payload: serde_json::Value,
) -> Option<ServerEvent> {
    let payload_len = serde_json::to_vec(&payload).map(|v| v.len()).unwrap_or(0);
    if payload_len > MAX_SIGNAL_PAYLOAD_BYTES {
        return Some(gw_err(
            "payload_too_large",
            "signal payload exceeds 64 KiB",
            None,
        ));
    }

    // Both sender and recipient must belong to the channel.
    match channel_access(state, channel_id, from_user).await {
        Ok(Some(a)) if a.kind != "category" => {}
        Ok(_) => return Some(gw_err("forbidden", "not a member of this channel", None)),
        Err(err) => {
            tracing::error!(error = %err, "signal: sender channel lookup failed");
            return Some(gw_err("internal", "internal server error", None));
        }
    }

    match channel_access(state, channel_id, to_user).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return Some(gw_err(
                "forbidden",
                "recipient is not a member of this channel",
                None,
            ));
        }
        Err(err) => {
            tracing::error!(error = %err, "signal: recipient channel lookup failed");
            return Some(gw_err("internal", "internal server error", None));
        }
    }

    if let Err(err) = refuse_blocked_dm(&state.db, channel_id, from_user).await {
        return Some(gw_err(err.code, err.message, None));
    }

    let audience = match to_device {
        Some(device) => Audience::Device {
            user: to_user,
            device,
        },
        None => Audience::User(to_user),
    };

    state
        .emit(
            audience,
            ServerEvent::Signal(SignalEvent {
                from_user,
                from_device,
                channel_id,
                call_id,
                payload,
            }),
        )
        .await;
    None
}

pub async fn voice_state(
    state: &AppState,
    user_id: Uuid,
    channel_id: Option<Uuid>,
    mute: bool,
    deaf: bool,
    video: bool,
    screen: bool,
) -> Option<ServerEvent> {
    if let Some(cid) = channel_id {
        match channel_access(state, cid, user_id).await {
            Ok(Some(a)) if a.kind != "category" => {}
            Ok(_) => return Some(gw_err("forbidden", "not a member of this channel", None)),
            Err(err) => {
                tracing::error!(error = %err, "voice_state: channel lookup failed");
                return Some(gw_err("internal", "internal server error", None));
            }
        }
        if let Err(err) = refuse_blocked_dm(&state.db, cid, user_id).await {
            return Some(gw_err(err.code, err.message, None));
        }
    }

    let prev_channel = state
        .presence
        .voice_states(&[user_id])
        .await
        .into_iter()
        .next()
        .and_then(|v| v.channel_id);

    let next = VoiceState {
        user_id,
        channel_id,
        mute,
        deaf,
        video,
        screen,
    };
    state.presence.set_voice(next.clone()).await;

    if let Some(old_cid) = prev_channel
        && channel_id != Some(old_cid)
    {
        state
            .emit(
                Audience::Channel(old_cid),
                ServerEvent::VoiceStateUpdate(next.clone()),
            )
            .await;
    }

    if let Some(cid) = channel_id {
        state
            .emit(Audience::Channel(cid), ServerEvent::VoiceStateUpdate(next))
            .await;
    }

    None
}
