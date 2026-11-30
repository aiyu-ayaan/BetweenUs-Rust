//! WebSocket gateway (`/api/gateway`, PROTOCOL.md §3 & P2P_MEDIA.md §2).
//!
//! Lifecycle:
//! 1. Client connects and must send `identify` within 10 s.
//! 2. Server validates the access JWT, registers presence, and sends `ready` (`s = 1`).
//! 3. Client sends `heartbeat` every 30 s; sockets silent for 75 s are closed.
//! 4. Server fans out matching [`crate::bus::Bus`] dispatches and handles client ops.

mod ops;
mod ready;

pub(crate) use ready::{load_relationship, load_relationships};

use std::time::Duration;

use axum::extract::State;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::response::IntoResponse;
use bu_proto::gateway::{
    ClientFrame, GatewayError, HeartbeatAck, Presence, PresenceStatus, ServerEvent, ServerFrame,
    VoiceState,
};
use tokio::sync::broadcast;
use tokio::time::{Instant, sleep_until};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::auth::extract::authenticate;
use crate::bus::{Audience, Payload};
use crate::db::UserRow;
use crate::state::AppState;

/// Client must identify within 10 s of connecting (PROTOCOL.md §3).
const IDENTIFY_TIMEOUT: Duration = Duration::from_secs(10);
/// Sockets silent for 75 s are closed (Cloudflare closes idle sockets at ~100 s).
const IDLE_TIMEOUT: Duration = Duration::from_secs(75);
/// Cap inbound WebSocket text frames (message envelopes are <= 32 KB; SDP/ICE a few KB).
const MAX_MESSAGE_BYTES: usize = 128 * 1024;

const CLOSE_IDENTIFY_TIMEOUT: u16 = 4000;
const CLOSE_AUTH_FAILED: u16 = 4001;
const CLOSE_PROTOCOL_ERROR: u16 = 4002;
const CLOSE_IDLE_TIMEOUT: u16 = 4008;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(upgrade))
}

/// WebSocket gateway. Frames are JSON text messages (`ClientFrame` / `ServerFrame`).
#[utoipa::path(
    get,
    path = "/api/gateway",
    tag = "gateway",
    responses(
        (status = 101, description = "WebSocket upgrade")
    )
)]
async fn upgrade(ws: WebSocketUpgrade, State(state): State<AppState>) -> impl IntoResponse {
    ws.max_message_size(MAX_MESSAGE_BYTES)
        .on_upgrade(move |socket| serve(socket, state))
}

async fn serve(mut socket: WebSocket, state: AppState) {
    let mut seq: u64 = 0;

    let Some((user, device_id)) = identify_phase(&mut socket, &state, &mut seq).await else {
        return;
    };

    // Update last_seen timestamps (best-effort).
    let _ = sqlx::query("UPDATE devices SET last_seen_at = now() WHERE id = $1")
        .bind(device_id)
        .execute(&state.db)
        .await;
    let _ = sqlx::query("UPDATE users SET last_seen_at = now() WHERE id = $1")
        .bind(user.id)
        .execute(&state.db)
        .await;

    // Register live presence and announce to peers if this is the user's first online socket
    // (excluding this user so the connecting socket does not echo its own initial presence).
    let session_id = Uuid::now_v7();
    if state.presence.connect(user.id, session_id).await.is_some() {
        let visible = state.presence.visible(user.id).await;
        if let Ok(related) = crate::bus::related_users(&state.db, user.id).await {
            let others: Vec<Uuid> = related.into_iter().filter(|&id| id != user.id).collect();
            if !others.is_empty() {
                state
                    .emit(
                        Audience::Users(others),
                        ServerEvent::PresenceUpdate(Presence {
                            user_id: user.id,
                            status: visible,
                        }),
                    )
                    .await;
            }
        }
    }

    // Subscribe before loading the Ready snapshot so no events are missed in the gap.
    let mut bus_rx = state.bus.subscribe();

    let ready_payload = match ready::build(&state, &user, device_id, session_id).await {
        Ok(r) => r,
        Err(err) => {
            tracing::error!(user = %user.id, error = %err, "gateway: failed to build ready snapshot");
            let _ = send_error(
                &mut socket,
                &mut seq,
                "internal",
                "failed to load session state",
                None,
            )
            .await;
            let _ = close_with(&mut socket, 1011, "internal error").await;
            cleanup_disconnect(&state, user.id, session_id).await;
            return;
        }
    };

    if send_event(
        &mut socket,
        &mut seq,
        ServerEvent::Ready(Box::new(ready_payload)),
    )
    .await
    .is_err()
    {
        cleanup_disconnect(&state, user.id, session_id).await;
        return;
    }

    tracing::debug!(user = %user.id, device = %device_id, session = %session_id, "gateway identified");

    let mut idle_deadline = Instant::now() + IDLE_TIMEOUT;

    loop {
        tokio::select! {
            () = sleep_until(idle_deadline) => {
                tracing::debug!(user = %user.id, device = %device_id, "gateway idle timeout");
                let _ = close_with(&mut socket, CLOSE_IDLE_TIMEOUT, "heartbeat timeout").await;
                break;
            }
            bus_msg = bus_rx.recv() => {
                match bus_msg {
                    Ok(dispatch) => {
                        if !dispatch.users.contains(&user.id) {
                            continue;
                        }
                        if let Some(target_device) = dispatch.device
                            && target_device != device_id
                        {
                            continue;
                        }
                        match &dispatch.payload {
                            Payload::Disconnect => {
                                let _ = close_with(&mut socket, CLOSE_AUTH_FAILED, "session ended").await;
                                break;
                            }
                            Payload::Event(event) => {
                                if send_event(&mut socket, &mut seq, event.clone()).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(user = %user.id, skipped, "gateway bus lagged; requesting resync");
                        if send_event(&mut socket, &mut seq, ServerEvent::Resync).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            ws_msg = socket.recv() => {
                let Some(Ok(msg)) = ws_msg else {
                    break;
                };
                match msg {
                    Message::Text(text) => {
                        idle_deadline = Instant::now() + IDLE_TIMEOUT;
                        state.presence.refresh(user.id, session_id).await;
                        let frame: ClientFrame = match serde_json::from_str(&text) {
                            Ok(f) => f,
                            Err(err) => {
                                if send_error(
                                    &mut socket,
                                    &mut seq,
                                    "invalid_frame",
                                    format!("malformed frame: {err}"),
                                    None,
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                                continue;
                            }
                        };
                        if let Some(reply) = handle_frame(&state, &user, device_id, frame).await
                            && send_event(&mut socket, &mut seq, reply).await.is_err()
                        {
                            break;
                        }
                    }
                    Message::Ping(_) | Message::Pong(_) => {
                        idle_deadline = Instant::now() + IDLE_TIMEOUT;
                    }
                    Message::Binary(_) => {
                        if send_error(
                            &mut socket,
                            &mut seq,
                            "invalid_frame",
                            "gateway accepts JSON text frames only",
                            None,
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    Message::Close(_) => break,
                }
            }
        }
    }

    cleanup_disconnect(&state, user.id, session_id).await;
    tracing::debug!(user = %user.id, device = %device_id, session = %session_id, "gateway disconnected");
}

async fn identify_phase(
    socket: &mut WebSocket,
    state: &AppState,
    seq: &mut u64,
) -> Option<(UserRow, Uuid)> {
    let deadline = Instant::now() + IDENTIFY_TIMEOUT;

    loop {
        let msg = tokio::select! {
            () = sleep_until(deadline) => {
                let _ = send_error(socket, seq, "identify_timeout", "identify frame not received within 10s", None).await;
                let _ = close_with(socket, CLOSE_IDENTIFY_TIMEOUT, "identify timeout").await;
                return None;
            }
            res = socket.recv() => match res {
                Some(Ok(m)) => m,
                _ => return None,
            }
        };

        match msg {
            Message::Ping(_) | Message::Pong(_) => continue,
            Message::Close(_) => return None,
            Message::Binary(_) => {
                let _ = send_error(
                    socket,
                    seq,
                    "invalid_frame",
                    "gateway accepts JSON text frames only",
                    None,
                )
                .await;
                let _ = close_with(socket, CLOSE_PROTOCOL_ERROR, "invalid frame").await;
                return None;
            }
            Message::Text(text) => {
                let frame: ClientFrame = match serde_json::from_str(&text) {
                    Ok(f) => f,
                    Err(err) => {
                        let _ = send_error(
                            socket,
                            seq,
                            "invalid_frame",
                            format!("malformed frame: {err}"),
                            None,
                        )
                        .await;
                        let _ = close_with(socket, CLOSE_PROTOCOL_ERROR, "invalid frame").await;
                        return None;
                    }
                };
                let ClientFrame::Identify { token } = frame else {
                    let _ = send_error(
                        socket,
                        seq,
                        "identify_required",
                        "first frame must be identify",
                        None,
                    )
                    .await;
                    let _ = close_with(socket, CLOSE_PROTOCOL_ERROR, "identify required").await;
                    return None;
                };
                match authenticate(state, &token).await {
                    Ok((user, device_id)) => {
                        if user.must_change_password {
                            let _ = send_error(
                                socket,
                                seq,
                                "password_change_required",
                                "set a new password first (POST /api/auth/set-password)",
                                None,
                            )
                            .await;
                            let _ =
                                close_with(socket, CLOSE_AUTH_FAILED, "password change required")
                                    .await;
                            return None;
                        }
                        return Some((user, device_id));
                    }
                    Err(err) => {
                        let _ = send_error(socket, seq, err.code, err.message, None).await;
                        let _ =
                            close_with(socket, CLOSE_AUTH_FAILED, "authentication failed").await;
                        return None;
                    }
                }
            }
        }
    }
}

async fn handle_frame(
    state: &AppState,
    user: &UserRow,
    device_id: Uuid,
    frame: ClientFrame,
) -> Option<ServerEvent> {
    match frame {
        ClientFrame::Identify { .. } => Some(ServerEvent::Error(GatewayError {
            code: "already_identified".into(),
            message: "session is already identified".into(),
            nonce: None,
        })),
        ClientFrame::Heartbeat { seq } => Some(ServerEvent::HeartbeatAck(HeartbeatAck { seq })),
        ClientFrame::Presence { status } => ops::presence(state, user.id, status).await,
        ClientFrame::Typing { channel_id } => ops::typing(state, user.id, channel_id).await,
        ClientFrame::SendMessage {
            channel_id,
            content,
            attachments,
            reply_to,
            nonce,
        } => {
            ops::send_message(
                state,
                user,
                channel_id,
                content,
                attachments,
                reply_to,
                nonce,
            )
            .await
        }
        ClientFrame::Ack {
            channel_id,
            message_id,
        } => ops::ack(state, user.id, channel_id, message_id).await,
        ClientFrame::Signal {
            to_user,
            to_device,
            channel_id,
            call_id,
            payload,
        } => {
            ops::signal(
                state, user.id, device_id, to_user, to_device, channel_id, call_id, payload,
            )
            .await
        }
        ClientFrame::VoiceState {
            channel_id,
            mute,
            deaf,
            video,
            screen,
        } => ops::voice_state(state, user.id, channel_id, mute, deaf, video, screen).await,
    }
}

async fn cleanup_disconnect(state: &AppState, user_id: Uuid, session_id: Uuid) {
    let prev_voice_channel = state
        .presence
        .voice_states(&[user_id])
        .await
        .into_iter()
        .next()
        .and_then(|v| v.channel_id);

    if let Some(PresenceStatus::Offline) = state.presence.disconnect(user_id, session_id).await {
        if let Some(channel_id) = prev_voice_channel {
            state
                .emit(
                    Audience::Channel(channel_id),
                    ServerEvent::VoiceStateUpdate(VoiceState {
                        user_id,
                        channel_id: None,
                        mute: false,
                        deaf: false,
                        video: false,
                        screen: false,
                    }),
                )
                .await;
        }
        state
            .emit(
                Audience::Related(user_id),
                ServerEvent::PresenceUpdate(Presence {
                    user_id,
                    status: PresenceStatus::Offline,
                }),
            )
            .await;
    }
}

async fn send_event(socket: &mut WebSocket, seq: &mut u64, event: ServerEvent) -> Result<(), ()> {
    *seq += 1;
    let frame = ServerFrame { s: *seq, event };
    let json = serde_json::to_string(&frame).map_err(|_| ())?;
    socket
        .send(Message::Text(json.into()))
        .await
        .map_err(|_| ())
}

async fn send_error(
    socket: &mut WebSocket,
    seq: &mut u64,
    code: impl Into<String>,
    message: impl Into<String>,
    nonce: Option<String>,
) -> Result<(), ()> {
    send_event(
        socket,
        seq,
        ServerEvent::Error(GatewayError {
            code: code.into(),
            message: message.into(),
            nonce,
        }),
    )
    .await
}

async fn close_with(socket: &mut WebSocket, code: u16, reason: &'static str) -> Result<(), ()> {
    socket
        .send(Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        })))
        .await
        .map_err(|_| ())
}
