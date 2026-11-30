//! WebSocket gateway frames (PROTOCOL.md §3). JSON text messages.
//!
//! Client → server: `{"op": "...", "d": {...}}` ([`ClientFrame`]).
//! Server → client: `{"t": "...", "s": 42, "d": {...}}` ([`ServerFrame`]).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::chat::{Channel, GuildWithChannels, Member, Message, ReadState};
use crate::users::{CurrentUser, PublicUser, Relationship};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum PresenceStatus {
    Online,
    Idle,
    Dnd,
    /// Shown to others as offline.
    Invisible,
    Offline,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(tag = "op", content = "d", rename_all = "snake_case")]
pub enum ClientFrame {
    /// First frame, within 10 s of connecting.
    Identify {
        token: String,
    },
    /// Every 30 s; `seq` is the last `s` received.
    Heartbeat {
        seq: Option<u64>,
    },
    Typing {
        channel_id: Uuid,
    },
    Presence {
        status: PresenceStatus,
    },
    SendMessage {
        channel_id: Uuid,
        content: String,
        #[serde(default)]
        attachments: Vec<Uuid>,
        reply_to: Option<Uuid>,
        nonce: Option<String>,
    },
    /// Mark read up to `message_id`.
    Ack {
        channel_id: Uuid,
        message_id: Uuid,
    },
    /// Call signaling to another user's devices.
    Signal {
        to_user: Uuid,
        to_device: Option<Uuid>,
        channel_id: Uuid,
        call_id: Uuid,
        #[schema(value_type = Object)]
        payload: serde_json::Value,
    },
    VoiceState {
        channel_id: Option<Uuid>,
        #[serde(default)]
        mute: bool,
        #[serde(default)]
        deaf: bool,
        #[serde(default)]
        video: bool,
        #[serde(default)]
        screen: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Presence {
    pub user_id: Uuid,
    pub status: PresenceStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct VoiceState {
    pub user_id: Uuid,
    pub channel_id: Option<Uuid>,
    pub mute: bool,
    pub deaf: bool,
    pub video: bool,
    pub screen: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Ready {
    pub session_id: Uuid,
    pub device_id: Uuid,
    pub user: CurrentUser,
    pub guilds: Vec<GuildWithChannels>,
    pub private_channels: Vec<Channel>,
    pub relationships: Vec<Relationship>,
    pub read_states: Vec<ReadState>,
    pub presences: Vec<Presence>,
    pub voice_states: Vec<VoiceState>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MessageRef {
    pub id: Uuid,
    pub channel_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ReactionEvent {
    pub channel_id: Uuid,
    pub message_id: Uuid,
    pub user_id: Uuid,
    pub emoji: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ChannelRef {
    pub channel_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TypingStart {
    pub channel_id: Uuid,
    pub user_id: Uuid,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GuildRef {
    pub id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MemberRemove {
    pub guild_id: Uuid,
    pub user_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UserRef {
    pub user_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ChannelKeysUpdate {
    pub channel_id: Uuid,
    pub epoch: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct VaultGrantRequestEvent {
    pub device_id: Uuid,
    pub device_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SignalEvent {
    pub from_user: Uuid,
    pub from_device: Uuid,
    pub channel_id: Uuid,
    pub call_id: Uuid,
    #[schema(value_type = Object)]
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GatewayError {
    pub code: String,
    pub message: String,
    pub nonce: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct HeartbeatAck {
    pub seq: Option<u64>,
}

/// Server → client events.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(tag = "t", content = "d", rename_all = "snake_case")]
pub enum ServerEvent {
    Ready(Box<Ready>),
    HeartbeatAck(HeartbeatAck),
    MessageCreate(Box<Message>),
    MessageUpdate(Box<Message>),
    MessageDelete(MessageRef),
    ReactionAdd(ReactionEvent),
    ReactionRemove(ReactionEvent),
    PinsUpdate(ChannelRef),
    ReadStateUpdate(ReadState),
    TypingStart(TypingStart),
    PresenceUpdate(Presence),
    VoiceStateUpdate(VoiceState),
    GuildCreate(Box<GuildWithChannels>),
    GuildUpdate(crate::chat::Guild),
    GuildDelete(GuildRef),
    ChannelCreate(Box<Channel>),
    ChannelUpdate(Box<Channel>),
    ChannelDelete(Box<Channel>),
    MemberAdd(Box<Member>),
    MemberUpdate(Box<Member>),
    MemberRemove(MemberRemove),
    RelationshipAdd(Box<Relationship>),
    RelationshipRemove(UserRef),
    UserUpdate(PublicUser),
    /// Your own account changed (profile, password, admin rights).
    AccountUpdate(Box<CurrentUser>),
    /// A device of yours signed in or was signed out: reload the list.
    DevicesUpdate,
    ChannelKeysUpdate(ChannelKeysUpdate),
    VaultGrantRequest(VaultGrantRequestEvent),
    Signal(SignalEvent),
    Error(GatewayError),
    /// The client fell behind; refetch over REST.
    Resync,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ServerFrame {
    /// Per-connection sequence number.
    pub s: u64,
    #[serde(flatten)]
    pub event: ServerEvent,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_frame_shape() {
        let f: ClientFrame =
            serde_json::from_str(r#"{"op":"identify","d":{"token":"abc"}}"#).unwrap();
        assert!(matches!(f, ClientFrame::Identify { token } if token == "abc"));
    }

    #[test]
    fn server_frame_shape() {
        let f = ServerFrame {
            s: 3,
            event: ServerEvent::HeartbeatAck(HeartbeatAck { seq: Some(2) }),
        };
        let v = serde_json::to_value(&f).unwrap();
        assert_eq!(v["t"], "heartbeat_ack");
        assert_eq!(v["s"], 3);
        assert_eq!(v["d"]["seq"], 2);
        let resync = serde_json::to_value(ServerFrame {
            s: 4,
            event: ServerEvent::Resync,
        })
        .unwrap();
        assert_eq!(resync["t"], "resync");
    }
}
