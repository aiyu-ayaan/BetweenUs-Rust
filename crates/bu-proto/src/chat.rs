use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::users::PublicUser;

// ---------- guilds ----------

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Guild {
    pub id: Uuid,
    pub name: String,
    pub icon_blob: Option<Uuid>,
    pub owner_id: Uuid,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateGuild {
    pub name: String,
    pub icon_blob: Option<Uuid>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct UpdateGuild {
    pub name: Option<String>,
    #[serde(default, deserialize_with = "crate::double_option")]
    #[schema(value_type = Option<Uuid>)]
    pub icon_blob: Option<Option<Uuid>>,
    /// Transfer ownership to another member.
    pub owner_id: Option<Uuid>,
}

// ---------- channels ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChannelKind {
    Text,
    Voice,
    Category,
    Dm,
    GroupDm,
}

impl ChannelKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Voice => "voice",
            Self::Category => "category",
            Self::Dm => "dm",
            Self::GroupDm => "group_dm",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "text" => Self::Text,
            "voice" => Self::Voice,
            "category" => Self::Category,
            "dm" => Self::Dm,
            "group_dm" => Self::GroupDm,
            _ => return None,
        })
    }

    pub fn is_private(self) -> bool {
        matches!(self, Self::Dm | Self::GroupDm)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Channel {
    pub id: Uuid,
    /// Null for DMs and group DMs.
    pub guild_id: Option<Uuid>,
    pub kind: ChannelKind,
    /// Null for one-to-one DMs.
    pub name: Option<String>,
    pub topic: Option<String>,
    pub parent_id: Option<Uuid>,
    pub position: i32,
    /// Group DM owner.
    pub owner_id: Option<Uuid>,
    /// DM and group DM members; empty for guild channels.
    pub recipients: Vec<PublicUser>,
    /// Current channel key epoch (0 = no key yet).
    pub key_epoch: i32,
    pub last_message_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateChannel {
    pub name: String,
    /// `text`, `voice` or `category`.
    pub kind: ChannelKind,
    pub parent_id: Option<Uuid>,
    pub topic: Option<String>,
    pub position: Option<i32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct UpdateChannel {
    pub name: Option<String>,
    #[serde(default, deserialize_with = "crate::double_option")]
    #[schema(value_type = Option<String>)]
    pub topic: Option<Option<String>>,
    #[serde(default, deserialize_with = "crate::double_option")]
    #[schema(value_type = Option<Uuid>)]
    pub parent_id: Option<Option<Uuid>>,
    pub position: Option<i32>,
}

/// `POST /api/dms`: one recipient opens (or reuses) a DM; 2-9 make a group DM.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateDm {
    pub recipients: Vec<Uuid>,
    /// Group DM name.
    pub name: Option<String>,
}

/// A guild with its channels, as sent in `ready` and `guild_create`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GuildWithChannels {
    #[serde(flatten)]
    pub guild: Guild,
    pub channels: Vec<Channel>,
}

// ---------- members and invites ----------

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Member {
    pub guild_id: Uuid,
    pub user: PublicUser,
    pub nickname: Option<String>,
    /// Members holding older channel keys share them with this member.
    pub share_history: bool,
    pub joined_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct UpdateMember {
    /// Own nickname, or any member's for the owner.
    #[serde(default, deserialize_with = "crate::double_option")]
    #[schema(value_type = Option<String>)]
    pub nickname: Option<Option<String>>,
    /// Owner only: members holding older channel keys share them with this member.
    pub share_history: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Invite {
    pub code: String,
    pub guild_id: Uuid,
    pub inviter_id: Option<Uuid>,
    pub max_uses: Option<i32>,
    pub uses: i32,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct CreateInvite {
    /// Null = unlimited.
    pub max_uses: Option<i32>,
    /// Seconds until expiry; null = never.
    pub max_age_secs: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct InvitePreview {
    pub code: String,
    pub guild_id: Uuid,
    pub guild_name: String,
    pub guild_icon: Option<Uuid>,
    pub member_count: i64,
    pub expires_at: Option<DateTime<Utc>>,
}

// ---------- messages ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum MessageKind {
    User,
    /// Written by the server (joins, renames); empty content.
    System,
}

/// Ciphertext envelope stored in `Message.content` (ENCRYPTION.md §7).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Envelope {
    pub v: u8,
    pub epoch: i32,
    /// base64, 24 bytes.
    pub nonce: String,
    /// base64 ciphertext + tag.
    pub ct: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ReactionCount {
    pub emoji: String,
    pub count: i64,
    /// The requesting user reacted with this emoji.
    pub me: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Message {
    pub id: Uuid,
    pub channel_id: Uuid,
    /// Null when the author deleted their account.
    pub author: Option<PublicUser>,
    pub kind: MessageKind,
    /// Ciphertext envelope JSON (see `Envelope`).
    pub content: String,
    pub epoch: Option<i32>,
    /// Encrypted blob ids; names and keys are inside `content`.
    pub attachments: Vec<Uuid>,
    pub reply_to: Option<Uuid>,
    pub reactions: Vec<ReactionCount>,
    pub pinned: bool,
    pub edited_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    /// Echo of the sender's nonce, to match an optimistic send.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SendMessage {
    /// Ciphertext envelope JSON; its epoch must be the channel's current epoch.
    pub content: String,
    #[serde(default)]
    pub attachments: Vec<Uuid>,
    pub reply_to: Option<Uuid>,
    /// Client-chosen id echoed back in `message_create`.
    pub nonce: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EditMessage {
    pub content: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, IntoParams)]
pub struct HistoryQuery {
    /// Messages older than this id.
    pub before: Option<Uuid>,
    /// Messages newer than this id.
    pub after: Option<Uuid>,
    /// 1-100, default 50.
    pub limit: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MarkRead {
    pub message_id: Uuid,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ReadState {
    pub channel_id: Uuid,
    pub user_id: Uuid,
    pub last_message_id: Uuid,
    pub seen_at: DateTime<Utc>,
}

/// One "seen by" entry for a message.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Receipt {
    pub user: PublicUser,
    pub seen_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Receipts {
    pub message_id: Uuid,
    pub seen_by: Vec<Receipt>,
    /// Members who have not seen it yet.
    pub not_seen: Vec<PublicUser>,
}
