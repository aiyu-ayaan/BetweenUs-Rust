use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

/// Profile visible to other users.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PublicUser {
    pub id: Uuid,
    pub username: String,
    pub display_name: Option<String>,
    pub avatar_blob: Option<Uuid>,
    pub banner_color: Option<i32>,
    pub bio: String,
    pub custom_status: Option<String>,
}

/// The signed-in user's own profile.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CurrentUser {
    pub id: Uuid,
    pub username: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub email_verified: bool,
    pub avatar_blob: Option<Uuid>,
    pub banner_color: Option<i32>,
    pub bio: String,
    pub custom_status: Option<String>,
    pub is_admin: bool,
    pub must_change_password: bool,
    /// False for OAuth-only accounts until they set a password.
    pub has_password: bool,
    pub created_at: DateTime<Utc>,
}

/// `PATCH /api/users/@me`. Absent fields are kept; `null` clears a clearable field.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct UpdateProfile {
    pub username: Option<String>,
    #[serde(default, deserialize_with = "crate::double_option")]
    #[schema(value_type = Option<String>)]
    pub display_name: Option<Option<String>>,
    #[serde(default, deserialize_with = "crate::double_option")]
    #[schema(value_type = Option<String>)]
    pub email: Option<Option<String>>,
    #[serde(default, deserialize_with = "crate::double_option")]
    #[schema(value_type = Option<Uuid>)]
    pub avatar_blob: Option<Option<Uuid>>,
    #[serde(default, deserialize_with = "crate::double_option")]
    #[schema(value_type = Option<i32>)]
    pub banner_color: Option<Option<i32>>,
    pub bio: Option<String>,
    #[serde(default, deserialize_with = "crate::double_option")]
    #[schema(value_type = Option<String>)]
    pub custom_status: Option<Option<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ChangePassword {
    /// Required unless the account has no password yet (OAuth-only).
    pub current_password: Option<String>,
    pub new_password: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct DeleteAccount {
    /// Required when the account has a password.
    pub password: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RelationshipKind {
    Friend,
    /// You sent a friend request.
    PendingOut,
    /// You received a friend request.
    PendingIn,
    Blocked,
}

impl RelationshipKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Friend => "friend",
            Self::PendingOut => "pending_out",
            Self::PendingIn => "pending_in",
            Self::Blocked => "blocked",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "friend" => Self::Friend,
            "pending_out" => Self::PendingOut,
            "pending_in" => Self::PendingIn,
            "blocked" => Self::Blocked,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Relationship {
    pub user: PublicUser,
    pub kind: RelationshipKind,
    pub since: DateTime<Utc>,
}

/// `POST /api/users/@me/relationships`: send a friend request by username.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct FriendRequestByName {
    pub username: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RelationshipAction {
    /// Send a friend request, or accept a pending one.
    Friend,
    Block,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PutRelationship {
    #[serde(rename = "type")]
    pub kind: RelationshipAction,
}

/// `GET /api/users/{id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UserProfile {
    pub user: PublicUser,
    pub relationship: Option<RelationshipKind>,
    pub mutual_guilds: i64,
}

/// One signed-in install of the account.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Device {
    pub id: Uuid,
    pub name: String,
    /// X25519 public key, base64. Null until the client registers one.
    pub public_key: Option<String>,
    /// True when this device holds a vault grant.
    pub vault_granted: bool,
    pub revoked_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    /// The device making the request.
    pub current: bool,
}

/// `GET /api/search/users`.
#[derive(Debug, Clone, Serialize, Deserialize, IntoParams)]
pub struct UserSearch {
    /// Part of a username or display name, 2-32 characters.
    pub q: String,
}
