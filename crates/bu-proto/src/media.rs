use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum BlobPurpose {
    /// Encrypted message attachment; readable by members of its channel.
    Attachment,
    /// Profile picture; readable by any signed-in user.
    Avatar,
    /// Guild icon; readable by any signed-in user.
    Icon,
}

impl BlobPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Attachment => "attachment",
            Self::Avatar => "avatar",
            Self::Icon => "icon",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "attachment" => Self::Attachment,
            "avatar" => Self::Avatar,
            "icon" => Self::Icon,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct StartUpload {
    /// Total bytes (ciphertext for attachments).
    pub size: i64,
    pub purpose: Option<BlobPurpose>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UploadStarted {
    pub id: Uuid,
    /// Send chunks of exactly this size (the last may be smaller), in order from 0.
    pub chunk_size: i64,
    pub chunks: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Blob {
    pub id: Uuid,
    pub size: i64,
    pub purpose: BlobPurpose,
    pub created_at: DateTime<Utc>,
}
