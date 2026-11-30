//! Account vault and channel key directory (ENCRYPTION.md §4–§8). The server
//! stores these blobs but never sees a channel key; it sees the master key only
//! through escrow.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RegisterDeviceKey {
    /// This device's X25519 public key, base64 (32 bytes).
    pub public_key: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FactorKind {
    Password,
    Passphrase,
    RecoveryCode,
    /// Sealed to one device by another device of the account.
    Device,
    /// Held by the server under `BU_ESCROW_KEY`.
    Escrow,
}

impl FactorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Passphrase => "passphrase",
            Self::RecoveryCode => "recovery_code",
            Self::Device => "device",
            Self::Escrow => "escrow",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "password" => Self::Password,
            "passphrase" => Self::Passphrase,
            "recovery_code" => Self::RecoveryCode,
            "device" => Self::Device,
            "escrow" => Self::Escrow,
            _ => return None,
        })
    }

    /// A door that works without any device: password, passphrase, recovery code.
    pub fn is_portable(self) -> bool {
        matches!(self, Self::Password | Self::Passphrase | Self::RecoveryCode)
    }
}

/// A sealed copy of the master key.
///
/// Portable kinds: `{"kdf":"argon2id","m":65536,"t":3,"p":1,"salt","nonce","ct"}`.
/// Device kind: `{"device_id","nonce","ct","ephemeral_key"}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct VaultFactor {
    pub kind: FactorKind,
    /// Target device for `device` factors.
    pub device_id: Option<Uuid>,
    #[schema(value_type = Object)]
    pub data: serde_json::Value,
    pub created_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Vault {
    pub generation: i32,
    /// Current identity public key, X25519 base64.
    pub public_key: String,
    /// base64(nonce || ciphertext) of the keyring JSON under the master key.
    pub keyring_ct: String,
    /// Doors present, without their contents for `escrow`.
    pub factors: Vec<VaultFactor>,
    pub escrowed: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CreateVault {
    pub public_key: String,
    pub keyring_ct: String,
    /// Master key, base64 (32 bytes), for the server to hold. Must open `keyring_ct`.
    pub escrow: Option<String>,
    #[serde(default)]
    pub factors: Vec<VaultFactor>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EscrowResponse {
    /// Master key, base64; null when the server holds none.
    pub master_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PutEscrow {
    pub master_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RotateVault {
    /// Must be the current generation + 1.
    pub generation: i32,
    pub public_key: String,
    /// The keyring with the new generation appended, sealed under the master key.
    pub keyring_ct: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GrantRequest {
    pub device_id: Uuid,
    pub device_name: String,
    pub public_key: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, IntoParams)]
pub struct RecipientsQuery {
    pub channel_id: Uuid,
}

/// A channel member account to wrap the channel key for.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Recipient {
    pub user_id: Uuid,
    /// Null when the account has no vault yet (cannot be wrapped for).
    pub generation: Option<i32>,
    pub public_key: Option<String>,
}

/// A channel key wrapped for the requesting account.
/// `ciphertext` = base64(ephemeral X25519 pub (32) || nonce (24) || sealed key).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct KeyWrap {
    pub epoch: i32,
    pub generation: i32,
    pub ciphertext: String,
    pub sealer_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

/// An epoch a member should be given by someone who holds it.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct KeyGap {
    pub user_id: Uuid,
    pub epoch: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ChannelKeys {
    pub channel_id: Uuid,
    /// 0 = the channel has no key yet.
    pub current_epoch: i32,
    pub wraps: Vec<KeyWrap>,
    /// Members (with a vault) lacking a current wrap: cover them before sending.
    pub missing_recipients: Vec<Uuid>,
    /// Older epochs to share with `share_history` members, or stale wraps after a vault reset.
    pub gaps: Vec<KeyGap>,
    /// Someone holding the current key is no longer a member: the next message
    /// needs a new epoch.
    #[serde(default)]
    pub stale: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct NewWrap {
    pub user_id: Uuid,
    pub generation: i32,
    pub ciphertext: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PublishKeys {
    pub channel_id: Uuid,
    /// `current + 1` mints a new epoch; an existing epoch needs the caller to hold it.
    pub epoch: i32,
    pub wraps: Vec<NewWrap>,
    /// This creates the epoch: refused (`409`) if someone else already did, so
    /// two different keys never share one epoch.
    #[serde(default)]
    pub mint: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PublishKeysResult {
    pub epoch: i32,
    pub stored: usize,
}
