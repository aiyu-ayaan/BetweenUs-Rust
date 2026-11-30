//! Client core shared by every BetweenUs app: REST and gateway client, vault
//! open on sign-in, channel keys, and the in-memory state they feed.
//! See `development/docs/PROTOCOL.md` and `ENCRYPTION.md`.

mod api;
mod e2ee;
pub mod gateway;
pub mod state;

pub use api::{Client, SessionStore, segment};
pub use bu_crypto::{FileRef, MessageBody};
pub use bu_proto as proto;
pub use e2ee::MAX_FILE_BYTES;
pub use reqwest::Method;
pub use state::{ChatMessage, State};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The server refused the request; `message` is meant for people.
    #[error("{message}")]
    Api {
        status: u16,
        code: String,
        message: String,
    },
    #[error("Cannot reach the server. Check the address and your connection.")]
    Network(String),
    #[error("Your session ended. Sign in again.")]
    SignedOut,
    /// Sign-in sends the key to the whole history, so it never travels in the
    /// clear across a network.
    #[error("This address is not encrypted. Use an https:// address.")]
    Insecure,
    #[error("Encryption failed: {0}.")]
    Crypto(#[from] bu_crypto::Error),
    /// A vault exists and nothing at hand opens it. It is never reset
    /// automatically, because a reset loses history.
    #[error("This account's message history is locked and cannot be opened on this device.")]
    VaultLocked,
    /// The channel has a key, but nobody has shared it with this account yet.
    #[error(
        "You do not have this channel's key yet. It arrives when a member who has it comes online."
    )]
    NoChannelKey,
}

impl Error {
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Api { code, .. } => Some(code),
            _ => None,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
