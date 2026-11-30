//! Client crypto: account vault, key wraps, message and file sealing
//! (development/docs/ENCRYPTION.md). No I/O.

mod ecdh;
mod factors;
mod file;
mod fingerprint;
mod grant;
mod message;
mod seal;
mod vault;
mod wrap;

pub use ecdh::{PublicKey, SecretKey};
pub use factors::{
    PortableFactor, normalize_recovery_code, normalize_secret, open_with_secret, recovery_code,
    seal_with_secret,
};
pub use file::{CHUNK_PLAIN, CHUNK_SEALED, FileOpener, FileSealer, NONCE_PREFIX_LEN, sealed_size};
pub use fingerprint::{fingerprint_mac, verify_fingerprint};
pub use grant::{DeviceGrant, open_grant, seal_grant};
pub use message::{
    FileRef, MAX_ATTACHMENTS, MAX_ENVELOPE_BYTES, MessageBody, envelope_epoch, open_message,
    seal_message,
};
pub use seal::{b64, open, seal, unb64};
pub use vault::Keyring;
pub use wrap::{unwrap_channel_key, wrap_channel_key};

use zeroize::Zeroizing;

/// A 32-byte symmetric key, wiped on drop. Its `Debug` hides the bytes.
pub type Key = Zeroizing<[u8; 32]>;

/// Failures. No variant carries key material or plaintext.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("cannot open: wrong key or tampered data")]
    Open,
    #[error("malformed {0}")]
    Malformed(&'static str),
    #[error("unsupported key derivation parameters")]
    Kdf,
    #[error("weak public key")]
    WeakKey,
    #[error("message too large")]
    TooLarge,
}

pub type Result<T> = std::result::Result<T, Error>;

/// Bytes from the operating system (or browser) random source.
///
/// # Panics
/// If no random source is available: no safe way to continue exists.
pub fn random<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect("system random source");
    buf
}

pub fn new_key() -> Key {
    Zeroizing::new(random())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pins what `zeroize` does today: a dependency change must not start
    /// printing keys.
    #[test]
    fn debug_never_shows_key_bytes() {
        let key: Result<Key> = Ok(Key::from([0xAB; 32]));
        let shown = format!("{key:?}");
        assert!(
            !shown.contains("171") && !shown.to_lowercase().contains("ab, "),
            "{shown}"
        );
    }
}
