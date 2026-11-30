//! Server-side crypto helpers: password hashing, token hashing, secret sealing.
//! Message and channel key crypto happens on clients only (ENCRYPTION.md).

use argon2::Argon2;
use argon2::password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use crate::error::ApiError;

/// The sealed format is shared with clients, so `bu-crypto` defines it.
pub use bu_crypto::{b64, open, seal, unb64};

/// 32-byte key from an env secret: 64 hex chars decode directly, anything else is SHA-256'd.
pub fn derive_key(secret: &str) -> [u8; 32] {
    if let Ok(bytes) = hex::decode(secret)
        && let Ok(key) = <[u8; 32]>::try_from(bytes.as_slice())
    {
        return key;
    }
    Sha256::digest(secret.as_bytes()).into()
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    rand::fill(&mut buf);
    buf
}

/// URL-safe random token (refresh tokens, one-time codes, OAuth state).
pub fn random_token() -> String {
    URL_SAFE_NO_PAD.encode(random_bytes::<32>())
}

pub fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

/// Argon2id PHC string. Runs on the blocking pool: hashing is deliberately slow.
/// Passwords are NFC-normalized, so the same one typed on any system matches.
pub async fn hash_password(password: String) -> Result<String, ApiError> {
    tokio::task::spawn_blocking(move || {
        Argon2::default()
            .hash_password(bu_crypto::normalize_secret(&password).as_bytes())
            .map(|h| h.to_string())
            .map_err(ApiError::internal)
    })
    .await
    .map_err(ApiError::internal)?
}

pub async fn verify_password(password: String, hash: String) -> bool {
    tokio::task::spawn_blocking(move || {
        PasswordHash::new(&hash)
            .map(|parsed| {
                Argon2::default()
                    .verify_password(bu_crypto::normalize_secret(&password).as_bytes(), &parsed)
                    .is_ok()
            })
            .unwrap_or(false)
    })
    .await
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_round_trip() {
        let key = derive_key("some secret value that is long enough");
        let sealed = seal(&key, b"hello");
        assert_eq!(open(&key, &sealed).as_deref(), Some(&b"hello"[..]));
        assert!(open(&derive_key("another secret value long enough!!"), &sealed).is_none());
    }

    #[tokio::test]
    async fn composed_and_decomposed_passwords_are_one_password() {
        for (set, typed) in [
            ("caf\u{e9}-secret", "cafe\u{301}-secret"),
            ("cafe\u{301}-secret", "caf\u{e9}-secret"),
        ] {
            let hash = hash_password(set.into()).await.unwrap();
            assert!(verify_password(typed.into(), hash).await, "{set} / {typed}");
        }
    }

    #[test]
    fn hex_keys_decode() {
        let hex = "11".repeat(32);
        assert_eq!(derive_key(&hex), [0x11; 32]);
    }

    #[tokio::test]
    async fn password_round_trip() {
        let hash = hash_password("correct horse".into()).await.unwrap();
        assert!(verify_password("correct horse".into(), hash.clone()).await);
        assert!(!verify_password("wrong".into(), hash).await);
    }
}
