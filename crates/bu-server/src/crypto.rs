//! Server-side crypto helpers: password hashing, token hashing, secret sealing.
//! Message and channel key crypto happens on clients only (ENCRYPTION.md).

use argon2::Argon2;
use argon2::password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chacha20poly1305::aead::Aead;
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use sha2::{Digest, Sha256};

use crate::error::ApiError;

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

pub fn b64(data: &[u8]) -> String {
    STANDARD.encode(data)
}

pub fn unb64(data: &str) -> Option<Vec<u8>> {
    STANDARD.decode(data).ok()
}

/// Argon2id PHC string. Runs on the blocking pool: hashing is deliberately slow.
pub async fn hash_password(password: String) -> Result<String, ApiError> {
    tokio::task::spawn_blocking(move || {
        Argon2::default()
            .hash_password(password.as_bytes())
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
                    .verify_password(password.as_bytes(), &parsed)
                    .is_ok()
            })
            .unwrap_or(false)
    })
    .await
    .unwrap_or(false)
}

/// base64(nonce || ciphertext) under a 32-byte key.
pub fn seal(key: &[u8; 32], plaintext: &[u8]) -> String {
    let cipher = XChaCha20Poly1305::new_from_slice(key).expect("32-byte key");
    let nonce_bytes = random_bytes::<24>();
    let nonce = XNonce::try_from(&nonce_bytes[..]).expect("24-byte nonce");
    let ct = cipher
        .encrypt(&nonce, plaintext)
        .expect("XChaCha20-Poly1305 encrypt");
    let mut out = nonce_bytes.to_vec();
    out.extend_from_slice(&ct);
    b64(&out)
}

/// Opens `seal` output (also the client keyring format). None on any failure.
pub fn open(key: &[u8], sealed_b64: &str) -> Option<Vec<u8>> {
    let raw = unb64(sealed_b64)?;
    if raw.len() < 24 + 16 {
        return None;
    }
    let (nonce, ct) = raw.split_at(24);
    let cipher = XChaCha20Poly1305::new_from_slice(key).ok()?;
    cipher.decrypt(&XNonce::try_from(nonce).ok()?, ct).ok()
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
