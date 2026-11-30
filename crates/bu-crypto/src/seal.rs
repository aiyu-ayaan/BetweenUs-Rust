//! The sealed format: `nonce (24) || ciphertext+tag`, XChaCha20-Poly1305.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};

use crate::{Error, Result};

const NONCE_LEN: usize = 24;

/// Standard padded base64.
pub fn b64(data: &[u8]) -> String {
    STANDARD.encode(data)
}

pub fn unb64(data: &str) -> Option<Vec<u8>> {
    STANDARD.decode(data).ok()
}

pub(crate) fn encrypt(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> ([u8; NONCE_LEN], Vec<u8>) {
    let cipher = XChaCha20Poly1305::new(&(*key).into());
    let nonce: [u8; NONCE_LEN] = crate::random();
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    let ct = cipher
        .encrypt(&nonce.into(), payload)
        .expect("XChaCha20-Poly1305 encrypt");
    (nonce, ct)
}

pub(crate) fn decrypt(key: &[u8; 32], nonce: &[u8], ct: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let nonce = XNonce::try_from(nonce).map_err(|_| Error::Malformed("nonce"))?;
    XChaCha20Poly1305::new(&(*key).into())
        .decrypt(&nonce, Payload { msg: ct, aad })
        .map_err(|_| Error::Open)
}

/// base64(nonce || ciphertext) under a 32-byte key, without associated data.
pub fn seal(key: &[u8; 32], plaintext: &[u8]) -> String {
    let (nonce, ct) = encrypt(key, plaintext, &[]);
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ct);
    b64(&out)
}

/// Opens [`seal`] output. `None` on any failure.
pub fn open(key: &[u8], sealed_b64: &str) -> Option<Vec<u8>> {
    let raw = unb64(sealed_b64)?;
    let (nonce, ct) = raw.split_at_checked(NONCE_LEN)?;
    decrypt(key.try_into().ok()?, nonce, ct, &[]).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;

    #[test]
    fn cipher_wipes_its_key_on_drop() {
        fn wipes<T: zeroize::ZeroizeOnDrop>() {}
        wipes::<XChaCha20Poly1305>();
    }

    #[test]
    fn round_trip_and_wrong_key() {
        let key = crate::new_key();
        let sealed = seal(&key, b"hello");
        assert_eq!(open(&*key, &sealed).as_deref(), Some(&b"hello"[..]));
        assert!(open(&*crate::new_key(), &sealed).is_none());
    }

    #[test]
    fn garbage_is_none_not_panic() {
        let key = crate::new_key();
        for bad in ["", "!!!", "AAAA", &b64(&[0u8; 39])] {
            assert!(open(&*key, bad).is_none());
        }
        assert!(open(&[0u8; 5], &seal(&key, b"x")).is_none());
    }

    #[test]
    fn aad_and_nonce_are_checked() {
        let key = crate::new_key();
        let (nonce, ct) = encrypt(&key, b"hi", b"ctx");
        assert_eq!(decrypt(&key, &nonce, &ct, b"ctx").unwrap(), b"hi");
        assert_eq!(decrypt(&key, &nonce, &ct, b"other"), Err(Error::Open));
        assert_eq!(
            decrypt(&key, &nonce[..12], &ct, b"ctx"),
            Err(Error::Malformed("nonce"))
        );
    }
}
