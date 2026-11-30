//! `fp_mac`: authenticates a call's DTLS fingerprint with the channel key
//! (ENCRYPTION.md §10).

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::Key;

const INFO: &[u8] = b"betweenus/e2ee/v1/call-fingerprint";

/// The keyed MAC over the fingerprint, under a key used for nothing else.
fn mac(channel_key: &Key, fingerprint: &str) -> Hmac<Sha256> {
    let mut call_key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, &**channel_key)
        .expand(INFO, &mut *call_key)
        .expect("32 bytes is a valid HKDF-SHA256 length");
    let mut mac = Hmac::<Sha256>::new_from_slice(&*call_key).expect("HMAC takes any key length");
    // SDP implementations differ in letter case and padding.
    mac.update(fingerprint.trim().to_ascii_lowercase().as_bytes());
    mac
}

/// The `fp_mac` to send beside a DTLS fingerprint (the SDP value, for example
/// `sha-256 AB:CD:…`).
pub fn fingerprint_mac(channel_key: &Key, fingerprint: &str) -> String {
    crate::b64(&mac(channel_key, fingerprint).finalize().into_bytes())
}

/// Constant-time check of a peer's `fp_mac`.
pub fn verify_fingerprint(channel_key: &Key, fingerprint: &str, received: &str) -> bool {
    crate::unb64(received)
        .is_some_and(|tag| mac(channel_key, fingerprint).verify_slice(&tag).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_verifies_only_the_same_key_and_fingerprint() {
        let key = crate::new_key();
        let mac = fingerprint_mac(&key, "sha-256 AB:CD");
        assert_eq!(crate::unb64(&mac).unwrap().len(), 32);
        assert!(verify_fingerprint(&key, " SHA-256 ab:cd ", &mac));
        assert!(!verify_fingerprint(&key, "sha-256 AB:CE", &mac));
        assert!(!verify_fingerprint(
            &crate::new_key(),
            "sha-256 AB:CD",
            &mac
        ));
        assert!(!verify_fingerprint(&key, "sha-256 AB:CD", "!!"));
        assert!(!verify_fingerprint(
            &key,
            "sha-256 AB:CD",
            &crate::b64(&[0; 16])
        ));
    }
}
