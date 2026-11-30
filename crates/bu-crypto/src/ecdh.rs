//! X25519 identity and device keys.

use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::StaticSecret;
use zeroize::Zeroizing;

use crate::{Error, Key, Result};

/// An X25519 private key, wiped on drop. Deliberately has no `Debug`.
pub struct SecretKey(StaticSecret);

impl SecretKey {
    pub fn generate() -> Self {
        Self::from_bytes(crate::random())
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(StaticSecret::from(bytes))
    }

    pub fn to_bytes(&self) -> Key {
        Zeroizing::new(self.0.to_bytes())
    }

    pub fn public(&self) -> PublicKey {
        PublicKey(x25519_dalek::PublicKey::from(&self.0).to_bytes())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey(pub [u8; 32]);

impl PublicKey {
    pub fn to_base64(&self) -> String {
        crate::b64(&self.0)
    }

    pub fn from_base64(text: &str) -> Result<Self> {
        crate::unb64(text)
            .and_then(|bytes| bytes.try_into().ok())
            .map(Self)
            .ok_or(Error::Malformed("public key"))
    }
}

/// ECDH between `own` and `peer`, then HKDF-SHA256 bound to both public keys of
/// the exchange (`ephemeral || recipient`) and to `info`.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "first caller: wraps and grants")
)]
pub(crate) fn derive(
    own: &SecretKey,
    peer: &PublicKey,
    ephemeral: &PublicKey,
    recipient: &PublicKey,
    info: &[u8],
) -> Result<Key> {
    let shared = own.0.diffie_hellman(&x25519_dalek::PublicKey::from(peer.0));
    if !shared.was_contributory() {
        return Err(Error::WeakKey);
    }
    let salt = [ephemeral.0, recipient.0].concat();
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes())
        .expand(info, &mut *key)
        .expect("32 bytes is a valid HKDF-SHA256 length");
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;

    #[test]
    fn both_sides_derive_the_same_key() {
        let (eph, rec) = (SecretKey::generate(), SecretKey::generate());
        let a = derive(&eph, &rec.public(), &eph.public(), &rec.public(), b"i").unwrap();
        let b = derive(&rec, &eph.public(), &eph.public(), &rec.public(), b"i").unwrap();
        assert_eq!(*a, *b);
        let other = derive(&rec, &eph.public(), &eph.public(), &rec.public(), b"j").unwrap();
        assert_ne!(*a, *other);
    }

    #[test]
    fn zero_public_key_is_refused() {
        let s = SecretKey::generate();
        let zero = PublicKey([0; 32]);
        assert!(matches!(
            derive(&s, &zero, &zero, &s.public(), b"i"),
            Err(Error::WeakKey)
        ));
    }

    #[test]
    fn public_key_parsing_rejects_wrong_length() {
        assert!(PublicKey::from_base64(&crate::b64(&[1; 16])).is_err());
        assert!(PublicKey::from_base64("!!").is_err());
        let key = SecretKey::generate().public();
        assert_eq!(PublicKey::from_base64(&key.to_base64()).unwrap(), key);
    }
}
