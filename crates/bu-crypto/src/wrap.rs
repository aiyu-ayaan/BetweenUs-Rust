//! Channel keys wrapped to a member account (ENCRYPTION.md §4).
//!
//! A wrap does not prove who sealed it (ENCRYPTION.md §1).

use uuid::Uuid;

use crate::ecdh::derive;
use crate::factors::into_key;
use crate::seal::{decrypt, encrypt};
use crate::{Error, Key, PublicKey, Result, SecretKey};

const INFO: &[u8] = b"betweenus/e2ee/v1/channel-key-wrap";
const PUBLIC_LEN: usize = 32;
const NONCE_LEN: usize = 24;
/// ephemeral public key, nonce, 32-byte key and 16-byte tag.
const WRAP_LEN: usize = PUBLIC_LEN + NONCE_LEN + 32 + 16;

/// Binds a wrap to one channel, epoch and recipient.
fn context(channel_id: Uuid, epoch: i32, recipient_id: Uuid) -> Vec<u8> {
    [
        channel_id.as_bytes().as_slice(),
        &epoch.to_be_bytes(),
        recipient_id.as_bytes(),
    ]
    .concat()
}

/// The `ciphertext` of a published key wrap.
pub fn wrap_channel_key(
    channel_key: &Key,
    recipient: &PublicKey,
    channel_id: Uuid,
    epoch: i32,
    recipient_id: Uuid,
) -> Result<String> {
    let ephemeral = SecretKey::generate();
    let public = ephemeral.public();
    let key = derive(&ephemeral, recipient, &public, recipient, INFO)?;
    let aad = context(channel_id, epoch, recipient_id);
    let (nonce, ct) = encrypt(&key, &**channel_key, &aad);
    Ok(crate::b64(&[&public.0[..], &nonce, &ct].concat()))
}

/// `recipient` is the private key of the generation named on the wrap row.
pub fn unwrap_channel_key(
    recipient: &SecretKey,
    wrapped: &str,
    channel_id: Uuid,
    epoch: i32,
    recipient_id: Uuid,
) -> Result<Key> {
    let malformed = Error::Malformed("wrap");
    let raw = crate::unb64(wrapped)
        .filter(|raw| raw.len() == WRAP_LEN)
        .ok_or(malformed)?;
    let (public, sealed) = raw.split_at(PUBLIC_LEN);
    let (nonce, ct) = sealed.split_at(NONCE_LEN);
    let ephemeral = PublicKey(public.try_into().expect("split at 32 bytes"));
    let key = derive(recipient, &ephemeral, &ephemeral, &recipient.public(), INFO)?;
    let aad = context(channel_id, epoch, recipient_id);
    into_key(decrypt(&key, nonce, ct, &aad)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;

    #[test]
    fn wrap_opens_only_in_its_own_context() {
        let (key, rec) = (crate::new_key(), SecretKey::generate());
        let (ch, user) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let w = wrap_channel_key(&key, &rec.public(), ch, 3, user).unwrap();
        assert_eq!(crate::unb64(&w).unwrap().len(), 104);
        assert_eq!(*unwrap_channel_key(&rec, &w, ch, 3, user).unwrap(), *key);
        let other = Uuid::from_u128(9);
        for r in [
            unwrap_channel_key(&rec, &w, other, 3, user),
            unwrap_channel_key(&rec, &w, ch, 4, user),
            unwrap_channel_key(&rec, &w, ch, 3, other),
            unwrap_channel_key(&SecretKey::generate(), &w, ch, 3, user),
        ] {
            assert!(matches!(r, Err(Error::Open)));
        }
    }

    #[test]
    fn bad_wraps_are_errors() {
        let rec = SecretKey::generate();
        for bad in ["", "!!", &crate::b64(&[7; 72]), &crate::b64(&[7; 105])] {
            assert!(matches!(
                unwrap_channel_key(&rec, bad, Uuid::nil(), 1, Uuid::nil()),
                Err(Error::Malformed("wrap"))
            ));
        }
    }

    #[test]
    fn weak_recipient_key_is_refused() {
        let r = wrap_channel_key(
            &crate::new_key(),
            &PublicKey([0; 32]),
            Uuid::nil(),
            1,
            Uuid::nil(),
        );
        assert!(matches!(r, Err(Error::WeakKey)));
    }
}
