//! Attachment encryption: XChaCha20-Poly1305 STREAM (ENCRYPTION.md §7).
//!
//! Chunks go in order. The caller says which one is last, and a wrong answer
//! fails to open, so a cut-off download is never taken for a whole file.

use aead_stream::{DecryptorBE32, EncryptorBE32};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};

use crate::{Error, Key, Result};

const TAG_LEN: usize = 16;
/// One upload chunk (`media` requires exactly this for every chunk but the last).
pub const CHUNK_SEALED: usize = 8 * 1024 * 1024;
/// File bytes per chunk, so that a sealed chunk is one upload chunk.
pub const CHUNK_PLAIN: usize = CHUNK_SEALED - TAG_LEN;
/// XChaCha20's 24-byte nonce less the 4-byte counter and the last-chunk flag.
pub const NONCE_PREFIX_LEN: usize = 19;

const MALFORMED: Error = Error::Malformed("chunk");

/// Size of the ciphertext of a `plain`-byte file.
pub fn sealed_size(plain: u64) -> u64 {
    let chunks = plain.div_ceil(CHUNK_PLAIN as u64).max(1);
    plain.saturating_add(chunks.saturating_mul(TAG_LEN as u64))
}

/// Encrypts one file under a fresh key. Both secrets go in the message body.
pub struct FileSealer {
    key: Key,
    nonce: [u8; NONCE_PREFIX_LEN],
    /// `None` once the last chunk is sealed.
    stream: Option<EncryptorBE32<XChaCha20Poly1305>>,
}

impl FileSealer {
    #[expect(
        clippy::new_without_default,
        reason = "a new random key is not a default"
    )]
    pub fn new() -> Self {
        let key = crate::new_key();
        let nonce: [u8; NONCE_PREFIX_LEN] = crate::random();
        let cipher = XChaCha20Poly1305::new(&(*key).into());
        Self {
            stream: Some(EncryptorBE32::from_aead(cipher, &nonce.into())),
            key,
            nonce,
        }
    }

    pub fn key(&self) -> &Key {
        &self.key
    }

    pub fn nonce(&self) -> &[u8; NONCE_PREFIX_LEN] {
        &self.nonce
    }

    /// Every chunk but the last is exactly [`CHUNK_PLAIN`] bytes.
    pub fn seal_chunk(&mut self, plain: &[u8], last: bool) -> Result<Vec<u8>> {
        if plain.len() > CHUNK_PLAIN || (!last && plain.len() != CHUNK_PLAIN) {
            return Err(MALFORMED);
        }
        if last {
            let stream = self.stream.take().ok_or(MALFORMED)?;
            stream.encrypt_last(plain).map_err(|_| Error::TooLarge)
        } else {
            let stream = self.stream.as_mut().ok_or(MALFORMED)?;
            stream.encrypt_next(plain).map_err(|_| Error::TooLarge)
        }
    }
}

/// Decrypts one file. After [`Error::Open`], start again from the first chunk.
pub struct FileOpener {
    /// `None` once the last chunk is opened or a chunk failed.
    stream: Option<DecryptorBE32<XChaCha20Poly1305>>,
}

impl FileOpener {
    pub fn new(key: &Key, nonce: &[u8]) -> Result<Self> {
        let nonce: [u8; NONCE_PREFIX_LEN] =
            nonce.try_into().map_err(|_| Error::Malformed("nonce"))?;
        let cipher = XChaCha20Poly1305::new(&(**key).into());
        Ok(Self {
            stream: Some(DecryptorBE32::from_aead(cipher, &nonce.into())),
        })
    }

    pub fn open_chunk(&mut self, sealed: &[u8], last: bool) -> Result<Vec<u8>> {
        let len = sealed.len();
        if !(TAG_LEN..=CHUNK_SEALED).contains(&len) || (!last && len != CHUNK_SEALED) {
            return Err(MALFORMED);
        }
        let mut stream = self.stream.take().ok_or(MALFORMED)?;
        if last {
            return stream.decrypt_last(sealed).map_err(|_| Error::Open);
        }
        let plain = stream.decrypt_next(sealed).map_err(|_| Error::Open)?;
        self.stream = Some(stream);
        Ok(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;

    #[test]
    fn sizes_match_the_upload_rule() {
        let p = CHUNK_PLAIN as u64;
        assert_eq!(sealed_size(0), 16);
        assert_eq!(sealed_size(1), 17);
        assert_eq!(sealed_size(p), CHUNK_SEALED as u64);
        assert_eq!(sealed_size(p + 1), CHUNK_SEALED as u64 + 17);
        assert_eq!(sealed_size(2 * p), 2 * CHUNK_SEALED as u64);
    }

    #[test]
    fn two_chunks_round_trip() {
        let first = vec![7u8; CHUNK_PLAIN];
        let mut s = FileSealer::new();
        let a = s.seal_chunk(&first, false).unwrap();
        let b = s.seal_chunk(b"tail", true).unwrap();
        assert_eq!(a.len(), CHUNK_SEALED);
        assert!(s.seal_chunk(b"more", true).is_err());
        let mut o = FileOpener::new(s.key(), s.nonce()).unwrap();
        assert!(o.open_chunk(&a, false).unwrap() == first);
        assert_eq!(o.open_chunk(&b, true).unwrap(), b"tail");
        assert!(o.open_chunk(&b, true).is_err());
    }

    #[test]
    fn truncation_and_reordering_fail() {
        let mut s = FileSealer::new();
        let a = s.seal_chunk(&vec![1; CHUNK_PLAIN], false).unwrap();
        let b = s.seal_chunk(b"z", true).unwrap();
        let open = || FileOpener::new(s.key(), s.nonce()).unwrap();
        // A file cut after its first chunk, and a file missing it.
        assert!(matches!(open().open_chunk(&a, true), Err(Error::Open)));
        assert!(matches!(open().open_chunk(&b, true), Err(Error::Open)));
    }

    #[test]
    fn chunk_lengths_are_enforced() {
        assert!(FileSealer::new().seal_chunk(b"short", false).is_err());
        assert!(
            FileSealer::new()
                .seal_chunk(&vec![0; CHUNK_PLAIN + 1], true)
                .is_err()
        );
        assert!(FileOpener::new(&crate::new_key(), &[0; 24]).is_err());
        let mut o = FileOpener::new(&crate::new_key(), &[0; 19]).unwrap();
        assert!(matches!(
            o.open_chunk(&[0; 15], true),
            Err(Error::Malformed("chunk"))
        ));
    }

    #[test]
    fn a_rejected_length_does_not_end_the_stream() {
        let mut s = FileSealer::new();
        assert!(s.seal_chunk(b"short", false).is_err());
        let only = s.seal_chunk(b"all", true).unwrap();
        let mut o = FileOpener::new(s.key(), s.nonce()).unwrap();
        assert!(o.open_chunk(&only[..3], true).is_err());
        assert_eq!(o.open_chunk(&only, true).unwrap(), b"all");
    }

    #[test]
    fn every_file_gets_its_own_key_and_nonce() {
        let (a, b) = (FileSealer::new(), FileSealer::new());
        assert_ne!(**a.key(), **b.key());
        assert_ne!(a.nonce(), b.nonce());
    }
}
