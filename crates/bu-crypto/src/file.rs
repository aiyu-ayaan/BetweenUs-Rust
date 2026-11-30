//! Attachment encryption: XChaCha20-Poly1305 STREAM (ENCRYPTION.md §7).
//!
//! Both sides are told the file's length up front and count the chunks
//! themselves, so no caller decides which chunk is last. A download is a whole
//! file only after [`FileOpener::finish`] succeeds: until then, keep what
//! [`FileOpener::open_chunk`] returns somewhere it can be thrown away.

use aead_stream::{DecryptorBE32, EncryptorBE32};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};

use crate::factors::into_key;
use crate::{Error, FileRef, Key, Result};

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

/// File bytes in the next chunk, and whether it is the last one.
fn next_chunk(remaining: u64) -> (usize, bool) {
    match usize::try_from(remaining) {
        Ok(rest) if rest <= CHUNK_PLAIN => (rest, true),
        _ => (CHUNK_PLAIN, false),
    }
}

/// Encrypts one file under a fresh key. Key and nonce go in the message body.
pub struct FileSealer {
    key: Key,
    nonce: [u8; NONCE_PREFIX_LEN],
    remaining: u64,
    /// `None` once the last chunk is sealed.
    stream: Option<EncryptorBE32<XChaCha20Poly1305>>,
}

impl FileSealer {
    /// `plain_len` is the file's size, also the `size` of its [`FileRef`].
    pub fn new(plain_len: u64) -> Self {
        let key = crate::new_key();
        let nonce: [u8; NONCE_PREFIX_LEN] = crate::random();
        let cipher = XChaCha20Poly1305::new(&(*key).into());
        Self {
            stream: Some(EncryptorBE32::from_aead(cipher, &nonce.into())),
            key,
            nonce,
            remaining: plain_len,
        }
    }

    pub fn key(&self) -> &Key {
        &self.key
    }

    pub fn nonce(&self) -> &[u8; NONCE_PREFIX_LEN] {
        &self.nonce
    }

    /// Pass the file in order, [`CHUNK_PLAIN`] bytes at a time, then the rest.
    /// An empty file is one empty chunk.
    pub fn seal_chunk(&mut self, plain: &[u8]) -> Result<Vec<u8>> {
        let (len, last) = next_chunk(self.remaining);
        if plain.len() != len {
            return Err(MALFORMED);
        }
        let sealed = if last {
            let stream = self.stream.take().ok_or(MALFORMED)?;
            stream.encrypt_last(plain)
        } else {
            let stream = self.stream.as_mut().ok_or(MALFORMED)?;
            stream.encrypt_next(plain)
        }
        .map_err(|_| Error::TooLarge)?;
        self.remaining -= len as u64;
        Ok(sealed)
    }
}

/// Decrypts one file. After [`Error::Open`], start again from the first chunk.
pub struct FileOpener {
    remaining: u64,
    /// `None` once the last chunk is opened or a chunk failed.
    stream: Option<DecryptorBE32<XChaCha20Poly1305>>,
    complete: bool,
}

impl FileOpener {
    /// `file` comes from the opened message, so its size is authenticated.
    pub fn new(file: &FileRef) -> Result<Self> {
        let key = into_key(crate::unb64(&file.key).ok_or(Error::Malformed("key"))?)?;
        let nonce: [u8; NONCE_PREFIX_LEN] = crate::unb64(&file.nonce)
            .and_then(|nonce| nonce.try_into().ok())
            .ok_or(Error::Malformed("nonce"))?;
        let cipher = XChaCha20Poly1305::new(&(*key).into());
        Ok(Self {
            remaining: file.size,
            stream: Some(DecryptorBE32::from_aead(cipher, &nonce.into())),
            complete: false,
        })
    }

    /// Pass the download in order, [`CHUNK_SEALED`] bytes at a time, then the rest.
    pub fn open_chunk(&mut self, sealed: &[u8]) -> Result<Vec<u8>> {
        let (len, last) = next_chunk(self.remaining);
        if sealed.len() != len + TAG_LEN {
            return Err(MALFORMED);
        }
        let mut stream = self.stream.take().ok_or(MALFORMED)?;
        let plain = if last {
            let plain = stream.decrypt_last(sealed).map_err(|_| Error::Open)?;
            self.complete = true;
            plain
        } else {
            let plain = stream.decrypt_next(sealed).map_err(|_| Error::Open)?;
            self.stream = Some(stream);
            plain
        };
        self.remaining -= len as u64;
        Ok(plain)
    }

    /// Fails unless every chunk of the file was opened.
    pub fn finish(self) -> Result<()> {
        if self.complete {
            Ok(())
        } else {
            Err(Error::Open)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Error, FileRef};
    use uuid::Uuid;

    /// What the sender puts in the message body for `sealer`'s file.
    fn file_ref(sealer: &FileSealer, size: usize) -> FileRef {
        FileRef {
            blob_id: Uuid::nil(),
            key: crate::b64(&**sealer.key()),
            nonce: crate::b64(sealer.nonce()),
            name: "n".into(),
            content_type: "t".into(),
            size: size as u64,
        }
    }

    fn seal_all(plain: &[u8]) -> (FileRef, Vec<Vec<u8>>) {
        let mut s = FileSealer::new(plain.len() as u64);
        let mut chunks: Vec<_> = plain
            .chunks(CHUNK_PLAIN)
            .map(|c| s.seal_chunk(c).unwrap())
            .collect();
        if plain.is_empty() {
            chunks.push(s.seal_chunk(&[]).unwrap());
        }
        assert!(s.seal_chunk(&[]).is_err(), "nothing follows the last chunk");
        (file_ref(&s, plain.len()), chunks)
    }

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
    fn files_round_trip_at_every_boundary() {
        for len in [0, 4, CHUNK_PLAIN, CHUNK_PLAIN + 4, 2 * CHUNK_PLAIN] {
            let plain = vec![7u8; len];
            let (file, chunks) = seal_all(&plain);
            let uploaded: usize = chunks.iter().map(Vec::len).sum();
            assert_eq!(uploaded as u64, sealed_size(len as u64), "{len}");
            let mut o = FileOpener::new(&file).unwrap();
            let mut opened = Vec::new();
            for chunk in &chunks {
                opened.extend(o.open_chunk(chunk).unwrap());
            }
            o.finish().unwrap();
            assert!(opened == plain, "{len}");
        }
    }

    #[test]
    fn a_cut_download_does_not_finish() {
        let (file, chunks) = seal_all(&vec![1; 2 * CHUNK_PLAIN]);
        let mut o = FileOpener::new(&file).unwrap();
        o.open_chunk(&chunks[0]).unwrap();
        assert!(matches!(o.finish(), Err(Error::Open)));
        assert!(matches!(
            FileOpener::new(&file).unwrap().finish(),
            Err(Error::Open)
        ));
    }

    #[test]
    fn reordering_and_a_wrong_size_fail() {
        let (mut file, chunks) = seal_all(&vec![1; 2 * CHUNK_PLAIN]);
        let mut o = FileOpener::new(&file).unwrap();
        assert!(matches!(o.open_chunk(&chunks[1]), Err(Error::Open)));
        assert!(matches!(o.finish(), Err(Error::Open)));
        // A size claiming one chunk makes the first of two look like the last.
        file.size = CHUNK_PLAIN as u64;
        let mut o = FileOpener::new(&file).unwrap();
        assert!(matches!(o.open_chunk(&chunks[0]), Err(Error::Open)));
    }

    #[test]
    fn a_rejected_length_does_not_end_the_stream() {
        let mut s = FileSealer::new(3);
        assert!(matches!(
            s.seal_chunk(b"toolong"),
            Err(Error::Malformed("chunk"))
        ));
        let only = s.seal_chunk(b"all").unwrap();
        let mut o = FileOpener::new(&file_ref(&s, 3)).unwrap();
        assert!(matches!(
            o.open_chunk(&only[..4]),
            Err(Error::Malformed("chunk"))
        ));
        assert_eq!(o.open_chunk(&only).unwrap(), b"all");
        assert!(o.open_chunk(&only).is_err());
        o.finish().unwrap();
    }

    #[test]
    fn bad_file_references_are_errors() {
        let good = file_ref(&FileSealer::new(1), 1);
        let short = crate::b64(&[0; 31]);
        let long = crate::b64(&[0; 24]);
        for (key, nonce) in [
            ("!!".to_string(), good.nonce.clone()),
            (short, good.nonce.clone()),
            (good.key.clone(), "!!".to_string()),
            (good.key.clone(), long),
        ] {
            let mut bad = good.clone();
            (bad.key, bad.nonce) = (key, nonce);
            assert!(matches!(FileOpener::new(&bad), Err(Error::Malformed(_))));
        }
    }

    #[test]
    fn every_file_gets_its_own_key_and_nonce() {
        let (a, b) = (FileSealer::new(1), FileSealer::new(1));
        assert_ne!(**a.key(), **b.key());
        assert_ne!(a.nonce(), b.nonce());
    }
}
