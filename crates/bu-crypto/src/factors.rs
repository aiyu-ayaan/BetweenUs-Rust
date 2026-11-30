//! Portable vault factors: password, passphrase, recovery code (ENCRYPTION.md §5).

use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::seal::{decrypt, encrypt};
use crate::{Error, Key, Result};

const KDF: &str = "argon2id";
const SALT_LEN: usize = 16;
const MALFORMED: Error = Error::Malformed("factor");

/// Memory in KiB, passes, lanes. New factors use the floor; opening refuses
/// anything outside floor..=ceiling, so a server cannot exhaust memory.
const M_COST: std::ops::RangeInclusive<u32> = 65_536..=262_144;
const T_COST: std::ops::RangeInclusive<u32> = 3..=10;
const P_COST: std::ops::RangeInclusive<u32> = 1..=4;

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// 26 characters of 5 bits: 130 bits.
const RECOVERY_LEN: usize = 26;

/// The `data` of a `password`, `passphrase` or `recovery_code` vault factor.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PortableFactor {
    pub kdf: String,
    pub m: u32,
    pub t: u32,
    pub p: u32,
    pub salt: String,
    pub nonce: String,
    pub ct: String,
}

/// Unicode NFC, so the same password typed on any system is the same bytes.
pub fn normalize_secret(secret: &str) -> Zeroizing<String> {
    Zeroizing::new(secret.nfc().collect())
}

fn stretch(secret: &str, salt: &[u8], m: u32, t: u32, p: u32) -> Result<Key> {
    let params = Params::new(m, t, p, Some(32)).map_err(|_| Error::Kdf)?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(normalize_secret(secret).as_bytes(), salt, &mut *key)
        .map_err(|_| MALFORMED)?;
    Ok(key)
}

/// Seals the master key under a typed secret. Pass recovery codes through
/// [`normalize_recovery_code`] first.
pub fn seal_with_secret(secret: &str, master: &Key) -> Result<PortableFactor> {
    let salt: [u8; SALT_LEN] = crate::random();
    let (m, t, p) = (*M_COST.start(), *T_COST.start(), *P_COST.start());
    let key = stretch(secret, &salt, m, t, p)?;
    let (nonce, ct) = encrypt(&key, &**master, &[]);
    Ok(PortableFactor {
        kdf: KDF.into(),
        m,
        t,
        p,
        salt: crate::b64(&salt),
        nonce: crate::b64(&nonce),
        ct: crate::b64(&ct),
    })
}

/// Returns the master key. [`Error::Open`] means the secret is wrong.
pub fn open_with_secret(secret: &str, factor: &PortableFactor) -> Result<Key> {
    // Checked before any memory is allocated.
    if factor.kdf != KDF
        || !M_COST.contains(&factor.m)
        || !T_COST.contains(&factor.t)
        || !P_COST.contains(&factor.p)
    {
        return Err(Error::Kdf);
    }
    let decode = |field: &str| crate::unb64(field).ok_or(MALFORMED);
    let salt = decode(&factor.salt)?;
    let nonce = decode(&factor.nonce)?;
    let ct = decode(&factor.ct)?;
    let key = stretch(secret, &salt, factor.m, factor.t, factor.p)?;
    into_key(decrypt(&key, &nonce, &ct, &[])?)
}

/// A decrypted payload that must be exactly one key.
pub(crate) fn into_key(plain: Vec<u8>) -> Result<Key> {
    let plain = Zeroizing::new(plain);
    let bytes: [u8; 32] = plain
        .as_slice()
        .try_into()
        .map_err(|_| Error::Malformed("key"))?;
    Ok(Zeroizing::new(bytes))
}

/// A fresh recovery code, shown to the user once.
pub fn recovery_code() -> Zeroizing<String> {
    let bytes: Zeroizing<[u8; RECOVERY_LEN]> = Zeroizing::new(crate::random());
    Zeroizing::new(
        bytes
            .iter()
            .map(|b| char::from(CROCKFORD[usize::from(b & 31)]))
            .collect(),
    )
}

/// Undoes how people retype codes: spacing, dashes, case, `O` for `0`, `I`/`L` for `1`.
pub fn normalize_recovery_code(typed: &str) -> Zeroizing<String> {
    Zeroizing::new(
        typed
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .map(|c| match c.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                other => other,
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;

    #[test]
    fn password_factor_round_trip() {
        let master = crate::new_key();
        let f = seal_with_secret("correct horse", &master).unwrap();
        assert_eq!((f.kdf.as_str(), f.m, f.t, f.p), ("argon2id", 65536, 3, 1));
        assert_eq!(*open_with_secret("correct horse", &f).unwrap(), *master);
        assert!(matches!(open_with_secret("wrong", &f), Err(Error::Open)));
    }

    #[test]
    fn composed_and_decomposed_passwords_match() {
        assert_eq!(*normalize_secret("cafe\u{301}"), "caf\u{e9}");
        let master = crate::new_key();
        let f = seal_with_secret("caf\u{e9}", &master).unwrap();
        assert_eq!(*open_with_secret("cafe\u{301}", &f).unwrap(), *master);
    }

    #[test]
    fn hostile_kdf_params_are_refused() {
        let mut f = seal_with_secret("pw", &crate::new_key()).unwrap();
        for (m, t, p) in [
            (1024, 3, 1),
            (65536, 1, 1),
            (65536, 3, 0),
            (u32::MAX, 3, 1),
            (65536, 11, 1),
            (65536, 3, 5),
        ] {
            (f.m, f.t, f.p) = (m, t, p);
            assert!(matches!(open_with_secret("pw", &f), Err(Error::Kdf)));
        }
        (f.m, f.t, f.p, f.kdf) = (65536, 3, 1, "pbkdf2".into());
        assert!(matches!(open_with_secret("pw", &f), Err(Error::Kdf)));
    }

    #[test]
    fn malformed_factor_data_is_an_error() {
        let good = seal_with_secret("pw", &crate::new_key()).unwrap();
        let mut f = good.clone();
        f.salt = "!!".into();
        assert!(matches!(
            open_with_secret("pw", &f),
            Err(Error::Malformed("factor"))
        ));
        let mut f = good.clone();
        f.salt = crate::b64(&[0; 2]);
        assert!(matches!(
            open_with_secret("pw", &f),
            Err(Error::Malformed("factor"))
        ));
        let mut f = good;
        f.nonce = crate::b64(&[0; 12]);
        assert!(matches!(
            open_with_secret("pw", &f),
            Err(Error::Malformed("nonce"))
        ));
    }

    #[test]
    fn recovery_codes() {
        let code = recovery_code();
        assert_eq!(code.len(), 26);
        assert!(
            code.chars()
                .all(|c| "0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(c))
        );
        assert_ne!(*code, *recovery_code());
        assert_eq!(*normalize_recovery_code(" abcd-oil1 \n"), "ABCD0111");
    }
}
