//! The account identity keyring (ENCRYPTION.md §5).

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{Error, Key, Result, SecretKey};

const VERSION: u8 = 1;
const MALFORMED: Error = Error::Malformed("keyring");

#[derive(Serialize, Deserialize)]
struct Stored {
    v: u8,
    generations: Vec<Entry>,
}

#[derive(Serialize, Deserialize)]
struct Entry {
    #[serde(rename = "gen")]
    generation: i32,
    private_key: Zeroizing<String>,
}

/// One X25519 pair per generation. Old private keys are kept so old wraps open.
/// Deliberately has no `Debug`.
pub struct Keyring {
    /// Ascending by generation, never empty.
    generations: Vec<(i32, SecretKey)>,
}

impl Keyring {
    /// A new ring at generation 1.
    pub fn generate() -> Self {
        Self {
            generations: vec![(1, SecretKey::generate())],
        }
    }

    /// Appends the next generation and returns its number.
    pub fn rotate(&mut self) -> i32 {
        let next = self.current().0 + 1;
        self.generations.push((next, SecretKey::generate()));
        next
    }

    pub fn current(&self) -> (i32, &SecretKey) {
        let (generation, key) = self.generations.last().expect("keyring is never empty");
        (*generation, key)
    }

    pub fn get(&self, generation: i32) -> Option<&SecretKey> {
        self.generations
            .iter()
            .find(|(g, _)| *g == generation)
            .map(|(_, key)| key)
    }

    /// The `keyring_ct` wire value.
    pub fn seal(&self, master: &Key) -> String {
        let stored = Stored {
            v: VERSION,
            generations: self
                .generations
                .iter()
                .map(|(generation, key)| Entry {
                    generation: *generation,
                    private_key: Zeroizing::new(crate::b64(&*key.to_bytes())),
                })
                .collect(),
        };
        let json = Zeroizing::new(serde_json::to_vec(&stored).expect("keyring serializes"));
        crate::seal(master, &json)
    }

    pub fn open(master: &Key, keyring_ct: &str) -> Result<Self> {
        let json = Zeroizing::new(crate::open(&**master, keyring_ct).ok_or(Error::Open)?);
        let stored: Stored = serde_json::from_slice(&json).map_err(|_| MALFORMED)?;
        if stored.v != VERSION {
            return Err(MALFORMED);
        }
        let mut generations = stored
            .generations
            .iter()
            .map(|entry| {
                // `i32::MAX` is refused so `rotate` cannot overflow.
                if !(1..i32::MAX).contains(&entry.generation) {
                    return Err(MALFORMED);
                }
                let bytes = Zeroizing::new(crate::unb64(&entry.private_key).ok_or(MALFORMED)?);
                let bytes: [u8; 32] = bytes.as_slice().try_into().map_err(|_| MALFORMED)?;
                Ok((entry.generation, SecretKey::from_bytes(bytes)))
            })
            .collect::<Result<Vec<_>>>()?;
        generations.sort_by_key(|(g, _)| *g);
        if generations.is_empty() || generations.windows(2).any(|w| w[0].0 == w[1].0) {
            return Err(MALFORMED);
        }
        Ok(Self { generations })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;

    #[test]
    fn rotation_keeps_old_generations_through_seal_open() {
        let master = crate::new_key();
        let mut ring = Keyring::generate();
        let first = ring.current().1.public();
        assert_eq!(ring.rotate(), 2);
        let reopened = Keyring::open(&master, &ring.seal(&master)).unwrap();
        assert_eq!(reopened.current().0, 2);
        assert_eq!(reopened.get(1).unwrap().public(), first);
        assert!(reopened.get(3).is_none());
    }

    #[test]
    fn bad_keyrings_are_rejected() {
        let m = crate::new_key();
        let ring = Keyring::generate();
        assert!(matches!(
            Keyring::open(&crate::new_key(), &ring.seal(&m)),
            Err(Error::Open)
        ));
        let k = crate::b64(&[1; 32]);
        let entry = format!(r#"{{"gen":1,"private_key":"{k}"}}"#);
        let max = format!(r#"{{"gen":2147483647,"private_key":"{k}"}}"#);
        for json in [
            r#"{"v":2,"generations":[]}"#.to_string(),
            r#"{"v":1,"generations":[]}"#.to_string(),
            format!(r#"{{"v":1,"generations":[{entry},{entry}]}}"#),
            format!(r#"{{"v":1,"generations":[{max}]}}"#),
            "nonsense".to_string(),
        ] {
            let ct = crate::seal(&m, json.as_bytes());
            assert!(
                matches!(Keyring::open(&m, &ct), Err(Error::Malformed("keyring"))),
                "{json}"
            );
        }
    }
}
