//! The master key sealed to one device by another (ENCRYPTION.md §5).

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ecdh::derive;
use crate::factors::into_key;
use crate::seal::{decrypt, encrypt};
use crate::{Error, Key, PublicKey, Result, SecretKey};

const INFO: &[u8] = b"betweenus/e2ee/v1/vault-grant";

/// The `data` of a `device` vault factor.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeviceGrant {
    pub device_id: Uuid,
    pub ephemeral_key: String,
    pub nonce: String,
    pub ct: String,
}

pub fn seal_grant(master: &Key, device_id: Uuid, device: &PublicKey) -> Result<DeviceGrant> {
    let ephemeral = SecretKey::generate();
    let public = ephemeral.public();
    let key = derive(&ephemeral, device, &public, device, INFO)?;
    let (nonce, ct) = encrypt(&key, &**master, &[]);
    Ok(DeviceGrant {
        device_id,
        ephemeral_key: public.to_base64(),
        nonce: crate::b64(&nonce),
        ct: crate::b64(&ct),
    })
}

/// Returns the master key from a grant addressed to `device`.
pub fn open_grant(device: &SecretKey, grant: &DeviceGrant) -> Result<Key> {
    let decode = |field: &str| crate::unb64(field).ok_or(Error::Malformed("grant"));
    let ephemeral = PublicKey::from_base64(&grant.ephemeral_key)?;
    let nonce = decode(&grant.nonce)?;
    let ct = decode(&grant.ct)?;
    let key = derive(device, &ephemeral, &ephemeral, &device.public(), INFO)?;
    into_key(decrypt(&key, &nonce, &ct, &[])?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;

    #[test]
    fn grant_round_trip() {
        let (master, dev) = (crate::new_key(), SecretKey::generate());
        let g = seal_grant(&master, Uuid::from_u128(5), &dev.public()).unwrap();
        assert_eq!(g.device_id, Uuid::from_u128(5));
        assert_eq!(*open_grant(&dev, &g).unwrap(), *master);
        assert!(matches!(
            open_grant(&SecretKey::generate(), &g),
            Err(Error::Open)
        ));
    }

    #[test]
    fn malformed_grant_data_is_an_error() {
        let dev = SecretKey::generate();
        let good = seal_grant(&crate::new_key(), Uuid::nil(), &dev.public()).unwrap();
        for (ephemeral_key, nonce, ct) in [
            ("!!".into(), good.nonce.clone(), good.ct.clone()),
            (good.ephemeral_key.clone(), "!!".into(), good.ct.clone()),
            (good.ephemeral_key.clone(), good.nonce.clone(), "!!".into()),
        ] {
            let bad = DeviceGrant {
                device_id: Uuid::nil(),
                ephemeral_key,
                nonce,
                ct,
            };
            assert!(matches!(open_grant(&dev, &bad), Err(Error::Malformed(_))));
        }
    }
}
