//! Message bodies and their ciphertext envelope (ENCRYPTION.md §7).

use bu_proto::chat::Envelope;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::seal::{decrypt, encrypt};
use crate::{Error, Key, Result};

/// The server refuses longer `content`.
pub const MAX_ENVELOPE_BYTES: usize = 32_000;
pub const MAX_ATTACHMENTS: usize = 10;

const VERSION: u8 = 1;
const MALFORMED: Error = Error::Malformed("envelope");

/// A file as the message describes it. `key` and `nonce` are secrets, so this
/// has no `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRef {
    pub blob_id: Uuid,
    pub key: String,
    pub nonce: String,
    pub name: String,
    pub content_type: String,
    /// Bytes of the file itself, not of its ciphertext.
    pub size: u64,
}

/// The plaintext of a message. No `Debug`, so it cannot be logged by accident.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageBody {
    pub text: String,
    #[serde(default)]
    pub attachments: Vec<FileRef>,
    #[serde(default)]
    pub reply_to: Option<Uuid>,
}

fn context(channel_id: Uuid, epoch: i32) -> Vec<u8> {
    [channel_id.as_bytes().as_slice(), &epoch.to_be_bytes()].concat()
}

fn parse(content: &str) -> Result<Envelope> {
    if content.len() > MAX_ENVELOPE_BYTES {
        return Err(MALFORMED);
    }
    let envelope: Envelope = serde_json::from_str(content).map_err(|_| MALFORMED)?;
    if envelope.v != VERSION || envelope.epoch < 1 {
        return Err(MALFORMED);
    }
    Ok(envelope)
}

/// The `content` of a message, under the channel key of `epoch`.
pub fn seal_message(key: &Key, channel_id: Uuid, epoch: i32, body: &MessageBody) -> Result<String> {
    if epoch < 1 {
        return Err(MALFORMED);
    }
    if body.attachments.len() > MAX_ATTACHMENTS {
        return Err(Error::TooLarge);
    }
    let plain = Zeroizing::new(serde_json::to_vec(body).expect("message body serializes"));
    let (nonce, ct) = encrypt(key, &plain, &context(channel_id, epoch));
    let content = serde_json::to_string(&Envelope {
        v: VERSION,
        epoch,
        nonce: crate::b64(&nonce),
        ct: crate::b64(&ct),
    })
    .expect("envelope serializes");
    if content.len() > MAX_ENVELOPE_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(content)
}

/// Which epoch's key opens `content`.
pub fn envelope_epoch(content: &str) -> Result<i32> {
    Ok(parse(content)?.epoch)
}

/// `channel_id` is the channel the message was delivered in.
pub fn open_message(key: &Key, channel_id: Uuid, content: &str) -> Result<MessageBody> {
    let envelope = parse(content)?;
    let decode = |field: &str| crate::unb64(field).ok_or(MALFORMED);
    let nonce = decode(&envelope.nonce)?;
    let ct = decode(&envelope.ct)?;
    let aad = context(channel_id, envelope.epoch);
    let plain = Zeroizing::new(decrypt(key, &nonce, &ct, &aad)?);
    serde_json::from_slice(&plain).map_err(|_| Error::Malformed("message body"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;

    fn body(text: &str) -> MessageBody {
        MessageBody {
            text: text.into(),
            attachments: vec![],
            reply_to: None,
        }
    }

    #[test]
    fn round_trip_is_bound_to_channel_and_epoch() {
        let (key, ch) = (crate::new_key(), Uuid::from_u128(1));
        let c = seal_message(&key, ch, 2, &body("hi")).unwrap();
        assert_eq!(envelope_epoch(&c).unwrap(), 2);
        assert!(open_message(&key, ch, &c).unwrap() == body("hi"));
        assert!(matches!(
            open_message(&key, Uuid::from_u128(2), &c),
            Err(Error::Open)
        ));
        let moved = c.replace(r#""epoch":2"#, r#""epoch":3"#);
        assert!(matches!(open_message(&key, ch, &moved), Err(Error::Open)));
    }

    #[test]
    fn limits() {
        let (key, ch) = (crate::new_key(), Uuid::nil());
        assert!(matches!(
            seal_message(&key, ch, 1, &body(&"a".repeat(32_000))),
            Err(Error::TooLarge)
        ));
        let file = FileRef {
            blob_id: Uuid::nil(),
            key: String::new(),
            nonce: String::new(),
            name: "n".into(),
            content_type: "t".into(),
            size: 1,
        };
        let mut b = body("x");
        b.attachments = vec![file; 11];
        assert!(matches!(
            seal_message(&key, ch, 1, &b),
            Err(Error::TooLarge)
        ));
        assert!(matches!(
            seal_message(&key, ch, 0, &body("x")),
            Err(Error::Malformed("envelope"))
        ));
    }

    #[test]
    fn bad_envelopes_are_errors() {
        let key = crate::new_key();
        let huge = format!(
            r#"{{"v":1,"epoch":1,"nonce":"","ct":"{}"}}"#,
            "A".repeat(32_000)
        );
        for bad in [
            "",
            "{}",
            r#"{"v":2,"epoch":1,"nonce":"","ct":""}"#,
            r#"{"v":1,"epoch":0,"nonce":"","ct":""}"#,
            r#"{"v":1,"epoch":1,"nonce":"AAAA","ct":"AAAA"}"#,
            huge.as_str(),
        ] {
            assert!(
                matches!(
                    open_message(&key, Uuid::nil(), bad),
                    Err(Error::Malformed(_))
                ),
                "{bad:.60}"
            );
        }
    }
}
