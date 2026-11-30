//! Vault open on sign-in, channel keys, and sealing messages (ENCRYPTION.md
//! §5–§7). Keys live in memory only.

use std::collections::{BTreeMap, HashMap, HashSet};

use bu_crypto::{
    CHUNK_PLAIN, CHUNK_SEALED, FileOpener, FileRef, FileSealer, Key, Keyring, MessageBody,
    PortableFactor, PublicKey, b64, envelope_epoch, new_key, open_message, open_with_secret,
    seal_message, seal_with_secret, sealed_size, unb64, unwrap_channel_key, wrap_channel_key,
};
use bu_proto::chat::{EditMessage, HistoryQuery, Message, SendMessage};
use bu_proto::e2ee::{
    ChannelKeys, CreateVault, EscrowResponse, FactorKind, NewWrap, PublishKeys, PublishKeysResult,
    PutEscrow, Recipient, Vault, VaultFactor,
};
use bu_proto::media::{StartUpload, UploadStarted};
use uuid::Uuid;

use crate::{ChatMessage, Client, Error, Result};

pub(crate) struct Keys {
    user_id: Uuid,
    master: Key,
    ring: Keyring,
    channels: HashMap<(Uuid, i32), Key>,
}

/// Files are held whole in memory while sealed or opened.
pub const MAX_FILE_BYTES: u64 = 100 * 1024 * 1024;

/// How often a send retries when another client changes the epoch under it.
const ATTEMPTS: usize = 3;

fn password_factor(password: &str, master: &Key) -> Result<VaultFactor> {
    let sealed = seal_with_secret(password, master)?;
    Ok(VaultFactor {
        kind: FactorKind::Password,
        device_id: None,
        data: serde_json::to_value(sealed).expect("factor serializes"),
        created_at: None,
    })
}

fn decode_master(text: &str) -> Option<Key> {
    let bytes: [u8; 32] = unb64(text)?.try_into().ok()?;
    Some(bytes.into())
}

impl Client {
    /// Opens the account vault, creating it on the first sign-in. A failed
    /// request is an error, never "no vault".
    pub async fn open_vault(&self, user_id: Uuid, password: Option<&str>) -> Result<()> {
        let vault = match self.get::<Vault>("/api/e2ee/vault").await {
            Ok(vault) => vault,
            Err(err) if err.code() == Some("no_vault") => {
                match self.create_vault(user_id, password).await {
                    // Another device created it a moment ago.
                    Err(Error::Api { status: 409, .. }) => self.get("/api/e2ee/vault").await?,
                    other => return other,
                }
            }
            Err(err) => return Err(err),
        };

        let escrow: EscrowResponse = self.get("/api/e2ee/vault/escrow").await?;
        let escrowed = escrow.master_key.as_deref().and_then(decode_master);
        let factor = vault
            .factors
            .iter()
            .find(|f| f.kind == FactorKind::Password);
        let master = match (&escrowed, factor, password) {
            (Some(master), ..) => master.clone(),
            (None, Some(factor), Some(password)) => {
                let sealed: PortableFactor =
                    serde_json::from_value(factor.data.clone()).map_err(|_| Error::VaultLocked)?;
                open_with_secret(password, &sealed).map_err(|_| Error::VaultLocked)?
            }
            _ => return Err(Error::VaultLocked),
        };
        let ring = Keyring::open(&master, &vault.keyring_ct)?;
        if escrowed.is_none() {
            let body = PutEscrow {
                master_key: b64(&*master),
            };
            self.put("/api/e2ee/vault/escrow", &body).await?;
        }
        let has_factor = factor.is_some();
        self.install_keys(user_id, master, ring);
        if let (false, Some(password)) = (has_factor, password) {
            self.seal_password_factor(password).await?;
        }
        Ok(())
    }

    async fn create_vault(&self, user_id: Uuid, password: Option<&str>) -> Result<()> {
        let master = new_key();
        let ring = Keyring::generate();
        let factors = match password {
            Some(password) => vec![password_factor(password, &master)?],
            None => Vec::new(),
        };
        let body = CreateVault {
            public_key: ring.current().1.public().to_base64(),
            keyring_ct: ring.seal(&master),
            escrow: Some(b64(&*master)),
            factors,
        };
        let _: Vault = self.post("/api/e2ee/vault", &body).await?;
        self.install_keys(user_id, master, ring);
        Ok(())
    }

    fn install_keys(&self, user_id: Uuid, master: Key, ring: Keyring) {
        *self.keys() = Some(Keys {
            user_id,
            master,
            ring,
            channels: HashMap::new(),
        });
    }

    /// Seals the password door again, after sign-up, change or reset.
    pub async fn seal_password_factor(&self, password: &str) -> Result<()> {
        let master = match self.keys().as_ref() {
            Some(keys) => keys.master.clone(),
            None => return Ok(()),
        };
        let factor = password_factor(password, &master)?;
        self.put("/api/e2ee/vault/factors/password", &factor).await
    }

    fn held(&self, channel_id: Uuid, epoch: i32) -> Option<Key> {
        self.keys()
            .as_ref()?
            .channels
            .get(&(channel_id, epoch))
            .cloned()
    }

    /// Reads the key directory of a channel and unwraps every key addressed to
    /// this account.
    pub async fn sync_keys(&self, channel_id: Uuid) -> Result<ChannelKeys> {
        let directory: ChannelKeys = self.get(&format!("/api/e2ee/keys/{channel_id}")).await?;
        let rotated_elsewhere = self.keys().as_ref().is_some_and(|keys| {
            directory
                .wraps
                .iter()
                .any(|w| keys.ring.get(w.generation).is_none())
        });
        if rotated_elsewhere {
            self.reload_ring().await?;
        }
        if let Some(keys) = self.keys().as_mut() {
            for wrap in &directory.wraps {
                let Some(secret) = keys.ring.get(wrap.generation) else {
                    continue;
                };
                // A wrap that does not open (sealed to an identity lost in a
                // vault reset) leaves a placeholder, not an error.
                if let Ok(key) = unwrap_channel_key(
                    secret,
                    &wrap.ciphertext,
                    channel_id,
                    wrap.epoch,
                    keys.user_id,
                ) {
                    keys.channels.insert((channel_id, wrap.epoch), key);
                }
            }
        }
        Ok(directory)
    }

    /// Another device added an identity generation: read the keyring again.
    async fn reload_ring(&self) -> Result<()> {
        let vault: Vault = self.get("/api/e2ee/vault").await?;
        if let Some(keys) = self.keys().as_mut() {
            keys.ring = Keyring::open(&keys.master, &vault.keyring_ct)?;
        }
        Ok(())
    }

    async fn recipients(&self, channel_id: Uuid) -> Result<Vec<Recipient>> {
        self.get(&format!("/api/e2ee/recipients?channel_id={channel_id}"))
            .await
    }

    async fn publish(
        &self,
        channel_id: Uuid,
        epoch: i32,
        key: &Key,
        recipients: &[&Recipient],
        mint: bool,
    ) -> Result<()> {
        let mut wraps = Vec::with_capacity(recipients.len());
        for recipient in recipients {
            let (Some(generation), Some(public)) = (recipient.generation, &recipient.public_key)
            else {
                continue;
            };
            // One member's bad key must not block everyone else.
            let Ok(public) = PublicKey::from_base64(public) else {
                continue;
            };
            let Ok(ciphertext) =
                wrap_channel_key(key, &public, channel_id, epoch, recipient.user_id)
            else {
                continue;
            };
            wraps.push(NewWrap {
                user_id: recipient.user_id,
                generation,
                ciphertext,
            });
        }
        if wraps.is_empty() {
            return Ok(());
        }
        let body = PublishKeys {
            channel_id,
            epoch,
            wraps,
            mint,
        };
        let _: PublishKeysResult = self.post("/api/e2ee/keys", &body).await?;
        Ok(())
    }

    /// Shares the keys this account holds with members who lack them: the
    /// current epoch, and older ones for members allowed to see history.
    pub async fn share_keys(&self, channel_id: Uuid) -> Result<()> {
        let directory = self.sync_keys(channel_id).await?;
        self.cover(&directory).await
    }

    async fn cover(&self, directory: &ChannelKeys) -> Result<()> {
        let mut wanted: BTreeMap<i32, HashSet<Uuid>> = BTreeMap::new();
        if directory.current_epoch > 0 && !directory.missing_recipients.is_empty() {
            wanted
                .entry(directory.current_epoch)
                .or_default()
                .extend(&directory.missing_recipients);
        }
        for gap in &directory.gaps {
            wanted.entry(gap.epoch).or_default().insert(gap.user_id);
        }
        wanted.retain(|epoch, _| self.held(directory.channel_id, *epoch).is_some());
        if wanted.is_empty() {
            return Ok(());
        }
        let recipients = self.recipients(directory.channel_id).await?;
        for (epoch, users) in wanted {
            let Some(key) = self.held(directory.channel_id, epoch) else {
                continue;
            };
            let targets: Vec<&Recipient> = recipients
                .iter()
                .filter(|r| users.contains(&r.user_id))
                .collect();
            self.publish(directory.channel_id, epoch, &key, &targets, false)
                .await?;
        }
        Ok(())
    }

    /// The epoch and key to seal the next message with. Mints the first key (or
    /// the next one after a member left), and never returns a key that a
    /// current member was not offered.
    async fn sending_key(&self, channel_id: Uuid) -> Result<(i32, Key)> {
        for _ in 0..ATTEMPTS {
            let directory = self.sync_keys(channel_id).await?;
            let current = directory.current_epoch;
            if current > 0 && !directory.stale {
                let key = self.held(channel_id, current).ok_or(Error::NoChannelKey)?;
                self.cover(&directory).await?;
                return Ok((current, key));
            }
            let recipients = self.recipients(channel_id).await?;
            let targets: Vec<&Recipient> = recipients.iter().collect();
            match self
                .publish(channel_id, current + 1, &new_key(), &targets, true)
                .await
            {
                // The next round reads the stored key back and returns it.
                Ok(()) => {}
                // Someone else minted this epoch first: read theirs.
                Err(Error::Api {
                    status: 403 | 409, ..
                }) => {}
                Err(err) => return Err(err),
            }
        }
        Err(Error::NoChannelKey)
    }

    /// The plaintext of a message, if its key is already here.
    pub fn open(&self, message: &Message) -> Option<MessageBody> {
        let epoch = envelope_epoch(&message.content).ok()?;
        let key = self.held(message.channel_id, epoch)?;
        open_message(&key, message.channel_id, &message.content).ok()
    }

    /// A page of history, newest last, opened with whatever keys exist.
    pub async fn history(
        &self,
        channel_id: Uuid,
        query: &HistoryQuery,
    ) -> Result<Vec<ChatMessage>> {
        let mut path = format!("/api/channels/{channel_id}/messages?limit=");
        path.push_str(&query.limit.unwrap_or(50).to_string());
        if let Some(before) = query.before {
            path.push_str(&format!("&before={before}"));
        }
        let mut messages: Vec<Message> = self.get(&path).await?;
        messages.reverse();
        // Opening a channel is when this account shares keys with newcomers.
        // Best effort: reading must work even if sharing fails.
        let directory = self.sync_keys(channel_id).await?;
        let _ = self.cover(&directory).await;
        Ok(messages
            .into_iter()
            .map(|message| ChatMessage {
                body: self.open(&message),
                message,
            })
            .collect())
    }

    /// The pinned messages of a channel, newest first.
    pub async fn pins(&self, channel_id: Uuid) -> Result<Vec<ChatMessage>> {
        let messages: Vec<Message> = self
            .get(&format!("/api/channels/{channel_id}/pins"))
            .await?;
        // Old pins may need keys the open history page did not.
        self.sync_keys(channel_id).await?;
        Ok(messages
            .into_iter()
            .map(|message| ChatMessage {
                body: self.open(&message),
                message,
            })
            .collect())
    }

    /// Encrypts a file under its own key and uploads the ciphertext. The
    /// returned description, key included, belongs inside a message body.
    pub async fn upload_file(
        &self,
        name: &str,
        content_type: &str,
        data: &[u8],
    ) -> Result<FileRef> {
        let mut sealer = FileSealer::new(data.len() as u64);
        let start = StartUpload {
            size: i64::try_from(sealed_size(data.len() as u64))
                .map_err(|_| bu_crypto::Error::TooLarge)?,
            purpose: None,
        };
        let upload: UploadStarted = self.post("/api/media/uploads", &start).await?;
        // An empty file is still one (empty) chunk.
        let chunks: Vec<&[u8]> = if data.is_empty() {
            vec![data]
        } else {
            data.chunks(CHUNK_PLAIN).collect()
        };
        for (index, chunk) in chunks.into_iter().enumerate() {
            let sealed = sealer.seal_chunk(chunk)?;
            let path = format!("/api/media/uploads/{}/{index}", upload.id);
            self.put_bytes(&path, sealed).await?;
        }
        self.post_empty(&format!("/api/media/uploads/{}/complete", upload.id))
            .await?;
        Ok(FileRef {
            blob_id: upload.id,
            key: b64(&**sealer.key()),
            nonce: b64(sealer.nonce()),
            name: name.to_owned(),
            content_type: content_type.to_owned(),
            size: data.len() as u64,
        })
    }

    /// Downloads and opens a file. Nothing is returned unless every chunk of
    /// it authenticated.
    // shortcut: holds the whole file in memory; use Range requests per chunk
    // when large files matter.
    pub async fn download_file(&self, file: &FileRef) -> Result<Vec<u8>> {
        if file.size > MAX_FILE_BYTES {
            return Err(bu_crypto::Error::TooLarge.into());
        }
        let sealed = self
            .get_bytes(
                &format!("/api/media/{}", file.blob_id),
                sealed_size(file.size),
            )
            .await?;
        let mut opener = FileOpener::new(file)?;
        let mut plain = Vec::with_capacity(sealed.len());
        for chunk in sealed.chunks(CHUNK_SEALED) {
            plain.extend(opener.open_chunk(chunk)?);
        }
        opener.finish()?;
        Ok(plain)
    }

    /// Sends text and already uploaded files as one message.
    pub async fn send_message(
        &self,
        channel_id: Uuid,
        text: &str,
        files: Vec<FileRef>,
        reply_to: Option<Uuid>,
    ) -> Result<ChatMessage> {
        let body = MessageBody {
            text: text.to_owned(),
            attachments: files,
            reply_to,
        };
        let mut attempt = 1;
        loop {
            let (epoch, key) = self.sending_key(channel_id).await?;
            let content = seal_message(&key, channel_id, epoch, &body)?;
            let request = SendMessage {
                content,
                attachments: body.attachments.iter().map(|f| f.blob_id).collect(),
                reply_to,
                nonce: Some(Uuid::now_v7().to_string()),
            };
            let path = format!("/api/channels/{channel_id}/messages");
            match self.post::<Message>(&path, &request).await {
                Ok(message) => {
                    return Ok(ChatMessage {
                        message,
                        body: Some(body),
                    });
                }
                Err(err) if err.code() == Some("epoch_mismatch") && attempt < ATTEMPTS => {
                    attempt += 1;
                }
                Err(err) => return Err(err),
            }
        }
    }

    pub async fn send_text(
        &self,
        channel_id: Uuid,
        text: &str,
        reply_to: Option<Uuid>,
    ) -> Result<ChatMessage> {
        self.send_message(channel_id, text, Vec::new(), reply_to)
            .await
    }

    /// Replaces the text of a message, keeping its attachments.
    pub async fn edit_text(&self, message: &ChatMessage, text: &str) -> Result<ChatMessage> {
        let Some(old) = &message.body else {
            return Err(Error::NoChannelKey);
        };
        let body = MessageBody {
            text: text.to_owned(),
            attachments: old.attachments.clone(),
            reply_to: old.reply_to,
        };
        let channel_id = message.message.channel_id;
        let (epoch, key) = self.sending_key(channel_id).await?;
        let request = EditMessage {
            content: seal_message(&key, channel_id, epoch, &body)?,
        };
        let path = format!("/api/channels/{channel_id}/messages/{}", message.message.id);
        let message: Message = self.patch(&path, &request).await?;
        Ok(ChatMessage {
            message,
            body: Some(body),
        })
    }
}
