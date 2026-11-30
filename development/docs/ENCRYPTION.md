# Encryption

End-to-end encrypted messages and files, with Discord-style access: sign in on
any device, with any provider (password, GitHub, Google), or after a forgotten
password, and the whole history is there. No other device has to be online.

Design adapted from the TypeScript BetweenUs "account vault" (v2), ported to
Rust primitives. It replaces the earlier per-device Olm/Megolm plan, which
loses history when the only device holding a key disappears.

## 1. Threat model

| Actor | Can | Cannot |
|---|---|---|
| Reader of the DB, a backup, logs, the media bucket | see metadata: who wrote in which channel, when, sizes, reactions | read messages, file names or file contents |
| Operator holding **`BU_ESCROW_KEY` and** the DB | open any account vault, so read history (escrow, §5) | read call media (DTLS-SRTP, peer to peer) |
| Cloudflare (tunnel) | see request metadata | read message bodies (ciphertext) |
| Edge relay (coturn) | see IPs and traffic volume of relayed calls | read relayed media |
| Compromised client | read what that account can read | read other accounts' channels |

Consequence, stated plainly: **a DB or backup leak alone reveals no content;
whoever holds `BU_ESCROW_KEY` plus the DB can read history.** Keep
`BU_ESCROW_KEY` out of database backups. This is the price of "forgot password
keeps history" (owner decision).

## 2. Primitives (`bu-crypto`)

| Use | Primitive | Crate |
|---|---|---|
| Identity key pairs (account generations, devices) | X25519 | `x25519-dalek` |
| Symmetric sealing (channel keys, messages, files, vault) | XChaCha20-Poly1305, random 24-byte nonce | `chacha20poly1305` |
| Key derivation from ECDH output | HKDF-SHA256, domain-separated `info` | `hkdf`, `sha2` |
| Portable vault factors (password, passphrase, recovery code) | Argon2id (m=64 MiB, t=3, p=1 floor) | `argon2` |
| Call fingerprint check | HMAC-SHA256 with the channel key | `hmac` |

`info` strings: `betweenus/e2ee/v1/channel-key-wrap`,
`betweenus/e2ee/v1/vault-grant`, `betweenus/e2ee/v1/call-fingerprint`. They
keep a wrap from ever being usable as a grant, even under the same key pair.

All of it compiles to WASM, so web and desktop share one implementation.

## 3. Pieces

| Piece | Where it lives | Who can read it |
|---|---|---|
| Account master key (32 random bytes) | memory and the OS keychain of each signed-in device; escrowed on the server under `BU_ESCROW_KEY` | whoever opens one vault factor, and the running server |
| Account identity keyring (X25519 pair per generation) | `account_vaults.keyring_ct`, sealed under the master key | the same |
| Account identity public key (current generation) | `account_vaults.public_key` | everyone: others wrap channel keys to it |
| Vault factors, one row per door | `vault_factors` | each opens for whoever holds that secret or that device |
| Device key pair (X25519) | private half in the device keychain; public half in `devices` | that device; it receives vault grants only |
| Channel key (32 bytes per epoch) | memory on member devices | channel members |
| Wrapped channel key | `channel_keys`, one row per (channel, epoch, member **account**) | only that account |
| Message body | `messages.content`: ciphertext envelope | channel members |
| Attachment bytes | media store, sealed with a per-file key | channel members (file key is inside the message) |
| Call media | DTLS-SRTP between the peers | the two peers |

## 4. One identity per account, not per device

Each channel has a random symmetric key per **epoch**. It is wrapped once per
member **account**, to that account's identity public key:

```
ECDH(sealer account priv, recipient account pub) -> HKDF-SHA256 (info: channel-key-wrap)
  -> XChaCha20-Poly1305(nonce, channel key) -> channel_keys.ciphertext
```

Every device of an account opens the same row through the vault, so a brand
new device reads full history at once. A device key is **not** what channel
keys are addressed to.

The keyring is a ring: rotating the identity (after losing a device) appends a
generation and keeps every earlier private half, so old wraps still open.
Clients unwrap against every generation, newest first.

## 5. The account vault

```
master key       32 random bytes
keyring          XChaCha20-Poly1305(master key, keyring JSON)        -> account_vaults.keyring_ct
portable factor  Argon2id(secret, salt) -> key; seal(key, master key) -> vault_factors (password | passphrase | recovery_code)
device grant     ECDH(account priv, device pub) -> HKDF (info: vault-grant) -> seal(master key) -> vault_factors (device)
escrow           server seals master key with a key derived from BU_ESCROW_KEY -> vault_factors (escrow)
recovery code    26 chars of Crockford base32 (130 bits), shown once in Settings, never stored by the app
```

The master key is its own layer, so adding a door, changing a password or
approving a device re-seals 32 bytes and touches nothing history depends on.

### Sign-in on any device

```
sign in (password, GitHub, Google, or stored refresh token)
  |
  +- device key pair: from keychain, or generate; POST /api/e2ee/devices
  +- GET /api/e2ee/vault            (a FAILED request is never "no vault")
  +- no vault?   generate generation 1 + master key
  |              POST /api/e2ee/vault {public_key, keyring_ct, escrow: master key,
  |                                    factors: [password factor if a password is at hand]}
  +- a vault?    master key in keychain        -> open
  |              GET /api/e2ee/vault/escrow     -> server-held key opens it (the usual path)
  |              a secret that opens a factor   -> open
  |              a device grant for this device -> open
  |              nothing opens it -> POST /api/e2ee/vault/reset (refused while escrow opens it), create new
  +- escrow missing? PUT /api/e2ee/vault/escrow
```

There is no unlock screen. Password, GitHub or Google sign-in all reach the
history the same way: through the escrow door.

### Password events

- **Forgot password / admin reset**: the account signs in with the new
  password, the escrow opens the vault, and the client re-seals the password
  factor (`PUT /api/e2ee/vault/factors/password`). History is kept.
- **Password change**: the client re-seals the password factor in the same flow.
- **OAuth-only accounts** have no password factor; escrow, a recovery code or
  a device grant opens their vault.

## 6. Channels and epochs

- Opening a channel: `GET /api/e2ee/keys/{channel}` returns the wraps for this
  account, the current epoch, `missing_recipients` and `gaps`.
- No key yet: generate one at epoch 1, fetch member public keys
  (`GET /api/e2ee/recipients?channel_id=`), wrap for each, `POST /api/e2ee/keys`.
- **Cover before sealing**: before sending, wrap the current key for every
  member in `missing_recipients`. A message is never written under a key a
  member cannot open.
- Member removed or kicked: the next sender mints epoch `n + 1` for the
  remaining members (forward secrecy against the removed member for new
  messages only).
- New members read from their join epoch onward. An owner may set
  `share_history` on a guild member; then members who hold old epochs wrap them
  for the newcomer when they next open the channel.
- An epoch the client holds no key for: re-read the directory once, then show a
  placeholder.

## 7. Wire format

`messages.content` holds an opaque JSON envelope:

```json
{"v": 1, "epoch": 3, "nonce": "<base64 24 bytes>", "ct": "<base64 ciphertext+tag>"}
```

The plaintext is a JSON body: `{"text": "...", "attachments": [{"blob_id",
"key", "nonce", "name", "content_type", "size"}], "reply_to": "..."}`. File
names, types and keys stay inside the ciphertext. The server stores the blob ids
separately (`attachments` field) only for access checks and cleanup. Envelope
cap: 32 000 chars; at most 10 files per message.

Visible metadata, accepted: author, channel, time, sizes, reply link, reactions
(emoji), pins, read receipts.

Files: the client encrypts each file with a random key in 8 MiB chunks
(XChaCha20-Poly1305 STREAM), uploads the ciphertext to `media`, and puts the
key in the message body.

## 8. What the server enforces

It cannot read key material, so it decides only who may publish it:

- Only channel members read or publish keys for a channel; recipients must be
  members and must have a vault.
- A new epoch is exactly `current + 1`. Adding wraps to an existing epoch needs
  the caller to already hold that epoch. Existing wraps are never overwritten.
- A vault is created, never replaced (`409` when one stands). A reset is
  allowed only while no escrow opens it.
- An escrowed key must open the keyring (server test-decrypts, else
  `wrong_master_key`).
- A vault keeps at least one way in: deleting the last portable factor is
  refused unless escrow holds the key.
- Rotation is exactly `generation + 1`.
- A revoked device cannot register again under the same id and cannot publish.
- Vaults, factors and grants are readable and writable only by their owner.

## 9. Devices and revocation

Revoking a device ends its sessions and stops it being granted the vault. It
cannot reach what the device already decrypted. For a lost device that held the
master key, also rotate the account identity (`POST /api/e2ee/vault/rotate`)
so new wraps use a key it never had.

## 10. Calls

Signaling (SDP, ICE, hangup) travels in `signal` gateway frames. Each SDP
carries `fp_mac = HMAC-SHA256(channel key, DTLS fingerprint)` for the DM or
voice channel. The far peer checks it before media flows, so the server cannot
swap in its own fingerprint. Media is DTLS-SRTP peer to peer; the relay cannot
decrypt it.

## 11. Client storage

- Device private key and master key: OS keychain (desktop), non-extractable
  WebCrypto key in IndexedDB (web).
- Decrypted history cache sealed with a per-device key from the keychain;
  without a keychain, history stays in memory. Sign-out destroys the key.
