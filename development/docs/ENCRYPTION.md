# Encryption

## 1. Threat model

| Adversary | Can | Cannot |
|---|---|---|
| Server operator / compromised server **with `BU_ESCROW_KEY`** | decrypt key backups and so message history (escrow, see §5); see metadata | read call media; forge messages; silently join calls |
| Database leak **without** `.env` | see metadata | read messages, files, backups |
| Cloudflare (tunnel) | see request metadata (paths, sizes, IPs) | read bodies (E2EE ciphertext) |
| Network observer | see traffic to the server and peer IPs | read anything (TLS, DTLS-SRTP) |
| Relay (coturn) | see that two peers exchange packets | decrypt media |
| Stolen device, locked | nothing useful | read the local store (encrypted at rest with an OS keychain key) |

Out of scope for phase 1: metadata hiding, a compromised client OS.

## 2. Primitives

| Use | Primitive | Crate |
|---|---|---|
| Pairwise device channel | Olm (Double Ratchet, X25519, Ed25519) | `vodozemac` |
| Group / channel messages | Megolm | `vodozemac` |
| Passphrase to key | Argon2id (m=64 MiB, t=3, p=1) | `argon2` |
| Key backup, file blobs | XChaCha20-Poly1305 | `chacha20poly1305` |
| Login password storage (server) | Argon2id PHC string | `argon2` |
| Call media | DTLS-SRTP (WebRTC) | browser / `str0m` |

vodozemac is the audited Rust Olm/Megolm implementation used by Matrix. It
compiles to WASM, so web and desktop share one crypto crate.

## 3. Devices and identity

- Each login creates a device: an Olm account with Curve25519 (identity) and
  Ed25519 (signing) keys, plus a pool of one-time keys.
- The device uploads public keys to `auth` (`POST /api/keys/upload`).
- Other devices fetch them (`POST /api/keys/query`) and claim one-time keys
  (`POST /api/keys/claim`) to start Olm sessions.
- Cross-signing (phase 2): a user master key signs each device, so a partner
  verifies the user once rather than every device. Verification compares a short
  emoji or number code.

## 4. Message flow (channel or DM)

1. The sender holds an outbound Megolm session per channel. It rotates after
   100 messages, 7 days, or a membership change.
2. Before the first message, the sender shares the Megolm session key with every
   member device over Olm (`ToDevice` frames through the gateway).
3. Message plaintext (`bu_proto::Plaintext`: text, attachments with file keys,
   reply id) is serialized and Megolm-encrypted.
4. The server stores `{id, channel_id, author_id, sender_device, session_id, ciphertext}`.
5. Receivers decrypt with the inbound session for `session_id`.

## 5. Multi-device history ("log in anywhere")

- Every inbound Megolm session key a device holds is uploaded to `key_backups`,
  encrypted under a **backup key**.
- Backup key = Argon2id(recovery passphrase, per-user salt). The salt and
  Argon2 parameters are stored with the backup. The passphrase never leaves the
  client.
- Default UX: the recovery passphrase is the login password, so login on a new
  device restores history in one step. A user who wants stronger separation sets
  a separate recovery passphrase.
- The client never sends the raw password to the server: it sends
  `Argon2id(password, "login" salt)` for login, and derives the backup key with a
  different salt. The server cannot derive the backup key from what it receives.
- Changing the password re-encrypts the backup on the client.
- Read states, settings and the guild list are plain metadata and sync from the
  server directly.

### Password reset and recovery (server escrow)

Owner decision: an admin password reset must never lose history. So the backup
key is wrapped three times:

| Wrap | Unlocked by | Used when |
|---|---|---|
| password key | Argon2id(password) on the client | normal login on a new device |
| recovery key | 24-word key shown at signup (optional to save) | user self-recovery |
| **escrow key** | server X25519 keypair derived from `BU_ESCROW_KEY` | admin or email password reset |

The client seals the backup key to the escrow public key (X25519 sealed box) at
signup and on every backup-key rotation. The server never needs the backup key
during normal use.

Reset flow:

1. Admin clicks *Reset password* (or the user uses the email reset link).
2. The user signs in with the temporary password (or reset link) and sees a
   forced **Set new password** screen.
3. The server unseals the backup key with the escrow key and sends it to that
   new device over TLS, once.
4. The client re-wraps the backup key under the new password and restores full
   history. Nothing is lost.

Consequence, stated plainly: **whoever holds `BU_ESCROW_KEY` and the database
can decrypt every user's key backup, and therefore their message history.** The
server operator is trusted with history. Messages are still ciphertext in the
database, in transit, through Cloudflare and through the relay, and a database
leak alone (without `.env`) reveals nothing. Keep `BU_ESCROW_KEY` out of the
database backups and off shared machines.

Call media is not affected: DTLS-SRTP keys are per-call and never escrowed.

Trade-off: with a weak passphrase, an attacker holding the database can
brute-force the backup offline. Argon2id at 64 MiB makes that slow, and the
client enforces a minimum passphrase strength.

## 6. Attachments

The client encrypts each file with a random XChaCha20-Poly1305 key, uploads the
ciphertext to `media` in 8 MiB chunks, and puts
`{blob_id, key, nonce, sha256, mime, name}` inside the encrypted message. The
server never sees file names or types.

## 7. Calls

- Signaling payloads (SDP, ICE, DTLS fingerprint) are Olm-encrypted to the
  callee's devices.
- WebRTC DTLS-SRTP encrypts media peer to peer. The fingerprint check against
  the encrypted envelope stops a server MITM.
- Relay path (optional coturn): the relay forwards SRTP and cannot decrypt it.

## 8. Local storage

- Desktop: SQLite file for the decrypted cache and the Olm account pickle. The
  pickle key comes from the OS keychain (`keyring` crate).
- Web: IndexedDB. The pickle key derives from the passphrase at login and stays
  in memory. A reload asks for the passphrase again unless the user opts in to
  keeping it for the browser session.
