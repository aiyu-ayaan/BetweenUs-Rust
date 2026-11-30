# Server protocol

Design of the `bu-server` API. All bodies carrying user content are ciphertext;
the server validates shape, size and membership only.

## 1. Conventions

- Base path `/api`. JSON bodies. IDs are UUIDv7 strings.
- Auth: `Authorization: Bearer <access JWT>` (HS256, 15 min). Claims: `sub`
  (user id), `did` (device id), `exp`.
- Refresh tokens: opaque 32 random bytes, stored hashed (SHA-256), rotated on
  every use. Reuse of a rotated token revokes that device session.
- Errors: `{"code": "not_found", "message": "..."}` with the matching HTTP status.
- Pagination: `?before=<message id>&limit=50` (max 100), newest first.
- Rate limits per user and per IP (token bucket, in memory; Valkey when split).

## 2. Endpoints by service

### auth

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/auth/register` | username, `login_key` (client Argon2id of password), device keys → tokens |
| POST | `/api/auth/login` | username, `login_key`, new device keys → tokens |
| POST | `/api/auth/refresh` | refresh token → new pair |
| POST | `/api/auth/logout` | revoke current device session |
| GET | `/api/users/@me` | profile, settings |
| PATCH | `/api/users/@me` | display name, avatar blob id, settings |
| GET | `/api/devices` | list own devices |
| DELETE | `/api/devices/{id}` | sign out a device remotely |
| POST | `/api/keys/upload` | identity keys, one-time keys |
| POST | `/api/keys/query` | user ids → device identity keys |
| POST | `/api/keys/claim` | (user, device) → one one-time key each |
| GET/PUT | `/api/keys/backup` | encrypted Megolm key backup blob, password-, recovery- and escrow-wrapped backup keys, versioned |
| POST | `/api/auth/set-password` | forced after reset: new `login_key` + backup key re-wrapped under it; the response of the preceding login carries the escrow-unsealed backup key once |
| GET | `/api/turn/credentials` | time-limited coturn credentials (HMAC of `expiry:user`) when enabled |

The server hashes `login_key` again with Argon2id, so a database leak does not
expose even the client-derived key.

### api

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/guilds` | guilds of the current user |
| POST | `/api/guilds` | create guild (default `general` text and `Lounge` voice channel) |
| GET/PATCH/DELETE | `/api/guilds/{id}` | read, edit (owner/admin), delete (owner) |
| GET | `/api/guilds/{id}/channels` | channel tree |
| POST | `/api/guilds/{id}/channels` | create text, voice or category |
| PATCH/DELETE | `/api/channels/{id}` | edit, delete |
| GET | `/api/guilds/{id}/members` | member list |
| DELETE | `/api/guilds/{id}/members/{user}` | leave or kick |
| POST | `/api/guilds/{id}/invites` | create invite (max uses, expiry) |
| POST | `/api/invites/{code}` | join guild |
| POST | `/api/dms` | open DM or group DM with user ids |
| GET | `/api/channels/{id}/messages` | history page (ciphertext) |
| POST | `/api/channels/{id}/messages` | send `{id, sender_device, session_id, ciphertext}` |
| PATCH/DELETE | `/api/channels/{id}/messages/{mid}` | edit (new ciphertext), delete |
| PUT | `/api/channels/{id}/read` | read state up to a message id |

### media

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/media/uploads` | start upload: total size → upload id |
| PUT | `/api/media/uploads/{id}/{n}` | chunk n (≤ 8 MiB, fits Cloudflare limits) |
| POST | `/api/media/uploads/{id}/complete` | finalise → blob id |
| GET | `/api/media/{blob}` | download (supports `Range`) |

Storage backend is chosen by `BU_STORAGE` and hidden behind the `object_store`
crate, so handlers do not care which one runs:

| `BU_STORAGE` | Where blobs go | Upload | Download |
|---|---|---|---|
| `local` | `BU_MEDIA_DIR/<first 2 hex>/<blob id>` (host path `BU_MEDIA_PATH`) | chunks appended to a temp file, renamed on complete | server streams with `Range` |
| `s3` | `s3://$S3_BUCKET/<first 2 hex>/<blob id>` | each chunk becomes an S3 multipart part (min part 5 MiB, chunk 8 MiB fits) | server streams, or `302` to a signed URL when `S3_PRESIGNED_DOWNLOADS=true` |

Blobs are already client-encrypted, so a public or third-party bucket learns
nothing but sizes. Migration between backends: `bu-server storage migrate
--from local --to s3` copies every blob and keeps ids (phase 2 tool).

### search

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/search/users?q=` | username / display name (pg_trgm) |
| GET | `/api/search/guilds/{id}/channels?q=` | channel names in a guild |

Message content search runs on the client over decrypted local data.

### admin

Server-wide admin panel (separate from guild owners). The first registered user
becomes admin; admins can promote others. All routes need `is_admin`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/admin/users?q=` | list and search users, devices, last seen |
| POST | `/api/admin/users/{id}/reset-password` | set temporary password; next login shows the forced *Set new password* screen and restores history via escrow (ENCRYPTION §5) |
| POST | `/api/admin/users/{id}/disable` / `enable` | block or restore login, drop live sessions |
| DELETE | `/api/admin/users/{id}` | delete account |
| PUT | `/api/admin/users/{id}/admin` | grant or revoke admin |
| GET/PUT | `/api/admin/settings` | registration mode (open, invite-only, closed), upload limit, TURN toggle |
| GET/PUT | `/api/admin/smtp` | host, port, TLS mode, username, password (write-only), from address |
| POST | `/api/admin/smtp/test` | send a test email |
| GET | `/api/admin/stats` | users, guilds, storage used in `BU_MEDIA_DIR`, DB size |
| GET | `/api/admin/audit` | admin action log |

SMTP credentials and other secrets set in the panel are stored in
`server_settings`, encrypted with XChaCha20-Poly1305 under `BU_SECRETS_KEY` from
`.env`. Settings in the database override `.env` defaults.

Email uses (when SMTP is configured): password reset link
(`POST /api/auth/forgot`, `POST /api/auth/reset`, single-use token, 30 min),
email verification, invite by email, new-device sign-in alert. Users add an
optional email in profile settings.

### health

`GET /healthz` (liveness) and `GET /readyz` (database reachable), used by the
Docker healthcheck.

## 3. Gateway

`GET /api/gateway` upgrades to WebSocket. Frames are binary postcard-encoded
enums from `bu-proto`.

Client → server:

| Frame | Fields |
|---|---|
| `Identify` | access token |
| `Heartbeat` | seq (every 30 s; Cloudflare closes idle sockets at ~100 s) |
| `Typing` | channel id |
| `Presence` | online / idle / dnd / invisible |
| `ToDevice` | target user + device, Olm ciphertext (key shares) |
| `Signal` | target user + device, call id, Olm ciphertext (SDP / ICE / hangup) |
| `VoiceState` | join or leave voice channel, mute, deafen, video, screen |

Server → client:

| Frame | Fields |
|---|---|
| `Ready` | user, guild list, channel tree, read states, presences |
| `HeartbeatAck` | seq |
| `MessageCreate` / `MessageUpdate` / `MessageDelete` | channel, message envelope |
| `Typing`, `PresenceUpdate`, `VoiceStateUpdate` | |
| `GuildCreate` / `GuildUpdate` / `GuildDelete`, `ChannelCreate` / `ChannelUpdate` / `ChannelDelete`, `MemberAdd` / `MemberRemove` | |
| `ToDevice`, `Signal` | sender user + device, ciphertext |
| `Resync` | client fell behind; refetch over REST |

Delivery: frames for offline devices are not queued, except `ToDevice`. Those
wait in a `to_device_queue` table until the device acknowledges them, because
lost key shares make messages unreadable.

## 4. Event bus

Every write publishes `{audience, frame}`, where the audience is a user, device,
guild or channel. Gateway nodes subscribe and push to matching sockets. Monolith
mode uses an in-process `tokio::sync::broadcast`; with `VALKEY_URL` set, the bus
uses the Valkey pub/sub channel `bu:events`.
