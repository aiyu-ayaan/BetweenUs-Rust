# Server protocol

Design of the `bu-server` API. Message bodies and files are end-to-end
encrypted; the server stores ciphertext and validates shape, size and
membership only ([ENCRYPTION.md](ENCRYPTION.md)). Live updates go over the
WebSocket gateway; REST is for history, setup and anything that needs a
response body.

Interactive docs: Swagger UI at `/api/docs`, spec at `/api/openapi.json`
(generated from code with `utoipa`; gateway frames appear as schemas).

## 1. Conventions

- Base path `/api`. JSON bodies. IDs are UUIDv7 strings.
- Auth: `Authorization: Bearer <access JWT>` (HS256, 15 min). Claims: `sub`
  (user id), `did` (device id), `exp`.
- Refresh tokens: opaque 32 random bytes, stored hashed (SHA-256), rotated on
  every use. Reuse of a rotated token revokes that device session.
- Errors: `{"code": "not_found", "message": "..."}` with the matching HTTP status.
- Pagination: `?before=<message id>` or `?after=<message id>`, `&limit=50`
  (max 100), newest first.
- Rate limits per user and per IP (token bucket in Redis).

## 2. Endpoints by service

### auth

Details in [AUTH.md](AUTH.md).

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/auth/providers` | enabled sign-in methods and registration mode (public) |
| GET | `/api/auth/username-available?username=` | `{username, available, reason: taken \| invalid}` (public) |
| POST | `/api/auth/register` | username, password, optional email, display name, invite, device name → tokens |
| POST | `/api/auth/login` | username or email, password, device name → tokens |
| POST | `/api/auth/refresh` | refresh token → new pair |
| POST | `/api/auth/logout` | revoke current device session |
| POST | `/api/auth/set-password` | forced after admin reset: new password → fresh tokens (client then re-seals the vault password factor) |
| POST | `/api/auth/forgot` | email → reset link (needs SMTP; always 204) |
| POST | `/api/auth/reset` | reset token + new password |
| GET | `/api/auth/oauth/{provider}/start` | `?redirect_uri=` → 303 to GitHub / Google |
| GET | `/api/auth/oauth/{provider}/callback` | provider callback → 303 to client with one-time code |
| POST | `/api/auth/oauth/exchange` | one-time code + device name → tokens |
| GET | `/api/turn/credentials` | time-limited coturn credentials (HMAC of `expiry:user`) when enabled |

Token response: `{access_token, refresh_token, expires_in, device_id, user, must_change_password}`.

### users

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/users/@me` | own profile (with email, flags) |
| PATCH | `/api/users/@me` | username, display name, avatar blob, banner colour, bio, custom status, email |
| PUT | `/api/users/@me/password` | change password (`current_password` required unless none is set); revokes other sessions |
| DELETE | `/api/users/@me` | delete account (password confirm when one is set) |
| GET | `/api/users/{id}` | public profile and relationship |
| GET | `/api/users/@me/channels` | DMs and group DMs, ordered by last message |
| GET | `/api/users/@me/relationships` | friends, pending in/out, blocked |
| POST | `/api/users/@me/relationships` | `{username}` → send friend request |
| PUT | `/api/users/@me/relationships/{user}` | `{type: "friend"}` send or accept, `{type: "block"}` block |
| DELETE | `/api/users/@me/relationships/{user}` | unfriend, cancel, decline or unblock |
| GET | `/api/devices` | list own devices (sessions, public key, vault grant state) |
| DELETE | `/api/devices/{id}` | revoke a device: end its sessions, stop vault grants |

Usernames are 2-32 characters of `a-z 0-9 _ . -`, stored lower case and
unique; every write path lower-cases what was typed.

Relationships are one row per direction, so each account sees only its own
side. A request to an account that blocked you answers `404`, the same as an
unknown name. Blocking removes the friendship, hides the blocker from search,
and closes their DM in both directions: messages, edits, reactions, pins,
typing, voice state and call signaling are refused (`403 blocked`), over REST
and the gateway alike.

### api

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/guilds` | guilds of the current user |
| POST | `/api/guilds` | create guild (default `Text Channels` / `general` and `Voice Channels` / `Lounge`) |
| GET/PATCH/DELETE | `/api/guilds/{id}` | read, edit (owner), delete (owner) |
| GET | `/api/guilds/{id}/channels` | channel list (categories, text, voice; `parent_id`, `position`) |
| POST | `/api/guilds/{id}/channels` | create text, voice or category (owner) |
| GET/PATCH/DELETE | `/api/channels/{id}` | read, edit, delete |
| GET | `/api/guilds/{id}/members` | member list |
| PATCH | `/api/guilds/{id}/members/{user}` | nickname (self or owner); `share_history` (owner, ENCRYPTION.md §6) |
| DELETE | `/api/guilds/{id}/members/{user}` | leave (self) or kick (owner) |
| GET/POST | `/api/guilds/{id}/invites` | list, create invite (max uses, expiry) |
| GET | `/api/invites/{code}` | invite preview (guild name, member count) |
| POST | `/api/invites/{code}` | join guild |
| DELETE | `/api/invites/{code}` | revoke (owner or creator) |
| POST | `/api/dms` | open DM (one user, reuses existing) or group DM (2–9 users, name) |
| PUT/DELETE | `/api/channels/{id}/recipients/{user}` | add to / remove from group DM (owner, or self to leave) |

### e2ee

Key directory and account vault ([ENCRYPTION.md](ENCRYPTION.md) §5–§8). The
server never sees a channel key; it sees the master key only through escrow.

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/e2ee/devices` | register this device's X25519 public key |
| GET | `/api/e2ee/vault` | own vault: generation, public key, sealed keyring, factor kinds (`404 no_vault` only when none exists) |
| POST | `/api/e2ee/vault` | create: public key, sealed keyring, escrow master key, factors (`409` if one stands) |
| GET/PUT | `/api/e2ee/vault/escrow` | server-held master key for this account / hand it over (must open the keyring) |
| POST | `/api/e2ee/vault/reset` | drop a vault nobody can open (refused while escrow opens it) |
| POST | `/api/e2ee/vault/rotate` | append keyring generation `n + 1` |
| PUT/DELETE | `/api/e2ee/vault/factors/{kind}` | seal / remove a door: `password`, `passphrase`, `recovery_code`, `device` (last portable door kept unless escrowed) |
| GET/POST | `/api/e2ee/vault/grants` | pending device requests / ask another device to grant this one |
| GET | `/api/e2ee/recipients?channel_id=` | member accounts and their current identity public keys |
| GET | `/api/e2ee/keys/{channel}` | wraps for this account, current epoch, `missing_recipients`, `gaps` |
| POST | `/api/e2ee/keys` | publish wraps `{channel_id, epoch, mint, wraps: [{user_id, generation, ciphertext}]}`; `mint` is refused if the epoch exists |

### messages

Message: `{id, channel_id, author, kind, content, attachments, reply_to,
reactions, pinned, edited_at, created_at, nonce}`. `content` is the ciphertext
envelope `{"v","epoch","nonce","ct"}` (≤ 32 000 chars); file names and keys
live inside it. `attachments` lists blob ids only, for access checks.
Reactions (emoji), pins and read receipts are visible metadata.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/channels/{id}/messages` | history page |
| POST | `/api/channels/{id}/messages` | send `{content, attachments, reply_to, nonce}` (also over the gateway); refused if `content.epoch` is not the current epoch |
| PATCH | `/api/channels/{id}/messages/{mid}` | edit: new envelope (author) |
| DELETE | `/api/channels/{id}/messages/{mid}` | delete (author, or guild owner) |
| PUT/DELETE | `/api/channels/{id}/messages/{mid}/reactions/{emoji}` | add / remove own reaction |
| GET | `/api/channels/{id}/pins` | pinned messages |
| PUT/DELETE | `/api/channels/{id}/pins/{mid}` | pin / unpin |
| PUT | `/api/channels/{id}/read` | mark read up to a message (also over the gateway) |
| GET | `/api/channels/{id}/read-states` | every member's last read message and time (renders "seen by") |
| GET | `/api/channels/{id}/messages/{mid}/receipts` | who has seen this message and when |

Read receipts: a user has *seen* message M when their read state in that
channel points at M or a later message. `seen_at` is the time they marked it.
Each mark publishes `read_state_update` to channel members.

### media

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/media/uploads` | start: `{filename, content_type, size}` → upload id |
| PUT | `/api/media/uploads/{id}/{n}` | chunk n, in order from 0 (≤ 8 MiB, fits Cloudflare limits) |
| POST | `/api/media/uploads/{id}/complete` | finalise → attachment `{id, filename, content_type, size}` |
| GET | `/api/media/{blob}` | download (supports `Range`) |

Storage backend is chosen by `BU_STORAGE` and hidden behind the `object_store`
crate, so handlers do not care which one runs:

| `BU_STORAGE` | Where blobs go | Upload | Download |
|---|---|---|---|
| `local` | `BU_MEDIA_DIR/<first 2 hex>/<blob id>` (host path `BU_MEDIA_PATH`) | multipart upload into the local store | server streams with `Range` |
| `s3` | `s3://$S3_BUCKET/<first 2 hex>/<blob id>` | each chunk becomes an S3 multipart part (min part 5 MiB, chunk 8 MiB fits) | server streams, or `302` to a signed URL when `S3_PRESIGNED_DOWNLOADS=true` |

Blobs are client-encrypted, so a bucket leak reveals only sizes. Migration
between backends: `bu-server storage migrate --from local --to s3` (phase 2 tool).

### search

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/search/users?q=` | up to 10 public profiles whose username or display name contains `q` (2-32 chars); blocked accounts hidden |
| GET | `/api/search/guilds/{id}/channels?q=` | channel names in a guild |

Message content search runs on the client over decrypted local data.

### admin

Server-wide admin panel (separate from guild owners). The first registered user
becomes admin; admins can promote others. All routes need `is_admin`.

| Method | Path | Purpose |
|---|---|---|
| GET/PUT | `/api/admin/auth` | sign-in providers (password, GitHub, Google), allowed email domains, registration mode ([AUTH.md](AUTH.md)) |
| GET | `/api/admin/users?q=` | list and search users, device count, last seen |
| POST | `/api/admin/users/{id}/reset-password` | set temporary password; next login forces *Set new password*; the escrow keeps history readable |
| POST | `/api/admin/users/{id}/disable` / `enable` | block or restore login, drop live sessions |
| DELETE | `/api/admin/users/{id}` | delete account |
| PUT | `/api/admin/users/{id}/admin` | grant or revoke admin |
| GET/PUT | `/api/admin/settings` | upload limit, TURN toggle |
| GET/PUT | `/api/admin/smtp` | host, port, TLS mode, username, password (write-only), from address |
| POST | `/api/admin/smtp/test` | send a test email |
| GET | `/api/admin/stats` | users, guilds, messages, storage used, DB size |
| GET | `/api/admin/audit` | admin action log |

Secrets set in the panel (OAuth client secrets, SMTP password) are stored in
`server_settings`, encrypted with XChaCha20-Poly1305 under `BU_SECRETS_KEY`.
Escrowed vault keys use the separate `BU_ESCROW_KEY`.
Settings in the database override `.env` defaults.

Email uses (when SMTP is configured): password reset link (single-use token,
30 min), email verification, invite by email, new-device sign-in alert.

### health

`GET /healthz` (liveness) and `GET /readyz` (database reachable), used by the
Docker healthcheck.

## 3. Gateway

`GET /api/gateway` upgrades to WebSocket. Frames are JSON text messages:

```json
{"op": "identify", "d": {"token": "<access JWT>"}}
{"t": "message_create", "s": 42, "d": {"id": "...", "content": "hi"}}
```

The first is client → server, the second server → client. The client must send
`identify` within 10 s, then `heartbeat` every 30 s (Cloudflare closes idle
sockets at ~100 s). A socket silent for 75 s is closed. `s` is a per-connection
sequence number.

Client → server (`op`):

| Op | Fields |
|---|---|
| `identify` | `token` |
| `heartbeat` | `seq` (last `s` seen) |
| `typing` | `channel_id` |
| `presence` | `status`: online / idle / dnd / invisible |
| `send_message` | `channel_id`, `content` (envelope), `attachments`, `reply_to`, `nonce` |
| `ack` | `channel_id`, `message_id` (mark read) |
| `signal` | `to_user`, `to_device` (optional), `channel_id`, `call_id`, `payload` (SDP with `fp_mac`, ICE, hangup) |
| `voice_state` | `channel_id` or null, `mute`, `deaf`, `video`, `screen` |

Server → client (`t`):

| Event | Data |
|---|---|
| `ready` | user, guilds with channels, DM channels, relationships, read states, presences, session id |
| `heartbeat_ack` | `seq` |
| `message_create` / `message_update` / `message_delete` | message, or `{id, channel_id}` |
| `reaction_add` / `reaction_remove` | `{channel_id, message_id, user_id, emoji}` |
| `pins_update` | `{channel_id}` |
| `channel_keys_update` | `{channel_id, epoch}`: new wraps published; refetch `/api/e2ee/keys` |
| `vault_grant_request` | `{device_id, label}`: another of your devices asks to be granted |
| `read_state_update` | `{channel_id, user_id, message_id, seen_at}` |
| `typing_start` | `{channel_id, user_id, at}` (clients expire after 10 s) |
| `presence_update` | `{user_id, status}` |
| `voice_state_update` | voice state |
| `guild_create` / `guild_update` / `guild_delete` | guild |
| `channel_create` / `channel_update` / `channel_delete` | channel (DM channels included) |
| `member_add` / `member_update` / `member_remove` | `{guild_id, member}` |
| `relationship_add` / `relationship_remove` | relationship |
| `user_update` | public profile of a user you share a guild, DM or friendship with |
| `account_update` | your own account (profile, password state, admin rights), to all your devices |
| `devices_update` | a device of yours signed in or out: reload `/api/devices` |
| `signal` | `from_user`, `from_device`, `call_id`, `payload` |
| `error` | `{code, message, nonce}` for a failed op |
| `resync` | client fell behind; it reconnects and gets a fresh `ready` |

`send_message` runs the same checks as `POST .../messages`.
`send_message` answers with the same `message_create` every member gets; the
sender matches it by `nonce`.

One socket carries every live event: messages, reactions, pins, read state,
typing, presence, guilds, channels, members, friends, account, devices, keys
and call signaling. When accounts first become visible to each other (friend
accepted, guild joined, DM opened) the server also sends their
`presence_update`. Presence and `user_update` go to friends and to accounts
sharing a guild or DM, not to pending requests.

Delivery: events for offline devices are not queued. On reconnect the client
gets `ready` and fetches history pages after its last known message id.

## 4. Event bus

Every write publishes `{audience, event}`, where the audience is a user, a
guild or a channel (DM recipients). Gateway nodes subscribe and push to
matching sockets. The bus is the Redis pub/sub channel `bu:events`
(`REDIS_URL`), in monolith and split mode alike. Each node fans incoming messages
out to its own sockets through an in-process `tokio::sync::broadcast`.
