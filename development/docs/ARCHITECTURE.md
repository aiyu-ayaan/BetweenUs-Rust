# BetweenUs — Architecture

BetweenUs is a self-hostable, end-to-end encrypted chat and calling app with a
Discord-style layout (servers, channels, DMs, voice rooms). Calls, video, screen
share and watch-together run **peer to peer** with no media server in the middle.

Targets:

| Target | Stack | Status |
|---|---|---|
| Desktop (Linux, Windows, macOS) | Rust, Dioxus desktop | Phase 1 |
| Web | Rust → WASM, Dioxus web | Phase 1 |
| Android | Kotlin + Jetpack Compose, Rust core over UniFFI | Future |

## 1. Guiding decisions

1. **One Cargo workspace, one language.** Client core, crypto, wire protocol and
   all server services live in this repository and share types.
2. **The server stores only ciphertext.** Channel keys are wrapped per account
   and an account vault (master key escrowed under `BU_ESCROW_KEY`) opens them on
   any device, with any sign-in provider, also after a forgotten password.
   Message search runs on the client. See [ENCRYPTION.md](ENCRYPTION.md).
3. **Media is direct.** WebRTC peer connections with ICE (host, server-reflexive,
   IPv6, UPnP/NAT-PMP mapped candidates). No SFU. No TURN by default
   (see [P2P_MEDIA.md](P2P_MEDIA.md) for the trade-off and the opt-in fallback).
4. **Text is hybrid.** Messages go live over a P2P data channel when both peers
   are online, and are always also written to the server as ciphertext. That
   keeps history on every device after login, and works when the other side is
   offline.
5. **Monolith by default, services when needed.** One binary runs every service.
   `BU_SERVICES=auth,gateway` runs a subset, so a deployment can split services
   across hosts without code changes.
6. **One `.env`.** Every service reads the same file; each reads only its keys.

## 2. Repository layout

```
Cargo.toml                 workspace
.env.example               every config key, documented
docker-compose.yml         home stack: server, Postgres, cloudflared
docker-compose.test.yml    Postgres (55432) and Redis (56379) for integration tests
Dockerfile                 bu-server image, non-root UID 10001
deploy/edge/               edge VM stack: coturn (STUN + fallback relay)
crates/
  bu-proto/                wire types: REST bodies, gateway frames, IDs
  bu-crypto/               account vault, key wraps, message and file sealing (X25519, XChaCha20-Poly1305)
  bu-client/               client core: REST + gateway client, state, signaling
  bu-app/                  Dioxus 0.7 UI, features `desktop` and `web` (choice: UI.md §2)
  bu-server/               all services as modules + the `bu-server` binary
    src/auth/              register, login, OAuth (GitHub, Google), sessions, devices
    src/e2ee/              key directory: account vaults, escrow, factors, channel key wraps
    src/api/               users, relationships, guilds, channels, members, invites, DMs, messages, receipts
    src/gateway/           WebSocket: events, presence, typing, signaling relay
    src/media/             encrypted attachment blobs (local disk or S3)
    src/search/            directory search: users, channels (metadata)
    src/admin/             admin panel API: sign-in providers, users, password reset, settings, SMTP
    src/bus.rs             event bus (Redis pub/sub)
development/
  TODO.md                  roadmap and task list (mirrors the GitHub board)
  docs/                    design documents (this folder)
```

`android/` (Kotlin) arrives in the Android phase and consumes `bu-client` and
`bu-crypto` through UniFFI bindings.

## 3. Runtime view

```
 ┌────────────── Client (desktop / web) ──────────────┐
 │ bu-app (Dioxus UI)                                 │
 │   └─ bu-client ── REST ───────────┐                │
 │        │       └─ Gateway WS ─────┼──┐             │
 │        ├─ bu-crypto (vault, keys) │  │             │
 │        └─ media engine (WebRTC) ◄═╪══╪══ P2P ══►  peer
 └───────────────────────────────────┼──┼─────────────┘
                                     ▼  ▼
 ┌──────────────── bu-server (one binary) ────────────┐
 │ auth   api   gateway   media   search              │
 │   └─────┴───────┴────── bus ──────┘                │
 │         Postgres                Redis              │
 └────────────────────────────────────────────────────┘
```

- **REST (JSON over HTTPS)**: account, guild and channel CRUD, history pages,
  attachments. Swagger UI at `/api/docs`.
- **Gateway (WebSocket, JSON frames)**: live events, message send, read marks,
  presence, typing, and the WebRTC signaling relay. Everything a client shows
  updates live through it.
- **P2P (WebRTC)**: audio, camera, screen share, watch-together video, and a
  data channel for live text and playback control.
- **STUN / relay**: coturn on a public edge host answers STUN on UDP 3478 so
  clients learn their public address, and relays only when direct paths fail
  (opt-in). Neither can decrypt media.

## 4. Data model

Postgres is the store of record. Redis is required too, from the start: it holds
the event bus, presence, voice states and rate limit counters. All of that can be
rebuilt, so Redis runs without persistence and a restart loses nothing durable.
One code path serves monolith and split mode.

Presence and voice-state keys carry a TTL, so state left by a dead node expires.
Rate limits are not built yet (#15).

Why Postgres over SQLite: services can split across processes and hosts, it has
`LISTEN/NOTIFY`, trigram search for the directory, and solid concurrent writes.
Why not CockroachDB or Scylla: heavier to self-host, and a couple's server does
not need them. One Postgres handles thousands of active users.

Core tables (see `crates/bu-server/migrations/`):

| Table | Purpose |
|---|---|
| `users` | id, username (lower case, unique), display name, optional email, Argon2id password hash (null for OAuth-only), profile, `is_admin`, `disabled`, `must_change_password` |
| `oauth_identities` | (provider, subject) → user, provider email |
| `oauth_states`, `one_time_codes` | short-lived OAuth state + PKCE verifier; one-time OAuth login codes and password reset tokens (SHA-256) |
| `devices` | one per install: name, X25519 public key, revoked at, last seen |
| `account_vaults` | per user: keyring generation, identity public key, keyring sealed under the master key |
| `vault_factors` | doors to the master key: password, passphrase, recovery code, device grant, escrow |
| `vault_grant_requests` | a new device asking another device for the master key |
| `channel_keys` | (channel, epoch, recipient account) → wrapped channel key |
| `sessions` | refresh token hashes per device, rotation and expiry |
| `relationships` | friend, pending in/out, blocked |
| `guilds` | Discord-style "server": name, icon, owner |
| `channels` | text, voice, category, dm, group_dm; `parent_id` for nesting; DMs have no guild |
| `channel_recipients` | members of DM and group DM channels |
| `members` | user in guild, nickname, joined at, `share_history` |
| `roles` | permission bitsets (phase 2) |
| `invites` | code, guild, uses, expiry |
| `messages` | id (UUIDv7), channel, author, kind, **ciphertext envelope**, reply, pinned, edited at |
| `attachments` | encrypted blob id, size, uploader, message link (name, type, key travel inside the message) |
| `reactions` | message, user, emoji |
| `read_states` | last read message and `seen_at` per user per channel (multi-device sync, read receipts) |
| `server_settings` | admin panel settings (`auth`, SMTP); secrets encrypted with `BU_SECRETS_KEY` |
| `audit_log` | admin actions |

IDs are UUIDv7: time-sortable, generated anywhere, no coordination.

## 5. Encryption summary

Details in [ENCRYPTION.md](ENCRYPTION.md); sign-in in [AUTH.md](AUTH.md).

- Each channel has a symmetric key per epoch, wrapped once per member
  **account** to its X25519 identity key. Every device of the account opens it.
- The account identity keyring is sealed under a master key. Doors to the
  master key: server escrow (`BU_ESCROW_KEY`), password, passphrase, recovery
  code, device grant. Escrow is what lets any device, OAuth sign-in or password
  reset reach full history with no other device online.
- Messages and files are XChaCha20-Poly1305 ciphertext; the server sees only
  metadata. The operator holding `BU_ESCROW_KEY` plus the DB can read history.
- Calls use DTLS-SRTP; each SDP fingerprint is HMAC'd with the channel key, so
  the server cannot intercept the call.

## 6. Services

| Service | Module | Responsibilities | Scales by |
|---|---|---|---|
| auth | `auth`, `users` | register, login, OAuth, refresh, devices, profile, password reset email | stateless |
| e2ee | `e2ee` | vaults, escrow, factors, grants, channel key directory | stateless |
| admin | `admin` | user management, password reset, settings, SMTP, stats, audit | stateless |
| api | `chat` | relationships, guilds, channels, members, invites, DMs, messages, receipts | stateless |
| gateway | `gateway` | WebSocket sessions, fan-out, presence, typing, signaling relay | bus between nodes |
| media | `media` | encrypted blob upload and download; `BU_STORAGE=local` or `s3` | disk or any S3-compatible store |
| search | `search` | user, guild and channel directory search (metadata only) | stateless |

All services share Postgres and Redis (`REDIS_URL`). Redis pub/sub carries bus
events to every gateway node.

## 7. Performance budget

- Gateway frames: JSON, typically under 1 KB per message event.
- Server: axum + tokio, sqlx pool, no ORM.
- Client: Dioxus signals, virtualised message list, decryption off the UI
  thread, local cache of decrypted messages (sealed at rest with a keychain key).
- Media: hardware encoders first (VAAPI, NVENC, QuickSync, VideoToolbox,
  Media Foundation), H.264 for screen share with content hint `detail`, so text
  stays sharp at 1080p with low CPU. See [P2P_MEDIA.md](P2P_MEDIA.md).

## 8. Deployment

- Docker only: `docker compose up -d` runs `bu-server`, Postgres and Redis. Every
  storage location is a host path in `.env` (see [DEPLOYMENT.md](DEPLOYMENT.md)).
- Reference setup: app and database on a home server, published through
  Cloudflare Tunnel; a small public VM runs STUN + the fallback relay (UDP
  cannot pass the tunnel). See
  [P2P_MEDIA.md §4](P2P_MEDIA.md#4-reference-deployment-home-server--small-public-edge-vm).
- Ports: `bu-server` 8080 TCP (HTTP + WebSocket, behind the tunnel or TLS proxy);
  coturn 3478 UDP/TCP and 49152–49252 UDP on the edge host.
- `bu-server` serves the built web client as static files (`BU_WEB_DIR`).

## 9. Related documents

- [ENCRYPTION.md](ENCRYPTION.md): account vault, keys, escrow, threat model
- [AUTH.md](AUTH.md): sign-in providers, OAuth, domain allowlist
- [P2P_MEDIA.md](P2P_MEDIA.md): NAT traversal, calls, screen share, watch-together
- [PROTOCOL.md](PROTOCOL.md): REST endpoints and gateway frames
- [UI.md](UI.md): layout, design tokens, feature map
- [DEPLOYMENT.md](DEPLOYMENT.md): Docker stacks, storage paths, tunnel, edge relay
