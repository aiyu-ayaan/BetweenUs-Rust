# BetweenUs — Architecture

BetweenUs is a self-hostable chat and calling app with a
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
2. **Discord model: the server stores content.** Messages and attachments are
   readable by the server, so any login on any device sees full history, password
   resets keep data, and search runs on the server. Trust the operator; see
   [SECURITY.md](SECURITY.md). (Owner decision 2026-11-30, replacing Olm/Megolm E2E.)
3. **Media is direct.** WebRTC peer connections with ICE (host, server-reflexive,
   IPv6, UPnP/NAT-PMP mapped candidates). No SFU. No TURN by default
   (see [P2P_MEDIA.md](P2P_MEDIA.md) for the trade-off and the opt-in fallback).
4. **Text is hybrid.** Messages go live over a P2P data channel when both peers
   are online, and are always also written to the server. That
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
deploy/edge/               edge VM stack: coturn (STUN + fallback relay)
crates/
  bu-proto/                wire types: REST bodies, gateway frames, IDs
  bu-client/               client core: REST + gateway client, state, signaling
  bu-app/                  Dioxus 0.7 UI, features `desktop` and `web` (choice: UI.md §2)
  bu-server/               all services as modules + the `bu-server` binary
    src/auth/              register, login, OAuth (GitHub, Google), sessions, devices
    src/api/               users, relationships, guilds, channels, members, invites, DMs, messages, receipts
    src/gateway/           WebSocket: events, presence, typing, signaling relay
    src/media/             attachment blobs (local disk or S3)
    src/search/            users, channels, message full-text search
    src/admin/             admin panel API: sign-in providers, users, password reset, settings, SMTP
    src/bus.rs             event bus (in-process; Valkey pub/sub when split)
development/
  TODO.md                  roadmap and task list (mirrors the GitHub board)
  docs/                    design documents (this folder)
```

`android/` (Kotlin) arrives in the Android phase and consumes `bu-client`
through UniFFI bindings.

## 3. Runtime view

```
 ┌────────────── Client (desktop / web) ──────────────┐
 │ bu-app (Dioxus UI)                                 │
 │   └─ bu-client ── REST ───────────┐                │
 │        │       └─ Gateway WS ─────┼──┐             │
 │        └─ media engine (WebRTC) ◄═╪══╪══ P2P ══►  peer
 └───────────────────────────────────┼──┼─────────────┘
                                     ▼  ▼
 ┌──────────────── bu-server (one binary) ────────────┐
 │ auth   api   gateway   media   search              │
 │   └─────┴───────┴────── bus ──────┘                │
 │         Postgres                Valkey (optional)  │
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

Postgres is the store of record. Valkey is optional: in monolith mode an
in-process bus and in-memory presence are enough.

Why Postgres over SQLite: services can split across processes and hosts, it has
`LISTEN/NOTIFY`, trigram search for the directory, and solid concurrent writes.
Why not CockroachDB or Scylla: heavier to self-host, and a couple's server does
not need them. One Postgres handles thousands of active users.

Core tables (see `crates/bu-server/migrations/`):

| Table | Purpose |
|---|---|
| `users` | id, username, display name, optional email, Argon2id password hash (null for OAuth-only), profile, `is_admin`, `disabled`, `must_change_password` |
| `oauth_identities` | (provider, subject) → user, provider email |
| `oauth_states`, `login_codes` | short-lived OAuth state + PKCE verifier; one-time login codes |
| `devices` | one per login: name, last seen |
| `sessions` | refresh token hashes per device, rotation and expiry |
| `relationships` | friend, pending in/out, blocked |
| `guilds` | Discord-style "server": name, icon, owner |
| `channels` | text, voice, category, dm, group_dm; `parent_id` for nesting; DMs have no guild |
| `channel_recipients` | members of DM and group DM channels |
| `members` | user in guild, nickname, joined at |
| `roles` | permission bitsets (phase 2) |
| `invites` | code, guild, uses, expiry |
| `messages` | id (UUIDv7), channel, author, content, reply, pinned, edited at; full-text index |
| `attachments` | blob id, filename, content type, size, uploader, message link |
| `reactions` | message, user, emoji |
| `read_states` | last read message and `seen_at` per user per channel (multi-device sync, read receipts) |
| `server_settings` | admin panel settings (`auth`, SMTP); secrets encrypted with `BU_SECRETS_KEY` |
| `audit_log` | admin actions |

IDs are UUIDv7: time-sortable, generated anywhere, no coordination.

## 5. Security summary

Details in [SECURITY.md](SECURITY.md) and [AUTH.md](AUTH.md).

- TLS on every hop; passwords Argon2id; rotating refresh tokens per device.
- Message content and attachments are stored readable by the server (Discord
  model). Any device, any sign-in provider, full history; resets keep data.
- Sign-in: password by default; admin can enable GitHub and Google OAuth and
  limit sign-up to email domains.
- Calls use DTLS-SRTP peer to peer; the server relays signaling.

## 6. Services

| Service | Module | Responsibilities | Scales by |
|---|---|---|---|
| auth | `auth` | register, login, OAuth, refresh, devices, password reset email | stateless |
| admin | `admin` | user management, password reset, settings, SMTP, stats, audit | stateless |
| api | `api` | users, relationships, guilds, channels, members, invites, DMs, messages, receipts | stateless |
| gateway | `gateway` | WebSocket sessions, fan-out, presence, typing, signaling relay | bus between nodes |
| media | `media` | blob upload and download; `BU_STORAGE=local` or `s3` | disk or any S3-compatible store |
| search | `search` | user, guild and channel directory search (metadata only) | stateless |

All services share Postgres. When the gateway runs on more than one node,
`VALKEY_URL` enables pub/sub on the bus so events reach every node.

## 7. Performance budget

- Gateway frames: JSON, typically under 1 KB per message event.
- Server: axum + tokio, sqlx pool, no ORM.
- Client: Dioxus signals, virtualised message list, local message cache.
- Media: hardware encoders first (VAAPI, NVENC, QuickSync, VideoToolbox,
  Media Foundation), H.264 for screen share with content hint `detail`, so text
  stays sharp at 1080p with low CPU. See [P2P_MEDIA.md](P2P_MEDIA.md).

## 8. Deployment

- Docker only: `docker compose up -d` runs `bu-server` and Postgres. Every
  storage location is a host path in `.env` (see [DEPLOYMENT.md](DEPLOYMENT.md)).
- Reference setup: app and database on a home server, published through
  Cloudflare Tunnel; a small public VM runs STUN + the fallback relay (UDP
  cannot pass the tunnel). See
  [P2P_MEDIA.md §4](P2P_MEDIA.md#4-reference-deployment-home-server--small-public-edge-vm).
- Ports: `bu-server` 8080 TCP (HTTP + WebSocket, behind the tunnel or TLS proxy);
  coturn 3478 UDP/TCP and 49152–49252 UDP on the edge host.
- `bu-server` serves the built web client as static files (`BU_WEB_DIR`).

## 9. Related documents

- [SECURITY.md](SECURITY.md): security model, threat model, recovery
- [AUTH.md](AUTH.md): sign-in providers, OAuth, domain allowlist
- [P2P_MEDIA.md](P2P_MEDIA.md): NAT traversal, calls, screen share, watch-together
- [PROTOCOL.md](PROTOCOL.md): REST endpoints and gateway frames
- [UI.md](UI.md): layout, design tokens, feature map
- [DEPLOYMENT.md](DEPLOYMENT.md): Docker stacks, storage paths, tunnel, edge relay
