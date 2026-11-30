# BetweenUs

Self-hostable, end-to-end encrypted chat and calling app with a Discord-style layout (servers, channels, DMs, voice rooms). Voice, camera, 1080p screen share, and watch-together run **peer to peer** with no media server in the middle.

**Rust everywhere**: server, wire protocol, crypto, client core, and a shared Dioxus 0.7 UI for desktop and web (Android via Kotlin + UniFFI is planned for a future phase).

> **Status:** Phase 0 (design) complete. **Phase 1 (server) in progress.**

---

## Highlights

- **End-to-end encrypted with Discord-style access:** Channel keys are wrapped per account and stored in an account vault whose master key is escrowed under `BU_ESCROW_KEY`. Sign in on any device, with any provider (password, GitHub, Google), or after a password reset and your full history is immediately readable — no other device has to be online.
- **Direct P2P media, no SFU:** WebRTC peer connections prefer LAN/IPv6, UPnP/NAT-PMP, and STUN hole punching. A self-hosted `coturn` relay is an opt-in fallback only, and DTLS fingerprints are HMAC-authenticated with the channel key so neither the server nor the relay can intercept calls.
- **Hybrid text:** Live messages travel over a P2P data channel when peers are online and are always persisted on the server as ciphertext so every device syncs history.
- **One binary, monolith or split:** `bu-server` runs every service in a single process by default. Set `BU_SERVICES=auth,gateway,...` to split services across hosts without code changes.
- **Docker-only deployment:** Home server runs `bu-server`, Postgres, Redis, and optional `cloudflared` (Cloudflare Tunnel); a tiny public edge VM runs `coturn` for UDP STUN/TURN.
- **Self-hostable admin panel & auth:** Email/username + password by default, plus admin-configured GitHub/Google OAuth, email domain allowlists, registration modes, forced password resets, and audit logs.
- **Interactive API docs:** OpenAPI 3.1 spec at `/api/openapi.json` and offline-vendored Swagger UI at `/api/docs` generated directly from code with `utoipa`.

---

## Architecture

```mermaid
flowchart LR
    subgraph Clients["Clients (Desktop & Web)"]
        C1["Peer A<br/>bu-app (Dioxus 0.7)<br/>bu-client · bu-crypto · WebRTC"]
        C2["Peer B<br/>bu-app (Dioxus 0.7)<br/>bu-client · bu-crypto · WebRTC"]
    end

    CF["Cloudflare Edge<br/>HTTPS / WSS"]

    subgraph Home["Home Server (Docker Compose)"]
        CFD["cloudflared<br/>(optional profile)"]
        SRV["bu-server (single binary)<br/>auth · e2ee · api · gateway<br/>media · search · admin · bus"]
        PG[("Postgres 17<br/>(ciphertext + metadata)")]
        BLOB[("Media Store<br/>Local Disk or S3")]
        RD[("Redis<br/>(event bus, presence, rate limits)")]
    end

    subgraph Edge["Public Edge VM (deploy/edge/)"]
        TURN["coturn<br/>STUN + opt-in TURN relay<br/>UDP 3478 & 49152-49252"]
    end

    C1 <-->|"Direct P2P Media & Data Channel<br/>(DTLS-SRTP + fp_mac)"| C2
    C1 -->|"HTTPS / WSS"| CF
    C2 -->|"HTTPS / WSS"| CF
    CF <-->|"Cloudflare Tunnel"| CFD
    CFD --> SRV
    SRV --> PG
    SRV --> BLOB
    SRV --> RD
    C1 -.->|"UDP 3478 (STUN / fallback relay)"| TURN
    C2 -.->|"UDP 3478 (STUN / fallback relay)"| TURN
```

### Workspace & Service Layout

| Path | Role |
|---|---|
| `crates/bu-proto` | Shared wire types: REST request/response bodies, gateway frames, `utoipa` schemas |
| `crates/bu-server` | All server services in one binary (`BU_SERVICES` selects mounted routers) |
| `crates/bu-crypto` | Account vault, key wraps, X25519 + XChaCha20-Poly1305 sealing (compiles to WASM) |
| `crates/bu-client` | *(Phase 2)* REST + WebSocket gateway client, vault open on sign-in, local cache, P2P signaling |
| `crates/bu-app` | *(Phase 3)* Dioxus 0.7 UI (`desktop` and `web` features) |
| `deploy/edge/` | Edge VM compose stack for `coturn` (STUN + fallback relay) |
| `scripts/init-env.sh` | Generates `.env` with random secrets, host UID/GID, and `data/` directories |

`bu-server` services (selected via `BU_SERVICES=all` or a comma-separated list):

| Service | Module(s) | Responsibilities |
|---|---|---|
| `auth` | `auth`, `users` | Register, login (Argon2id), rotating refresh tokens, GitHub/Google OAuth (PKCE), devices, profile |
| `e2ee` | `e2ee` | Account vaults, server escrow, vault factors, device grants, channel key wrap directory |
| `api` | `chat` | Guilds, channels, members, invites, DMs/group DMs, ciphertext messages, reactions, pins, read receipts |
| `gateway` | `gateway` | WebSocket JSON frames, identify, 30 s heartbeat, fan-out, presence, typing, WebRTC signaling relay |
| `media` | `media` | Chunked encrypted attachment uploads (8 MiB chunks) and `Range` downloads via `object_store` (local or S3) |
| `search` | `search` | User and channel metadata directory search (`pg_trgm`) |
| `admin` | `admin` | Sign-in providers, email domain allowlist, user management, forced password resets, stats, audit log |

### Encryption & Threat Model

- **Primitives:** X25519 (`x25519-dalek`), XChaCha20-Poly1305 (`chacha20poly1305`), HKDF-SHA256 with domain-separated `info` strings, Argon2id for portable factors, HMAC-SHA256 for call fingerprints.
- **Per-account channel keys:** Each channel epoch has a symmetric key wrapped once per member **account** to its identity key — every device of that account opens the same history.
- **Account vault & escrow:** The account identity keyring is sealed under a 32-byte master key, opened via server escrow (`BU_ESCROW_KEY`), password, passphrase, recovery code, or device grant.
- **Plain-English trade-off:** A database, media bucket, or backup leak alone reveals only metadata. **Anyone holding both `BU_ESCROW_KEY` and the database can open account vaults and read message history.** Always back up `.env` separately from database dumps. Call media (DTLS-SRTP) is always end-to-end encrypted between peers.

### P2P Media & Cloudflare Tunnel

Cloudflare Tunnel exposes the home server over HTTPS/WSS with no open router ports, even behind CGNAT. Its limits shape the protocol:

- **No UDP through the tunnel:** STUN and the optional TURN fallback run on a small public edge VM (`deploy/edge/docker-compose.yml`, ~20 MB RAM).
- **100 MB request body cap:** Media uploads are chunked at **8 MiB** (`PUT /api/media/uploads/{id}/{n}`).
- **~100 s idle WebSocket timeout:** Gateway clients send a `heartbeat` every **30 s**; sockets silent for 75 s are closed.

---

## Tech Stack

| Layer | Technology |
|---|---|
| **Server** | Rust, `axum`, `tokio`, `sqlx` (runtime queries, no ORM), `utoipa` + `utoipa-swagger-ui` |
| **Database & Bus** | PostgreSQL 17 (`pg_trgm`, UUIDv7 IDs); Redis 8 for event bus (`bu:events`), presence, voice states, and rate limits |
| **Media Storage** | `object_store` — local host directory (`BU_STORAGE=local`) or any S3-compatible store (`BU_STORAGE=s3`: AWS, MinIO, R2, B2, Wasabi) |
| **Auth & Crypto** | Argon2id, HS256 JWT + SHA-256 rotating refresh tokens, XChaCha20-Poly1305 (`BU_SECRETS_KEY` / `BU_ESCROW_KEY`), X25519 |
| **Client & UI** | Dioxus 0.7 (DOM via WASM on web; native Rust + webview on desktop) |
| **P2P Media** | Browser WebRTC (`web-sys`) on web; `str0m` + hardware capture/encode (VAAPI/NVENC/Media Foundation/VideoToolbox) + WebCodecs decode on desktop |
| **Deployment** | Docker Compose, multi-stage non-root image (UID 10001), `cloudflared`, `coturn` |

---

## Quickstart

### Prerequisites

- Docker & Docker Compose
- Rust toolchain (only needed for local `cargo run` / `cargo test`)

### 1. Run the Full Stack with Docker Compose

```bash
# Generate .env with random secrets, your UID/GID, and data/ directories
scripts/init-env.sh

# Build and start bu-server + Postgres + Redis on http://localhost:8080
docker compose up -d --build
```

- **API base:** `http://localhost:8080/api`
- **Swagger UI:** `http://localhost:8080/api/docs` (spec at `/api/openapi.json`)
- **Health checks:** `GET /healthz` (liveness) and `GET /readyz` (Postgres connectivity)
- The **first account registered** automatically becomes the server admin.

### 2. Local Server Development (without rebuilding the Docker image)

```bash
./run.sh        # creates .env if missing, starts Postgres + Redis, runs bu-server on :8080
./run.sh stop   # stops Postgres + Redis
```

The databases are published on `127.0.0.1` only (5432, 6379). There is no client
to run yet; use the Swagger UI. In `.env`, quote values that contain spaces.

#### Demo users

```bash
scripts/demo-users.sh      # the next free test<N>@betweenus.com
scripts/demo-users.sh 5    # make sure test1@betweenus.com … test5@betweenus.com exist
```

**All demo users have the password `Admin@123`.** Sign in with the email or the
username (`test1`, `test2`, …). The script talks to the local server only. The
password is public, so never create demo users on a server other people can reach.

### 3. Production: Cloudflare Tunnel + Edge VM

On the home server (after setting `CLOUDFLARE_TUNNEL_TOKEN` and `BU_PUBLIC_URL` in `.env`):

```bash
docker compose --profile tunnel up -d
```

On the public edge VM (after setting `BU_EDGE_PUBLIC_IP` and `BU_TURN_SECRET` and opening UDP/TCP `3478` + UDP `49152-49252`):

```bash
cd deploy/edge
cp ../../.env .env
docker compose up -d
```

### 4. Tests & Linting

Integration tests run against throwaway Postgres (`:55432`) and Redis (`:56379`) containers:

```bash
docker compose -f docker-compose.test.yml up -d
DATABASE_URL=postgres://betweenus:betweenus@localhost:55432/betweenus REDIS_URL=redis://localhost:56379 cargo test --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

---

## Configuration

All services read a single `.env` file (see [`.env.example`](.env.example) for the complete reference). Key settings:

| Category | Key(s) | Purpose |
|---|---|---|
| **Host paths** | `BU_MEDIA_PATH`, `BU_POSTGRES_PATH`, `BU_LOG_PATH`, `BU_BACKUP_PATH` | Persistent host directories mounted into containers (`/data/media`, `/var/lib/postgresql/data`, `/data/logs`, `/backups`) |
| **Server** | `BU_SERVICES`, `BU_HTTP_PORT`, `BU_PUBLIC_URL`, `BU_OPEN_REGISTRATION`, `BU_MAX_UPLOAD_MIB` | Service subset (`all` or comma list), public URL, default registration policy, upload cap |
| **Secrets** | `BU_JWT_SECRET`, `BU_SECRETS_KEY`, `BU_ESCROW_KEY` | Access JWT signing, admin-panel secret sealing (OAuth/SMTP), vault escrow key (keep out of DB backups) |
| **Storage** | `BU_STORAGE` (`local` \| `s3`), `S3_ENDPOINT`, `S3_REGION`, `S3_BUCKET`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `S3_PRESIGNED_DOWNLOADS` | Encrypted attachment blob backend |
| **Database & Bus** | `DATABASE_URL`, `POSTGRES_*`, `REDIS_URL`, `REDIS_PASSWORD`, `BU_REDIS_PORT` | Postgres and Redis connections |
| **Tunnel & Media** | `CLOUDFLARE_TUNNEL_TOKEN`, `BU_STUN_URL`, `BU_TURN_ENABLED`, `BU_TURN_URL`, `BU_TURN_SECRET`, `BU_EDGE_PUBLIC_IP` | Cloudflare Tunnel and edge `coturn` STUN/TURN credentials |
| **SMTP** | `SMTP_HOST`, `SMTP_PORT`, `SMTP_TLS`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM` | Optional email defaults (overridden by admin panel settings) |

---

## Roadmap & Status

Tracked in [`development/TODO.md`](development/TODO.md) and on the [Aiyu Dev Board](https://github.com/users/aiyu-ayaan/projects/4).

- **Phase 0 — Design:** Done
- **Phase 1 — Server (`#1`):** In progress
  - [x] Workspace skeleton (`bu-proto`, `bu-server`), `.env` config, `BU_SERVICES` router selection (`#2`)
  - [x] Postgres schema and startup migrations (`#4`)
  - [x] Password auth, Argon2id, access JWT, rotating refresh tokens with reuse detection, devices (`#5`)
  - [x] Admin-configured GitHub/Google OAuth (PKCE) and email domain allowlist (`#25`)
  - [x] E2EE account vault, escrow, factors, device grants, and channel key directory (`#6`)
  - [x] Guilds, channels, members, invites, DMs/group DMs, ciphertext messages, reactions, pins, read receipts (`#7`, `#8`, `#28`)
  - [x] WebSocket gateway (identify, heartbeat, fan-out, presence, typing, send/ack) and P2P call signaling relay (`#9`, `#10`)
  - [x] Redis pub/sub event bus (`bu:events`), presence, voice states, and `/readyz` check (`#11`)
  - [x] Chunked encrypted media uploads and `Range` downloads (`BU_STORAGE=local` or `s3`) (`#12`)
  - [x] OpenAPI 3.1 spec (`/api/openapi.json`) and offline Swagger UI (`/api/docs`) (`#27`)
  - [ ] Remaining Phase 1: Dockerfile/compose log path polish (`#3`), directory search (`#13`), TURN credentials (`#14`), Redis rate limits & structured logs (`#15`), full Postgres + Redis integration test suite (`#16`, 40 tests passing so far), backup/restore script (`#17`), admin settings & SMTP (`#22`, `#23`), user relationships (`#26`)
- **Phase 2 — Client core & crypto (`#18`):** `bu-crypto` (vault, wraps, sealing) and `bu-client` (REST + gateway + sync)
- **Phase 3 — Desktop & web UI (`#19`):** Dioxus 0.7 app shell, chat, settings, admin panel
- **Phase 4 — P2P media (`#20`):** WebRTC signaling with `fp_mac`, web + native `str0m` engines, WebCodecs spike (`#24`), calls, 1080p screen share, watch-together
- **Phase 5 — Android (`#21`):** UniFFI bindings + Jetpack Compose UI (future)

---

## Documentation

| Document | Contents |
|---|---|
| [`development/docs/ARCHITECTURE.md`](development/docs/ARCHITECTURE.md) | Crates, services, data model, guiding decisions |
| [`development/docs/PROTOCOL.md`](development/docs/PROTOCOL.md) | REST endpoints, WebSocket gateway frames, event bus |
| [`development/docs/ENCRYPTION.md`](development/docs/ENCRYPTION.md) | Account vault, per-account channel keys, escrow, threat model |
| [`development/docs/AUTH.md`](development/docs/AUTH.md) | Sign-in providers (password, GitHub, Google), domain allowlist, OAuth flow |
| [`development/docs/P2P_MEDIA.md`](development/docs/P2P_MEDIA.md) | ICE, no-SFU design, opt-in relay, 1080p screen share, watch-together |
| [`development/docs/DEPLOYMENT.md`](development/docs/DEPLOYMENT.md) | Docker stacks, storage paths, S3, Cloudflare Tunnel, edge VM, backups |
| [`development/docs/UI.md`](development/docs/UI.md) | Dioxus 0.7 choice, layout, design tokens, feature map |
| [`development/TODO.md`](development/TODO.md) | Full roadmap and issue checklist |
