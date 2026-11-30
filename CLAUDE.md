# BetweenUs

Self-hostable, end-to-end encrypted chat and calling app with a Discord-style
layout (servers, channels, DMs, voice rooms). Calls, video, screen share and
watch-together run peer to peer. Rust everywhere: server, client core, and the
Dioxus UI for desktop + web. Android (Kotlin) is future scope.

Status: **Phase 0 (design) done. Phases 1 (server), 2 (client) and 3 (UI) in progress.**

## Where things are

| Path | What |
|---|---|
| `development/TODO.md` | roadmap; mirrors the GitHub board |
| `development/docs/ARCHITECTURE.md` | crates, services, data model, decisions |
| `development/docs/PROTOCOL.md` | REST endpoints, gateway frames, event bus |
| `development/docs/ENCRYPTION.md` | account vault, per-account channel keys, escrow, threat model |
| `development/docs/AUTH.md` | sign-in providers (password, GitHub, Google), domain allowlist, OAuth flow |
| `development/docs/P2P_MEDIA.md` | ICE, no SFU, opt-in relay, screen share, watch-together |
| `development/docs/DEPLOYMENT.md` | Docker stacks, storage paths, Cloudflare Tunnel, edge VM |
| `development/docs/UI.md` | UI framework research and choice, layout, design tokens, feature map |
| `.env.example` | every config key |
| `docker-compose.yml` | home stack: server, postgres, cloudflared (profile `tunnel`) |
| `deploy/edge/docker-compose.yml` | edge VM: coturn (STUN + fallback relay) |

Planned crates (ARCHITECTURE §2): `bu-proto`, `bu-crypto`, `bu-client`,
`bu-app`, `bu-server` (modules `auth`, `api`, `gateway`, `media`, `search`, `admin`, `bus`).

## Fixed decisions (do not change without the owner)

- End-to-end encrypted: the server stores only ciphertext and routes signaling.
  Account vault design (ENCRYPTION.md): channel keys wrapped per account, master
  key escrowed under `BU_ESCROW_KEY`, so any device and any sign-in provider
  (password, GitHub, Google) sees full history, and forgot password keeps it.
  Owner accepted that the operator holding `BU_ESCROW_KEY` plus the DB can read history.
- Media is direct P2P, no SFU. The relay (coturn on the edge VM) is an opt-in fallback only.
- Text is hybrid: P2P data channel when online, always also stored on the server
  as ciphertext so every device syncs history.
- One binary runs all services; `BU_SERVICES` selects a subset to split later.
- Postgres and Redis are both required from the start, in monolith and split mode.
  Postgres is the only durable store; Redis holds only rebuildable state (event
  bus, presence, voice states, rate limits), so it needs no volume.
- Media storage: `BU_STORAGE=local` (host path) or `s3` (any S3-compatible), via `object_store`.
- UI: Dioxus 0.7 (DOM on web, webview on desktop, app logic native on desktop).
  Desktop video uses the native media engine; encoded frames decode in the
  webview with WebCodecs (spike pending). Reasoning: `development/docs/UI.md` §2.
- **Docker-only deployment.** Every persistent path is a host path in `.env`
  (`BU_MEDIA_PATH`, `BU_POSTGRES_PATH`, `BU_LOG_PATH`, `BU_BACKUP_PATH`),
  mounted at a fixed container path.
- Hosting: app + DB on the owner's home server, public via Cloudflare Tunnel
  (HTTP/WSS only). A 1 GB Oracle VM runs coturn, because UDP cannot pass the tunnel.
- Cloudflare limits shape the API: uploads chunked at 8 MiB, gateway heartbeat every 30 s.
- Admin panel configures sign-in providers (password default, GitHub, Google), email
  domain allowlist, SMTP, and resets passwords. After a reset the user gets a forced
  *Set new password* screen; history stays readable through the escrow.
- Live updates go over the WebSocket gateway (JSON frames); Swagger UI at `/api/docs`.
- The UI copies Discord's layout only: own name, colours, icons. No Discord assets.

## Commands

```bash
scripts/init-env.sh                     # .env with random secrets + data/ folders
docker compose up -d                    # server + postgres + redis
docker compose up -d postgres redis && cargo run -p bu-server   # local dev without the image
docker compose --profile tunnel up -d   # plus cloudflared
# tests need Postgres on :55432 and Redis on :56379
docker compose -f docker-compose.test.yml up -d
DATABASE_URL=postgres://betweenus:betweenus@localhost:55432/betweenus cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Web UI: `cd crates/bu-app && dx serve --web --port 8081` (server on :8080; UI.md §7).

Swagger UI: `http://localhost:8080/api/docs`.

## Working rules

- Run the `/betweenus` skill (`.claude/skills/betweenus/`) before any change: it
  holds the doc, tracking, verification and commit steps.
- Track work on the Aiyu Dev Board (repo `aiyu-ayaan/BetweenUs-Rust`); keep
  `development/TODO.md` in sync. Close issues with `Closes #N` in commits.
- Commits: conventional style (`feat(server): ...`), no AI attribution or
  co-author trailers.
- Update the matching doc in `development/docs/` in the same commit as a design change.
- Use CodeGraph (`codegraph_explore`) once a `.codegraph/` index exists.
- Server work: load `ecc:backend-patterns`, `ecc:rust-patterns`, `ecc:postgres-patterns`
  (and the others listed in the `/betweenus` skill); run `ecc:rust-reviewer` after.
- UI work: follow `development/docs/UI.md` tokens; use the `ui-ux-pro-max` and
  `frontend-design` skills.
