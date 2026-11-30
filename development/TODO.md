# BetweenUs — TODO

Roadmap and task list. Each phase maps to a `[tracking]` issue on the
[Aiyu Dev Board](https://github.com/users/aiyu-ayaan/projects/4); each item maps
to a sub-issue. Tick items here when their issue closes.

Design docs: [docs/](docs/). Start with [ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Phase 0 — Design (done)

- [x] Architecture, services, data model ([ARCHITECTURE.md](docs/ARCHITECTURE.md))
- [x] Encryption design ([ENCRYPTION.md](docs/ENCRYPTION.md)); account vault with escrow since 2026-11-30
- [x] P2P media and NAT traversal plan ([P2P_MEDIA.md](docs/P2P_MEDIA.md))
- [x] Server API and gateway frames ([PROTOCOL.md](docs/PROTOCOL.md))
- [x] Docker deployment, storage paths, tunnel, edge relay ([DEPLOYMENT.md](docs/DEPLOYMENT.md))
- [x] UI layout and design tokens ([UI.md](docs/UI.md))

## Phase 1 — Server (#1)

- [x] Workspace skeleton: `bu-proto`, `bu-server`; config from `.env`; `BU_SERVICES` selection (#2)
- [ ] Dockerfile (multi-stage, non-root UID 10001) and compose healthchecks (#3)
- [x] Postgres schema and migrations (#4)
- [x] auth: register, login, refresh rotation, logout, devices (#5)
- [x] auth: admin-configured GitHub / Google OAuth, email domain allowlist (#25)
- [x] e2ee: account vault, escrow, factors, grants, channel key directory (#6)
- [x] users: profile, password change, account delete, relationships, username availability (#26)
- [x] api: guilds, channels, members, invites, DMs, group DMs (#7)
- [x] api: messages (ciphertext store, history pages, edit, delete, reactions, pins) (#8)
- [x] api: read receipts, seen by / seen at (#28)
- [x] gateway: WebSocket JSON frames, identify, heartbeat, fan-out, presence, typing, send and ack (#9)
- [x] gateway: call signaling relay (#10)
- [x] Redis: event bus pub/sub, presence and voice states (#11)
- [x] media: chunked upload, Range download; `BU_STORAGE=local` or `s3` (#12)
- [ ] search: user (done) and channel directory (pg_trgm) (#13)
- [x] OpenAPI spec and Swagger UI at `/api/docs` (#27)
- [ ] TURN credentials endpoint and edge coturn stack (#14)
- [ ] Redis rate limiting, request size limits, structured logs to `BU_LOG_DIR` (#15)
- [ ] Integration tests against Postgres and Redis in Docker (#16)
- [ ] Backup and restore script (`pg_dump` to `BU_BACKUP_PATH`) (#17)
- [ ] admin: users, password reset (forced change), disable, promote, settings, stats, audit (#22)
- [ ] admin: SMTP settings (encrypted with `BU_SECRETS_KEY`), test email; forgot password, verification, new-device alerts (#23)

## Phase 2 — Client core and crypto (#18)

- [x] `bu-crypto`: vault, keyring, key wraps, message and file sealing, tests (#29)
- [ ] `bu-client`: REST + gateway client, vault open on sign-in, local store, sync (#30)
  - [x] REST and gateway client, vault open, channel keys, in-memory state
  - [x] Attachments (in memory, 100 MiB cap in the app)
  - [ ] Local encrypted cache, device grants and recovery code

## Phase 3 — UI (desktop + web, Dioxus) (#19)

- [ ] App shell: rail, sidebar, chat, member list with design tokens (#31)
- [ ] Auth screens, guild and channel flows, DMs, messages (#32)
- [x] Pins, read receipts (seen by), username check, friend search in the UI (#32)
- [x] Attachments in the UI: encrypted upload, download, image preview (#32)
- [x] Settings: profile, devices, appearance
- [x] Admin panel screens (sign-in providers, domains, users)
- [ ] Desktop build (keychain session, OAuth loopback)

## Parity with the earlier BetweenUs

Features of the earlier project that are not here yet.

Server already supports it, app does not:

- [ ] Group DM add and remove people; invite list and revoke; server icon, nickname, ownership transfer
- [ ] Avatars (upload and show); account search outside "Add friend"

Missing, fits end-to-end encryption:

- [ ] Markdown formatting, mention highlighting, full emoji picker
- [ ] Client-side message search, quick switcher, forward
- [ ] Edit history, clear chats, disappearing and scheduled messages
- [ ] Threads, channel reorder, custom emoji, roles and permissions
- [ ] Notification preferences and push
- [ ] Forgot password (needs SMTP, #23)

Needs an owner decision, conflicts with a fixed decision or widens what the
server sees:

- Webhooks (an outside sender has no channel key)
- Server-side link previews (the server would learn every link)
- Mention notifications and poll votes (new visible metadata)
- Private channels with their own member list (changes who gets channel keys)

Later phases: calls and ringing, screen share, remote desktop, games,
listen together, moments.

## Phase 4 — P2P media (#20)

- [ ] Signaling over `signal` gateway frames, `fp_mac` fingerprint check
- [ ] Web media engine (browser WebRTC)
- [ ] Spike: encoded video to webview via WebCodecs on WebKitGTK, WebView2, WKWebView (UI.md §2, #24)
- [ ] Native media engine (str0m, PipeWire/WGC/SCK capture, hardware encode)
- [ ] Voice and video calls, screen share at 1080p
- [ ] Watch-together (stream a file, and synced playback)
- [ ] Live text over the data channel, with dedupe

## Phase 5 — Android (Kotlin, future) (#21)

- [ ] UniFFI bindings for `bu-client` and `bu-crypto`
- [ ] Compose UI

## Open questions

- None right now.
