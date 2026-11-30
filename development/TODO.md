# BetweenUs — TODO

Roadmap and task list. Each phase maps to a `[tracking]` issue on the
[Aiyu Dev Board](https://github.com/users/aiyu-ayaan/projects/4); each item maps
to a sub-issue. Tick items here when their issue closes.

Design docs: [docs/](docs/). Start with [ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Phase 0 — Design (done)

- [x] Architecture, services, data model ([ARCHITECTURE.md](docs/ARCHITECTURE.md))
- [x] Encryption design ([ENCRYPTION.md](docs/ENCRYPTION.md))
- [x] P2P media and NAT traversal plan ([P2P_MEDIA.md](docs/P2P_MEDIA.md))
- [x] Server API and gateway frames ([PROTOCOL.md](docs/PROTOCOL.md))
- [x] Docker deployment, storage paths, tunnel, edge relay ([DEPLOYMENT.md](docs/DEPLOYMENT.md))
- [x] UI layout and design tokens ([UI.md](docs/UI.md))

## Phase 1 — Server (#1, sub-issues #2–#17, #22, #23)

- [ ] Workspace skeleton: `bu-proto`, `bu-server`; config from `.env`; `BU_SERVICES` selection
- [ ] Dockerfile (multi-stage, non-root UID 10001) and compose healthchecks
- [ ] Postgres schema and migrations (users, devices, keys, guilds, channels, members, invites, messages, attachments, read states, to-device queue)
- [ ] auth: register, login, refresh rotation, logout, devices
- [ ] auth: key directory (upload, query, claim) and key backup
- [ ] api: guilds, channels, members, invites, DMs
- [ ] api: messages (ciphertext store, history pages, edit, delete, read states)
- [ ] gateway: WebSocket, identify, heartbeat, fan-out, presence, typing
- [ ] gateway: ToDevice queue and Signal relay for calls
- [ ] event bus: in-process, Valkey pub/sub for multi-node
- [ ] media: chunked encrypted upload, Range download; `BU_STORAGE=local` (`BU_MEDIA_DIR`) or `s3` (multipart, optional signed downloads)
- [ ] search: user and channel directory (pg_trgm)
- [ ] TURN credentials endpoint and edge coturn stack
- [ ] Rate limiting, request size limits, structured logs to `BU_LOG_DIR`
- [ ] Integration tests against Postgres in Docker
- [ ] Backup and restore script (`pg_dump` to `BU_BACKUP_PATH`)
- [ ] admin: users, password reset (forced change), disable, promote, settings, stats, audit
- [ ] admin: SMTP settings (encrypted with `BU_SECRETS_KEY`), test email; email reset, verification, new-device alerts

## Phase 2 — Client core and crypto (#18)

- [ ] `bu-crypto`: Olm/Megolm wrapper (vodozemac), key backup crypto, tests
- [ ] `bu-client`: REST + gateway client, local store, sync, multi-device restore

## Phase 3 — UI (desktop + web, Dioxus) (#19)

- [ ] App shell: rail, sidebar, chat, member list with design tokens
- [ ] Auth screens, guild and channel flows, DMs, messages, attachments
- [ ] Settings: profile, devices, appearance
- [ ] Admin panel screens; recovery key at signup

## Phase 4 — P2P media (#20)

- [ ] Signaling over encrypted `Signal` frames, DTLS fingerprint check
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
