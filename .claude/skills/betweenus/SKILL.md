---
name: betweenus
description: Development workflow for the BetweenUs repo. Use before building, changing or fixing anything in BetweenUs (server, client, UI, deploy, docs). Covers where to document the work in development/, how to track it on the Aiyu Dev Board and in development/TODO.md, verification, and commit rules.
---

# BetweenUs development workflow

Follow these steps for every change in this repository. They are the repo's
contract; `CLAUDE.md` holds the fixed product decisions.

## 1. Read before you build

1. `CLAUDE.md` (fixed decisions: E2E ciphertext only with the account vault, P2P media, Docker-only, one binary).
2. The doc in `development/docs/` that owns the area:

| Area | Doc |
|---|---|
| Crates, services, tables, decisions | `ARCHITECTURE.md` |
| REST endpoints, gateway frames, event bus | `PROTOCOL.md` |
| Auth providers, sessions, admin auth settings | `AUTH.md` |
| Account vault, key wraps, escrow, threat model | `ENCRYPTION.md` |
| Calls, ICE, relay, screen share | `P2P_MEDIA.md` |
| Docker, storage paths, tunnel, edge VM | `DEPLOYMENT.md` |
| UI framework, layout, tokens | `UI.md` |

3. `development/TODO.md` to see the phase and item the work belongs to.
4. With a `.codegraph/` index present, use `codegraph_explore` before grep or reads.

A change that conflicts with a fixed decision needs the owner first. Ask; do not change it.

## 2. Track the work (Aiyu Dev Board)

Board: "Aiyu Dev Board", owner `aiyu-ayaan`, project 4,
https://github.com/users/aiyu-ayaan/projects/4. Repo: `aiyu-ayaan/BetweenUs-Rust` (public).
Creating and updating issues there is authorised.

Track features, bugs, research, verification and anything spanning more than
one commit. Skip typos, formatting and dependency bumps.

1. Search first: `gh issue list -R aiyu-ayaan/BetweenUs-Rust --state all --search "<words>"`.
   Reuse a matching issue. Never duplicate.
2. Missing? Create it: clear title (`Server: ...`, `Client: ...`, `UI: ...`), body with a
   short description, `## Scope` checklist, `## Done when`, `## References`
   (link the doc on `master`). Assignee `aiyu-ayaan`.
3. Attach it to its phase `[tracking]` issue (Phase 1 server is #1):
   `gh api repos/aiyu-ayaan/BetweenUs-Rust/issues/<parent>/sub_issues -F sub_issue_id=<child .id>`
   (get the numeric id with `gh api repos/aiyu-ayaan/BetweenUs-Rust/issues/<n> -q .id`).
4. Put it on the board with every field:
   `python3 ~/.claude/scripts/gh-board.py <issue-url> --status Todo --priority P2 --kind Feature --area Backend --size M --blocker None --vehicle "Not vehicle"`
5. Set `--status "In Progress"` when work starts. Tick `## Scope` boxes as they land
   (`gh issue edit <n> --body-file ...`).
6. Close only through a pushed commit with `Closes #N`. Never close an issue whose
   change is not pushed or whose verification is still open.

The board and repo are public: no secrets, personal data or captures in issues.

## 3. Document in `development/`

- **Design or API change**: update the owning doc in `development/docs/` in the
  same commit as the code. New endpoint or gateway frame means `PROTOCOL.md`;
  new table means `ARCHITECTURE.md` §4; new config key means `.env.example`.
- **New area** with no owning doc: add `development/docs/<AREA>.md` and list it in
  `CLAUDE.md` ("Where things are") and this skill's table.
- **Tracking**: `development/TODO.md` mirrors the board. Add new items under
  their phase with the issue number; tick `[x]` when the issue closes.
- Swagger UI (`/api/docs`) is generated from code. Annotate every new handler
  and wire type with `utoipa` so it appears there.

## 4. Build and verify

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
docker compose -f docker-compose.test.yml up -d    # Postgres for tests on :55432
DATABASE_URL=postgres://betweenus:betweenus@localhost:55432/betweenus cargo test --workspace
```

Server code rules: axum + tokio, sqlx runtime queries (no compile-time macros),
no ORM, UUIDv7 ids, errors as `{"code","message"}`. Every write that clients
must see publishes a gateway event on the bus.

Do not claim done without the commands' output.

### ECC skills and reviewers

Load the matching ECC skills before writing code, and run the reviewers after:

| Work | Skills (Skill tool) | Reviewer agent after the change |
|---|---|---|
| Any server code | `ecc:backend-patterns`, `ecc:rust-patterns` | `ecc:rust-reviewer` |
| Schema, migrations, queries | `ecc:postgres-patterns`, `ecc:database-migrations` | `ecc:database-reviewer` |
| REST endpoints, error shapes, pagination | `ecc:api-design` | |
| Auth, OAuth, crypto, input handling | `ecc:security-review` | `ecc:security-reviewer` |
| Tests | `ecc:rust-testing` | |
| Build or clippy failures | `ecc:rust-build` | `ecc:rust-build-resolver` |

Where an ECC skill conflicts with a fixed decision in `CLAUDE.md` or this file,
the repo wins. Examples: ids stay UUIDv7 (time-ordered) rather than `bigint`;
rate limits stay in memory in monolith mode and move to Valkey when split.

## 5. Commit

- Conventional style with scope: `feat(server): ...`, `fix(proto): ...`,
  `docs: ...`, `chore(deploy): ...`.
- Commit at each working stage (one coherent feature per commit), code and docs together.
- Add `Closes #N` / `Refs #N` in the body.
- **No AI attribution, no `Co-Authored-By` trailers.**
- Push only when the owner asks.
