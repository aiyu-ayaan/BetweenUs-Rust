# Security model

Owner decision (2026-11-30): BetweenUs follows the **Discord model**. The server
stores message content and attachments readable by the server, so a user can
sign in from any device with any provider (password, GitHub, Google), recover a
forgotten password, and still see all history. This replaces the earlier
Olm/Megolm end-to-end design (see git history of `ENCRYPTION.md`).

## 1. Threat model

| Actor | Can | Cannot |
|---|---|---|
| Server operator (holds DB, media, `.env`) | read all messages, attachments, metadata | read call media (DTLS-SRTP, peer to peer) unless they tamper with signaling |
| Attacker with a DB or backup dump | read messages and attachments; offline-guess weak passwords (Argon2id slows this) | read SMTP/OAuth secrets without `BU_SECRETS_KEY` |
| Network observer | see that a client talks to the server | read traffic (TLS everywhere; WebRTC uses DTLS-SRTP) |
| Cloudflare (tunnel) | terminates TLS: sees request bodies and metadata | read call media (UDP, peer to peer, never through the tunnel) |
| Edge relay (coturn) | see IPs and traffic volume of relayed calls | read relayed media (DTLS-SRTP) |
| Other users | see what their guilds, DMs and profiles expose | read channels they are not a member of |

Consequence, stated plainly: **trust the operator and protect the database and
backups.** Use full-disk encryption on the home server and encrypt off-site
backups. Run the server only for people who trust whoever runs it.

## 2. What protects what

| Asset | Protection |
|---|---|
| Passwords | Argon2id (server-side, per-user salt), never logged |
| Access tokens | HS256 JWT, 15 min, signed with `BU_JWT_SECRET` |
| Refresh tokens | 32 random bytes, stored as SHA-256, rotated on use; reuse revokes the device |
| OAuth client secrets, SMTP password | XChaCha20-Poly1305 under `BU_SECRETS_KEY`, write-only in the API |
| One-time codes (OAuth login, password reset) | random, stored hashed, single use, short expiry |
| Transport | TLS (Cloudflare Tunnel or a TLS proxy); WSS for the gateway |
| Call media | DTLS-SRTP peer to peer; relay is opt-in and cannot decrypt |
| Messages, attachments at rest | none at the app layer; rely on disk encryption |

## 3. Account recovery

- **Forgot password**: email link with a single-use token (30 min) when SMTP is
  configured. History is untouched; only the password hash changes.
- **Admin reset**: temporary password plus `must_change_password`; the next login
  forces *Set new password*. History is untouched.
- **OAuth users** have no password until they set one (`PUT /api/users/@me/password`
  without `current_password` works only while none is set).
- Changing or resetting a password revokes every other session.

## 4. Calls

Signaling (SDP, ICE, hangup) is relayed by the server as plain JSON inside
`Signal` gateway frames. Media runs peer to peer over DTLS-SRTP. Because the
DTLS fingerprint travels through the server, a malicious server could
man-in-the-middle a call; this is accepted with the operator-trust model above.
A later phase can add a fingerprint comparison (safety words) in the UI.

## 5. Possible later option

Opt-in "secret" DMs with end-to-end encryption could return as a separate
channel type without changing normal channels. Not planned.

## 6. Client storage

- Desktop: SQLite cache of messages; tokens in the OS keychain.
- Web: IndexedDB cache; refresh token in an `HttpOnly` cookie is preferred once
  the web client lands.
