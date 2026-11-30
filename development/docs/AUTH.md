# Authentication and sign-in providers

## 1. Providers

| Provider | Default | Configured by |
|---|---|---|
| Email/username + password | on | admin can turn it off; admins can always sign in with a password (lockout guard) |
| GitHub OAuth | off | admin: client id + secret |
| Google OAuth | off | admin: client id + secret |

All settings live in `server_settings` under key `auth` and are edited with
`GET/PUT /api/admin/auth`. Client secrets are encrypted with `BU_SECRETS_KEY`
and never returned (the API returns `client_secret_set: true`).

The login screen calls `GET /api/auth/providers` to know which buttons to show.

## 2. Registration rules

- `registration`: `open`, `invite_only` (needs a valid guild invite code) or
  `closed`. Default comes from `BU_OPEN_REGISTRATION`.
- `allowed_email_domains`: list like `["example.com", "uni.edu"]`. Empty means
  any. When set, password sign-up requires an email in one of them, and OAuth
  sign-in requires a verified provider email in one of them. Applies to new
  accounts and to every OAuth sign-in; existing password accounts are not
  locked out when the list changes.
- The first account on a fresh server becomes admin.

## 3. Password sign-in

`POST /api/auth/register` and `POST /api/auth/login` take the plain password
over TLS; the server stores Argon2id of the Unicode NFC form, so an accented
password matches however a device composes it. Login accepts username or email.

## 4. OAuth flow (authorization code + PKCE)

```
client                      bu-server                         GitHub/Google
  | GET /api/auth/oauth/{p}/start?redirect_uri=R      |
  |-------------------------->| store state, PKCE verifier, R (10 min)
  |<-- 303 provider authorize URL --------------------|-------------->|
  |                           |<-- GET /callback?code&state ----------|
  |                           | exchange code (+verifier), fetch verified email
  |                           | find identity -> or link by verified email -> or create user
  |<-- 303 R?code=<one-time login code> (60 s) -------|
  | POST /api/auth/oauth/exchange {code, device_name} |
  |<-- tokens ----------------|
```

- Provider callback URL to register in GitHub/Google:
  `${BU_PUBLIC_URL}/api/auth/oauth/{github|google}/callback`.
- `redirect_uri` allowlist: starts with `BU_PUBLIC_URL`, loopback
  `http://127.0.0.1:<port>/`, `http://localhost:<port>/` or `http://[::1]:<port>/`
  (desktop, RFC 8252), or the `betweenus:` custom scheme. Anything else is
  refused, so a login code cannot leak to another site.
- Errors come back as `R?error=<code>` (`domain_not_allowed`,
  `registration_closed`, `provider_disabled`, `email_unverified`, `oauth_failed`).
- Account linking: an OAuth identity `(provider, subject)` maps to one user. On
  first sign-in, a user with the same **verified** email is linked; otherwise a
  new user is created with a username derived from the provider login.

## 5. Encrypted history on every sign-in

Every provider reaches the same history: after sign-in the client opens the
account vault, normally through the server-held escrow key
([ENCRYPTION.md](ENCRYPTION.md) §5). A password sign-in also seals a password
factor; OAuth-only accounts rely on escrow, a recovery code or a device grant.
Forgot password and admin reset keep history: escrow opens the vault and the
client re-seals the password factor with the new password.

## 6. Sessions

- Access JWT (15 min) with `sub` (user) and `did` (device). Every request loads
  the user, so disable and delete take effect at once.
- Refresh token rotation with reuse detection (reuse revokes that device).
- `must_change_password` (after an admin reset): every route except
  `POST /api/auth/set-password`, `GET /api/users/@me`, `DELETE /api/users/@me`
  and `POST /api/auth/logout` answers `403 password_change_required`.
