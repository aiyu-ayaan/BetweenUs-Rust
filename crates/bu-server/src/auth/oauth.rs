//! OAuth sign-in with GitHub and Google: authorization code + PKCE, then a
//! one-time login code handed to the client's redirect URI (AUTH.md §4).

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::response::Redirect;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bu_proto::ErrorBody;
use bu_proto::auth::{
    OAuthCallbackQuery, OAuthExchangeRequest, OAuthProvider, OAuthStartQuery, RegistrationMode,
    TokenResponse,
};
use chrono::{Duration, Utc};
use serde::Deserialize;
use url::Url;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use super::settings::{self, StoredAuth};
use super::{NewUser, create_user, tokens};
use crate::crypto::{random_token, sha256};
use crate::db::UserRow;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(start))
        .routes(routes!(callback))
        .routes(routes!(exchange))
}

fn parse_provider(name: &str) -> ApiResult<OAuthProvider> {
    match name {
        "github" => Ok(OAuthProvider::Github),
        "google" => Ok(OAuthProvider::Google),
        _ => Err(ApiError::not_found("provider")),
    }
}

fn callback_url(state: &AppState, p: OAuthProvider) -> String {
    format!(
        "{}/api/auth/oauth/{}/callback",
        state.cfg.public_url,
        p.as_str()
    )
}

/// Only our own origin, a loopback port (desktop, RFC 8252) or the app scheme,
/// so a login code never reaches another site.
pub fn redirect_allowed(public_url: &str, redirect: &str) -> bool {
    let Ok(url) = Url::parse(redirect) else {
        return false;
    };
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    if url.scheme() == "betweenus" {
        return true;
    }
    if url.scheme() == "http" && matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))
    {
        return true;
    }
    match Url::parse(public_url) {
        Ok(public) => {
            url.scheme() == public.scheme()
                && url.host_str() == public.host_str()
                && url.port_or_known_default() == public.port_or_known_default()
        }
        Err(_) => false,
    }
}

fn with_query(base: &str, key: &str, value: &str) -> String {
    let mut url = Url::parse(base).expect("validated redirect");
    url.query_pairs_mut().append_pair(key, value);
    url.into()
}

/// Begin GitHub or Google sign-in: redirects the browser to the provider.
#[utoipa::path(get, path = "/api/auth/oauth/{provider}/start", tag = "auth",
    params(("provider" = String, Path, description = "`github` or `google`"), OAuthStartQuery),
    responses((status = 303, description = "redirect to the provider"), (status = 400, body = ErrorBody)))]
async fn start(
    State(state): State<AppState>,
    Path(provider): Path<String>,
    Query(q): Query<OAuthStartQuery>,
) -> ApiResult<Redirect> {
    let provider = parse_provider(&provider)?;
    if !redirect_allowed(&state.cfg.public_url, &q.redirect_uri) {
        return Err(ApiError::bad_request(
            "redirect_not_allowed",
            "redirect_uri is not allowed",
        ));
    }
    let auth = settings::load(&state).await?;
    let p = auth.provider(provider);
    if !p.enabled {
        return Err(ApiError::forbidden(
            "provider_disabled",
            "this sign-in provider is off",
        ));
    }
    let oauth_state = random_token();
    let verifier = random_token();
    let challenge = URL_SAFE_NO_PAD.encode(sha256(verifier.as_bytes()));
    sqlx::query("DELETE FROM oauth_states WHERE expires_at < now()")
        .execute(&state.db)
        .await?;
    sqlx::query(
        "INSERT INTO oauth_states (state, provider, redirect_uri, pkce_verifier, expires_at)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&oauth_state)
    .bind(provider.as_str())
    .bind(&q.redirect_uri)
    .bind(&verifier)
    .bind(Utc::now() + Duration::minutes(10))
    .execute(&state.db)
    .await?;

    let mut url = match provider {
        OAuthProvider::Github => Url::parse("https://github.com/login/oauth/authorize"),
        OAuthProvider::Google => Url::parse("https://accounts.google.com/o/oauth2/v2/auth"),
    }
    .map_err(ApiError::internal)?;
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("client_id", &p.client_id)
            .append_pair("redirect_uri", &callback_url(&state, provider))
            .append_pair("state", &oauth_state)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        match provider {
            OAuthProvider::Github => {
                qp.append_pair("scope", "read:user user:email");
            }
            OAuthProvider::Google => {
                qp.append_pair("response_type", "code")
                    .append_pair("scope", "openid email profile")
                    .append_pair("prompt", "select_account");
            }
        }
    }
    Ok(Redirect::to(url.as_str()))
}

/// What a provider tells us about the person.
struct Identity {
    subject: String,
    email: Option<String>,
    email_verified: bool,
    login: String,
    name: Option<String>,
}

#[derive(Deserialize)]
struct TokenReply {
    access_token: Option<String>,
}

async fn fetch_identity(
    state: &AppState,
    provider: OAuthProvider,
    client_id: &str,
    client_secret: &str,
    code: &str,
    verifier: &str,
) -> anyhow::Result<Identity> {
    let token_url = match provider {
        OAuthProvider::Github => "https://github.com/login/oauth/access_token",
        OAuthProvider::Google => "https://oauth2.googleapis.com/token",
    };
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", client_id)
        .append_pair("client_secret", client_secret)
        .append_pair("code", code)
        .append_pair("code_verifier", verifier)
        .append_pair("redirect_uri", &callback_url(state, provider))
        .append_pair("grant_type", "authorization_code")
        .finish();
    let reply: TokenReply = state
        .http
        .post(token_url)
        .header("accept", "application/json")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let token = reply
        .access_token
        .ok_or_else(|| anyhow::anyhow!("no access token"))?;

    match provider {
        OAuthProvider::Github => {
            #[derive(Deserialize)]
            struct GhUser {
                id: i64,
                login: String,
                name: Option<String>,
            }
            #[derive(Deserialize)]
            struct GhEmail {
                email: String,
                primary: bool,
                verified: bool,
            }
            let user: GhUser = state
                .http
                .get("https://api.github.com/user")
                .bearer_auth(&token)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let emails: Vec<GhEmail> = state
                .http
                .get("https://api.github.com/user/emails")
                .bearer_auth(&token)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let primary = emails.into_iter().find(|e| e.primary && e.verified);
            Ok(Identity {
                subject: user.id.to_string(),
                email_verified: primary.is_some(),
                email: primary.map(|e| e.email),
                login: user.login,
                name: user.name,
            })
        }
        OAuthProvider::Google => {
            #[derive(Deserialize)]
            struct GInfo {
                sub: String,
                email: Option<String>,
                #[serde(default)]
                email_verified: bool,
                name: Option<String>,
            }
            let info: GInfo = state
                .http
                .get("https://openidconnect.googleapis.com/v1/userinfo")
                .bearer_auth(&token)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let login = info
                .email
                .as_deref()
                .and_then(|e| e.split('@').next())
                .unwrap_or("user")
                .to_owned();
            Ok(Identity {
                subject: info.sub,
                email: info.email,
                email_verified: info.email_verified,
                login,
                name: info.name,
            })
        }
    }
}

/// Turns a provider login into a free, valid username.
async fn free_username(state: &AppState, login: &str) -> ApiResult<String> {
    let mut base: String = login
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        .take(24)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if base.len() < 2 {
        base = "user".into();
    }
    for n in 0..50u32 {
        let candidate = if n == 0 {
            base.clone()
        } else {
            format!("{base}{}", n + 1)
        };
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM users WHERE lower(username) = lower($1))",
        )
        .bind(&candidate)
        .fetch_one(&state.db)
        .await?;
        if !taken {
            return Ok(candidate);
        }
    }
    Ok(format!(
        "{base}{}",
        &Uuid::now_v7().simple().to_string()[26..]
    ))
}

/// Find the account for an identity: linked identity, else verified email, else new.
/// Errors are the `?error=` codes from AUTH.md §4.
async fn resolve_user(
    state: &AppState,
    auth: &StoredAuth,
    provider: OAuthProvider,
    id: Identity,
) -> Result<UserRow, &'static str> {
    let failed = |e: ApiError| {
        if e.code == "account_exists" {
            "account_exists"
        } else {
            "oauth_failed"
        }
    };
    // The domain allowlist applies to every OAuth sign-in, on a verified email.
    if !auth.allowed_email_domains.is_empty() {
        match (&id.email, id.email_verified) {
            (Some(email), true) if auth.domain_allowed(email) => {}
            (Some(_), true) => return Err("domain_not_allowed"),
            _ => return Err("email_unverified"),
        }
    }
    let linked: Option<UserRow> = sqlx::query_as(concat!(
        "SELECT ",
        crate::user_cols_u!(),
        " FROM users u JOIN oauth_identities o ON o.user_id = u.id
         WHERE o.provider = $1 AND o.subject = $2"
    ))
    .bind(provider.as_str())
    .bind(&id.subject)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| "oauth_failed")?;
    if let Some(user) = linked {
        return Ok(user);
    }

    // Link by email only when the provider verified it.
    let by_email = match (&id.email, id.email_verified) {
        (Some(email), true) => sqlx::query_as::<_, UserRow>(concat!(
            "SELECT ",
            crate::user_cols!(),
            " FROM users WHERE lower(email) = lower($1)"
        ))
        .bind(email)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| "oauth_failed")?,
        _ => None,
    };
    let mut tx = state.db.begin().await.map_err(|_| "oauth_failed")?;
    let user = match by_email {
        Some(u) => u,
        None => {
            let first: bool = sqlx::query_scalar("SELECT NOT EXISTS (SELECT 1 FROM users)")
                .fetch_one(&state.db)
                .await
                .map_err(|_| "oauth_failed")?;
            if !first && auth.registration != RegistrationMode::Open {
                return Err("registration_closed");
            }
            let username = free_username(state, &id.login).await.map_err(failed)?;
            create_user(
                &mut tx,
                NewUser {
                    username: &username,
                    email: id.email.as_deref().filter(|_| id.email_verified),
                    email_verified: id.email_verified,
                    password_hash: None,
                    display_name: id.name.as_ref().map(|n| n.chars().take(64).collect()),
                },
            )
            .await
            .map_err(failed)?
        }
    };
    sqlx::query(
        "INSERT INTO oauth_identities (provider, subject, user_id, email) VALUES ($1, $2, $3, $4)",
    )
    .bind(provider.as_str())
    .bind(&id.subject)
    .bind(user.id)
    .bind(&id.email)
    .execute(&mut *tx)
    .await
    .map_err(|_| "oauth_failed")?;
    tx.commit().await.map_err(|_| "oauth_failed")?;
    Ok(user)
}

/// Provider callback. Redirects to the client's `redirect_uri` with `?code=`
/// (one-time, 60 s) or `?error=`.
#[utoipa::path(get, path = "/api/auth/oauth/{provider}/callback", tag = "auth",
    params(("provider" = String, Path), OAuthCallbackQuery),
    responses((status = 303, description = "redirect to the client"), (status = 400, body = ErrorBody)))]
async fn callback(
    State(state): State<AppState>,
    Path(provider): Path<String>,
    Query(q): Query<OAuthCallbackQuery>,
) -> ApiResult<Redirect> {
    let provider = parse_provider(&provider)?;
    let oauth_state = q
        .state
        .ok_or_else(|| ApiError::bad_request("invalid_state", "missing state"))?;
    let row: Option<(String, String)> = sqlx::query_as(
        "DELETE FROM oauth_states WHERE state = $1 AND provider = $2 AND expires_at > now()
         RETURNING redirect_uri, pkce_verifier",
    )
    .bind(&oauth_state)
    .bind(provider.as_str())
    .fetch_optional(&state.db)
    .await?;
    let (redirect, verifier) =
        row.ok_or_else(|| ApiError::bad_request("invalid_state", "sign-in expired; start again"))?;
    let fail = |code: &str| Redirect::to(&with_query(&redirect, "error", code));

    let (Some(code), None) = (q.code, q.error) else {
        return Ok(fail("oauth_failed"));
    };
    let auth = settings::load(&state).await?;
    let p = auth.provider(provider);
    let Some(secret) = settings::client_secret(&state, p).filter(|_| p.enabled) else {
        return Ok(fail("provider_disabled"));
    };
    let identity =
        match fetch_identity(&state, provider, &p.client_id, &secret, &code, &verifier).await {
            Ok(i) => i,
            Err(err) => {
                tracing::warn!(error = %err, provider = provider.as_str(), "oauth exchange failed");
                return Ok(fail("oauth_failed"));
            }
        };
    let user = match resolve_user(&state, &auth, provider, identity).await {
        Ok(u) => u,
        Err(code) => return Ok(fail(code)),
    };
    if user.disabled {
        return Ok(fail("account_disabled"));
    }
    let login_code = random_token();
    sqlx::query(
        "INSERT INTO one_time_codes (code_hash, purpose, user_id, expires_at)
         VALUES ($1, 'oauth_login', $2, $3)",
    )
    .bind(sha256(login_code.as_bytes()))
    .bind(user.id)
    .bind(Utc::now() + Duration::seconds(60))
    .execute(&state.db)
    .await?;
    Ok(Redirect::to(&with_query(&redirect, "code", &login_code)))
}

/// Trade the one-time code from the OAuth redirect for tokens on a new device.
#[utoipa::path(post, path = "/api/auth/oauth/exchange", tag = "auth", request_body = OAuthExchangeRequest,
    responses((status = 200, body = TokenResponse), (status = 401, body = ErrorBody)))]
async fn exchange(
    State(state): State<AppState>,
    Json(req): Json<OAuthExchangeRequest>,
) -> ApiResult<Json<TokenResponse>> {
    let user_id: Option<Uuid> = sqlx::query_scalar(
        "DELETE FROM one_time_codes
         WHERE code_hash = $1 AND purpose = 'oauth_login' AND expires_at > now()
         RETURNING user_id",
    )
    .bind(sha256(req.code.trim().as_bytes()))
    .fetch_optional(&state.db)
    .await?;
    let user_id = user_id.ok_or_else(|| ApiError::unauthorized("invalid or expired code"))?;
    let user = crate::db::user_by_id(&state.db, user_id)
        .await?
        .ok_or_else(|| ApiError::unauthorized("invalid or expired code"))?;
    Ok(Json(
        tokens::sign_in(&state, &user, req.device_name.as_deref()).await?,
    ))
}

#[cfg(test)]
mod tests {
    use super::redirect_allowed;

    #[test]
    fn redirect_allowlist() {
        let public = "https://chat.example.com";
        assert!(redirect_allowed(
            public,
            "https://chat.example.com/login/done"
        ));
        assert!(redirect_allowed(public, "http://127.0.0.1:43123/cb"));
        assert!(redirect_allowed(public, "http://localhost:9000/"));
        assert!(redirect_allowed(public, "betweenus://oauth"));
        assert!(!redirect_allowed(public, "https://evil.example.com/"));
        assert!(!redirect_allowed(
            public,
            "https://chat.example.com.evil.io/"
        ));
        assert!(!redirect_allowed(public, "http://chat.example.com/"));
        assert!(!redirect_allowed(public, "https://user@chat.example.com/"));
        assert!(!redirect_allowed(public, "javascript:alert(1)"));
    }
}
