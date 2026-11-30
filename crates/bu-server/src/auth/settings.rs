//! Sign-in settings edited in the admin panel (AUTH.md §1–§2), stored in
//! `server_settings` under `auth`. Client secrets are sealed with `BU_SECRETS_KEY`.

use bu_proto::admin::{AuthSettings, ProviderSettings, PutAuthSettings, PutProvider};
use bu_proto::auth::{AuthProviders, OAuthProvider, RegistrationMode};
use serde::{Deserialize, Serialize};

use crate::crypto::{open, seal};
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoredProvider {
    pub enabled: bool,
    pub client_id: String,
    /// `seal()` output under `BU_SECRETS_KEY`.
    pub client_secret: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredAuth {
    pub password_enabled: bool,
    pub registration: RegistrationMode,
    pub allowed_email_domains: Vec<String>,
    pub github: StoredProvider,
    pub google: StoredProvider,
}

impl StoredAuth {
    fn defaults(state: &AppState) -> Self {
        Self {
            password_enabled: true,
            registration: if state.cfg.open_registration {
                RegistrationMode::Open
            } else {
                RegistrationMode::InviteOnly
            },
            allowed_email_domains: Vec::new(),
            github: StoredProvider::default(),
            google: StoredProvider::default(),
        }
    }

    pub fn provider(&self, p: OAuthProvider) -> &StoredProvider {
        match p {
            OAuthProvider::Github => &self.github,
            OAuthProvider::Google => &self.google,
        }
    }

    /// True when `email`'s domain is allowed (or no list is set).
    pub fn domain_allowed(&self, email: &str) -> bool {
        if self.allowed_email_domains.is_empty() {
            return true;
        }
        let Some((_, domain)) = email.rsplit_once('@') else {
            return false;
        };
        let domain = domain.to_ascii_lowercase();
        self.allowed_email_domains.contains(&domain)
    }

    pub fn public(&self) -> AuthProviders {
        AuthProviders {
            password: self.password_enabled,
            github: self.github.enabled,
            google: self.google.enabled,
            registration: self.registration,
            email_domains_restricted: !self.allowed_email_domains.is_empty(),
        }
    }

    pub fn admin_view(&self, state: &AppState) -> AuthSettings {
        let view = |p: &StoredProvider, name: &str| ProviderSettings {
            enabled: p.enabled,
            client_id: p.client_id.clone(),
            client_secret_set: p.client_secret.is_some(),
            callback_url: format!("{}/api/auth/oauth/{name}/callback", state.cfg.public_url),
        };
        AuthSettings {
            password_enabled: self.password_enabled,
            registration: self.registration,
            allowed_email_domains: self.allowed_email_domains.clone(),
            github: view(&self.github, "github"),
            google: view(&self.google, "google"),
        }
    }
}

pub async fn load(state: &AppState) -> ApiResult<StoredAuth> {
    let value: Option<serde_json::Value> =
        sqlx::query_scalar("SELECT value FROM server_settings WHERE key = 'auth'")
            .fetch_optional(&state.db)
            .await?;
    Ok(match value {
        Some(v) => serde_json::from_value(v).map_err(ApiError::internal)?,
        None => StoredAuth::defaults(state),
    })
}

pub fn client_secret(state: &AppState, p: &StoredProvider) -> Option<String> {
    let sealed = p.client_secret.as_deref()?;
    String::from_utf8(open(&state.cfg.secrets_key, sealed)?).ok()
}

fn apply_provider(
    state: &AppState,
    stored: &mut StoredProvider,
    put: PutProvider,
    name: &str,
) -> ApiResult<()> {
    if let Some(id) = put.client_id {
        stored.client_id = id.trim().to_owned();
    }
    if let Some(secret) = put.client_secret {
        let secret = secret.trim();
        stored.client_secret =
            (!secret.is_empty()).then(|| seal(&state.cfg.secrets_key, secret.as_bytes()));
    }
    if let Some(enabled) = put.enabled {
        stored.enabled = enabled;
    }
    if stored.enabled && (stored.client_id.is_empty() || stored.client_secret.is_none()) {
        return Err(ApiError::bad_request(
            "provider_incomplete",
            format!("{name} needs a client id and client secret before it can be enabled"),
        ));
    }
    Ok(())
}

fn normalize_domain(d: &str) -> ApiResult<String> {
    let d = d.trim().trim_start_matches('@').to_ascii_lowercase();
    let valid = d.contains('.')
        && d.len() <= 253
        && !d.starts_with('.')
        && !d.ends_with('.')
        && d.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
    if !valid {
        return Err(ApiError::bad_request(
            "invalid_domain",
            format!("{d:?} is not a domain"),
        ));
    }
    Ok(d)
}

/// Applies an admin update and saves it.
pub async fn update(state: &AppState, put: PutAuthSettings) -> ApiResult<StoredAuth> {
    let mut s = load(state).await?;
    if let Some(v) = put.password_enabled {
        s.password_enabled = v;
    }
    if let Some(v) = put.registration {
        s.registration = v;
    }
    if let Some(domains) = put.allowed_email_domains {
        let mut list = domains
            .iter()
            .map(|d| normalize_domain(d))
            .collect::<ApiResult<Vec<_>>>()?;
        list.sort();
        list.dedup();
        s.allowed_email_domains = list;
    }
    if let Some(p) = put.github {
        apply_provider(state, &mut s.github, p, "GitHub")?;
    }
    if let Some(p) = put.google {
        apply_provider(state, &mut s.google, p, "Google")?;
    }
    sqlx::query(
        "INSERT INTO server_settings (key, value) VALUES ('auth', $1)
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
    )
    .bind(serde_json::to_value(&s).map_err(ApiError::internal)?)
    .execute(&state.db)
    .await?;
    Ok(s)
}
