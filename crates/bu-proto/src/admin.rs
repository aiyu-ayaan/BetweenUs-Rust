use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::auth::RegistrationMode;

/// One OAuth provider as the admin panel sees it. The secret is never returned.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct ProviderSettings {
    pub enabled: bool,
    pub client_id: String,
    pub client_secret_set: bool,
    /// Register this in the provider's console.
    pub callback_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuthSettings {
    /// Email/username + password sign-in. Admins can always use a password.
    pub password_enabled: bool,
    pub registration: RegistrationMode,
    /// Empty = any domain.
    pub allowed_email_domains: Vec<String>,
    pub github: ProviderSettings,
    pub google: ProviderSettings,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct PutProvider {
    pub enabled: Option<bool>,
    pub client_id: Option<String>,
    /// Write-only. Empty string clears it.
    pub client_secret: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct PutAuthSettings {
    pub password_enabled: Option<bool>,
    pub registration: Option<RegistrationMode>,
    pub allowed_email_domains: Option<Vec<String>>,
    pub github: Option<PutProvider>,
    pub google: Option<PutProvider>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, IntoParams)]
pub struct AdminUserQuery {
    /// Matches username, display name or email.
    pub q: Option<String>,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminUser {
    pub id: Uuid,
    pub username: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub is_admin: bool,
    pub disabled: bool,
    pub must_change_password: bool,
    pub has_password: bool,
    pub oauth_providers: Vec<String>,
    pub device_count: i64,
    pub created_at: DateTime<Utc>,
    pub last_seen_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AdminResetPassword {
    /// Temporary password; the user must replace it on next sign-in.
    pub temporary_password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SetAdmin {
    pub is_admin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuditEntry {
    pub id: Uuid,
    pub actor_id: Option<Uuid>,
    pub action: String,
    pub target_id: Option<Uuid>,
    #[schema(value_type = Object)]
    pub details: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct Stats {
    pub users: i64,
    pub guilds: i64,
    pub channels: i64,
    pub messages: i64,
    pub blobs: i64,
    pub blob_bytes: i64,
    pub db_bytes: i64,
    pub online_users: i64,
}
