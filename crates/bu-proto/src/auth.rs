use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::users::CurrentUser;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationMode {
    Open,
    /// Sign-up needs a valid guild invite code.
    InviteOnly,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OAuthProvider {
    Github,
    Google,
}

impl OAuthProvider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Google => "google",
        }
    }
}

/// `GET /api/auth/providers`: what the login screen should offer.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuthProviders {
    pub password: bool,
    pub github: bool,
    pub google: bool,
    pub registration: RegistrationMode,
    /// True when sign-up is limited to certain email domains.
    pub email_domains_restricted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RegisterRequest {
    /// 2-32 chars: letters, digits, `_`, `.`, `-`.
    pub username: String,
    /// At least 8 chars. Sent over TLS; stored as Argon2id.
    pub password: String,
    /// Required when the admin limits sign-up to email domains.
    pub email: Option<String>,
    pub display_name: Option<String>,
    /// Guild invite code; required in `invite_only` mode, joins that guild.
    pub invite: Option<String>,
    /// Label for this device in the device list.
    pub device_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LoginRequest {
    /// Username or email.
    pub login: String,
    pub password: String,
    pub device_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SetPasswordRequest {
    pub new_password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ForgotPasswordRequest {
    pub email: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ResetPasswordRequest {
    pub token: String,
    pub new_password: String,
}

/// Response of every sign-in path.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct TokenResponse {
    pub access_token: String,
    pub refresh_token: String,
    /// Access token lifetime in seconds.
    pub expires_in: i64,
    pub device_id: Uuid,
    pub user: CurrentUser,
    /// The client must show *Set new password* before anything else.
    pub must_change_password: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, IntoParams)]
pub struct OAuthStartQuery {
    /// Where to send the one-time login code: `BU_PUBLIC_URL...`, loopback, or `betweenus:`.
    pub redirect_uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, IntoParams)]
pub struct OAuthCallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct OAuthExchangeRequest {
    /// One-time code from the redirect (valid 60 s).
    pub code: String,
    pub device_name: Option<String>,
}

/// `GET /api/auth/username-available`.
#[derive(Debug, Clone, Serialize, Deserialize, IntoParams)]
pub struct UsernameQuery {
    pub username: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum UsernameProblem {
    Taken,
    /// Not 2-32 characters of `a-z 0-9 _ . -`.
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct UsernameAvailability {
    /// What would be stored: trimmed and lower case.
    pub username: String,
    pub available: bool,
    pub reason: Option<UsernameProblem>,
}
