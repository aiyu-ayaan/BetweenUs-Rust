//! HTTP client: bearer tokens, refresh rotation and the sign-in calls.

use std::sync::{Arc, Mutex, MutexGuard};

use bu_crypto::normalize_secret;
use bu_proto::ErrorBody;
use bu_proto::auth::{
    AuthProviders, LoginRequest, OAuthExchangeRequest, OAuthProvider, RefreshRequest,
    RegisterRequest, SetPasswordRequest, TokenResponse, UsernameAvailability,
};
use bu_proto::users::{ChangePassword, CurrentUser};
use reqwest::Method;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use uuid::Uuid;

use crate::e2ee::Keys;
use crate::{Error, Result};

/// Where the refresh token survives a restart. The stored text is opaque to
/// the app; [`SessionStore::server`] reads the server it belongs to.
#[derive(Clone, Copy)]
pub struct SessionStore {
    pub load: fn() -> Option<String>,
    pub save: fn(Option<&str>),
}

impl SessionStore {
    /// Keeps nothing: every launch signs in again.
    pub const NONE: Self = Self {
        load: || None,
        save: |_| {},
    };

    /// The server address of the stored session, if there is one.
    pub fn server(self) -> Option<String> {
        (self.load)()?
            .split_once('\n')
            .map(|(server, _)| server.to_owned())
    }
}

#[derive(Clone)]
struct Tokens {
    access: String,
    refresh: String,
    user_id: Uuid,
}

struct Inner {
    base: String,
    http: reqwest::Client,
    store: SessionStore,
    tokens: Mutex<Option<Tokens>>,
    /// Refresh tokens are single use: reusing one revokes the session, so only
    /// one refresh may run at a time.
    refreshing: futures::lock::Mutex<()>,
    keys: Mutex<Option<Keys>>,
}

/// One signed-in (or signing-in) connection to a server. Cheap to clone.
#[derive(Clone)]
pub struct Client(Arc<Inner>);

impl PartialEq for Client {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// Percent-encodes one path segment, so text typed by anyone (an invite code,
/// another user's reaction) cannot change which endpoint is called.
pub fn segment(text: &str) -> String {
    // URL parsers resolve `.` and `..` even when encoded.
    if matches!(text, "" | "." | "..") {
        return "_".into();
    }
    text.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' => char::from(b).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// `https`, or `http` that never leaves this machine.
fn secure(base: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(base) else {
        return false;
    };
    match url.scheme() {
        "https" => true,
        "http" => url.host_str().is_some_and(|host| {
            matches!(host, "localhost" | "127.0.0.1" | "[::1]") || host.ends_with(".localhost")
        }),
        _ => false,
    }
}

fn network(err: reqwest::Error) -> Error {
    Error::Network(err.to_string())
}

async fn check(response: reqwest::Response) -> Result<reqwest::Response> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let body = response.json::<ErrorBody>().await.ok();
    let (code, message) = body.map_or_else(
        || {
            (
                "http_error".to_owned(),
                format!("The server answered {status}."),
            )
        },
        |b| (b.code, b.message),
    );
    Err(Error::Api {
        status: status.as_u16(),
        code,
        message,
    })
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Nothing panics while holding these locks, and the data stays usable.
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Client {
    /// `base` is the server origin, such as `https://chat.example.com`.
    pub fn new(base: &str, store: SessionStore) -> Self {
        Self(Arc::new(Inner {
            base: base.trim().trim_end_matches('/').to_owned(),
            http: reqwest::Client::new(),
            store,
            tokens: Mutex::new(None),
            refreshing: futures::lock::Mutex::new(()),
            keys: Mutex::new(None),
        }))
    }

    pub fn base(&self) -> &str {
        &self.0.base
    }

    pub(crate) fn keys(&self) -> MutexGuard<'_, Option<Keys>> {
        lock(&self.0.keys)
    }

    pub fn access_token(&self) -> Option<String> {
        lock(&self.0.tokens).as_ref().map(|t| t.access.clone())
    }

    fn adopt(&self, response: &TokenResponse) {
        *lock(&self.0.tokens) = Some(Tokens {
            access: response.access_token.clone(),
            refresh: response.refresh_token.clone(),
            user_id: response.user.id,
        });
        (self.0.store.save)(Some(&format!(
            "{}\n{}",
            self.0.base, response.refresh_token
        )));
    }

    fn forget(&self) {
        *lock(&self.0.tokens) = None;
        *self.keys() = None;
        (self.0.store.save)(None);
    }

    /// The stored refresh token, only if it was issued by this server.
    fn stored_refresh(&self) -> Option<String> {
        let stored = (self.0.store.load)()?;
        let (server, token) = stored.split_once('\n')?;
        (server == self.0.base).then(|| token.to_owned())
    }

    async fn raw(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<&Value>,
    ) -> Result<reqwest::Response> {
        // Every sign-in comes through here first, so no token exists otherwise.
        if !secure(&self.0.base) {
            return Err(Error::Insecure);
        }
        let mut request = self
            .0
            .http
            .request(method, format!("{}{path}", self.0.base));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        if let Some(body) = body {
            request = request.json(body);
        }
        request.send().await.map_err(network)
    }

    /// A request that refreshes an expired access token and retries once.
    async fn send<B: Serialize + ?Sized>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<reqwest::Response> {
        let body = body.map(|b| serde_json::to_value(b).expect("request serializes"));
        let token = self.access_token();
        let mut response = self
            .raw(method.clone(), path, token.as_deref(), body.as_ref())
            .await?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            // Signed out already: another request found the session gone.
            let stale = token.ok_or(Error::SignedOut)?;
            self.refresh(Some(stale)).await?;
            let fresh = self.access_token();
            response = self
                .raw(method, path, fresh.as_deref(), body.as_ref())
                .await?;
        }
        check(response).await
    }

    /// Trades the refresh token for a new pair, unless another caller already
    /// replaced the `stale` access token. Runs to the end even if the caller
    /// goes away: the server spends the old token on receipt, so dropping the
    /// reply would lose the session.
    async fn refresh(&self, stale: Option<String>) -> Result<Option<TokenResponse>> {
        let client = self.clone();
        let (done, result) = futures::channel::oneshot::channel();
        crate::gateway::detach(async move {
            // Nobody waiting is fine: the new token is stored either way.
            let _ = done.send(client.rotate_tokens(stale.as_deref()).await);
        });
        result.await.map_err(|_| Error::SignedOut)?
    }

    async fn rotate_tokens(&self, stale: Option<&str>) -> Result<Option<TokenResponse>> {
        let _guard = self.0.refreshing.lock().await;
        let current = lock(&self.0.tokens).clone();
        if stale.is_some() && current.as_ref().map(|t| t.access.as_str()) != stale {
            return Ok(None);
        }
        // Stored first: another browser tab may have rotated it already.
        // shortcut: two tabs refreshing in the same instant can still sign both
        // out; use the Web Locks API if that shows up.
        let refresh_token = self
            .stored_refresh()
            .or_else(|| current.as_ref().map(|t| t.refresh.clone()))
            .ok_or(Error::SignedOut)?;
        let body =
            serde_json::to_value(RefreshRequest { refresh_token }).expect("request serializes");
        let response = self
            .raw(Method::POST, "/api/auth/refresh", None, Some(&body))
            .await?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            self.forget();
            return Err(Error::SignedOut);
        }
        let tokens: TokenResponse = check(response).await?.json().await.map_err(network)?;
        // Another tab may have signed in as someone else.
        if current.is_some_and(|t| t.user_id != tokens.user.id) {
            // The new token is theirs: save it, or their next use of the spent
            // one signs them out.
            (self.0.store.save)(Some(&format!("{}\n{}", self.0.base, tokens.refresh_token)));
            *lock(&self.0.tokens) = None;
            *self.keys() = None;
            return Err(Error::SignedOut);
        }
        self.adopt(&tokens);
        Ok(Some(tokens))
    }

    /// A request outside the JSON helpers, with the same refresh-and-retry.
    async fn authorised(
        &self,
        build: impl Fn(&reqwest::Client, &str) -> reqwest::RequestBuilder,
        path: &str,
    ) -> Result<reqwest::Response> {
        let url = format!("{}{path}", self.0.base);
        let send = |token: &str| build(&self.0.http, &url).bearer_auth(token).send();
        let token = self.access_token().ok_or(Error::SignedOut)?;
        let mut response = send(&token).await.map_err(network)?;
        if response.status() == reqwest::StatusCode::UNAUTHORIZED {
            self.refresh(Some(token)).await?;
            let fresh = self.access_token().ok_or(Error::SignedOut)?;
            response = send(&fresh).await.map_err(network)?;
        }
        check(response).await
    }

    /// `PUT` raw bytes, such as one upload chunk.
    pub(crate) async fn put_bytes(&self, path: &str, bytes: Vec<u8>) -> Result<()> {
        self.authorised(
            |http, url| {
                http.put(url)
                    .header("content-type", "application/octet-stream")
                    .body(bytes.clone())
            },
            path,
        )
        .await
        .map(drop)
    }

    /// At most `limit` bytes: whoever uploaded the blob does not decide how
    /// much this app buffers.
    pub(crate) async fn get_bytes(&self, path: &str, limit: u64) -> Result<Vec<u8>> {
        let range = format!("bytes=0-{}", limit.saturating_sub(1));
        let response = self
            .authorised(|http, url| http.get(url).header("range", &range), path)
            .await?;
        if response
            .content_length()
            .is_some_and(|length| length > limit)
        {
            return Err(bu_crypto::Error::TooLarge.into());
        }
        Ok(response.bytes().await.map_err(network)?.to_vec())
    }

    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        let response = self.send::<Value>(Method::GET, path, None).await?;
        response.json().await.map_err(network)
    }

    pub async fn post<T: DeserializeOwned>(&self, path: &str, body: &impl Serialize) -> Result<T> {
        let response = self.send(Method::POST, path, Some(body)).await?;
        response.json().await.map_err(network)
    }

    pub async fn patch<T: DeserializeOwned>(&self, path: &str, body: &impl Serialize) -> Result<T> {
        let response = self.send(Method::PATCH, path, Some(body)).await?;
        response.json().await.map_err(network)
    }

    /// A request whose response body does not matter.
    pub async fn act(&self, method: Method, path: &str, body: Option<&Value>) -> Result<()> {
        self.send(method, path, body).await.map(drop)
    }

    pub async fn put(&self, path: &str, body: &impl Serialize) -> Result<()> {
        self.send(Method::PUT, path, Some(body)).await.map(drop)
    }

    /// `PUT` without a body.
    pub async fn put_empty(&self, path: &str) -> Result<()> {
        self.act(Method::PUT, path, None).await
    }

    pub async fn delete(&self, path: &str) -> Result<()> {
        self.act(Method::DELETE, path, None).await
    }

    /// `POST` without a body or a response body.
    pub async fn post_empty(&self, path: &str) -> Result<()> {
        self.act(Method::POST, path, None).await
    }

    // ---------- sign-in ----------

    pub async fn username_available(&self, username: &str) -> Result<UsernameAvailability> {
        self.get(&format!(
            "/api/auth/username-available?username={}",
            segment(username)
        ))
        .await
    }

    pub async fn providers(&self) -> Result<AuthProviders> {
        self.get("/api/auth/providers").await
    }

    async fn sign_in(&self, path: &str, body: &impl Serialize) -> Result<TokenResponse> {
        let body = serde_json::to_value(body).expect("request serializes");
        let response = self.raw(Method::POST, path, None, Some(&body)).await?;
        let tokens: TokenResponse = check(response).await?.json().await.map_err(network)?;
        self.adopt(&tokens);
        Ok(tokens)
    }

    pub async fn login(
        &self,
        login: &str,
        password: &str,
        device_name: &str,
    ) -> Result<TokenResponse> {
        self.sign_in(
            "/api/auth/login",
            &LoginRequest {
                login: login.trim().to_owned(),
                password: normalize_secret(password).to_string(),
                device_name: Some(device_name.to_owned()),
            },
        )
        .await
    }

    pub async fn register(&self, mut request: RegisterRequest) -> Result<TokenResponse> {
        request.password = normalize_secret(&request.password).to_string();
        self.sign_in("/api/auth/register", &request).await
    }

    /// Where the browser goes to start GitHub or Google sign-in.
    pub fn oauth_start_url(&self, provider: OAuthProvider, redirect_uri: &str) -> String {
        format!(
            "{}/api/auth/oauth/{}/start?redirect_uri={}",
            self.0.base,
            provider.as_str(),
            segment(redirect_uri)
        )
    }

    pub async fn oauth_exchange(&self, code: &str, device_name: &str) -> Result<TokenResponse> {
        self.sign_in(
            "/api/auth/oauth/exchange",
            &OAuthExchangeRequest {
                code: code.to_owned(),
                device_name: Some(device_name.to_owned()),
            },
        )
        .await
    }

    /// Signs in again with the stored session.
    pub async fn restore(&self) -> Result<TokenResponse> {
        self.refresh(None).await?.ok_or(Error::SignedOut)
    }

    /// Ends this device's session. Local secrets go even if the server cannot
    /// be reached.
    pub async fn logout(&self) {
        let _ = self.post_empty("/api/auth/logout").await;
        self.forget();
    }

    pub async fn me(&self) -> Result<CurrentUser> {
        self.get("/api/users/@me").await
    }

    /// The forced password change after an admin reset.
    pub async fn set_password(&self, new_password: &str) -> Result<TokenResponse> {
        let tokens: TokenResponse = self
            .post(
                "/api/auth/set-password",
                &SetPasswordRequest {
                    new_password: normalize_secret(new_password).to_string(),
                },
            )
            .await?;
        self.adopt(&tokens);
        Ok(tokens)
    }

    pub async fn change_password(&self, current: Option<&str>, new_password: &str) -> Result<()> {
        self.put(
            "/api/users/@me/password",
            &ChangePassword {
                current_password: current.map(|c| normalize_secret(c).to_string()),
                new_password: normalize_secret(new_password).to_string(),
            },
        )
        .await?;
        self.seal_password_factor(new_password).await
    }
}

#[cfg(test)]
mod tests {
    use super::{secure, segment};

    #[test]
    fn plain_http_stays_on_this_machine() {
        for ok in [
            "https://chat.example.com",
            "http://localhost:8080",
            "http://127.0.0.1:8090",
            "http://[::1]:1",
            "http://app.localhost",
        ] {
            assert!(secure(ok), "{ok}");
        }
        for bad in [
            "http://chat.example.com",
            "http://192.168.1.5:8080",
            "http://localhost.example.com",
            "http://127.0.0.1.nip.io",
            "chat.example.com",
            "ftp://localhost",
        ] {
            assert!(!secure(bad), "{bad}");
        }
    }

    #[test]
    fn segments_cannot_leave_their_place() {
        assert_eq!(
            segment("../../users/@me"),
            "%2E%2E%2F%2E%2E%2Fusers%2F%40me"
        );
        assert_eq!(segment(".."), "_");
        assert_eq!(segment("a?b#c"), "a%3Fb%23c");
        assert_eq!(segment("👍"), "%F0%9F%91%8D");
        assert_eq!(segment("Ab3-_"), "Ab3-_");
    }
}
