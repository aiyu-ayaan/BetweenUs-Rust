//! Test harness: the full app over a fresh database per test (`#[sqlx::test]`).
//! Needs Postgres and Redis: `docker compose -f docker-compose.test.yml up -d` and
//! `DATABASE_URL=postgres://betweenus:betweenus@localhost:55432/betweenus`.
//! `REDIS_URL` defaults to `redis://localhost:56379`.
#![allow(dead_code)]

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use bu_server::{AppState, Config, app};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

/// The next dispatch that is not a sign-in notice, which registering a test
/// user may still be delivering.
pub async fn next_event(
    rx: &mut tokio::sync::broadcast::Receiver<std::sync::Arc<bu_server::bus::Dispatch>>,
) -> std::sync::Arc<bu_server::bus::Dispatch> {
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let event = rx.recv().await.expect("bus event");
            if !matches!(
                event.payload,
                bu_server::bus::Payload::Event(bu_proto::gateway::ServerEvent::DevicesUpdate)
            ) {
                break event;
            }
        }
    })
    .await
    .expect("bus event in time")
}

pub struct TestApp {
    pub router: Router,
    pub state: AppState,
    _media: TempDir,
}

/// Minimal temp dir so tests need no extra crate.
pub struct TempDir(pub std::path::PathBuf);

impl TempDir {
    pub fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("bu-test-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub struct Resp {
    pub status: StatusCode,
    pub body: Value,
}

impl Resp {
    #[track_caller]
    pub fn ok(self) -> Value {
        assert!(
            self.status.is_success(),
            "expected 2xx, got {}: {}",
            self.status,
            self.body
        );
        self.body
    }

    #[track_caller]
    pub fn status(self, expected: u16) -> Value {
        assert_eq!(self.status.as_u16(), expected, "body: {}", self.body);
        self.body
    }
}

impl TestApp {
    pub async fn new(pool: PgPool) -> Self {
        let redis_url =
            std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://localhost:56379".into());
        Self::with_redis(pool, redis_url, None).await
    }

    pub async fn with_redis(pool: PgPool, redis_url: String, redis_prefix: Option<String>) -> Self {
        let media = TempDir::new();
        let mut cfg = Config::for_tests(String::new(), redis_url, media.0.clone());
        if let Some(prefix) = redis_prefix {
            cfg.redis_prefix = prefix;
        }
        let state = AppState::new(pool, cfg).await.expect("init test AppState");
        Self {
            router: app(state.clone()),
            state,
            _media: media,
        }
    }

    pub async fn call(
        &self,
        method: Method,
        path: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Resp {
        let mut req = Request::builder().method(method).uri(path);
        if let Some(t) = token {
            req = req.header("authorization", format!("Bearer {t}"));
        }
        let req = match body {
            Some(b) => req
                .header("content-type", "application/json")
                .body(Body::from(b.to_string()))
                .unwrap(),
            None => req.body(Body::empty()).unwrap(),
        };
        let res = self.router.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let body = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        Resp { status, body }
    }

    pub async fn get(&self, path: &str, token: Option<&str>) -> Resp {
        self.call(Method::GET, path, token, None).await
    }

    pub async fn post(&self, path: &str, token: Option<&str>, body: Value) -> Resp {
        self.call(Method::POST, path, token, Some(body)).await
    }

    pub async fn put(&self, path: &str, token: Option<&str>, body: Value) -> Resp {
        self.call(Method::PUT, path, token, Some(body)).await
    }

    pub async fn patch(&self, path: &str, token: Option<&str>, body: Value) -> Resp {
        self.call(Method::PATCH, path, token, Some(body)).await
    }

    pub async fn delete(&self, path: &str, token: Option<&str>) -> Resp {
        self.call(Method::DELETE, path, token, None).await
    }

    /// Registers a user; returns the token response.
    pub async fn register(&self, username: &str) -> Value {
        self.post(
            "/api/auth/register",
            None,
            json!({"username": username, "password": "password123", "email": format!("{username}@example.com")}),
        )
        .await
        .ok()
    }

    /// Registers and returns (access token, user id).
    pub async fn user(&self, username: &str) -> (String, String) {
        let r = self.register(username).await;
        (
            r["access_token"].as_str().unwrap().to_owned(),
            r["user"]["id"].as_str().unwrap().to_owned(),
        )
    }

    /// Serves the app on a random local port (for WebSocket tests).
    pub async fn serve(&self) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = self.router.clone();
        tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
        addr
    }
}
