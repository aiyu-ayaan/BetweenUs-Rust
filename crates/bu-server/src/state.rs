use std::ops::Deref;
use std::sync::Arc;

use anyhow::Context;
use bu_proto::gateway::{Presence as PresenceEvent, PresenceStatus, ServerEvent, VoiceState};
use chrono::Utc;
use redis::AsyncCommands;
use sqlx::PgPool;
use uuid::Uuid;

use crate::bus::{Audience, Bus};
use crate::config::Config;

const PRESENCE_TTL_SECS: i64 = 120;
const VOICE_TTL_SECS: i64 = 3600;

#[derive(Clone)]
pub struct AppState(Arc<Inner>);

pub struct Inner {
    pub db: PgPool,
    pub cfg: Config,
    pub redis: redis::aio::ConnectionManager,
    pub bus: Bus,
    pub presence: Presence,
    pub http: reqwest::Client,
}

impl Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl AppState {
    pub async fn new(db: PgPool, cfg: Config) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .user_agent("betweenus-server")
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .expect("reqwest client");

        let client = redis::Client::open(cfg.redis_url.as_str()).context("parse REDIS_URL")?;
        let redis = client
            .get_connection_manager()
            .await
            .context("connect to Redis")?;
        let bus = Bus::connect(&client, redis.clone(), &cfg.redis_prefix).await?;
        let presence = Presence::new(redis.clone(), cfg.redis_prefix.clone());

        Ok(Self(Arc::new(Inner {
            db,
            cfg,
            redis,
            bus,
            presence,
            http,
        })))
    }

    /// Publish a gateway event; see [`Bus::publish`].
    pub async fn emit(&self, audience: Audience, event: ServerEvent) {
        self.bus.event(&self.db, audience, event).await;
    }

    /// Shows accounts that can now see each other who is online, without
    /// waiting for their next status change.
    pub async fn introduce(&self, users: &[Uuid]) {
        self.show_presence(users, None).await;
    }

    /// The same, when everyone but `newcomer` already knows the others.
    pub async fn introduce_newcomer(&self, newcomer: Uuid, members: &[Uuid]) {
        self.show_presence(members, Some(newcomer)).await;
    }

    async fn show_presence(&self, users: &[Uuid], newcomer: Option<Uuid>) {
        for (user_id, status) in self.presence.visible_many(users).await {
            if status == PresenceStatus::Offline {
                continue;
            }
            let others: Vec<Uuid> = match newcomer {
                Some(newcomer) if newcomer != user_id => vec![newcomer],
                _ => users.iter().copied().filter(|u| *u != user_id).collect(),
            };
            self.emit(
                Audience::Users(others),
                ServerEvent::PresenceUpdate(PresenceEvent { user_id, status }),
            )
            .await;
        }
    }
}

/// Live presence and voice states backed by Redis (shared across gateway nodes).
#[derive(Clone)]
pub struct Presence {
    redis: redis::aio::ConnectionManager,
    prefix: String,
}

impl Presence {
    pub fn new(redis: redis::aio::ConnectionManager, prefix: String) -> Self {
        Self { redis, prefix }
    }

    fn sessions_key(&self, user: Uuid) -> String {
        format!("{}bu:presence:sessions:{user}", self.prefix)
    }

    fn status_key(&self, user: Uuid) -> String {
        format!("{}bu:presence:status:{user}", self.prefix)
    }

    fn online_key(&self) -> String {
        format!("{}bu:presence:online", self.prefix)
    }

    fn voice_key(&self, user: Uuid) -> String {
        format!("{}bu:voice:{user}", self.prefix)
    }

    /// A socket identified. Returns the status to announce if this is the user's first socket.
    pub async fn connect(&self, user: Uuid, session_id: Uuid) -> Option<PresenceStatus> {
        let now_ms = Utc::now().timestamp_millis();
        let exp_ms = now_ms + PRESENCE_TTL_SECS * 1000;
        let skey = self.sessions_key(user);
        let stkey = self.status_key(user);
        let mut conn = self.redis.clone();

        let ((), (), (), count): ((), (), (), i64) = match redis::pipe()
            .atomic()
            .zrembyscore(&skey, "-inf", now_ms)
            .zadd(&skey, session_id.to_string(), exp_ms)
            .expire(&skey, PRESENCE_TTL_SECS)
            .zcard(&skey)
            .query_async(&mut conn)
            .await
        {
            Ok(v) => v,
            Err(err) => {
                tracing::warn!(user = %user, error = %err, "presence: redis connect failed");
                return None;
            }
        };

        if count == 1 {
            let _: Result<(), _> = conn.sadd(self.online_key(), user.to_string()).await;
            let existing: Option<String> = conn.get(&stkey).await.ok().flatten();
            match existing {
                Some(raw) => {
                    let _: Result<(), _> = conn.expire(&stkey, PRESENCE_TTL_SECS).await;
                    Some(parse_status(&raw))
                }
                None => {
                    let _: Result<(), _> = conn
                        .set_ex(
                            &stkey,
                            status_str(PresenceStatus::Online),
                            PRESENCE_TTL_SECS as u64,
                        )
                        .await;
                    Some(PresenceStatus::Online)
                }
            }
        } else {
            let _: Result<(), _> = conn.expire(&stkey, PRESENCE_TTL_SECS).await;
            None
        }
    }

    /// Refreshes session and status TTLs on client activity (heartbeat / frames).
    pub async fn refresh(&self, user: Uuid, session_id: Uuid) {
        let now_ms = Utc::now().timestamp_millis();
        let exp_ms = now_ms + PRESENCE_TTL_SECS * 1000;
        let skey = self.sessions_key(user);
        let stkey = self.status_key(user);
        let mut conn = self.redis.clone();

        let res: redis::RedisResult<()> = redis::pipe()
            .cmd("ZADD")
            .arg(&skey)
            .arg("XX")
            .arg(exp_ms)
            .arg(session_id.to_string())
            .ignore()
            .expire(&skey, PRESENCE_TTL_SECS)
            .ignore()
            .expire(&stkey, PRESENCE_TTL_SECS)
            .ignore()
            .query_async(&mut conn)
            .await;
        if let Err(err) = res {
            tracing::warn!(user = %user, error = %err, "presence: redis refresh failed");
        }
    }

    /// A socket closed. Returns `Offline` when it was the last active socket.
    pub async fn disconnect(&self, user: Uuid, session_id: Uuid) -> Option<PresenceStatus> {
        let now_ms = Utc::now().timestamp_millis();
        let skey = self.sessions_key(user);
        let mut conn = self.redis.clone();

        let ((), (), count): ((), (), i64) = match redis::pipe()
            .atomic()
            .zrem(&skey, session_id.to_string())
            .zrembyscore(&skey, "-inf", now_ms)
            .zcard(&skey)
            .query_async(&mut conn)
            .await
        {
            Ok(v) => v,
            Err(err) => {
                tracing::warn!(user = %user, error = %err, "presence: redis disconnect failed");
                return None;
            }
        };

        if count == 0 {
            let stkey = self.status_key(user);
            let vkey = self.voice_key(user);
            let okey = self.online_key();
            let res: redis::RedisResult<()> = redis::pipe()
                .del(&[&skey, &stkey, &vkey])
                .ignore()
                .srem(&okey, user.to_string())
                .ignore()
                .query_async(&mut conn)
                .await;
            if let Err(err) = res {
                tracing::warn!(user = %user, error = %err, "presence: redis cleanup failed");
            }
            return Some(PresenceStatus::Offline);
        }
        None
    }

    pub async fn set_status(&self, user: Uuid, status: PresenceStatus) {
        let mut conn = self.redis.clone();
        let count: i64 = conn.zcard(self.sessions_key(user)).await.unwrap_or(0);
        if count > 0 {
            let _: Result<(), _> = conn
                .set_ex(
                    self.status_key(user),
                    status_str(status),
                    PRESENCE_TTL_SECS as u64,
                )
                .await;
        }
    }

    /// What others see: invisible reads as offline.
    pub async fn visible(&self, user: Uuid) -> PresenceStatus {
        let mut conn = self.redis.clone();
        let raw: Option<String> = conn.get(self.status_key(user)).await.ok().flatten();
        visible_from_opt(raw.as_deref())
    }

    /// Batch version of [`Self::visible`] using a single Redis `MGET`.
    pub async fn visible_many(&self, users: &[Uuid]) -> Vec<(Uuid, PresenceStatus)> {
        if users.is_empty() {
            return Vec::new();
        }
        let keys: Vec<String> = users.iter().map(|&u| self.status_key(u)).collect();
        let mut conn = self.redis.clone();
        let values: Vec<Option<String>> = match conn.mget(&keys).await {
            Ok(v) => v,
            Err(err) => {
                tracing::warn!(error = %err, "presence: redis mget failed");
                return users
                    .iter()
                    .map(|&u| (u, PresenceStatus::Offline))
                    .collect();
            }
        };
        users
            .iter()
            .copied()
            .zip(values)
            .map(|(u, raw)| (u, visible_from_opt(raw.as_deref())))
            .collect()
    }

    pub async fn online_count(&self) -> usize {
        let mut conn = self.redis.clone();
        conn.scard(self.online_key()).await.unwrap_or(0)
    }

    pub async fn set_voice(&self, state: VoiceState) {
        let key = self.voice_key(state.user_id);
        let mut conn = self.redis.clone();
        if state.channel_id.is_some() {
            if let Ok(json) = serde_json::to_string(&state) {
                let _: Result<(), _> = conn.set_ex(key, json, VOICE_TTL_SECS as u64).await;
            }
        } else {
            let _: Result<(), _> = conn.del(key).await;
        }
    }

    pub async fn voice_states(&self, users: &[Uuid]) -> Vec<VoiceState> {
        if users.is_empty() {
            return Vec::new();
        }
        let keys: Vec<String> = users.iter().map(|&u| self.voice_key(u)).collect();
        let mut conn = self.redis.clone();
        let values: Vec<Option<String>> = match conn.mget(&keys).await {
            Ok(v) => v,
            Err(err) => {
                tracing::warn!(error = %err, "presence: redis voice mget failed");
                return Vec::new();
            }
        };
        values
            .into_iter()
            .flatten()
            .filter_map(|s| serde_json::from_str::<VoiceState>(&s).ok())
            .collect()
    }
}

fn status_str(status: PresenceStatus) -> &'static str {
    match status {
        PresenceStatus::Online => "online",
        PresenceStatus::Idle => "idle",
        PresenceStatus::Dnd => "dnd",
        PresenceStatus::Invisible => "invisible",
        PresenceStatus::Offline => "offline",
    }
}

fn parse_status(raw: &str) -> PresenceStatus {
    match raw {
        "online" => PresenceStatus::Online,
        "idle" => PresenceStatus::Idle,
        "dnd" => PresenceStatus::Dnd,
        "invisible" => PresenceStatus::Invisible,
        _ => PresenceStatus::Offline,
    }
}

fn visible_from_opt(raw: Option<&str>) -> PresenceStatus {
    match raw.map(parse_status) {
        Some(PresenceStatus::Invisible) | None => PresenceStatus::Offline,
        Some(s) => s,
    }
}
