//! Event bus (PROTOCOL.md §4). Every write publishes `{audience, event}`;
//! gateway sockets subscribe and forward events addressed to their user.
//!
//! Uses Redis pub/sub (`bu:events`, `REDIS_URL`) in both monolith and split mode,
//! fanning out incoming messages to local `tokio::sync::broadcast` subscribers.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use bu_proto::gateway::ServerEvent;
use futures::StreamExt;
use redis::AsyncCommands;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tokio::sync::broadcast;
use uuid::Uuid;

const EVENTS_CHANNEL: &str = "bu:events";

/// Who an event is for. Resolved to user ids when published.
#[derive(Debug, Clone)]
pub enum Audience {
    User(Uuid),
    Users(Vec<Uuid>),
    /// One device of one user (signaling, vault grants).
    Device {
        user: Uuid,
        device: Uuid,
    },
    /// Every member of a guild.
    Guild(Uuid),
    /// Every member of a channel: guild members, or DM recipients.
    Channel(Uuid),
    /// The user plus everyone sharing a guild, DM or friendship with them.
    Related(Uuid),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Payload {
    Event(ServerEvent),
    /// Close matching sockets (sign-out, device revoke, account disabled).
    Disconnect,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Dispatch {
    pub users: Vec<Uuid>,
    /// Only this device of those users, when set.
    pub device: Option<Uuid>,
    pub payload: Payload,
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone)]
pub struct Bus {
    tx: broadcast::Sender<Arc<Dispatch>>,
    redis: redis::aio::ConnectionManager,
    channel: String,
    _subscriber: Arc<AbortOnDrop>,
}

impl Bus {
    /// Connects to Redis pub/sub on `{prefix}bu:events` and spawns the subscriber loop.
    pub async fn connect(
        client: &redis::Client,
        redis: redis::aio::ConnectionManager,
        prefix: &str,
    ) -> anyhow::Result<Self> {
        let channel = format!("{prefix}{EVENTS_CHANNEL}");
        let (tx, _) = broadcast::channel(4096);

        let mut pubsub = client
            .get_async_pubsub()
            .await
            .context("connect Redis pubsub")?;
        pubsub
            .subscribe(&channel)
            .await
            .with_context(|| format!("subscribe to Redis channel {channel}"))?;

        let handle = tokio::spawn(run_subscriber(
            client.clone(),
            channel.clone(),
            tx.clone(),
            pubsub,
        ));

        Ok(Self {
            tx,
            redis,
            channel,
            _subscriber: Arc::new(AbortOnDrop(handle)),
        })
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Arc<Dispatch>> {
        self.tx.subscribe()
    }

    /// Resolves the audience and publishes to Redis. Failures are logged, never returned:
    /// a write that succeeded must not fail because nobody was listening.
    pub async fn publish(&self, db: &PgPool, audience: Audience, payload: Payload) {
        let (users, device) = match resolve(db, audience).await {
            Ok(v) => v,
            Err(err) => {
                tracing::warn!(error = %err, "bus: audience lookup failed");
                return;
            }
        };
        if users.is_empty() {
            return;
        }
        let dispatch = Dispatch {
            users,
            device,
            payload,
        };
        let encoded = match serde_json::to_string(&dispatch) {
            Ok(s) => s,
            Err(err) => {
                tracing::warn!(error = %err, "bus: failed to serialize dispatch");
                return;
            }
        };
        let mut conn = self.redis.clone();
        if let Err(err) = conn.publish::<_, _, ()>(&self.channel, &encoded).await {
            tracing::warn!(error = %err, channel = %self.channel, "bus: redis publish failed");
        }
    }

    pub async fn event(&self, db: &PgPool, audience: Audience, event: ServerEvent) {
        self.publish(db, audience, Payload::Event(event)).await;
    }
}

async fn run_subscriber(
    client: redis::Client,
    channel: String,
    tx: broadcast::Sender<Arc<Dispatch>>,
    initial: redis::aio::PubSub,
) {
    let mut pubsub = Some(initial);
    let mut backoff = Duration::from_millis(250);

    loop {
        let current = match pubsub.take() {
            Some(ps) => ps,
            None => match client.get_async_pubsub().await {
                Ok(mut ps) => match ps.subscribe(&channel).await {
                    Ok(()) => {
                        backoff = Duration::from_millis(250);
                        ps
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, channel = %channel, "bus: redis subscribe failed");
                        tokio::time::sleep(backoff).await;
                        backoff = (backoff * 2).min(Duration::from_secs(5));
                        continue;
                    }
                },
                Err(err) => {
                    tracing::warn!(error = %err, "bus: redis pubsub reconnect failed");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(5));
                    continue;
                }
            },
        };

        let mut stream = current.into_on_message();
        while let Some(msg) = stream.next().await {
            let bytes = msg.get_payload_bytes();
            match serde_json::from_slice::<Dispatch>(bytes) {
                Ok(dispatch) => {
                    let _ = tx.send(Arc::new(dispatch));
                }
                Err(err) => {
                    tracing::warn!(error = %err, "bus: ignoring malformed dispatch");
                }
            }
        }

        tracing::warn!(channel = %channel, "bus: redis pubsub stream ended; reconnecting");
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(5));
    }
}

async fn resolve(db: &PgPool, audience: Audience) -> sqlx::Result<(Vec<Uuid>, Option<Uuid>)> {
    Ok(match audience {
        Audience::User(u) => (vec![u], None),
        Audience::Users(us) => (us, None),
        Audience::Device { user, device } => (vec![user], Some(device)),
        Audience::Guild(g) => (
            sqlx::query_scalar("SELECT user_id FROM members WHERE guild_id = $1")
                .bind(g)
                .fetch_all(db)
                .await?,
            None,
        ),
        Audience::Channel(c) => (channel_audience(db, c).await?, None),
        Audience::Related(u) => (related_users(db, u).await?, None),
    })
}

pub async fn channel_audience(db: &PgPool, channel: Uuid) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT m.user_id FROM channels c JOIN members m ON m.guild_id = c.guild_id WHERE c.id = $1
         UNION
         SELECT user_id FROM channel_recipients WHERE channel_id = $1",
    )
    .bind(channel)
    .fetch_all(db)
    .await
}

pub async fn related_users(db: &PgPool, user: Uuid) -> sqlx::Result<Vec<Uuid>> {
    sqlx::query_scalar(
        "SELECT m2.user_id FROM members m1 JOIN members m2 ON m2.guild_id = m1.guild_id WHERE m1.user_id = $1
         UNION
         SELECT r2.user_id FROM channel_recipients r1
           JOIN channel_recipients r2 ON r2.channel_id = r1.channel_id WHERE r1.user_id = $1
         UNION
         SELECT target_id FROM relationships WHERE user_id = $1 AND kind <> 'blocked'
         UNION
         SELECT $1",
    )
    .bind(user)
    .fetch_all(db)
    .await
}
