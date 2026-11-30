//! Event bus (PROTOCOL.md §4). Every write publishes `{audience, event}`;
//! gateway sockets subscribe and forward events addressed to their user.
//!
//! shortcut: in-process `tokio::sync::broadcast` only; add Valkey pub/sub
//! (`VALKEY_URL`) when the gateway runs on more than one node (#11).

use std::sync::Arc;

use bu_proto::gateway::ServerEvent;
use sqlx::PgPool;
use tokio::sync::broadcast;
use uuid::Uuid;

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

#[derive(Debug, Clone)]
pub enum Payload {
    Event(ServerEvent),
    /// Close matching sockets (sign-out, device revoke, account disabled).
    Disconnect,
}

#[derive(Debug)]
pub struct Dispatch {
    pub users: Vec<Uuid>,
    /// Only this device of those users, when set.
    pub device: Option<Uuid>,
    pub payload: Payload,
}

#[derive(Clone)]
pub struct Bus {
    tx: broadcast::Sender<Arc<Dispatch>>,
}

impl Default for Bus {
    fn default() -> Self {
        Self {
            tx: broadcast::channel(4096).0,
        }
    }
}

impl Bus {
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<Dispatch>> {
        self.tx.subscribe()
    }

    /// Resolves the audience and sends. Failures are logged, never returned:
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
        // Err only means no subscriber right now.
        let _ = self.tx.send(Arc::new(Dispatch {
            users,
            device,
            payload,
        }));
    }

    pub async fn event(&self, db: &PgPool, audience: Audience, event: ServerEvent) {
        self.publish(db, audience, Payload::Event(event)).await;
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
