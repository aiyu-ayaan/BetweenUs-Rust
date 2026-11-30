//! Builds the initial `ready` snapshot sent right after `identify`.

use std::collections::HashMap;

use bu_proto::chat::{Channel, ChannelKind, Guild, GuildWithChannels, ReadState};
use bu_proto::gateway::{Presence, PresenceStatus, Ready};
use bu_proto::users::{PublicUser, Relationship, RelationshipKind};
use chrono::{DateTime, Utc};
use sqlx::FromRow;
use uuid::Uuid;

use crate::bus::related_users;
use crate::db::{UserRow, public_users};
use crate::state::AppState;

#[derive(FromRow)]
struct GuildRow {
    id: Uuid,
    name: String,
    icon_blob: Option<Uuid>,
    owner_id: Uuid,
    created_at: DateTime<Utc>,
}

#[derive(FromRow)]
struct ChannelRow {
    id: Uuid,
    guild_id: Option<Uuid>,
    kind: String,
    name: Option<String>,
    topic: Option<String>,
    parent_id: Option<Uuid>,
    position: i32,
    owner_id: Option<Uuid>,
    key_epoch: i32,
    last_message_id: Option<Uuid>,
    created_at: DateTime<Utc>,
}

impl ChannelRow {
    fn into_proto(self, recipients: Vec<PublicUser>) -> Channel {
        Channel {
            id: self.id,
            guild_id: self.guild_id,
            kind: ChannelKind::parse(&self.kind).unwrap_or(ChannelKind::Text),
            name: self.name,
            topic: self.topic,
            parent_id: self.parent_id,
            position: self.position,
            owner_id: self.owner_id,
            recipients,
            key_epoch: self.key_epoch,
            last_message_id: self.last_message_id,
            created_at: self.created_at,
        }
    }
}

#[derive(FromRow)]
struct RelationshipRow {
    #[sqlx(flatten)]
    target: UserRow,
    kind: String,
    since: DateTime<Utc>,
}

#[derive(FromRow)]
struct ReadStateRow {
    channel_id: Uuid,
    user_id: Uuid,
    last_message_id: Uuid,
    seen_at: DateTime<Utc>,
}

pub async fn build(
    state: &AppState,
    user: &UserRow,
    device_id: Uuid,
    session_id: Uuid,
) -> sqlx::Result<Ready> {
    let guilds = load_guilds(state, user.id).await?;
    let private_channels = load_private_channels(state, user.id).await?;
    let relationships = load_relationships(state, user.id).await?;
    let read_states = load_read_states(state, user.id).await?;

    let related = related_users(&state.db, user.id).await?;
    let presences = state
        .presence
        .visible_many(&related)
        .await
        .into_iter()
        .filter_map(|(uid, status)| {
            (status != PresenceStatus::Offline).then_some(Presence {
                user_id: uid,
                status,
            })
        })
        .collect();
    let voice_states = state.presence.voice_states(&related).await;

    Ok(Ready {
        session_id,
        device_id,
        user: user.current(),
        guilds,
        private_channels,
        relationships,
        read_states,
        presences,
        voice_states,
    })
}

async fn load_guilds(state: &AppState, user_id: Uuid) -> sqlx::Result<Vec<GuildWithChannels>> {
    let guild_rows: Vec<GuildRow> = sqlx::query_as(
        "SELECT g.id, g.name, g.icon_blob, g.owner_id, g.created_at
         FROM guilds g
         JOIN members m ON m.guild_id = g.id
         WHERE m.user_id = $1
         ORDER BY g.id",
    )
    .bind(user_id)
    .fetch_all(&state.db)
    .await?;

    if guild_rows.is_empty() {
        return Ok(Vec::new());
    }

    let guild_ids: Vec<Uuid> = guild_rows.iter().map(|g| g.id).collect();
    let channel_rows: Vec<ChannelRow> = sqlx::query_as(
        "SELECT id, guild_id, kind, name, topic, parent_id, position, owner_id, key_epoch, last_message_id, created_at
         FROM channels
         WHERE guild_id = ANY($1)
         ORDER BY position, id",
    )
    .bind(&guild_ids)
    .fetch_all(&state.db)
    .await?;

    let mut by_guild: HashMap<Uuid, Vec<Channel>> = HashMap::new();
    for ch in channel_rows {
        if let Some(gid) = ch.guild_id {
            by_guild
                .entry(gid)
                .or_default()
                .push(ch.into_proto(Vec::new()));
        }
    }

    Ok(guild_rows
        .into_iter()
        .map(|g| {
            let channels = by_guild.remove(&g.id).unwrap_or_default();
            GuildWithChannels {
                guild: Guild {
                    id: g.id,
                    name: g.name,
                    icon_blob: g.icon_blob,
                    owner_id: g.owner_id,
                    created_at: g.created_at,
                },
                channels,
            }
        })
        .collect())
}

async fn load_private_channels(state: &AppState, user_id: Uuid) -> sqlx::Result<Vec<Channel>> {
    let channel_rows: Vec<ChannelRow> = sqlx::query_as(
        "SELECT c.id, c.guild_id, c.kind, c.name, c.topic, c.parent_id, c.position, c.owner_id, c.key_epoch, c.last_message_id, c.created_at
         FROM channels c
         JOIN channel_recipients r ON r.channel_id = c.id
         WHERE r.user_id = $1
         ORDER BY COALESCE(c.last_message_id, c.id) DESC",
    )
    .bind(user_id)
    .fetch_all(&state.db)
    .await?;

    if channel_rows.is_empty() {
        return Ok(Vec::new());
    }

    let channel_ids: Vec<Uuid> = channel_rows.iter().map(|c| c.id).collect();
    let recipient_pairs: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT channel_id, user_id FROM channel_recipients WHERE channel_id = ANY($1) ORDER BY joined_at, user_id",
    )
    .bind(&channel_ids)
    .fetch_all(&state.db)
    .await?;

    let mut user_ids: Vec<Uuid> = recipient_pairs.iter().map(|(_, u)| *u).collect();
    user_ids.sort_unstable();
    user_ids.dedup();
    let users = public_users(&state.db, &user_ids).await?;

    let mut by_channel: HashMap<Uuid, Vec<PublicUser>> = HashMap::new();
    for (cid, uid) in recipient_pairs {
        if let Some(u) = users.get(&uid) {
            by_channel.entry(cid).or_default().push(u.clone());
        }
    }

    Ok(channel_rows
        .into_iter()
        .map(|c| {
            let recipients = by_channel.remove(&c.id).unwrap_or_default();
            c.into_proto(recipients)
        })
        .collect())
}

pub(crate) async fn load_relationships(
    state: &AppState,
    user_id: Uuid,
) -> sqlx::Result<Vec<Relationship>> {
    relationship_rows(&state.db, user_id, None).await
}

/// What `owner` sees of `other`, if anything.
pub(crate) async fn load_relationship(
    db: &sqlx::PgPool,
    owner: Uuid,
    other: Uuid,
) -> sqlx::Result<Option<Relationship>> {
    Ok(relationship_rows(db, owner, Some(other)).await?.pop())
}

async fn relationship_rows(
    db: &sqlx::PgPool,
    owner: Uuid,
    only: Option<Uuid>,
) -> sqlx::Result<Vec<Relationship>> {
    let rows: Vec<RelationshipRow> = sqlx::query_as(concat!(
        "SELECT ",
        crate::user_cols_u!(),
        ", r.kind, r.created_at AS since
         FROM relationships r
         JOIN users u ON u.id = r.target_id
         WHERE r.user_id = $1 AND ($2::uuid IS NULL OR r.target_id = $2)
         ORDER BY r.created_at DESC"
    ))
    .bind(owner)
    .bind(only)
    .fetch_all(db)
    .await?;

    Ok(rows
        .into_iter()
        .filter_map(|r| {
            let kind = RelationshipKind::parse(&r.kind)?;
            Some(Relationship {
                user: r.target.public(),
                kind,
                since: r.since,
            })
        })
        .collect())
}

async fn load_read_states(state: &AppState, user_id: Uuid) -> sqlx::Result<Vec<ReadState>> {
    let rows: Vec<ReadStateRow> = sqlx::query_as(
        "SELECT channel_id, user_id, last_message_id, seen_at
         FROM read_states
         WHERE user_id = $1",
    )
    .bind(user_id)
    .fetch_all(&state.db)
    .await?;

    Ok(rows
        .into_iter()
        .map(|r| ReadState {
            channel_id: r.channel_id,
            user_id: r.user_id,
            last_message_id: r.last_message_id,
            seen_at: r.seen_at,
        })
        .collect())
}
