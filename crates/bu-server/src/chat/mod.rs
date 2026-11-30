//! Chat domain: guilds, channels, members, invites, DMs/group DMs, messages,
//! reactions, pins, and read receipts (PROTOCOL.md §2 `api` & `messages`).

pub mod channels;
pub mod dms;
pub mod guilds;
pub mod invites;
pub mod members;
pub mod messages;
pub mod receipts;

use std::collections::HashMap;

use bu_proto::chat::{Channel, ChannelKind, Guild, GuildWithChannels};
use bu_proto::gateway::ServerEvent;
use bu_proto::users::PublicUser;
use chrono::{DateTime, Utc};
use sqlx::{FromRow, PgExecutor};
use utoipa_axum::router::OpenApiRouter;
use uuid::Uuid;

pub(crate) use messages::send_message_inner;

use crate::bus::Audience;
use crate::db::public_users;
use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

pub fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .merge(guilds::router())
        .merge(channels::router())
        .merge(members::router())
        .merge(invites::router())
        .merge(dms::router())
        .merge(messages::router())
        .merge(receipts::router())
}

#[derive(Debug, Clone, FromRow)]
pub(crate) struct GuildRow {
    pub id: Uuid,
    pub name: String,
    pub icon_blob: Option<Uuid>,
    pub owner_id: Uuid,
    pub created_at: DateTime<Utc>,
}

impl GuildRow {
    pub fn into_proto(self) -> Guild {
        Guild {
            id: self.id,
            name: self.name,
            icon_blob: self.icon_blob,
            owner_id: self.owner_id,
            created_at: self.created_at,
        }
    }
}

#[derive(Debug, Clone, FromRow)]
pub(crate) struct ChannelRow {
    pub id: Uuid,
    pub guild_id: Option<Uuid>,
    pub kind: String,
    pub name: Option<String>,
    pub topic: Option<String>,
    pub parent_id: Option<Uuid>,
    pub position: i32,
    pub owner_id: Option<Uuid>,
    pub key_epoch: i32,
    pub last_message_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
}

impl ChannelRow {
    pub fn parsed_kind(&self) -> ApiResult<ChannelKind> {
        ChannelKind::parse(&self.kind)
            .ok_or_else(|| ApiError::internal(format!("unknown channel kind {:?}", self.kind)))
    }

    pub fn into_proto(self, recipients: Vec<PublicUser>) -> ApiResult<Channel> {
        let kind = self.parsed_kind()?;
        Ok(Channel {
            id: self.id,
            guild_id: self.guild_id,
            kind,
            name: self.name,
            topic: self.topic,
            parent_id: self.parent_id,
            position: self.position,
            owner_id: self.owner_id,
            recipients,
            key_epoch: self.key_epoch,
            last_message_id: self.last_message_id,
            created_at: self.created_at,
        })
    }
}

macro_rules! guild_cols {
    () => {
        "id, name, icon_blob, owner_id, created_at"
    };
}
pub(crate) use guild_cols;

macro_rules! channel_cols {
    () => {
        "id, guild_id, kind, name, topic, parent_id, position, owner_id, key_epoch, last_message_id, created_at"
    };
}
pub(crate) use channel_cols;

pub(crate) async fn guild_by_id(
    db: impl PgExecutor<'_>,
    guild_id: Uuid,
) -> ApiResult<Option<GuildRow>> {
    Ok(sqlx::query_as(concat!(
        "SELECT ",
        guild_cols!(),
        " FROM guilds WHERE id = $1"
    ))
    .bind(guild_id)
    .fetch_optional(db)
    .await?)
}

pub(crate) async fn is_guild_member(
    db: impl PgExecutor<'_>,
    guild_id: Uuid,
    user_id: Uuid,
) -> ApiResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM members WHERE guild_id = $1 AND user_id = $2)",
    )
    .bind(guild_id)
    .bind(user_id)
    .fetch_one(db)
    .await?)
}

/// Loads the guild and verifies `user_id` is a member.
pub(crate) async fn require_guild_member(
    db: &sqlx::PgPool,
    guild_id: Uuid,
    user_id: Uuid,
) -> ApiResult<GuildRow> {
    let guild = guild_by_id(db, guild_id)
        .await?
        .ok_or_else(|| ApiError::not_found("guild"))?;
    if !is_guild_member(db, guild_id, user_id).await? {
        return Err(ApiError::forbidden(
            "not_member",
            "not a member of this guild",
        ));
    }
    Ok(guild)
}

/// Loads the guild and verifies `user_id` is its owner.
pub(crate) async fn require_guild_owner(
    db: &sqlx::PgPool,
    guild_id: Uuid,
    user_id: Uuid,
) -> ApiResult<GuildRow> {
    let guild = guild_by_id(db, guild_id)
        .await?
        .ok_or_else(|| ApiError::not_found("guild"))?;
    if guild.owner_id != user_id {
        return Err(ApiError::forbidden("forbidden", "guild owner only"));
    }
    Ok(guild)
}

/// Loads the channel and verifies `user_id` is either a guild member or DM recipient.
pub(crate) async fn require_channel_access(
    db: &sqlx::PgPool,
    channel_id: Uuid,
    user_id: Uuid,
) -> ApiResult<ChannelRow> {
    let channel: ChannelRow = sqlx::query_as(concat!(
        "SELECT ",
        channel_cols!(),
        " FROM channels WHERE id = $1"
    ))
    .bind(channel_id)
    .fetch_optional(db)
    .await?
    .ok_or_else(|| ApiError::not_found("channel"))?;

    let allowed = match channel.guild_id {
        Some(guild_id) => is_guild_member(db, guild_id, user_id).await?,
        None => {
            sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM channel_recipients WHERE channel_id = $1 AND user_id = $2)",
            )
            .bind(channel_id)
            .bind(user_id)
            .fetch_one(db)
            .await?
        }
    };
    if !allowed {
        return Err(ApiError::forbidden(
            "not_member",
            "not a member of this channel",
        ));
    }
    Ok(channel)
}

/// DMs that lost a recipient with their account: a group without an owner gets
/// the longest-standing member, and everyone left sees the new list.
pub(crate) async fn announce_departure(state: &AppState, channels: &[Uuid]) -> ApiResult<()> {
    sqlx::query(
        "UPDATE channels c SET owner_id = (
             SELECT user_id FROM channel_recipients r WHERE r.channel_id = c.id
             ORDER BY joined_at, user_id LIMIT 1)
         WHERE c.id = ANY($1) AND c.kind = 'group_dm' AND c.owner_id IS NULL",
    )
    .bind(channels)
    .execute(&state.db)
    .await?;
    let rows: Vec<ChannelRow> = sqlx::query_as(concat!(
        "SELECT ",
        channel_cols!(),
        " FROM channels WHERE id = ANY($1)"
    ))
    .bind(channels)
    .fetch_all(&state.db)
    .await?;
    for channel in hydrate_channels(&state.db, rows).await? {
        state
            .emit(
                Audience::Channel(channel.id),
                ServerEvent::ChannelUpdate(Box::new(channel)),
            )
            .await;
    }
    Ok(())
}

/// Refuses anything one side of a blocked DM would push to the other:
/// messages, edits, reactions, pins, typing and call signaling.
pub(crate) async fn refuse_blocked_dm(
    db: &sqlx::PgPool,
    channel_id: Uuid,
    user_id: Uuid,
) -> ApiResult<()> {
    let blocked: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM channels ch
             JOIN channel_recipients c ON c.channel_id = ch.id
             JOIN relationships r ON r.kind = 'blocked'
              AND ((r.user_id = $2 AND r.target_id = c.user_id)
                OR (r.user_id = c.user_id AND r.target_id = $2))
             WHERE ch.id = $1 AND ch.kind = 'dm')",
    )
    .bind(channel_id)
    .bind(user_id)
    .fetch_one(db)
    .await?;
    if blocked {
        return Err(ApiError::forbidden(
            "blocked",
            "you cannot send anything to this account",
        ));
    }
    Ok(())
}

/// Hydrates a batch of channels, attaching `recipients` for DM / group DM channels in one query.
pub(crate) async fn hydrate_channels(
    db: &sqlx::PgPool,
    rows: Vec<ChannelRow>,
) -> ApiResult<Vec<Channel>> {
    let private_ids: Vec<Uuid> = rows
        .iter()
        .filter(|c| c.guild_id.is_none())
        .map(|c| c.id)
        .collect();

    let mut recipients_map: HashMap<Uuid, Vec<PublicUser>> = HashMap::new();
    if !private_ids.is_empty() {
        let pairs: Vec<(Uuid, Uuid)> = sqlx::query_as(
            "SELECT channel_id, user_id FROM channel_recipients
             WHERE channel_id = ANY($1) ORDER BY joined_at ASC, user_id ASC",
        )
        .bind(&private_ids)
        .fetch_all(db)
        .await?;

        let mut user_ids: Vec<Uuid> = pairs.iter().map(|(_, uid)| *uid).collect();
        user_ids.sort_unstable();
        user_ids.dedup();
        let users = public_users(db, &user_ids).await?;

        for (cid, uid) in pairs {
            if let Some(u) = users.get(&uid) {
                recipients_map.entry(cid).or_default().push(u.clone());
            }
        }
    }

    rows.into_iter()
        .map(|row| {
            let recipients = recipients_map.remove(&row.id).unwrap_or_default();
            row.into_proto(recipients)
        })
        .collect()
}

pub(crate) async fn hydrate_channel(db: &sqlx::PgPool, row: ChannelRow) -> ApiResult<Channel> {
    let mut list = hydrate_channels(db, vec![row]).await?;
    Ok(list.pop().expect("single channel"))
}

pub async fn load_guild_channels(db: &sqlx::PgPool, guild_id: Uuid) -> ApiResult<Vec<Channel>> {
    let rows: Vec<ChannelRow> = sqlx::query_as(concat!(
        "SELECT ",
        channel_cols!(),
        " FROM channels WHERE guild_id = $1 ORDER BY position ASC, id ASC"
    ))
    .bind(guild_id)
    .fetch_all(db)
    .await?;
    hydrate_channels(db, rows).await
}

pub async fn load_guild_with_channels(
    db: &sqlx::PgPool,
    guild: Guild,
) -> ApiResult<GuildWithChannels> {
    let channels = load_guild_channels(db, guild.id).await?;
    Ok(GuildWithChannels { guild, channels })
}

pub async fn load_user_dm_channels(db: &sqlx::PgPool, user_id: Uuid) -> ApiResult<Vec<Channel>> {
    let rows: Vec<ChannelRow> = sqlx::query_as(
        "SELECT c.id, c.guild_id, c.kind, c.name, c.topic, c.parent_id, c.position,
                c.owner_id, c.key_epoch, c.last_message_id, c.created_at
         FROM channels c
         JOIN channel_recipients r ON r.channel_id = c.id
         WHERE r.user_id = $1 AND c.guild_id IS NULL
         ORDER BY c.last_message_id DESC NULLS LAST, c.created_at DESC",
    )
    .bind(user_id)
    .fetch_all(db)
    .await?;
    hydrate_channels(db, rows).await
}

/// Verifies an uploaded blob belongs to `user_id` and is complete.
pub(crate) async fn verify_blob_owned(
    db: impl PgExecutor<'_>,
    user_id: Uuid,
    blob_id: Uuid,
) -> ApiResult<()> {
    let mine: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM attachments WHERE id = $1 AND uploader_id = $2 AND complete)",
    )
    .bind(blob_id)
    .bind(user_id)
    .fetch_one(db)
    .await?;
    if !mine {
        return Err(ApiError::bad_request(
            "invalid_blob",
            "upload the file first",
        ));
    }
    Ok(())
}
