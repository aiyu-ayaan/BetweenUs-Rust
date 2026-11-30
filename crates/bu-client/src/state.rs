//! Everything the UI shows, built from `ready`, REST pages and gateway events.

use std::collections::HashMap;

use bu_crypto::MessageBody;
use bu_proto::chat::{
    Channel, ChannelKind, GuildWithChannels, Member, Message, ReactionCount, ReadState,
};
use bu_proto::gateway::{PresenceStatus, ServerEvent};
use bu_proto::users::{CurrentUser, PublicUser, Relationship};
use chrono::{DateTime, Utc};
use uuid::Uuid;

/// Typing notices expire after this (PROTOCOL.md §3).
const TYPING_SECS: i64 = 10;

#[derive(Clone)]
pub struct ChatMessage {
    pub message: Message,
    /// `None` while no key opens it.
    pub body: Option<MessageBody>,
}

/// Work an event asks of the client, which `State` cannot do itself.
#[derive(Debug, PartialEq, Eq)]
pub enum Effect {
    /// New key wraps exist for this channel.
    SyncKeys(Uuid),
    /// Someone may now be missing keys of these channels.
    ShareKeys(Vec<Uuid>),
    /// Someone left these channels: the next message needs a new key.
    NewEpoch(Vec<Uuid>),
    /// The pins of this channel changed.
    LoadPins(Uuid),
}

#[derive(Default)]
pub struct State {
    pub me: Option<CurrentUser>,
    pub guilds: Vec<GuildWithChannels>,
    pub private: Vec<Channel>,
    pub relationships: Vec<Relationship>,
    /// Channel to the last message this account has read.
    pub read: HashMap<Uuid, Uuid>,
    pub presences: HashMap<Uuid, PresenceStatus>,
    /// Loaded on demand, per guild.
    pub members: HashMap<Uuid, Vec<Member>>,
    /// Loaded on demand, per channel, oldest first.
    pub messages: HashMap<Uuid, Vec<ChatMessage>>,
    /// Counts device sign-ins and sign-outs, so an open list knows to reload.
    pub devices_revision: u64,
    /// Channel to what each other member has read ("seen by").
    pub reads: HashMap<Uuid, HashMap<Uuid, Uuid>>,
    /// Pinned messages, newest first, for channels that asked for them.
    pub pinned: HashMap<Uuid, Vec<ChatMessage>>,
    typing: HashMap<Uuid, HashMap<Uuid, DateTime<Utc>>>,
}

fn upsert<T>(list: &mut Vec<T>, item: T, id: impl Fn(&T) -> Uuid) {
    match list.iter_mut().find(|other| id(other) == id(&item)) {
        Some(slot) => *slot = item,
        None => list.push(item),
    }
}

fn sort_channels(channels: &mut [Channel]) {
    channels.sort_by_key(|c| (c.position, c.id));
}

/// Channels that carry messages and keys.
fn keyed(channels: &[Channel]) -> Vec<Uuid> {
    channels
        .iter()
        .filter(|c| c.kind != ChannelKind::Category)
        .map(|c| c.id)
        .collect()
}

impl State {
    pub fn my_id(&self) -> Option<Uuid> {
        self.me.as_ref().map(|me| me.id)
    }

    pub fn guild(&self, id: Uuid) -> Option<&GuildWithChannels> {
        self.guilds.iter().find(|g| g.guild.id == id)
    }

    pub fn channel(&self, id: Uuid) -> Option<&Channel> {
        self.guilds
            .iter()
            .flat_map(|g| &g.channels)
            .chain(&self.private)
            .find(|c| c.id == id)
    }

    fn channel_mut(&mut self, id: Uuid) -> Option<&mut Channel> {
        self.guilds
            .iter_mut()
            .flat_map(|g| &mut g.channels)
            .chain(&mut self.private)
            .find(|c| c.id == id)
    }

    /// DMs and group DMs, most recent conversation first.
    pub fn private_by_activity(&self) -> Vec<&Channel> {
        let mut list: Vec<&Channel> = self.private.iter().collect();
        list.sort_by_key(|c| std::cmp::Reverse(c.last_message_id.unwrap_or(c.id)));
        list
    }

    /// Message ids are time ordered, so "newer than read" means unread.
    pub fn unread(&self, channel: &Channel) -> bool {
        channel
            .last_message_id
            .is_some_and(|last| self.read.get(&channel.id).is_none_or(|read| *read < last))
    }

    pub fn guild_unread(&self, guild: &GuildWithChannels) -> bool {
        guild.channels.iter().any(|c| self.unread(c))
    }

    pub fn status(&self, user_id: Uuid) -> PresenceStatus {
        self.presences
            .get(&user_id)
            .copied()
            .unwrap_or(PresenceStatus::Offline)
    }

    pub fn typing_users(&self, channel_id: Uuid, now: DateTime<Utc>) -> Vec<Uuid> {
        let mut users: Vec<Uuid> = self
            .typing
            .get(&channel_id)
            .into_iter()
            .flatten()
            .filter(|(_, at)| (now - **at).num_seconds() < TYPING_SECS)
            .map(|(user, _)| *user)
            .collect();
        users.sort_unstable();
        users
    }

    /// A user this account can see, wherever their profile happens to be.
    pub fn user(&self, id: Uuid) -> Option<&PublicUser> {
        self.members
            .values()
            .flatten()
            .map(|m| &m.user)
            .chain(self.private.iter().flat_map(|c| &c.recipients))
            .chain(self.relationships.iter().map(|r| &r.user))
            .find(|u| u.id == id)
    }

    /// Stores a message of a loaded channel, keeping id order.
    pub fn upsert_message(&mut self, incoming: ChatMessage) {
        let Some(list) = self.messages.get_mut(&incoming.message.channel_id) else {
            return;
        };
        match list.binary_search_by_key(&incoming.message.id, |m| m.message.id) {
            Ok(at) => list[at] = incoming,
            Err(at) => list.insert(at, incoming),
        }
    }

    /// Where each other member has read to, from `GET read-states`.
    pub fn set_reads(&mut self, channel_id: Uuid, states: &[ReadState]) {
        for read in states {
            self.mark_seen(channel_id, read.user_id, read.last_message_id);
        }
    }

    /// Read positions only move forward, so a late reply cannot undo an event.
    fn mark_seen(&mut self, channel_id: Uuid, user_id: Uuid, message_id: Uuid) {
        let slot = if Some(user_id) == self.my_id() {
            self.read.entry(channel_id).or_insert(message_id)
        } else {
            self.reads
                .entry(channel_id)
                .or_default()
                .entry(user_id)
                .or_insert(message_id)
        };
        *slot = (*slot).max(message_id);
    }

    /// Stores the pin list and corrects the flag on loaded messages.
    pub fn set_pins(&mut self, channel_id: Uuid, pins: Vec<ChatMessage>) {
        for item in self.messages.get_mut(&channel_id).into_iter().flatten() {
            item.message.pinned = pins.iter().any(|p| p.message.id == item.message.id);
        }
        self.pinned.insert(channel_id, pins);
    }

    /// Retries every message of a channel that has no body yet.
    pub fn reopen(&mut self, channel_id: Uuid, open: impl Fn(&Message) -> Option<MessageBody>) {
        // An unloaded channel must stay unloaded, not become an empty one.
        for item in self.messages.get_mut(&channel_id).into_iter().flatten() {
            if item.body.is_none() {
                item.body = open(&item.message);
            }
        }
    }

    fn react(&mut self, channel_id: Uuid, message_id: Uuid, emoji: &str, mine: bool, add: bool) {
        let Some(item) = self
            .messages
            .get_mut(&channel_id)
            .and_then(|list| list.iter_mut().find(|m| m.message.id == message_id))
        else {
            return;
        };
        let reactions = &mut item.message.reactions;
        match reactions.iter_mut().find(|r| r.emoji == emoji) {
            Some(r) if add => {
                r.count += 1;
                r.me |= mine;
            }
            Some(r) => {
                r.count -= 1;
                r.me &= !mine;
            }
            None if add => reactions.push(ReactionCount {
                emoji: emoji.to_owned(),
                count: 1,
                me: mine,
            }),
            None => {}
        }
        reactions.retain(|r| r.count > 0);
    }

    fn update_user(&mut self, user: &PublicUser) {
        let people = self
            .members
            .values_mut()
            .flatten()
            .map(|m| &mut m.user)
            .chain(self.private.iter_mut().flat_map(|c| &mut c.recipients))
            .chain(self.relationships.iter_mut().map(|r| &mut r.user))
            .chain(
                self.messages
                    .values_mut()
                    .flatten()
                    .filter_map(|m| m.message.author.as_mut()),
            );
        for known in people.filter(|known| known.id == user.id) {
            *known = user.clone();
        }
        if let Some(me) = self.me.as_mut().filter(|me| me.id == user.id) {
            me.username.clone_from(&user.username);
            me.display_name.clone_from(&user.display_name);
            me.avatar_blob = user.avatar_blob;
            me.banner_color = user.banner_color;
            me.bio.clone_from(&user.bio);
            me.custom_status.clone_from(&user.custom_status);
        }
    }

    fn put_channel(&mut self, channel: Channel) {
        match channel.guild_id {
            Some(guild_id) => {
                if let Some(guild) = self.guilds.iter_mut().find(|g| g.guild.id == guild_id) {
                    upsert(&mut guild.channels, channel, |c| c.id);
                    sort_channels(&mut guild.channels);
                }
            }
            None => upsert(&mut self.private, channel, |c| c.id),
        }
    }

    pub fn apply(
        &mut self,
        event: ServerEvent,
        open: impl Fn(&Message) -> Option<MessageBody>,
    ) -> Option<Effect> {
        match event {
            ServerEvent::Ready(ready) => {
                self.me = Some(ready.user);
                self.guilds = ready.guilds;
                for guild in &mut self.guilds {
                    sort_channels(&mut guild.channels);
                }
                self.private = ready.private_channels;
                self.relationships = ready.relationships;
                self.read = ready
                    .read_states
                    .into_iter()
                    .map(|r| (r.channel_id, r.last_message_id))
                    .collect();
                self.presences = ready
                    .presences
                    .into_iter()
                    .map(|p| (p.user_id, p.status))
                    .collect();
                // Events were missed while offline: load pages again.
                self.members.clear();
                self.messages.clear();
                self.typing.clear();
                self.reads.clear();
                self.pinned.clear();
                self.devices_revision += 1;
            }
            ServerEvent::Resync => {
                self.members.clear();
                self.messages.clear();
                self.reads.clear();
                self.pinned.clear();
                self.devices_revision += 1;
            }
            ServerEvent::MessageCreate(message) => {
                let channel_id = message.channel_id;
                let author = message.author.as_ref().map(|a| a.id);
                if let Some(channel) = self.channel_mut(channel_id) {
                    channel.last_message_id = channel.last_message_id.max(Some(message.id));
                }
                if author.is_some() && author == self.my_id() {
                    self.read.insert(channel_id, message.id);
                }
                if let (Some(typing), Some(author)) = (self.typing.get_mut(&channel_id), author) {
                    typing.remove(&author);
                }
                let body = open(&message);
                let sync = body.is_none() && message.epoch.is_some();
                self.upsert_message(ChatMessage {
                    message: *message,
                    body,
                });
                return sync.then_some(Effect::SyncKeys(channel_id));
            }
            ServerEvent::MessageUpdate(message) => {
                let body = open(&message);
                let channel_id = message.channel_id;
                let sync = body.is_none() && message.epoch.is_some();
                // Only messages already shown: an old edit must not appear
                // out of place in a partial history.
                let known = self
                    .messages
                    .get(&channel_id)
                    .is_some_and(|l| l.iter().any(|m| m.message.id == message.id));
                if known {
                    self.upsert_message(ChatMessage {
                        message: *message,
                        body,
                    });
                }
                return (known && sync).then_some(Effect::SyncKeys(channel_id));
            }
            ServerEvent::MessageDelete(gone) => {
                for list in [
                    self.messages.get_mut(&gone.channel_id),
                    self.pinned.get_mut(&gone.channel_id),
                ]
                .into_iter()
                .flatten()
                {
                    list.retain(|m| m.message.id != gone.id);
                }
            }
            ServerEvent::ReactionAdd(r) => {
                let mine = Some(r.user_id) == self.my_id();
                self.react(r.channel_id, r.message_id, &r.emoji, mine, true);
            }
            ServerEvent::ReactionRemove(r) => {
                let mine = Some(r.user_id) == self.my_id();
                self.react(r.channel_id, r.message_id, &r.emoji, mine, false);
            }
            ServerEvent::ReadStateUpdate(read) => {
                self.mark_seen(read.channel_id, read.user_id, read.last_message_id);
            }
            ServerEvent::PinsUpdate(pins) => return Some(Effect::LoadPins(pins.channel_id)),
            ServerEvent::TypingStart(t) => {
                if Some(t.user_id) != self.my_id() {
                    self.typing
                        .entry(t.channel_id)
                        .or_default()
                        .insert(t.user_id, t.at);
                }
            }
            ServerEvent::PresenceUpdate(p) => {
                self.presences.insert(p.user_id, p.status);
            }
            ServerEvent::GuildCreate(guild) => {
                let mut guild = *guild;
                sort_channels(&mut guild.channels);
                upsert(&mut self.guilds, guild, |g| g.guild.id);
            }
            ServerEvent::GuildUpdate(updated) => {
                if let Some(g) = self.guilds.iter_mut().find(|g| g.guild.id == updated.id) {
                    g.guild = updated;
                }
            }
            ServerEvent::GuildDelete(gone) => {
                if let Some(guild) = self.guild(gone.id) {
                    for id in keyed(&guild.channels) {
                        self.messages.remove(&id);
                    }
                }
                self.guilds.retain(|g| g.guild.id != gone.id);
                self.members.remove(&gone.id);
            }
            ServerEvent::ChannelCreate(channel) => self.put_channel(*channel),
            ServerEvent::ChannelUpdate(channel) => {
                // A group DM that lost a recipient needs a new key.
                let shrank = channel.guild_id.is_none()
                    && self.channel(channel.id).is_some_and(|old| {
                        old.recipients
                            .iter()
                            .any(|u| channel.recipients.iter().all(|n| n.id != u.id))
                    });
                let id = channel.id;
                self.put_channel(*channel);
                return Some(if shrank {
                    Effect::NewEpoch(vec![id])
                } else {
                    Effect::ShareKeys(vec![id])
                });
            }
            ServerEvent::ChannelDelete(channel) => {
                for guild in &mut self.guilds {
                    guild.channels.retain(|c| c.id != channel.id);
                }
                self.private.retain(|c| c.id != channel.id);
                self.messages.remove(&channel.id);
            }
            ServerEvent::MemberAdd(member) | ServerEvent::MemberUpdate(member) => {
                let guild_id = member.guild_id;
                let someone_else = Some(member.user.id) != self.my_id();
                if let Some(list) = self.members.get_mut(&guild_id) {
                    upsert(list, *member, |m| m.user.id);
                }
                if someone_else {
                    return self
                        .guild(guild_id)
                        .map(|g| Effect::ShareKeys(keyed(&g.channels)));
                }
            }
            ServerEvent::MemberRemove(gone) => {
                if let Some(list) = self.members.get_mut(&gone.guild_id) {
                    list.retain(|m| m.user.id != gone.user_id);
                }
                if Some(gone.user_id) != self.my_id() {
                    return self
                        .guild(gone.guild_id)
                        .map(|g| Effect::NewEpoch(keyed(&g.channels)));
                }
            }
            ServerEvent::RelationshipAdd(relationship) => {
                upsert(&mut self.relationships, *relationship, |r| r.user.id);
            }
            ServerEvent::RelationshipRemove(gone) => {
                self.relationships.retain(|r| r.user.id != gone.user_id);
            }
            ServerEvent::UserUpdate(user) => self.update_user(&user),
            ServerEvent::AccountUpdate(user) => self.me = Some(*user),
            ServerEvent::DevicesUpdate => self.devices_revision += 1,
            ServerEvent::ChannelKeysUpdate(update) => {
                if let Some(channel) = self.channel_mut(update.channel_id) {
                    channel.key_epoch = update.epoch.max(channel.key_epoch);
                }
                return Some(Effect::SyncKeys(update.channel_id));
            }
            // Calls and device grants have no UI yet.
            ServerEvent::HeartbeatAck(_)
            | ServerEvent::VoiceStateUpdate(_)
            | ServerEvent::VaultGrantRequest(_)
            | ServerEvent::Signal(_)
            | ServerEvent::Error(_) => {}
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use bu_proto::chat::MessageKind;
    use bu_proto::gateway::ReactionEvent;

    use super::*;

    fn channel(id: Uuid) -> Channel {
        Channel {
            id,
            guild_id: None,
            kind: ChannelKind::Dm,
            name: None,
            topic: None,
            parent_id: None,
            position: 0,
            owner_id: None,
            recipients: Vec::new(),
            key_epoch: 1,
            last_message_id: None,
            created_at: Utc::now(),
        }
    }

    fn message(channel_id: Uuid) -> Message {
        Message {
            id: Uuid::now_v7(),
            channel_id,
            author: None,
            kind: MessageKind::User,
            content: String::new(),
            epoch: Some(1),
            attachments: Vec::new(),
            reply_to: None,
            reactions: Vec::new(),
            pinned: false,
            edited_at: None,
            created_at: Utc::now(),
            nonce: None,
        }
    }

    #[test]
    fn messages_mark_unread_stay_ordered_and_count_reactions() {
        let id = Uuid::now_v7();
        let mut state = State {
            private: vec![channel(id)],
            ..State::default()
        };
        state.messages.insert(id, Vec::new());
        let first = message(id);
        let second = message(id);

        let effect = state.apply(ServerEvent::MessageCreate(Box::new(second.clone())), |_| {
            None
        });
        assert_eq!(effect, Some(Effect::SyncKeys(id)));
        state.apply(ServerEvent::MessageCreate(Box::new(first.clone())), |_| {
            None
        });
        // A repeat (REST reply, then the gateway echo) stays one message.
        state.apply(ServerEvent::MessageCreate(Box::new(first.clone())), |_| {
            None
        });
        let ids: Vec<Uuid> = state.messages[&id].iter().map(|m| m.message.id).collect();
        assert_eq!(ids, [first.id, second.id]);

        assert!(state.unread(&state.private[0]));
        state.read.insert(id, second.id);
        assert!(!state.unread(&state.private[0]));

        let react = ReactionEvent {
            channel_id: id,
            message_id: first.id,
            user_id: Uuid::now_v7(),
            emoji: "👍".into(),
        };
        state.apply(ServerEvent::ReactionAdd(react.clone()), |_| None);
        assert_eq!(state.messages[&id][0].message.reactions[0].count, 1);
        state.apply(ServerEvent::ReactionRemove(react), |_| None);
        assert!(state.messages[&id][0].message.reactions.is_empty());
    }
}
