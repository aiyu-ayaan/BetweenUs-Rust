//! Messages of one channel and the composer.

use std::time::Duration;

use bu_client::gateway::sleep;
use bu_client::proto::chat::{ChannelKind, HistoryQuery, MessageKind, ReadState};
use bu_client::proto::gateway::ClientFrame;
use bu_client::{ChatMessage, MAX_FILE_BYTES, Method, State, segment};
use chrono::{DateTime, Local, TimeDelta, Utc};
use dioxus::prelude::*;
use uuid::Uuid;

use super::files::{Attachment, File};
use super::modals::{Confirm, Modal};
use super::shell::{MemberPane, MenuButton, channel_title, dm_partner};
use super::{Avatar, Icon, IconButton, Svg, display_name, when};
use crate::app::use_app;

const PAGE: i64 = 50;
/// Messages by one author this close together share a header (UI.md §3).
const GROUP_MINUTES: i64 = 7;
const MAX_CHARS: usize = 4000;
const MAX_ATTACHMENTS: usize = 10;
const TYPING_EVERY_SECS: i64 = 8;
const REACTIONS: [&str; 8] = ["👍", "❤️", "😂", "🎉", "😮", "😢", "👀", "✅"];

/// What one message row shows. Rows re-render only when this changes.
#[derive(Clone, PartialEq)]
struct Row {
    id: Uuid,
    author: Option<Uuid>,
    name: String,
    at: DateTime<Utc>,
    system: bool,
    /// `None` while no key opens the message.
    text: Option<String>,
    files: Vec<File>,
    edited: bool,
    reply: Option<(String, String)>,
    reactions: Vec<(String, i64, bool)>,
    day: Option<String>,
    grouped: bool,
    mine: bool,
    deletable: bool,
    pinned: bool,
    /// Members whose reading stops at this message.
    seen: Vec<(Uuid, String)>,
}

fn rows(state: &State, channel_id: Uuid, moderator: bool) -> Vec<Row> {
    let Some(list) = state.messages.get(&channel_id) else {
        return Vec::new();
    };
    let me = state.my_id();
    let name_of = |item: &ChatMessage| {
        item.message
            .author
            .as_ref()
            .map_or_else(|| "Deleted account".to_owned(), display_name)
    };
    let mut previous: Option<&ChatMessage> = None;
    list.iter()
        .map(|item| {
            let message = &item.message;
            let author = message.author.as_ref().map(|a| a.id);
            let date = message.created_at.with_timezone(&Local).date_naive();
            let new_day = previous
                .is_none_or(|p| p.message.created_at.with_timezone(&Local).date_naive() != date);
            let grouped = !new_day
                && message.reply_to.is_none()
                && previous.is_some_and(|p| {
                    p.message.author.as_ref().map(|a| a.id) == author
                        && p.message.kind == message.kind
                        && message.created_at - p.message.created_at
                            < TimeDelta::minutes(GROUP_MINUTES)
                });
            previous = Some(item);
            let reply =
                message.reply_to.map(
                    |target| match list.iter().find(|m| m.message.id == target) {
                        Some(original) => (
                            name_of(original),
                            original
                                .body
                                .as_ref()
                                .map_or_else(|| "Encrypted message".to_owned(), |b| b.text.clone()),
                        ),
                        None => (String::new(), "An earlier message".to_owned()),
                    },
                );
            let mine = author.is_some() && author == me;
            Row {
                id: message.id,
                author,
                name: name_of(item),
                at: message.created_at,
                system: message.kind == MessageKind::System,
                text: item.body.as_ref().map(|b| b.text.clone()),
                files: item
                    .body
                    .iter()
                    .flat_map(|b| &b.attachments)
                    .map(|f| File(f.clone()))
                    .collect(),
                edited: message.edited_at.is_some(),
                reply,
                reactions: message
                    .reactions
                    .iter()
                    .map(|r| (r.emoji.clone(), r.count, r.me))
                    .collect(),
                day: new_day.then(|| date.format("%-d %B %Y").to_string()),
                grouped,
                mine,
                deletable: mine || moderator,
                pinned: message.pinned,
                seen: seen_here(state, channel_id, message.id, author),
            }
        })
        .collect()
}

/// Who has read up to exactly this message, leaving out its author.
fn seen_here(
    state: &State,
    channel_id: Uuid,
    message_id: Uuid,
    author: Option<Uuid>,
) -> Vec<(Uuid, String)> {
    let mut seen: Vec<(Uuid, String)> = state
        .reads
        .get(&channel_id)
        .into_iter()
        .flatten()
        .filter(|(user, read)| **read == message_id && Some(**user) != author)
        .filter_map(|(user, _)| state.user(*user).map(|u| (*user, display_name(u))))
        .collect();
    seen.sort_by(|a, b| a.1.cmp(&b.1));
    seen
}

#[component]
pub fn ChatView(channel_id: Uuid, pane: Signal<MemberPane>, has_members: bool) -> Element {
    let app = use_app();
    let mut pane = pane;
    let reply = use_signal(|| None::<Uuid>);
    let mut loading = use_signal(|| false);
    let mut failed = use_signal(|| None::<String>);

    // Loads on open, and again after a reconnect dropped the pages.
    let mut load = move |before: Option<Uuid>| {
        loading.set(true);
        failed.set(None);
        let client = app.api();
        let mut state = app.state;
        let mut history = app.history;
        if before.is_none() {
            // Present before the request, so live messages are not dropped.
            state.write().messages.entry(channel_id).or_default();
        }
        spawn(async move {
            // Receipts are extra: the page still shows if this fails.
            if before.is_none()
                && let Ok(reads) = client
                    .get::<Vec<ReadState>>(&format!("/api/channels/{channel_id}/read-states"))
                    .await
            {
                state.write().set_reads(channel_id, &reads);
            }
            let query = HistoryQuery {
                before,
                after: None,
                limit: Some(PAGE),
            };
            match client.history(channel_id, &query).await {
                Ok(page) => {
                    let more = page.len() as i64 == PAGE;
                    let mut state = state.write();
                    for item in page {
                        state.upsert_message(item);
                    }
                    history.write().insert(channel_id, more);
                }
                Err(err) => failed.set(Some(err.to_string())),
            }
            loading.set(false);
        });
    };
    use_effect(move || {
        let present = app.state.read().messages.contains_key(&channel_id);
        let loaded = app.history.read().contains_key(&channel_id);
        if (!present || !loaded) && !*loading.peek() && failed.peek().is_none() {
            load(None);
        }
    });

    // Opening a channel reads it.
    // shortcut: also marks read while the window is hidden; check visibility
    // when notifications arrive.
    let mut acked = use_signal(|| None::<Uuid>);
    use_effect(move || {
        let newest = {
            let state = app.state.read();
            state
                .messages
                .get(&channel_id)
                .and_then(|l| l.last())
                .map(|m| {
                    let mine = m.message.author.as_ref().map(|a| a.id) == state.my_id();
                    let behind = state
                        .read
                        .get(&channel_id)
                        .is_none_or(|r| *r < m.message.id);
                    (m.message.id, mine || behind)
                })
        };
        // Sending marks a channel read here but not on the server, so our own
        // newest message is acknowledged too.
        let Some((message_id, true)) = newest else {
            return;
        };
        if *acked.peek() == Some(message_id) || !(app.connected)() {
            return;
        }
        acked.set(Some(message_id));
        let mut state = app.state;
        if state.peek().read.get(&channel_id) != Some(&message_id) {
            state.write().read.insert(channel_id, message_id);
        }
        app.send_frame(ClientFrame::Ack {
            channel_id,
            message_id,
        });
    });

    let Some((title, topic, private, partner, moderator)) = ({
        let state = app.state.read();
        state.channel(channel_id).map(|c| {
            let owner = c
                .guild_id
                .and_then(|g| state.guild(g))
                .is_some_and(|g| Some(g.guild.owner_id) == state.my_id());
            (
                channel_title(&state, c),
                c.topic.clone(),
                matches!(c.kind, ChannelKind::Dm | ChannelKind::GroupDm),
                dm_partner(&state, c),
                owner,
            )
        })
    }) else {
        return rsx! {};
    };
    let list = rows(&app.state.read(), channel_id, moderator);
    let more = app
        .history
        .read()
        .get(&channel_id)
        .copied()
        .unwrap_or(false);
    let oldest = list.first().map(|r| r.id);
    let mut modal = app.modal;

    rsx! {
        header { class: "bar",
            MenuButton {}
            if !private {
                Svg { icon: Icon::Hash }
            }
            h1 { "{title}" }
            if let Some(topic) = topic {
                p { class: "topic", title: "{topic}", "{topic}" }
            }
            div { class: "bar-actions",
                span { class: "encrypted", title: "Messages are encrypted on your device",
                    Svg { icon: Icon::Lock, size: 14 }
                    span { "Encrypted" }
                }
                IconButton {
                    icon: Icon::Pin,
                    label: "Pinned messages",
                    onclick: move |_| modal.set(Some(Modal::Pins(channel_id))),
                }
                if let Some(partner) = partner {
                    IconButton {
                        icon: Icon::Users,
                        label: "View profile",
                        onclick: move |_| modal.set(Some(Modal::Profile { user: partner, guild: None })),
                    }
                }
                if has_members {
                    IconButton {
                        icon: Icon::Users,
                        label: "Toggle member list",
                        class: "wide-only",
                        pressed: pane() != MemberPane::Closed,
                        onclick: move |_| pane.set(if pane() == MemberPane::Closed { MemberPane::Auto } else { MemberPane::Closed }),
                    }
                    IconButton {
                        icon: Icon::Users,
                        label: "Show member list",
                        class: "narrow-only",
                        pressed: pane() == MemberPane::Open,
                        onclick: move |_| pane.set(if pane() == MemberPane::Open { MemberPane::Auto } else { MemberPane::Open }),
                    }
                }
            }
        }
        // `column-reverse` keeps the view pinned to the newest message and
        // holds position when older pages arrive.
        div { class: "messages", tabindex: "0", "aria-label": "Messages in {title}",
            div { class: "messages-inner", role: "log",
                if loading() && list.is_empty() {
                    div { class: "skeleton", role: "status",
                        span { class: "sr-only", "Loading messages" }
                        for i in 0..5 {
                            div { key: "{i}", class: "skeleton-row", span {} span {} }
                        }
                    }
                } else if let Some(message) = failed() {
                    div { class: "empty",
                        p { class: "form-error", role: "alert", "{message}" }
                        button { class: "button", r#type: "button", onclick: move |_| load(None), "Try again" }
                    }
                } else if more {
                    button {
                        class: "button older",
                        r#type: "button",
                        disabled: loading(),
                        onclick: move |_| load(oldest),
                        if loading() { "Loading" } else { "Show earlier messages" }
                    }
                } else {
                    div { class: "intro",
                        h2 { if private { "{title}" } else { "Welcome to #{title}" } }
                        p { "This is the start of the conversation." }
                    }
                }
                for row in list {
                    MessageRow { key: "{row.id}", channel_id, row, reply }
                }
            }
        }
        TypingLine { channel_id }
        Composer { channel_id, title: title.clone(), private, reply }
    }
}

/// A run of message text, or a web address inside it.
#[derive(Debug, PartialEq, Eq)]
enum Part<'a> {
    Plain(&'a str),
    Link(&'a str),
}

/// Splits out `http` and `https` addresses. Nothing else becomes a link, so no
/// message can inject markup or a script address.
fn parts(text: &str) -> Vec<Part<'_>> {
    let mut found = Vec::new();
    let mut plain = 0;
    let mut at = 0;
    for piece in text.split_inclusive(char::is_whitespace) {
        let word = piece.trim_end();
        if word.starts_with("https://") || word.starts_with("http://") {
            if plain < at {
                found.push(Part::Plain(&text[plain..at]));
            }
            found.push(Part::Link(word));
            plain = at + word.len();
        }
        at += piece.len();
    }
    if plain < text.len() {
        found.push(Part::Plain(&text[plain..]));
    }
    found
}

#[component]
fn Linked(text: String) -> Element {
    rsx! {
        for (i, part) in parts(&text).into_iter().enumerate() {
            match part {
                Part::Plain(run) => rsx! { span { key: "{i}", "{run}" } },
                Part::Link(url) => rsx! {
                    a { key: "{i}", href: "{url}", target: "_blank", rel: "noopener noreferrer", "{url}" }
                },
            }
        }
    }
}

#[component]
fn MessageRow(channel_id: Uuid, row: Row, reply: Signal<Option<Uuid>>) -> Element {
    let app = use_app();
    let mut reply = reply;
    let mut editing = use_signal(|| None::<String>);
    let mut picking = use_signal(|| false);
    let id = row.id;
    let author = row.author;
    let guild = app
        .state
        .peek()
        .channel(channel_id)
        .and_then(|c| c.guild_id);
    let mut modal = app.modal;

    let react = move |emoji: String, mine: bool| {
        picking.set(false);
        let client = app.api();
        let path = format!(
            "/api/channels/{channel_id}/messages/{id}/reactions/{}",
            segment(&emoji)
        );
        // The gateway echoes the change, which updates the count.
        let method = if mine { Method::DELETE } else { Method::PUT };
        app.run(async move { client.act(method, &path, None).await });
    };
    let mut save = move || {
        let Some(text) = editing.peek().clone() else {
            return;
        };
        let text = text.trim().to_owned();
        if text.is_empty() {
            modal.set(Some(Modal::Confirm(Confirm::DeleteMessage {
                channel: channel_id,
                message: id,
            })));
            return;
        }
        let current = app
            .state
            .peek()
            .messages
            .get(&channel_id)
            .and_then(|l| l.iter().find(|m| m.message.id == id).cloned());
        editing.set(None);
        if let Some(current) = current {
            let client = app.api();
            let mut state = app.state;
            app.run(async move {
                let updated = client.edit_text(&current, &text).await?;
                state.write().upsert_message(updated);
                Ok(())
            });
        }
    };
    let profile = move |_| {
        if let Some(user) = author {
            modal.set(Some(Modal::Profile { user, guild }));
        }
    };

    let pin = move |pinned: bool| {
        let client = app.api();
        let path = format!("/api/channels/{channel_id}/pins/{id}");
        // The gateway reports the change, which updates the flag.
        let method = if pinned { Method::DELETE } else { Method::PUT };
        app.run(async move { client.act(method, &path, None).await });
    };

    rsx! {
        if let Some(day) = &row.day {
            div { class: "day", span { "{day}" } }
        }
        if row.system {
            p { class: "system", "{row.name} {row.text.clone().unwrap_or_default()}" }
        } else {
            article { class: if row.grouped { "message grouped" } else { "message" }, tabindex: "0",
                if let Some((name, snippet)) = &row.reply {
                    div { class: "quote",
                        Svg { icon: Icon::Reply, size: 14 }
                        strong { "{name}" }
                        span { "{snippet}" }
                    }
                }
                div { class: "message-gutter",
                    if row.grouped {
                        time { {row.at.with_timezone(&Local).format("%H:%M").to_string()} }
                    } else {
                        button { class: "avatar-button", r#type: "button", "aria-label": "Profile of {row.name}", onclick: profile,
                            Avatar { id: author.unwrap_or_default(), name: row.name.clone() }
                        }
                    }
                }
                div { class: "message-body",
                    if row.pinned {
                        small { class: "pinned-mark", Svg { icon: Icon::Pin, size: 12 } " Pinned" }
                    }
                    if !row.grouped {
                        div { class: "message-head",
                            button { class: "author", r#type: "button", onclick: profile, "{row.name}" }
                            time { datetime: "{row.at.to_rfc3339()}", "{when(row.at)}" }
                        }
                    }
                    if let Some(draft) = editing() {
                        div { class: "editor",
                            textarea {
                                "aria-label": "Edit message",
                                autofocus: true,
                                maxlength: "{MAX_CHARS}",
                                value: "{draft}",
                                oninput: move |e| editing.set(Some(e.value())),
                                onkeydown: move |e| {
                                    if e.key() == Key::Escape {
                                        editing.set(None);
                                    } else if e.key() == Key::Enter && !e.modifiers().shift() {
                                        e.prevent_default();
                                        save();
                                    }
                                },
                            }
                            small {
                                "Enter to save, Escape to "
                                button { class: "link", r#type: "button", onclick: move |_| editing.set(None), "cancel" }
                            }
                        }
                    } else {
                        match &row.text {
                            Some(text) => rsx! {
                                div { class: "text",
                                    Linked { text: text.clone() }
                                    if row.edited {
                                        small { class: "edited", " (edited)" }
                                    }
                                }
                            },
                            None => rsx! {
                                div { class: "text locked",
                                    Svg { icon: Icon::Lock, size: 14 }
                                    " This message cannot be opened with the keys you have."
                                }
                            },
                        }
                    }
                    for file in row.files.clone() {
                        Attachment { key: "{file.0.blob_id}", file }
                    }
                    if !row.reactions.is_empty() {
                        div { class: "reactions",
                            for (emoji, count, mine) in row.reactions.clone() {
                                button {
                                    key: "{emoji}",
                                    class: "reaction",
                                    r#type: "button",
                                    "aria-pressed": "{mine}",
                                    "aria-label": "{emoji}, {count}",
                                    onclick: {
                                        let mut react = react;
                                        let emoji = emoji.clone();
                                        move |_| react(emoji.clone(), mine)
                                    },
                                    span { "{emoji}" }
                                    span { "{count}" }
                                }
                            }
                        }
                    }
                    if !row.seen.is_empty() {
                        div {
                            class: "seen",
                            role: "img",
                            "aria-label": "Seen by {seen_names(&row.seen)}",
                            title: "Seen by {seen_names(&row.seen)}",
                            for (user, name) in row.seen.iter().cloned() {
                                Avatar { key: "{user}", id: user, name, size: 16 }
                            }
                        }
                    }
                }
                div { class: "message-tools", role: "toolbar", "aria-label": "Message actions",
                    IconButton { icon: Icon::Smile, label: "Add reaction", size: 18, pressed: picking(), onclick: move |_| picking.toggle() }
                    IconButton { icon: Icon::Reply, label: "Reply", size: 18, onclick: move |_| reply.set(Some(id)) }
                    IconButton {
                        icon: Icon::Pin,
                        label: if row.pinned { "Unpin" } else { "Pin" },
                        size: 18,
                        pressed: row.pinned,
                        onclick: {
                            let pinned = row.pinned;
                            move |_| pin(pinned)
                        },
                    }
                    if row.mine && row.text.is_some() {
                        IconButton {
                            icon: Icon::Pencil,
                            label: "Edit",
                            size: 18,
                            onclick: {
                                let text = row.text.clone();
                                move |_| editing.set(text.clone())
                            },
                        }
                    }
                    if row.deletable {
                        IconButton {
                            icon: Icon::Trash,
                            label: "Delete",
                            size: 18,
                            class: "danger",
                            onclick: move |_| modal.set(Some(Modal::Confirm(Confirm::DeleteMessage { channel: channel_id, message: id }))),
                        }
                    }
                    if picking() {
                        div { class: "picker",
                            for emoji in REACTIONS {
                                button {
                                    key: "{emoji}",
                                    r#type: "button",
                                    "aria-label": "React with {emoji}",
                                    onclick: {
                                        let mut react = react;
                                        let mine = row.reactions.iter().any(|r| r.0 == emoji && r.2);
                                        move |_| react(emoji.to_owned(), mine)
                                    },
                                    "{emoji}"
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn seen_names(seen: &[(Uuid, String)]) -> String {
    let names: Vec<&str> = seen.iter().map(|(_, name)| name.as_str()).collect();
    names.join(", ")
}

#[component]
fn TypingLine(channel_id: Uuid) -> Element {
    let app = use_app();
    // Notices expire by time alone, so look again every so often.
    let mut tick = use_signal(|| 0_u32);
    use_future(move || async move {
        loop {
            sleep(Duration::from_secs(2)).await;
            tick += 1;
        }
    });
    tick();
    let names: Vec<String> = {
        let state = app.state.read();
        state
            .typing_users(channel_id, Utc::now())
            .into_iter()
            .map(|id| {
                state
                    .user(id)
                    .map_or_else(|| "Someone".to_owned(), display_name)
            })
            .collect()
    };
    let text = match names.as_slice() {
        [] => String::new(),
        [one] => format!("{one} is typing"),
        [one, two] => format!("{one} and {two} are typing"),
        _ => "Several people are typing".to_owned(),
    };
    rsx! {
        div { class: "typing", "aria-live": "polite",
            if !text.is_empty() {
                span { class: "typing-dots", "aria-hidden": "true", i {} i {} i {} }
                span { "{text}" }
            }
        }
    }
}

/// A file chosen but not yet sent.
#[derive(Clone, PartialEq)]
struct Pending {
    id: Uuid,
    name: String,
    content_type: String,
    data: std::rc::Rc<[u8]>,
}

#[component]
fn Composer(
    channel_id: Uuid,
    title: String,
    private: bool,
    reply: Signal<Option<Uuid>>,
) -> Element {
    let app = use_app();
    let mut reply = reply;
    let mut drafts = app.drafts;
    let mut typed_at = use_signal(|| None::<DateTime<Utc>>);
    // Chosen files wait here until the message is sent.
    let mut files = use_signal(Vec::<Pending>::new);
    let mut uploading = use_signal(|| false);
    let draft = drafts.read().get(&channel_id).cloned().unwrap_or_default();
    let lines = draft.split('\n').count().min(8);
    let placeholder = if private {
        format!("Message {title}")
    } else {
        format!("Message #{title}")
    };
    let replying = reply().and_then(|id| {
        let state = app.state.read();
        let item = state
            .messages
            .get(&channel_id)?
            .iter()
            .find(|m| m.message.id == id)?;
        item.message.author.as_ref().map(display_name)
    });

    let mut send = move || {
        let text = drafts.peek().get(&channel_id).cloned().unwrap_or_default();
        let text = text.trim().to_owned();
        if (text.is_empty() && files.peek().is_empty()) || *uploading.peek() {
            return;
        }
        typed_at.set(None);
        let reply_to = reply.replace(None);
        let client = app.api();
        let mut state = app.state;
        let attached = files.peek().clone();
        uploading.set(!attached.is_empty());
        // Component-scoped when files are involved: leaving the channel cancels
        // an upload. Plain text must always finish.
        let with_files = !attached.is_empty();
        // With files the words stay in the box until the message is sent, so a
        // cancelled upload loses nothing.
        if !with_files {
            drafts.write().remove(&channel_id);
        }
        let typed = drafts.peek().get(&channel_id).cloned();
        let task = async move {
            let result = async {
                let mut refs = Vec::with_capacity(attached.len());
                for file in &attached {
                    refs.push(
                        client
                            .upload_file(&file.name, &file.content_type, &file.data)
                            .await?,
                    );
                }
                client.send_message(channel_id, &text, refs, reply_to).await
            }
            .await;
            if with_files {
                uploading.set(false);
                if result.is_ok() {
                    files.write().clear();
                    if drafts.peek().get(&channel_id) == typed.as_ref() {
                        drafts.write().remove(&channel_id);
                    }
                }
            }
            match result {
                Ok(item) => {
                    state.write().upsert_message(item);
                    Ok(())
                }
                Err(err) if with_files => Err(err),
                Err(err) => {
                    // The words go back in the box, ahead of anything newer.
                    let mut drafts = drafts.write();
                    let slot = drafts.entry(channel_id).or_default();
                    *slot = if slot.is_empty() {
                        text
                    } else {
                        format!("{text}\n{slot}")
                    };
                    Err(err)
                }
            }
        };
        if with_files {
            spawn(async move {
                if let Err(err) = task.await {
                    app.error(&err);
                }
            });
        } else {
            app.run(task);
        }
    };

    let pick = move |event: FormEvent| async move {
        for file in event.files() {
            let name = file.name();
            let mut toast = app.toast;
            if files.peek().len() >= MAX_ATTACHMENTS {
                toast.set(Some(format!(
                    "A message holds at most {MAX_ATTACHMENTS} files."
                )));
                break;
            }
            if file.size() > MAX_FILE_BYTES {
                toast.set(Some(format!("{name} is larger than 100 MB.")));
                continue;
            }
            match file.read_bytes().await {
                Ok(data) => files.write().push(Pending {
                    id: Uuid::now_v7(),
                    name,
                    content_type: file
                        .content_type()
                        .unwrap_or_else(|| "application/octet-stream".to_owned()),
                    data: data.to_vec().into(),
                }),
                Err(_) => toast.set(Some(format!("{name} could not be read."))),
            }
        }
    };

    rsx! {
        form {
            class: "composer",
            onsubmit: move |e| {
                e.prevent_default();
                send();
            },
            if let Some(name) = replying {
                div { class: "replying",
                    span { "Replying to " strong { "{name}" } }
                    IconButton { icon: Icon::X, label: "Cancel reply", size: 16, onclick: move |_| reply.set(None) }
                }
            }
            if !files.read().is_empty() {
                ul { class: "pending", "aria-label": "Files to send",
                    for file in files() {
                        li { key: "{file.id}",
                            span { class: "file-name", "{file.name}" }
                            IconButton {
                                icon: Icon::X,
                                label: "Remove {file.name}",
                                size: 14,
                                onclick: move |_| files.write().retain(|f| f.id != file.id),
                            }
                        }
                    }
                    if uploading() {
                        li { role: "status", "Encrypting and uploading" }
                    }
                }
            }
            div { class: "composer-row",
                label { class: "attach", title: "Attach files",
                    Svg { icon: Icon::Plus }
                    input {
                        class: "sr-only",
                        r#type: "file",
                        multiple: true,
                        "aria-label": "Attach files",
                        disabled: uploading(),
                        onchange: pick,
                    }
                }
                textarea {
                    "aria-label": "{placeholder}",
                    placeholder: "{placeholder}",
                    rows: "{lines}",
                    maxlength: "{MAX_CHARS}",
                    value: "{draft}",
                    oninput: move |e| {
                        let value = e.value();
                        let now = Utc::now();
                        let due = typed_at
                            .peek()
                            .is_none_or(|at| (now - at).num_seconds() >= TYPING_EVERY_SECS);
                        if due && !value.is_empty() {
                            typed_at.set(Some(now));
                            app.send_frame(ClientFrame::Typing { channel_id });
                        }
                        drafts.write().insert(channel_id, value);
                    },
                    onkeydown: move |e| {
                        if e.key() == Key::Enter && !e.modifiers().shift() && !e.is_composing() {
                            e.prevent_default();
                            send();
                        } else if e.key() == Key::Escape {
                            reply.set(None);
                        }
                    },
                }
                button { class: "send", r#type: "submit", title: "Send", "aria-label": "Send", disabled: uploading() || (draft.trim().is_empty() && files.read().is_empty()),
                    Svg { icon: Icon::Send }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Part, parts};

    #[test]
    fn only_web_addresses_become_links() {
        assert_eq!(
            parts("see https://a.example/x and\njavascript:alert(1)"),
            [
                Part::Plain("see "),
                Part::Link("https://a.example/x"),
                Part::Plain(" and\njavascript:alert(1)"),
            ]
        );
        assert_eq!(parts("hi"), [Part::Plain("hi")]);
        assert!(parts("").is_empty());
    }
}
