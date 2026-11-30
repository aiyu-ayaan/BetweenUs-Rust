//! Every dialog over the main layout.

use std::collections::BTreeSet;

use bu_client::proto::chat::{
    Channel, ChannelKind, CreateChannel, CreateDm, CreateGuild, CreateInvite, Guild, Invite,
    UpdateChannel, UpdateGuild,
};
use bu_client::proto::gateway::ServerEvent;
use bu_client::proto::users::{RelationshipAction, RelationshipKind, UserProfile};
use bu_client::{Method, segment};
use dioxus::prelude::*;
use uuid::Uuid;

use super::friends::{befriend, unfriend};
use super::{Avatar, Dialog, Field, Icon, Svg, display_name, when};
use crate::app::{App, use_app};

const INVITE_DAYS: i64 = 7;
/// A group DM holds ten people, you included.
const MAX_DM_OTHERS: usize = 9;

#[derive(Clone, PartialEq)]
pub enum Modal {
    AddServer,
    CreateChannel { guild: Uuid, parent: Option<Uuid> },
    EditChannel(Uuid),
    Invite(Uuid),
    RenameServer(Uuid),
    NewDm,
    Pins(Uuid),
    Profile { user: Uuid, guild: Option<Uuid> },
    Confirm(Confirm),
}

#[derive(Clone, PartialEq)]
pub enum Confirm {
    DeleteMessage {
        channel: Uuid,
        message: Uuid,
    },
    LeaveServer(Uuid),
    DeleteServer(Uuid),
    DeleteChannel(Uuid),
    Kick {
        guild: Uuid,
        user: Uuid,
        name: String,
    },
}

impl Confirm {
    /// Title, consequence, and the button that does it.
    fn words(&self) -> (String, &'static str, &'static str) {
        match self {
            Self::DeleteMessage { .. } => (
                "Delete message".into(),
                "It is removed for everyone. This cannot be undone.",
                "Delete message",
            ),
            Self::LeaveServer(_) => (
                "Leave server".into(),
                "You need a new invite to come back.",
                "Leave server",
            ),
            Self::DeleteServer(_) => (
                "Delete server".into(),
                "Every channel and message in it is removed for everyone. This cannot be undone.",
                "Delete server",
            ),
            Self::DeleteChannel(_) => (
                "Delete channel".into(),
                "Its messages are removed for everyone. This cannot be undone.",
                "Delete channel",
            ),
            Self::Kick { name, .. } => (
                format!("Remove {name}"),
                "They lose access to this server until invited again.",
                "Remove member",
            ),
        }
    }
}

/// Opens (or reuses) the DM with one person and shows it.
pub fn open_dm(app: App, user: Uuid) {
    create_dm(app, vec![user], None);
}

fn create_dm(mut app: App, recipients: Vec<Uuid>, name: Option<String>) {
    let client = app.api();
    app.modal.set(None);
    app.run(async move {
        let channel: Channel = client
            .post("/api/dms", &CreateDm { recipients, name })
            .await?;
        let id = channel.id;
        let mut state = app.state;
        state
            .write()
            .apply(ServerEvent::ChannelCreate(Box::new(channel)), |_| None);
        app.open(None, Some(id));
        Ok(())
    });
}

#[component]
pub fn ModalHost() -> Element {
    let mut app = use_app();
    let Some(modal) = (app.modal)() else {
        return rsx! {};
    };
    let close = move |()| app.modal.set(None);
    match modal {
        Modal::AddServer => rsx! { AddServer { onclose: close } },
        Modal::CreateChannel { guild, parent } => {
            rsx! { NewChannel { guild, parent, onclose: close } }
        }
        Modal::EditChannel(channel) => {
            rsx! { EditChannel { key: "{channel}", channel, onclose: close } }
        }
        Modal::Invite(guild) => rsx! { InvitePeople { guild, onclose: close } },
        Modal::RenameServer(guild) => rsx! { RenameServer { guild, onclose: close } },
        Modal::NewDm => rsx! { NewDm { onclose: close } },
        Modal::Pins(channel) => rsx! { Pins { key: "{channel}", channel, onclose: close } },
        Modal::Profile { user, guild } => {
            rsx! { Profile { key: "{user}", user, guild, onclose: close } }
        }
        Modal::Confirm(confirm) => rsx! { ConfirmDialog { confirm, onclose: close } },
    }
}

#[component]
fn AddServer(onclose: EventHandler<()>) -> Element {
    let mut app = use_app();
    let mut name = use_signal(String::new);
    let mut invite = use_signal(String::new);

    let create = move |e: FormEvent| {
        e.prevent_default();
        let name = name.peek().trim().to_owned();
        if name.is_empty() {
            return;
        }
        let client = app.api();
        app.modal.set(None);
        app.run(async move {
            let guild: Guild = client
                .post(
                    "/api/guilds",
                    &CreateGuild {
                        name,
                        icon_blob: None,
                    },
                )
                .await?;
            app.open(Some(guild.id), None);
            Ok(())
        });
    };
    let join = move |e: FormEvent| {
        e.prevent_default();
        // A whole invite link works too: the code is its last part.
        let code = invite
            .peek()
            .trim()
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_owned();
        if code.is_empty() {
            return;
        }
        let client = app.api();
        app.modal.set(None);
        app.run(async move {
            let guild: Guild = client
                .post(&format!("/api/invites/{}", segment(&code)), &())
                .await?;
            app.open(Some(guild.id), None);
            Ok(())
        });
    };

    rsx! {
        Dialog { title: "Add a server", onclose,
            form { class: "form", onsubmit: join,
                h3 { "Join with an invite" }
                Field { label: "Invite code", value: invite(), required: true, autofocus: true, oninput: move |v| invite.set(v) }
                button { class: "button primary", r#type: "submit", "Join server" }
            }
            form { class: "form divided", onsubmit: create,
                h3 { "Or create your own" }
                Field { label: "Server name", value: name(), required: true, max: 100, oninput: move |v| name.set(v) }
                button { class: "button", r#type: "submit", "Create server" }
            }
        }
    }
}

#[component]
fn NewChannel(guild: Uuid, parent: Option<Uuid>, onclose: EventHandler<()>) -> Element {
    let mut app = use_app();
    let mut name = use_signal(String::new);
    let mut topic = use_signal(String::new);
    let mut kind = use_signal(|| ChannelKind::Text);
    let mut category = use_signal(|| parent);
    let categories: Vec<(Uuid, String)> = app
        .state
        .read()
        .guild(guild)
        .into_iter()
        .flat_map(|g| &g.channels)
        .filter(|c| c.kind == ChannelKind::Category)
        .map(|c| (c.id, c.name.clone().unwrap_or_default()))
        .collect();

    let submit = move |e: FormEvent| {
        e.prevent_default();
        let kind = *kind.peek();
        let name = name.peek().trim().to_owned();
        if name.is_empty() {
            return;
        }
        let topic = topic.peek().trim().to_owned();
        let body = CreateChannel {
            name,
            kind,
            parent_id: category.peek().filter(|_| kind != ChannelKind::Category),
            topic: (kind == ChannelKind::Text && !topic.is_empty()).then_some(topic),
            position: None,
        };
        let client = app.api();
        app.modal.set(None);
        app.run(async move {
            let channel: Channel = client
                .post(&format!("/api/guilds/{guild}/channels"), &body)
                .await?;
            if channel.kind == ChannelKind::Text {
                app.open(Some(guild), Some(channel.id));
            }
            Ok(())
        });
    };

    rsx! {
        Dialog { title: "Create channel", onclose,
            form { class: "form", onsubmit: submit,
                fieldset { class: "choices",
                    legend { "Type" }
                    for (choice, label, icon) in [
                        (ChannelKind::Text, "Text", Icon::Hash),
                        (ChannelKind::Voice, "Voice", Icon::Volume),
                        (ChannelKind::Category, "Category", Icon::ChevronDown),
                    ] {
                        label { key: "{label}", class: "choice",
                            input { r#type: "radio", name: "kind", checked: kind() == choice, onchange: move |_| kind.set(choice) }
                            Svg { icon, size: 18 }
                            span { "{label}" }
                        }
                    }
                }
                Field { label: "Name", value: name(), required: true, autofocus: true, max: 100, oninput: move |v| name.set(v) }
                if kind() == ChannelKind::Text {
                    Field { label: "Topic", value: topic(), max: 1024, oninput: move |v| topic.set(v) }
                }
                if kind() != ChannelKind::Category && !categories.is_empty() {
                    label { class: "field",
                        span { class: "field-label", "Category" }
                        select {
                            onchange: move |e| category.set(Uuid::parse_str(&e.value()).ok()),
                            option { value: "", selected: category().is_none(), "No category" }
                            for (id, label) in categories {
                                option { key: "{id}", value: "{id}", selected: category() == Some(id), "{label}" }
                            }
                        }
                    }
                }
                button { class: "button primary", r#type: "submit", "Create channel" }
            }
        }
    }
}

#[component]
fn EditChannel(channel: Uuid, onclose: EventHandler<()>) -> Element {
    let mut app = use_app();
    let current = app.state.peek().channel(channel).cloned();
    let initial_name = current
        .as_ref()
        .and_then(|c| c.name.clone())
        .unwrap_or_default();
    let initial_topic = current
        .as_ref()
        .and_then(|c| c.topic.clone())
        .unwrap_or_default();
    let text = current.is_some_and(|c| c.kind == ChannelKind::Text);
    let mut name = use_signal(|| initial_name);
    let mut topic = use_signal(|| initial_topic);

    let submit = move |e: FormEvent| {
        e.prevent_default();
        let new_name = name.peek().trim().to_owned();
        if new_name.is_empty() {
            return;
        }
        let new_topic = topic.peek().trim().to_owned();
        let body = UpdateChannel {
            name: Some(new_name),
            topic: text.then(|| (!new_topic.is_empty()).then_some(new_topic)),
            ..UpdateChannel::default()
        };
        let client = app.api();
        app.modal.set(None);
        app.run(async move {
            let _: Channel = client
                .patch(&format!("/api/channels/{channel}"), &body)
                .await?;
            Ok(())
        });
    };

    rsx! {
        Dialog { title: "Edit channel", onclose,
            form { class: "form", onsubmit: submit,
                Field { label: "Name", value: name(), required: true, autofocus: true, max: 100, oninput: move |v| name.set(v) }
                if text {
                    Field { label: "Topic", value: topic(), max: 1024, oninput: move |v| topic.set(v) }
                }
                button { class: "button primary", r#type: "submit", "Save changes" }
                button {
                    class: "button danger-outline",
                    r#type: "button",
                    onclick: move |_| app.modal.set(Some(Modal::Confirm(Confirm::DeleteChannel(channel)))),
                    "Delete channel"
                }
            }
        }
    }
}

#[component]
fn InvitePeople(guild: Uuid, onclose: EventHandler<()>) -> Element {
    let app = use_app();
    let mut copied = use_signal(|| false);
    let invite = use_resource(move || async move {
        let body = CreateInvite {
            max_uses: None,
            max_age_secs: Some(INVITE_DAYS * 24 * 3600),
        };
        app.api()
            .post::<Invite>(&format!("/api/guilds/{guild}/invites"), &body)
            .await
            .map(|i| i.code)
            .map_err(|e| e.to_string())
    });

    rsx! {
        Dialog { title: "Invite people", onclose,
            match invite() {
                None => rsx! { p { class: "muted", role: "status", "Creating an invite" } },
                Some(Err(message)) => rsx! { p { class: "form-error", role: "alert", "{message}" } },
                Some(Ok(code)) => rsx! {
                    p { class: "muted", "Share this code. It works for {INVITE_DAYS} days." }
                    div { class: "copy-row",
                        input { readonly: true, value: "{code}", "aria-label": "Invite code" }
                        button {
                            class: "button primary",
                            r#type: "button",
                            autofocus: true,
                            onclick: move |_| {
                                // JSON text is a safe script literal.
                                let text = serde_json::to_string(&code).expect("string serializes");
                                document::eval(&format!("navigator.clipboard.writeText({text})"));
                                copied.set(true);
                            },
                            Svg { icon: Icon::Copy, size: 16 }
                            if copied() { "Copied" } else { "Copy" }
                        }
                    }
                },
            }
        }
    }
}

#[component]
fn RenameServer(guild: Uuid, onclose: EventHandler<()>) -> Element {
    let mut app = use_app();
    let initial = app
        .state
        .peek()
        .guild(guild)
        .map(|g| g.guild.name.clone())
        .unwrap_or_default();
    let mut name = use_signal(|| initial);
    rsx! {
        Dialog { title: "Rename server", onclose,
            form {
                class: "form",
                onsubmit: move |e| {
                    e.prevent_default();
                    let new = name.peek().trim().to_owned();
                    if new.is_empty() {
                        return;
                    }
                    let client = app.api();
                    app.modal.set(None);
                    app.run(async move {
                        let body = UpdateGuild { name: Some(new), ..UpdateGuild::default() };
                        let _: Guild = client.patch(&format!("/api/guilds/{guild}"), &body).await?;
                        Ok(())
                    });
                },
                Field { label: "Server name", value: name(), required: true, autofocus: true, max: 100, oninput: move |v| name.set(v) }
                button { class: "button primary", r#type: "submit", "Save changes" }
            }
        }
    }
}

#[component]
fn NewDm(onclose: EventHandler<()>) -> Element {
    let app = use_app();
    let mut chosen = use_signal(BTreeSet::<Uuid>::new);
    let mut name = use_signal(String::new);
    let friends: Vec<(Uuid, String)> = app
        .state
        .read()
        .relationships
        .iter()
        .filter(|r| r.kind == RelationshipKind::Friend)
        .map(|r| (r.user.id, display_name(&r.user)))
        .collect();
    let count = chosen.read().len();

    rsx! {
        Dialog { title: "New message", onclose,
            if friends.is_empty() {
                p { class: "muted", "Add a friend first, then start a conversation here." }
            } else {
                form {
                    class: "form",
                    onsubmit: move |e| {
                        e.prevent_default();
                        let recipients: Vec<Uuid> = chosen.peek().iter().copied().collect();
                        if recipients.is_empty() {
                            return;
                        }
                        let title = name.peek().trim().to_owned();
                        let group = (recipients.len() > 1 && !title.is_empty()).then_some(title);
                        create_dm(app, recipients, group);
                    },
                    fieldset { class: "choices column",
                        legend { "Friends (up to {MAX_DM_OTHERS})" }
                        for (id, label) in friends {
                            label { key: "{id}", class: "choice",
                                input {
                                    r#type: "checkbox",
                                    checked: chosen.read().contains(&id),
                                    disabled: count >= MAX_DM_OTHERS && !chosen.read().contains(&id),
                                    onchange: move |e| {
                                        if e.checked() {
                                            chosen.write().insert(id);
                                        } else {
                                            chosen.write().remove(&id);
                                        }
                                    },
                                }
                                Avatar { id, name: label.clone(), size: 24 }
                                span { "{label}" }
                            }
                        }
                    }
                    if count > 1 {
                        Field { label: "Group name", value: name(), max: 100, oninput: move |v| name.set(v) }
                    }
                    button { class: "button primary", r#type: "submit", disabled: count == 0,
                        if count > 1 { "Create group" } else { "Open conversation" }
                    }
                }
            }
        }
    }
}

/// Id, author, time, and the text if a key opens it.
type Pinned = (Uuid, String, String, Option<String>);

#[component]
fn Pins(channel: Uuid, onclose: EventHandler<()>) -> Element {
    let app = use_app();
    let mut failed = use_signal(|| None::<String>);
    // Loaded once here; the gateway keeps it current afterwards.
    use_future(move || async move {
        let mut state = app.state;
        match app.api().pins(channel).await {
            Ok(pins) => state.write().set_pins(channel, pins),
            Err(err) => failed.set(Some(err.to_string())),
        }
    });
    let pins: Option<Vec<Pinned>> = app.state.read().pinned.get(&channel).map(|list| {
        list.iter()
            .map(|item| {
                let author = item.message.author.as_ref().map(display_name);
                (
                    item.message.id,
                    author.unwrap_or_else(|| "Deleted account".to_owned()),
                    when(item.message.created_at),
                    item.body.as_ref().map(|b| b.text.clone()),
                )
            })
            .collect()
    });

    rsx! {
        Dialog { title: "Pinned messages", onclose,
            if let Some(message) = failed() {
                p { class: "form-error", role: "alert", "{message}" }
            }
            match pins {
                None => rsx! { p { class: "muted", role: "status", "Loading pins" } },
                Some(list) if list.is_empty() => rsx! {
                    p { class: "muted", "Nothing is pinned here. Pin a message from its toolbar." }
                },
                Some(list) => rsx! {
                    ul { class: "pins",
                        for (id, author, at, text) in list {
                            li { key: "{id}",
                                div { class: "message-head",
                                    strong { "{author}" }
                                    time { "{at}" }
                                }
                                match text {
                                    Some(text) => rsx! { p { class: "text", "{text}" } },
                                    None => rsx! { p { class: "muted", "This message cannot be opened with the keys you have." } },
                                }
                                button {
                                    class: "link",
                                    r#type: "button",
                                    onclick: move |_| {
                                        let client = app.api();
                                        let path = format!("/api/channels/{channel}/pins/{id}");
                                        app.run(async move { client.delete(&path).await });
                                    },
                                    "Unpin"
                                }
                            }
                        }
                    }
                },
            }
        }
    }
}

#[component]
fn Profile(user: Uuid, guild: Option<Uuid>, onclose: EventHandler<()>) -> Element {
    let mut app = use_app();
    let profile = use_resource(move || async move {
        app.api()
            .get::<UserProfile>(&format!("/api/users/{user}"))
            .await
            .map_err(|e| e.to_string())
    });
    let (me, can_kick) = {
        let state = app.state.read();
        let me = state.my_id();
        let owner = guild
            .and_then(|g| state.guild(g))
            .is_some_and(|g| Some(g.guild.owner_id) == me);
        (me, owner && me != Some(user))
    };
    // Events keep the relationship current while the dialog is open.
    let relationship = app
        .state
        .read()
        .relationships
        .iter()
        .find(|r| r.user.id == user)
        .map(|r| r.kind);

    rsx! {
        Dialog { title: "Profile", onclose, class: "profile",
            match &*profile.read() {
                None => rsx! { p { class: "muted", role: "status", "Loading profile" } },
                Some(Err(message)) => rsx! { p { class: "form-error", role: "alert", "{message}" } },
                Some(Ok(found)) => {
                    let name = display_name(&found.user);
                    let kicked = name.clone();
                    rsx! {
                        div { class: "profile-head",
                            Avatar { id: user, name: name.clone(), size: 72, status: Some(app.state.read().status(user)) }
                            div {
                                h3 { "{name}" }
                                p { class: "muted", "{found.user.username}" }
                            }
                        }
                        if let Some(status) = &found.user.custom_status {
                            p { "{status}" }
                        }
                        if !found.user.bio.is_empty() {
                            p { class: "bio", "{found.user.bio}" }
                        }
                        if me != Some(user) {
                            p { class: "muted", "Servers in common: {found.mutual_guilds}" }
                            div { class: "actions",
                                if relationship != Some(RelationshipKind::Blocked) {
                                    button { class: "button primary", r#type: "button", onclick: move |_| open_dm(app, user), "Send message" }
                                }
                                match relationship {
                                    None => rsx! {
                                        button { class: "button", r#type: "button", onclick: move |_| befriend(app, user, RelationshipAction::Friend), "Add friend" }
                                    },
                                    Some(RelationshipKind::PendingIn) => rsx! {
                                        button { class: "button", r#type: "button", onclick: move |_| befriend(app, user, RelationshipAction::Friend), "Accept request" }
                                    },
                                    Some(RelationshipKind::Friend) => rsx! {
                                        button { class: "button", r#type: "button", onclick: move |_| unfriend(app, user), "Remove friend" }
                                    },
                                    Some(RelationshipKind::PendingOut) => rsx! {
                                        button { class: "button", r#type: "button", onclick: move |_| unfriend(app, user), "Cancel request" }
                                    },
                                    Some(RelationshipKind::Blocked) => rsx! {
                                        button { class: "button", r#type: "button", onclick: move |_| unfriend(app, user), "Unblock" }
                                    },
                                }
                                if relationship != Some(RelationshipKind::Blocked) {
                                    button { class: "button danger-outline", r#type: "button", onclick: move |_| befriend(app, user, RelationshipAction::Block), "Block" }
                                }
                                if can_kick && let Some(guild) = guild {
                                    button {
                                        class: "button danger-outline",
                                        r#type: "button",
                                        onclick: move |_| app.modal.set(Some(Modal::Confirm(Confirm::Kick { guild, user, name: kicked.clone() }))),
                                        "Remove from server"
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn ConfirmDialog(confirm: Confirm, onclose: EventHandler<()>) -> Element {
    let mut app = use_app();
    let (title, consequence, action) = confirm.words();
    rsx! {
        Dialog { title, onclose,
            p { "{consequence}" }
            div { class: "actions end",
                button { class: "button", r#type: "button", autofocus: true, onclick: move |_| onclose.call(()), "Cancel" }
                button {
                    class: "button danger",
                    r#type: "button",
                    onclick: move |_| {
                        let client = app.api();
                        let me = app.state.peek().my_id().unwrap_or_default();
                        let path = match &confirm {
                            Confirm::DeleteMessage { channel, message } => format!("/api/channels/{channel}/messages/{message}"),
                            Confirm::LeaveServer(guild) => format!("/api/guilds/{guild}/members/{me}"),
                            Confirm::DeleteServer(guild) => format!("/api/guilds/{guild}"),
                            Confirm::DeleteChannel(channel) => format!("/api/channels/{channel}"),
                            Confirm::Kick { guild, user, .. } => format!("/api/guilds/{guild}/members/{user}"),
                        };
                        // The next message here must use a key they never get.
                        if let Confirm::Kick { guild, .. } = &confirm {
                            let channels: Vec<Uuid> = app.state.peek().guild(*guild)
                                .map(|g| g.channels.iter().map(|c| c.id).collect())
                                .unwrap_or_default();
                            client.require_new_epoch(channels);
                        }
                        app.modal.set(None);
                        app.run(async move { client.act(Method::DELETE, &path, None).await });
                    },
                    "{action}"
                }
            }
        }
    }
}
