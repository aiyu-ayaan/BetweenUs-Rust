//! The signed-in layout (UI.md §3): server rail, channel sidebar, main pane
//! and member list.

use std::collections::HashSet;

use bu_client::State;
use bu_client::proto::chat::{Channel, ChannelKind};
use bu_client::proto::gateway::PresenceStatus;
use bu_client::proto::users::RelationshipKind;
use dioxus::prelude::*;
use uuid::Uuid;

use super::chat::ChatView;
use super::friends::Friends;
use super::members::Members;
use super::modals::{Confirm, Modal, ModalHost};
use super::settings::Settings;
use super::{Avatar, Icon, IconButton, Logo, Svg, display_name, status_label};
use crate::app::{self, use_app};

/// The member list: following the screen width until toggled.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MemberPane {
    Auto,
    Closed,
    Open,
}

/// A DM is named after the people in it.
pub fn channel_title(state: &State, channel: &Channel) -> String {
    if let Some(name) = &channel.name {
        return name.clone();
    }
    let me = state.my_id();
    let others: Vec<String> = channel
        .recipients
        .iter()
        .filter(|u| Some(u.id) != me)
        .map(display_name)
        .collect();
    if others.is_empty() {
        "Empty conversation".to_owned()
    } else {
        others.join(", ")
    }
}

/// The other person of a one-to-one DM.
pub fn dm_partner(state: &State, channel: &Channel) -> Option<Uuid> {
    (channel.kind == ChannelKind::Dm)
        .then(|| {
            channel
                .recipients
                .iter()
                .map(|u| u.id)
                .find(|id| Some(*id) != state.my_id())
        })
        .flatten()
}

#[component]
pub fn Shell() -> Element {
    let mut app = use_app();
    use_future(move || app::connect(app));
    let pane = use_signal(|| MemberPane::Auto);

    // Fall back when the selected server or channel no longer exists.
    let (guild, channel, kind) = {
        let view = (app.view)();
        let state = app.state.read();
        let guild = view.guild.and_then(|id| state.guild(id));
        let channel = match guild {
            Some(guild) => view
                .channel
                .and_then(|id| guild.channels.iter().find(|c| c.id == id))
                .or_else(|| guild.channels.iter().find(|c| c.kind == ChannelKind::Text)),
            None => view
                .channel
                .and_then(|id| state.private.iter().find(|c| c.id == id)),
        };
        (
            guild.map(|g| g.guild.id),
            channel.map(|c| c.id),
            channel.map(|c| c.kind),
        )
    };
    let has_members = guild.is_some() || kind == Some(ChannelKind::GroupDm);
    let drawer = (app.drawer)();
    let pane_class = match pane() {
        MemberPane::Auto => "",
        MemberPane::Closed => "members-closed",
        MemberPane::Open => "members-open",
    };

    rsx! {
        div { class: if drawer { "shell drawer-open {pane_class}" } else { "shell {pane_class}" },
            a { class: "skip", href: "#main", "Skip to messages" }
            div { class: "nav",
                Rail { selected: guild }
                aside { class: "sidebar", "aria-label": "Channels",
                    match guild {
                        Some(id) => rsx! { GuildSidebar { guild: id, selected: channel } },
                        None => rsx! { HomeSidebar { selected: channel } },
                    }
                    UserPanel {}
                }
            }
            if drawer {
                button {
                    class: "scrim",
                    r#type: "button",
                    "aria-label": "Close navigation",
                    onclick: move |_| app.drawer.set(false),
                }
            }
            main { class: "main", id: "main", tabindex: "-1",
                if !(app.connected)() {
                    p { class: "offline", role: "status", "Connecting to the server" }
                }
                match (channel, kind) {
                    (Some(_), Some(ChannelKind::Voice)) => rsx! { VoicePlaceholder {} },
                    // Keyed, so each channel gets fresh scroll and edit state.
                    (Some(id), _) => rsx! {
                        for id in [id] {
                            ChatView { key: "{id}", channel_id: id, pane, has_members }
                        }
                    },
                    (None, _) => match guild {
                        Some(_) => rsx! { EmptyGuild {} },
                        None => rsx! { Friends {} },
                    },
                }
            }
            if has_members && channel.is_some() {
                Members { guild, channel }
            }
            ModalHost {}
            if (app.settings)() {
                Settings {}
            }
        }
    }
}

#[component]
pub fn MenuButton() -> Element {
    let mut app = use_app();
    rsx! {
        IconButton {
            icon: Icon::Menu,
            label: "Open navigation",
            class: "menu-button",
            onclick: move |_| app.drawer.set(true),
        }
    }
}

#[component]
fn VoicePlaceholder() -> Element {
    rsx! {
        header { class: "bar", MenuButton {} h1 { "Voice channel" } }
        div { class: "empty",
            Svg { icon: Icon::Volume, size: 48 }
            h2 { "Calls are not built yet" }
            p { "Voice, video and screen share arrive with peer-to-peer media." }
        }
    }
}

#[component]
fn EmptyGuild() -> Element {
    rsx! {
        header { class: "bar", MenuButton {} h1 { "No text channels" } }
        div { class: "empty",
            Svg { icon: Icon::Hash, size: 48 }
            h2 { "This server has no text channel" }
            p { "The owner can create one from the server menu." }
        }
    }
}

#[component]
fn Rail(selected: Option<Uuid>) -> Element {
    let mut app = use_app();
    let (guilds, home_unread) = {
        let state = app.state.read();
        let guilds: Vec<(Uuid, String, bool)> = state
            .guilds
            .iter()
            .map(|g| (g.guild.id, g.guild.name.clone(), state.guild_unread(g)))
            .collect();
        (guilds, state.private.iter().any(|c| state.unread(c)))
    };
    let pill = |active: bool, unread: bool| match (active, unread) {
        (true, _) => "rail-item active",
        (false, true) => "rail-item unread",
        (false, false) => "rail-item",
    };

    rsx! {
        nav { class: "rail", "aria-label": "Servers",
            div { class: pill(selected.is_none(), home_unread),
                button {
                    class: "rail-button rail-home",
                    r#type: "button",
                    title: "Direct messages",
                    "aria-label": if home_unread { "Direct messages, unread" } else { "Direct messages" },
                    "aria-current": selected.is_none().then_some("page"),
                    onclick: move |_| app.view.set(app::View::default()),
                    Logo { size: 30 }
                }
            }
            hr {}
            for (id, name, unread) in guilds {
                div { key: "{id}", class: pill(selected == Some(id), unread),
                    button {
                        class: "rail-button",
                        r#type: "button",
                        title: "{name}",
                        "aria-label": if unread { "{name}, unread" } else { "{name}" },
                        "aria-current": (selected == Some(id)).then_some("page"),
                        onclick: move |_| app.view.set(app::View { guild: Some(id), channel: None }),
                        "{super::initials(&name)}"
                    }
                }
            }
            div { class: "rail-item",
                button {
                    class: "rail-button rail-add",
                    r#type: "button",
                    title: "Add a server",
                    "aria-label": "Add a server",
                    onclick: move |_| app.modal.set(Some(Modal::AddServer)),
                    Svg { icon: Icon::Plus, size: 24 }
                }
            }
        }
    }
}

#[derive(Clone, PartialEq)]
struct ChannelRow {
    id: Uuid,
    name: String,
    voice: bool,
    unread: bool,
}

#[component]
fn GuildSidebar(guild: Uuid, selected: Option<Uuid>) -> Element {
    let mut app = use_app();
    let mut menu = use_signal(|| false);
    let mut collapsed = use_signal(HashSet::<Uuid>::new);
    let Some((name, owner, groups)) = ({
        let state = app.state.read();
        state.guild(guild).map(|g| {
            let row = |c: &Channel| ChannelRow {
                id: c.id,
                name: c.name.clone().unwrap_or_default(),
                voice: c.kind == ChannelKind::Voice,
                unread: state.unread(c),
            };
            let children = |parent: Option<Uuid>| -> Vec<ChannelRow> {
                g.channels
                    .iter()
                    .filter(|c| c.kind != ChannelKind::Category && c.parent_id == parent)
                    .map(row)
                    .collect()
            };
            // Channels outside any category come first.
            let mut groups = vec![(None, children(None))];
            groups.extend(
                g.channels
                    .iter()
                    .filter(|c| c.kind == ChannelKind::Category)
                    .map(|c| {
                        let heading = (c.id, c.name.clone().unwrap_or_default());
                        (Some(heading), children(Some(c.id)))
                    }),
            );
            let owner = Some(g.guild.owner_id) == state.my_id();
            (g.guild.name.clone(), owner, groups)
        })
    }) else {
        return rsx! {};
    };
    let mut choose = move |modal: Modal| {
        menu.set(false);
        app.modal.set(Some(modal));
    };

    rsx! {
        div { class: "side-head",
            button {
                class: "guild-name",
                r#type: "button",
                "aria-expanded": "{menu}",
                onclick: move |_| menu.toggle(),
                span { "{name}" }
                Svg { icon: if menu() { Icon::X } else { Icon::ChevronDown }, size: 18 }
            }
            if menu() {
                div {
                    class: "menu",
                    onkeydown: move |e| {
                        if e.key() == Key::Escape {
                            menu.set(false);
                        }
                    },
                    button { r#type: "button", autofocus: true, onclick: move |_| choose(Modal::Invite(guild)), "Invite people" }
                    if owner {
                        button { r#type: "button", onclick: move |_| choose(Modal::CreateChannel { guild, parent: None }), "Create channel" }
                        button { r#type: "button", onclick: move |_| choose(Modal::RenameServer(guild)), "Rename server" }
                        button { r#type: "button", class: "danger", onclick: move |_| choose(Modal::Confirm(Confirm::DeleteServer(guild))), "Delete server" }
                    } else {
                        button { r#type: "button", class: "danger", onclick: move |_| choose(Modal::Confirm(Confirm::LeaveServer(guild))), "Leave server" }
                    }
                }
            }
        }
        nav { class: "side-scroll", "aria-label": "{name} channels",
            for (heading, rows) in groups {
                {
                    let id = heading.as_ref().map(|h| h.0);
                    let closed = id.is_some_and(|id| collapsed.read().contains(&id));
                    rsx! {
                        if let Some((id, title)) = heading {
                            div { key: "{id}", class: "category",
                                button {
                                    class: "category-name",
                                    r#type: "button",
                                    "aria-expanded": "{!closed}",
                                    onclick: move |_| {
                                        if !collapsed.write().remove(&id) {
                                            collapsed.write().insert(id);
                                        }
                                    },
                                    Svg { icon: if closed { Icon::ChevronRight } else { Icon::ChevronDown }, size: 12 }
                                    span { "{title}" }
                                }
                                if owner {
                                    IconButton {
                                        icon: Icon::Settings,
                                        label: "Edit category {title}",
                                        size: 14,
                                        class: "row-action",
                                        onclick: move |_| app.modal.set(Some(Modal::EditChannel(id))),
                                    }
                                    IconButton {
                                        icon: Icon::Plus,
                                        label: "Create channel in {title}",
                                        size: 16,
                                        onclick: move |_| app.modal.set(Some(Modal::CreateChannel { guild, parent: Some(id) })),
                                    }
                                }
                            }
                        }
                        // A collapsed category still shows what needs attention.
                        for row in rows.into_iter().filter(|r| !closed || r.unread || selected == Some(r.id)) {
                            div {
                                key: "{row.id}",
                                class: if selected == Some(row.id) { "row selected" } else if row.unread { "row unread" } else { "row" },
                                button {
                                    class: "row-main",
                                    r#type: "button",
                                    "aria-current": (selected == Some(row.id)).then_some("page"),
                                    onclick: move |_| app.open(Some(guild), Some(row.id)),
                                    Svg { icon: if row.voice { Icon::Volume } else { Icon::Hash }, size: 18 }
                                    span { class: "row-label", "{row.name}" }
                                    if row.unread {
                                        span { class: "sr-only", "unread" }
                                    }
                                }
                                if owner {
                                    IconButton {
                                        icon: Icon::Settings,
                                        label: "Edit channel {row.name}",
                                        size: 14,
                                        class: "row-action",
                                        onclick: move |_| app.modal.set(Some(Modal::EditChannel(row.id))),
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

#[derive(Clone, PartialEq)]
struct DmRow {
    id: Uuid,
    title: String,
    subtitle: Option<String>,
    status: Option<PresenceStatus>,
    unread: bool,
}

#[component]
fn HomeSidebar(selected: Option<Uuid>) -> Element {
    let mut app = use_app();
    let (rows, pending) = {
        let state = app.state.read();
        let rows: Vec<DmRow> = state
            .private_by_activity()
            .into_iter()
            .map(|c| {
                let partner = dm_partner(&state, c);
                DmRow {
                    id: c.id,
                    title: channel_title(&state, c),
                    subtitle: (c.kind == ChannelKind::GroupDm)
                        .then(|| format!("{} members", c.recipients.len())),
                    status: partner.map(|id| state.status(id)),
                    unread: state.unread(c),
                }
            })
            .collect();
        let pending = state
            .relationships
            .iter()
            .filter(|r| r.kind == RelationshipKind::PendingIn)
            .count();
        (rows, pending)
    };

    rsx! {
        div { class: "side-head",
            button {
                class: if selected.is_none() { "friends-button selected" } else { "friends-button" },
                r#type: "button",
                onclick: move |_| app.open(None, None),
                Svg { icon: Icon::Users }
                span { "Friends" }
                if pending > 0 {
                    span { class: "badge", "{pending}", span { class: "sr-only", " pending requests" } }
                }
            }
        }
        nav { class: "side-scroll", "aria-label": "Direct messages",
            div { class: "category",
                span { class: "category-name", "Direct messages" }
                IconButton { icon: Icon::Plus, label: "New message", size: 16, onclick: move |_| app.modal.set(Some(Modal::NewDm)) }
            }
            if rows.is_empty() {
                p { class: "side-empty", "No conversations yet. Add a friend, then say hello." }
            }
            for row in rows {
                div {
                    key: "{row.id}",
                    class: if selected == Some(row.id) { "row dm selected" } else if row.unread { "row dm unread" } else { "row dm" },
                    button {
                        class: "row-main",
                        r#type: "button",
                        "aria-current": (selected == Some(row.id)).then_some("page"),
                        onclick: move |_| app.open(None, Some(row.id)),
                        Avatar { id: row.id, name: row.title.clone(), size: 32, status: row.status }
                        span { class: "row-label",
                            "{row.title}"
                            if let Some(subtitle) = &row.subtitle {
                                small { "{subtitle}" }
                            }
                        }
                        if row.unread {
                            span { class: "sr-only", "unread" }
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn UserPanel() -> Element {
    let mut app = use_app();
    let mut menu = use_signal(|| false);
    let Some((id, name, detail)) = app.state.read().me.as_ref().map(|me| {
        let name = me
            .display_name
            .clone()
            .unwrap_or_else(|| me.username.clone());
        let detail = me
            .custom_status
            .clone()
            .unwrap_or_else(|| me.username.clone());
        (me.id, name, detail)
    }) else {
        return rsx! {};
    };
    let status = (app.status)();

    rsx! {
        div { class: "user-panel",
            if menu() {
                div {
                    class: "menu status-menu",
                    onkeydown: move |e| {
                        if e.key() == Key::Escape {
                            menu.set(false);
                        }
                    },
                    for choice in [PresenceStatus::Online, PresenceStatus::Idle, PresenceStatus::Dnd, PresenceStatus::Invisible] {
                        button {
                            r#type: "button",
                            autofocus: choice == status,
                            "aria-pressed": "{choice == status}",
                            onclick: move |_| {
                                app.set_status(choice);
                                menu.set(false);
                            },
                            "{status_label(choice)}"
                        }
                    }
                }
            }
            button {
                class: "user-me",
                r#type: "button",
                title: "Set your status",
                "aria-expanded": "{menu}",
                onclick: move |_| menu.toggle(),
                Avatar { id, name: name.clone(), size: 32, status: Some(status) }
                span { class: "user-names",
                    strong { "{name}" }
                    small { "{detail}" }
                }
            }
            IconButton { icon: Icon::Settings, label: "Settings", onclick: move |_| app.settings.set(true) }
        }
    }
}
