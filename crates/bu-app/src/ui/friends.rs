//! Home: friends, requests and blocks.

use bu_client::gateway::sleep;
use bu_client::proto::gateway::PresenceStatus;
use bu_client::proto::users::{
    FriendRequestByName, PublicUser, PutRelationship, Relationship, RelationshipAction,
    RelationshipKind,
};
use bu_client::{Method, segment};
use std::time::Duration;

use dioxus::prelude::*;
use uuid::Uuid;

use super::modals::{Modal, open_dm};
use super::shell::MenuButton;
use super::{Avatar, Field, Icon, IconButton, Svg, display_name, status_label};
use crate::app::{App, use_app};

const SEARCH_AFTER_MS: u64 = 300;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Online,
    All,
    Pending,
    Blocked,
    Add,
}

impl Tab {
    fn label(self) -> &'static str {
        match self {
            Self::Online => "Online",
            Self::All => "All",
            Self::Pending => "Pending",
            Self::Blocked => "Blocked",
            Self::Add => "Add friend",
        }
    }

    fn empty(self) -> &'static str {
        match self {
            Self::Online => "No friends are online right now.",
            Self::All => "No friends yet. Add someone by their username.",
            Self::Pending => "No requests are waiting.",
            Self::Blocked => "You have not blocked anyone.",
            Self::Add => "",
        }
    }
}

#[derive(Clone, PartialEq)]
struct Person {
    id: Uuid,
    name: String,
    username: String,
    kind: RelationshipKind,
    status: PresenceStatus,
}

/// The server answers with relationship events, which update the list.
pub fn befriend(app: App, user: Uuid, kind: RelationshipAction) {
    let client = app.api();
    app.run(async move {
        let path = format!("/api/users/@me/relationships/{user}");
        client.put(&path, &PutRelationship { kind }).await
    });
}

pub fn unfriend(app: App, user: Uuid) {
    let client = app.api();
    app.run(async move {
        client
            .delete(&format!("/api/users/@me/relationships/{user}"))
            .await
    });
}

#[component]
pub fn Friends() -> Element {
    let app = use_app();
    let mut tab = use_signal(|| Tab::Online);
    let current = tab();
    let people: Vec<Person> = {
        let state = app.state.read();
        let wanted = |r: &Relationship| match current {
            Tab::Online => {
                r.kind == RelationshipKind::Friend
                    && !matches!(
                        state.status(r.user.id),
                        PresenceStatus::Offline | PresenceStatus::Invisible
                    )
            }
            Tab::All => r.kind == RelationshipKind::Friend,
            Tab::Pending => matches!(
                r.kind,
                RelationshipKind::PendingIn | RelationshipKind::PendingOut
            ),
            Tab::Blocked => r.kind == RelationshipKind::Blocked,
            Tab::Add => false,
        };
        let mut people: Vec<Person> = state
            .relationships
            .iter()
            .filter(|r| wanted(r))
            .map(|r| Person {
                id: r.user.id,
                name: display_name(&r.user),
                username: r.user.username.clone(),
                kind: r.kind,
                status: state.status(r.user.id),
            })
            .collect();
        people.sort_by_key(|p| p.name.to_lowercase());
        people
    };

    rsx! {
        header { class: "bar",
            MenuButton {}
            Svg { icon: Icon::Users }
            h1 { "Friends" }
            nav { class: "tabs", "aria-label": "Friends views",
                for choice in [Tab::Online, Tab::All, Tab::Pending, Tab::Blocked, Tab::Add] {
                    button {
                        key: "{choice.label()}",
                        class: if choice == Tab::Add { "tab add" } else { "tab" },
                        r#type: "button",
                        "aria-pressed": "{choice == current}",
                        onclick: move |_| tab.set(choice),
                        "{choice.label()}"
                    }
                }
            }
        }
        div { class: "page",
            if current == Tab::Add {
                AddFriend {}
            } else if people.is_empty() {
                div { class: "empty",
                    Svg { icon: Icon::Users, size: 48 }
                    p { "{current.empty()}" }
                    if current != Tab::Blocked {
                        button { class: "button primary", r#type: "button", onclick: move |_| tab.set(Tab::Add), "Add friend" }
                    }
                }
            } else {
                h2 { class: "list-heading", "{current.label()}, {people.len()}" }
                ul { class: "people",
                    for p in people {
                        PersonRow { key: "{p.id}", person: p }
                    }
                }
            }
        }
    }
}

#[component]
fn PersonRow(person: Person) -> Element {
    let app = use_app();
    let mut modal = app.modal;
    let id = person.id;
    let note = match person.kind {
        RelationshipKind::Friend => status_label(person.status),
        RelationshipKind::PendingIn => "Wants to be your friend",
        RelationshipKind::PendingOut => "Request sent",
        RelationshipKind::Blocked => "Blocked",
    };
    rsx! {
        li { class: "person",
            button {
                class: "person-main",
                r#type: "button",
                onclick: move |_| modal.set(Some(Modal::Profile { user: id, guild: None })),
                Avatar {
                    id,
                    name: person.name.clone(),
                    status: (person.kind == RelationshipKind::Friend).then_some(person.status),
                }
                span { class: "member-names",
                    span { class: "member-name", "{person.name}" small { " {person.username}" } }
                    small { "{note}" }
                }
            }
            match person.kind {
                RelationshipKind::Friend => rsx! {
                    IconButton { icon: Icon::MessageCircle, label: "Message {person.name}", onclick: move |_| open_dm(app, id) }
                    IconButton { icon: Icon::X, label: "Remove {person.name}", class: "danger", onclick: move |_| unfriend(app, id) }
                },
                RelationshipKind::PendingIn => rsx! {
                    button { class: "button primary", r#type: "button", onclick: move |_| befriend(app, id, RelationshipAction::Friend), "Accept" }
                    button { class: "button", r#type: "button", onclick: move |_| unfriend(app, id), "Decline" }
                },
                RelationshipKind::PendingOut => rsx! {
                    button { class: "button", r#type: "button", onclick: move |_| unfriend(app, id), "Cancel request" }
                },
                RelationshipKind::Blocked => rsx! {
                    button { class: "button", r#type: "button", onclick: move |_| unfriend(app, id), "Unblock" }
                },
            }
        }
    }
}

#[component]
fn AddFriend() -> Element {
    let app = use_app();
    let mut name = use_signal(String::new);
    let mut sent = use_signal(|| None::<String>);
    let found = use_resource(move || async move {
        let query = name().trim().to_owned();
        if query.chars().count() < 2 {
            return Vec::new();
        }
        // A newer keystroke cancels this wait.
        sleep(Duration::from_millis(SEARCH_AFTER_MS)).await;
        let path = format!("/api/search/users?q={}", segment(&query));
        // Suggestions only: sending by exact username works without them.
        app.api()
            .get::<Vec<PublicUser>>(&path)
            .await
            .unwrap_or_default()
    });
    let suggestions: Vec<(Uuid, String, String, Option<RelationshipKind>)> = {
        let state = app.state.read();
        found
            .read()
            .iter()
            .flatten()
            .filter(|_| name().trim().chars().count() >= 2)
            .map(|u| {
                let kind = state
                    .relationships
                    .iter()
                    .find(|r| r.user.id == u.id)
                    .map(|r| r.kind);
                (u.id, display_name(u), u.username.clone(), kind)
            })
            .collect()
    };
    let request = move |username: String| {
        let client = app.api();
        // Component-scoped: only this form shows the result.
        spawn(async move {
            let body = serde_json::to_value(FriendRequestByName {
                username: username.clone(),
            })
            .expect("request serializes");
            let path = "/api/users/@me/relationships";
            match client.act(Method::POST, path, Some(&body)).await {
                Ok(()) => {
                    sent.set(Some(format!("Friend request sent to {username}.")));
                    name.set(String::new());
                }
                Err(err) if err.code() == Some("not_found") => {
                    sent.set(None);
                    let mut toast = app.toast;
                    toast.set(Some(format!("No account is called {username}.")));
                }
                Err(err) => {
                    sent.set(None);
                    app.error(&err);
                }
            }
        });
    };

    rsx! {
        div { class: "form narrow",
            h2 { "Add a friend" }
            p { class: "muted", "Search by name, or type a username exactly." }
            form {
                class: "form",
                onsubmit: move |e| {
                    e.prevent_default();
                    let username = name.peek().trim().to_lowercase();
                    if !username.is_empty() {
                        request(username);
                    }
                },
                Field { label: "Username", value: name(), required: true, autofocus: true, max: 33, oninput: move |v| name.set(v) }
                button { class: "button primary", r#type: "submit", disabled: name().trim().is_empty(), "Send request" }
            }
            if let Some(message) = sent() {
                p { class: "form-ok", role: "status", "{message}" }
            }
            if !suggestions.is_empty() {
                ul { class: "suggestions", "aria-label": "Matching accounts",
                    for (id, display, username, kind) in suggestions {
                        li { key: "{id}", class: "person",
                            Avatar { id, name: display.clone(), size: 32 }
                            span { class: "member-names",
                                span { class: "member-name", "{display}" }
                                small { "{username}" }
                            }
                            match kind {
                                None => rsx! {
                                    button { class: "button", r#type: "button", "aria-label": "Add {username}", onclick: move |_| befriend(app, id, RelationshipAction::Friend), "Add" }
                                },
                                Some(RelationshipKind::PendingIn) => rsx! {
                                    button { class: "button primary", r#type: "button", onclick: move |_| befriend(app, id, RelationshipAction::Friend), "Accept" }
                                },
                                Some(RelationshipKind::PendingOut) => rsx! { span { class: "muted", "Request sent" } },
                                Some(RelationshipKind::Friend) => rsx! { span { class: "muted", "Friends" } },
                                Some(RelationshipKind::Blocked) => rsx! { span { class: "muted", "Blocked" } },
                            }
                        }
                    }
                }
            }
        }
    }
}
