//! Shared pieces: the brand mark, avatars, buttons, dialogs and toasts.

pub mod admin;
pub mod auth;
pub mod chat;
pub mod files;
pub mod friends;
pub mod icons;
pub mod members;
pub mod modals;
pub mod settings;
pub mod shell;

use std::time::Duration;

use bu_client::gateway::sleep;
use bu_client::proto::auth::UsernameProblem;
use bu_client::proto::gateway::PresenceStatus;
use bu_client::proto::users::PublicUser;
use bu_client::{Client, SessionStore};
use chrono::{DateTime, Local, Utc};
use dioxus::prelude::*;
use uuid::Uuid;

use crate::app::use_app;
pub use icons::{Icon, Svg};

const TOAST_SECS: u64 = 6;
const CHECK_AFTER_MS: u64 = 400;
/// Avatar fills; `main.css` defines `.tone-0` to `.tone-5`.
const TONES: u8 = 6;

/// The BetweenUs mark: a lowercase b whose bowl is a speech bubble.
/// Geometry from the BetweenUs brand (`design/brand/build.py` in that project).
#[component]
pub fn Logo(#[props(default = 32)] size: u32, #[props(default)] typing: bool) -> Element {
    rsx! {
        svg {
            class: if typing { "logo logo-typing" } else { "logo" },
            width: "{size}",
            height: "{size}",
            view_box: "0 0 256 256",
            fill: "currentColor",
            role: "img",
            "aria-label": "BetweenUs",
            path { class: "logo-stem", d: "M54 42A19 19 0 0 1 92 42V218H54Z" }
            path { class: "logo-bowl", d: "M74 148A70 70 0 0 1 214 148A70 70 0 0 1 74 148ZM112 148A32 32 0 0 0 176 148A32 32 0 0 0 112 148Z" }
            path { class: "logo-tail", d: "M54 182L40.6 232L115.49 211.93L135.4 198.27L92 182Z" }
            if typing {
                circle { class: "logo-dot", cx: "129", cy: "148", r: "6" }
                circle { class: "logo-dot", cx: "144", cy: "148", r: "6" }
                circle { class: "logo-dot", cx: "159", cy: "148", r: "6" }
            }
        }
    }
}

/// Full-screen wait: the mark draws itself, then types.
#[component]
pub fn Splash(label: String) -> Element {
    rsx! {
        main { class: "splash",
            div { class: "splash-mark", Logo { size: 112, typing: true } }
            p { role: "status", "{label}" }
        }
    }
}

pub fn display_name(user: &PublicUser) -> String {
    user.display_name
        .clone()
        .unwrap_or_else(|| user.username.clone())
}

fn initials(name: &str) -> String {
    name.split_whitespace()
        .filter_map(|word| word.chars().next())
        .take(2)
        .flat_map(char::to_uppercase)
        .collect()
}

fn tone(id: Uuid) -> u8 {
    // The random tail of a UUIDv7, so people made together still differ.
    id.as_bytes()[15] % TONES
}

pub fn status_label(status: PresenceStatus) -> &'static str {
    match status {
        PresenceStatus::Online => "Online",
        PresenceStatus::Idle => "Idle",
        PresenceStatus::Dnd => "Do not disturb",
        PresenceStatus::Invisible => "Invisible",
        PresenceStatus::Offline => "Offline",
    }
}

fn status_class(status: PresenceStatus) -> &'static str {
    match status {
        PresenceStatus::Online => "dot dot-online",
        PresenceStatus::Idle => "dot dot-idle",
        PresenceStatus::Dnd => "dot dot-dnd",
        PresenceStatus::Invisible | PresenceStatus::Offline => "dot dot-offline",
    }
}

/// Initials on a colour fixed per account, with an optional presence shape.
// shortcut: uploaded avatars need an authenticated image fetch.
#[component]
pub fn Avatar(
    id: Uuid,
    name: String,
    #[props(default = 40)] size: u32,
    status: Option<PresenceStatus>,
) -> Element {
    rsx! {
        span {
            class: "avatar tone-{tone(id)}",
            style: "--size: {size}px",
            span { "aria-hidden": "true", "{initials(&name)}" }
            if let Some(status) = status {
                span {
                    class: status_class(status),
                    role: "img",
                    "aria-label": status_label(status),
                }
            }
        }
    }
}

#[component]
pub fn IconButton(
    icon: Icon,
    label: String,
    #[props(default)] class: String,
    #[props(default)] pressed: Option<bool>,
    #[props(default = 20)] size: u32,
    onclick: EventHandler<MouseEvent>,
) -> Element {
    rsx! {
        button {
            r#type: "button",
            class: "icon-button {class}",
            title: "{label}",
            "aria-label": "{label}",
            "aria-pressed": pressed.map(|p| p.to_string()),
            onclick: move |event| onclick.call(event),
            Svg { icon, size }
        }
    }
}

/// Whether the typed username is free, asked shortly after typing stops.
/// `own` is the name the account already has, which needs no check.
#[component]
pub fn UsernameStatus(
    server: String,
    username: ReadSignal<String>,
    own: Option<String>,
) -> Element {
    let current = username();
    let unchanged = own.as_deref() == Some(current.as_str());
    let check = use_resource(use_reactive!(|server| async move {
        let name = username();
        if name.len() < 2 {
            return None;
        }
        // A newer keystroke cancels this wait.
        sleep(Duration::from_millis(CHECK_AFTER_MS)).await;
        let client = Client::new(&server, SessionStore::NONE);
        client.username_available(&name).await.ok()
    }));
    let answer = check
        .read()
        .clone()
        .flatten()
        .filter(|a| a.username == current);
    let (class, text) = match answer {
        _ if unchanged || current.is_empty() => ("", String::new()),
        _ if current.len() < 2 => ("", "At least 2 characters.".to_owned()),
        Some(a) if a.available => ("ok", format!("{current} is available.")),
        Some(a) if a.reason == Some(UsernameProblem::Taken) => {
            ("bad", format!("{current} is taken."))
        }
        Some(_) => ("bad", "Use letters, digits, _ . and - only.".to_owned()),
        None => ("", "Checking".to_owned()),
    };
    rsx! {
        p { class: "field-status {class}", "aria-live": "polite", "{text}" }
    }
}

/// A labelled input.
#[component]
pub fn Field(
    label: String,
    value: String,
    oninput: EventHandler<String>,
    #[props(default = String::from("text"))] kind: String,
    #[props(default)] hint: Option<String>,
    #[props(default)] autocomplete: String,
    #[props(default)] required: bool,
    #[props(default)] autofocus: bool,
    #[props(default = 256)] max: usize,
) -> Element {
    // The hint describes the input without becoming part of its name.
    let hint_id = use_hook(|| format!("hint-{}", Uuid::now_v7().simple()));
    let described_by = hint.is_some().then(|| hint_id.clone());
    rsx! {
        div { class: "field",
            label { class: "field",
                span { class: "field-label",
                    "{label}"
                    if required {
                        span { class: "required", "aria-hidden": "true", " *" }
                    }
                }
                input {
                    r#type: "{kind}",
                    value: "{value}",
                    autocomplete: "{autocomplete}",
                    "aria-describedby": described_by,
                    required,
                    autofocus,
                    // Browsers honour `autofocus` only at page load.
                    onmounted: move |e| async move {
                        if autofocus {
                            // A closed dialog refuses focus and focuses on open.
                            let _ = e.set_focus(true).await;
                        }
                    },
                    maxlength: "{max}",
                    oninput: move |e| oninput.call(e.value()),
                }
            }
            if let Some(hint) = hint {
                span { class: "hint", id: "{hint_id}", "{hint}" }
            }
        }
    }
}

/// A modal built on `<dialog>`, which traps focus and stacks above the page.
#[component]
pub fn Dialog(
    title: String,
    onclose: EventHandler<()>,
    #[props(default)] class: String,
    children: Element,
) -> Element {
    let id = use_hook(|| format!("dialog-{}", Uuid::now_v7().simple()));
    let shown = id.clone();
    use_effect(move || {
        // The id is generated here, so it is safe inside the script.
        document::eval(&format!(
            "const d = document.getElementById('{shown}'); if (d && !d.open) d.showModal();"
        ));
    });
    rsx! {
        dialog {
            id: "{id}",
            class: "dialog {class}",
            "aria-label": "{title}",
            onkeydown: move |e| {
                if e.key() == Key::Escape {
                    e.prevent_default();
                    e.stop_propagation();
                    onclose.call(());
                }
            },
            header { class: "dialog-head",
                h2 { "{title}" }
                IconButton { icon: Icon::X, label: "Close", onclick: move |_| onclose.call(()) }
            }
            {children}
        }
    }
}

#[component]
pub fn Toast() -> Element {
    let app = use_app();
    let mut toast = app.toast;
    use_effect(move || {
        let Some(shown) = toast() else { return };
        spawn(async move {
            sleep(Duration::from_secs(TOAST_SECS)).await;
            if toast.peek().as_ref() == Some(&shown) {
                toast.set(None);
            }
        });
    });
    rsx! {
        div { class: "toast-region", role: "status", "aria-live": "polite",
            if let Some(text) = toast() {
                div { class: "toast",
                    span { "{text}" }
                    IconButton { icon: Icon::X, label: "Dismiss", size: 16, onclick: move |_| toast.set(None) }
                }
            }
        }
    }
}

/// `14:05` today, otherwise the date and time.
pub fn when(at: DateTime<Utc>) -> String {
    let local = at.with_timezone(&Local);
    if local.date_naive() == Local::now().date_naive() {
        local.format("%H:%M").to_string()
    } else {
        local.format("%-d %b %Y, %H:%M").to_string()
    }
}

pub fn bytes(count: i64) -> String {
    let mut size = count as f64;
    for unit in ["B", "KB", "MB", "GB"] {
        if size < 1024.0 {
            return format!("{size:.0} {unit}");
        }
        size /= 1024.0;
    }
    format!("{size:.1} TB")
}
