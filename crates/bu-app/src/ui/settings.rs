//! Full-screen settings: account, devices, appearance and the admin panel.

use bu_client::Method;
use bu_client::proto::users::{CurrentUser, Device, UpdateProfile};
use dioxus::prelude::*;

use super::admin::{Audit, Overview, SignInSettings, Users};
use super::{Dialog, Field, Icon, Svg, UsernameStatus, when};
use crate::app::{Theme, use_app};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Account,
    Devices,
    Appearance,
    Overview,
    Users,
    SignIn,
    Audit,
}

impl Page {
    fn label(self) -> &'static str {
        match self {
            Self::Account => "My account",
            Self::Devices => "Devices",
            Self::Appearance => "Appearance",
            Self::Overview => "Overview",
            Self::Users => "Users",
            Self::SignIn => "Sign-in",
            Self::Audit => "Audit log",
        }
    }
}

#[component]
pub fn Settings() -> Element {
    let mut app = use_app();
    let mut page = use_signal(|| Page::Account);
    let admin = app.state.read().me.as_ref().is_some_and(|m| m.is_admin);
    let current = page();
    let item = move |choice: Page| {
        rsx! {
            button {
                key: "{choice.label()}",
                class: "settings-item",
                r#type: "button",
                "aria-current": (choice == current).then_some("page"),
                onclick: move |_| page.set(choice),
                "{choice.label()}"
            }
        }
    };

    rsx! {
        Dialog { title: "Settings", class: "settings", onclose: move |()| app.settings.set(false),
            div { class: "settings-body",
                nav { class: "settings-nav", "aria-label": "Settings sections",
                    h3 { "Your settings" }
                    {item(Page::Account)}
                    {item(Page::Devices)}
                    {item(Page::Appearance)}
                    if admin {
                        h3 { "Server admin" }
                        {item(Page::Overview)}
                        {item(Page::Users)}
                        {item(Page::SignIn)}
                        {item(Page::Audit)}
                    }
                    button { class: "settings-item danger", r#type: "button", onclick: move |_| app.sign_out(),
                        Svg { icon: Icon::LogOut, size: 16 }
                        "Sign out"
                    }
                }
                section { class: "settings-page", "aria-label": "{current.label()}",
                    h2 { "{current.label()}" }
                    match current {
                        Page::Account => rsx! { Account {} },
                        Page::Devices => rsx! { Devices {} },
                        Page::Appearance => rsx! { Appearance {} },
                        Page::Overview => rsx! { Overview {} },
                        Page::Users => rsx! { Users {} },
                        Page::SignIn => rsx! { SignInSettings {} },
                        Page::Audit => rsx! { Audit {} },
                    }
                }
            }
        }
    }
}

#[component]
fn Account() -> Element {
    let app = use_app();
    let Some(me) = app.state.peek().me.clone() else {
        return rsx! {};
    };
    rsx! {
        Profile { me: Me(me.id) }
        Password { has_password: me.has_password }
        DeleteAccount { has_password: me.has_password }
    }
}

/// Which account the profile form is for.
#[derive(Clone, Copy, PartialEq)]
struct Me(uuid::Uuid);

#[component]
fn Profile(me: Me) -> Element {
    let app = use_app();
    let initial: CurrentUser = app
        .state
        .peek()
        .me
        .clone()
        .expect("settings open only when signed in");
    let seed = initial.clone();
    let mut username = use_signal(move || seed.username);
    let seed = initial.clone();
    let mut display = use_signal(move || seed.display_name.unwrap_or_default());
    let seed = initial.clone();
    let mut email = use_signal(move || seed.email.unwrap_or_default());
    let seed = initial.clone();
    let mut custom = use_signal(move || seed.custom_status.unwrap_or_default());
    let mut bio = use_signal(move || initial.bio);
    let mut saved = use_signal(|| false);
    debug_assert_eq!(Some(me.0), app.state.peek().my_id());

    let submit = move |e: FormEvent| {
        e.prevent_default();
        saved.set(false);
        let clearable = |s: Signal<String>| {
            let text = s.peek().trim().to_owned();
            Some((!text.is_empty()).then_some(text))
        };
        let body = UpdateProfile {
            username: Some(username.peek().trim().to_owned()),
            display_name: clearable(display),
            email: clearable(email),
            custom_status: clearable(custom),
            bio: Some(bio.peek().clone()),
            avatar_blob: None,
            banner_color: None,
        };
        let client = app.api();
        let mut state = app.state;
        spawn(async move {
            match client.patch::<CurrentUser>("/api/users/@me", &body).await {
                Ok(updated) => {
                    state.write().me = Some(updated);
                    saved.set(true);
                }
                Err(err) => app.error(&err),
            }
        });
    };

    rsx! {
        form { class: "form card", onsubmit: submit,
            h3 { "Profile" }
            Field { label: "Display name", value: display(), max: 64, oninput: move |v| display.set(v) }
            Field { label: "Username", value: username(), required: true, max: 32, oninput: move |v: String| username.set(v.to_lowercase()) }
            UsernameStatus {
                server: app.api().base().to_owned(),
                username,
                own: app.state.read().me.as_ref().map(|m| m.username.clone()),
            }
            Field { label: "Email", kind: "email", value: email(), autocomplete: "email", oninput: move |v| email.set(v) }
            Field { label: "Status message", value: custom(), max: 128, oninput: move |v| custom.set(v) }
            label { class: "field",
                span { class: "field-label", "About you" }
                textarea { rows: "3", maxlength: "500", value: "{bio}", oninput: move |e| bio.set(e.value()) }
            }
            button { class: "button primary", r#type: "submit", "Save changes" }
            if saved() {
                p { class: "form-ok", role: "status", "Changes saved." }
            }
        }
    }
}

#[component]
fn Password(has_password: bool) -> Element {
    let app = use_app();
    let mut current = use_signal(String::new);
    let mut new = use_signal(String::new);
    let mut note = use_signal(|| None::<Result<&'static str, String>>);
    let submit = move |e: FormEvent| {
        e.prevent_default();
        if new.peek().chars().count() < 8 {
            note.set(Some(Err("Use at least 8 characters.".to_owned())));
            return;
        }
        let old = has_password.then(|| current.peek().clone());
        let next = new.peek().clone();
        let client = app.api();
        spawn(async move {
            match client.change_password(old.as_deref(), &next).await {
                Ok(()) => {
                    current.set(String::new());
                    new.set(String::new());
                    note.set(Some(Ok("Password saved. Other devices were signed out.")));
                }
                Err(err) => note.set(Some(Err(err.to_string()))),
            }
        });
    };
    rsx! {
        form { class: "form card", onsubmit: submit,
            h3 { "Password" }
            if has_password {
                Field { label: "Current password", kind: "password", value: current(), autocomplete: "current-password", required: true, oninput: move |v| current.set(v) }
            }
            Field { label: "New password", kind: "password", value: new(), autocomplete: "new-password", required: true, oninput: move |v| new.set(v) }
            button { class: "button primary", r#type: "submit", if has_password { "Change password" } else { "Set password" } }
            match note() {
                Some(Ok(text)) => rsx! { p { class: "form-ok", role: "status", "{text}" } },
                Some(Err(text)) => rsx! { p { class: "form-error", role: "alert", "{text}" } },
                None => rsx! {},
            }
        }
    }
}

#[component]
fn DeleteAccount(has_password: bool) -> Element {
    let app = use_app();
    let mut asking = use_signal(|| false);
    let mut password = use_signal(String::new);
    rsx! {
        div { class: "card",
            h3 { "Delete account" }
            p { class: "muted", "Removes your account for good. This cannot be undone." }
            if asking() {
                form {
                    class: "form",
                    onsubmit: move |e| {
                        e.prevent_default();
                        let body = serde_json::json!({
                            "password": has_password.then(|| password.peek().clone()),
                        });
                        let client = app.api();
                        app.run(async move {
                            client.act(Method::DELETE, "/api/users/@me", Some(&body)).await?;
                            app.reset(Some("Your account was deleted.".to_owned()));
                            Ok(())
                        });
                    },
                    if has_password {
                        Field { label: "Password", kind: "password", value: password(), autocomplete: "current-password", required: true, autofocus: true, oninput: move |v| password.set(v) }
                    }
                    div { class: "actions",
                        button { class: "button", r#type: "button", onclick: move |_| asking.set(false), "Keep my account" }
                        button { class: "button danger", r#type: "submit", "Delete my account" }
                    }
                }
            } else {
                button { class: "button danger-outline", r#type: "button", onclick: move |_| asking.set(true), "Delete account" }
            }
        }
    }
}

#[component]
fn Devices() -> Element {
    let app = use_app();
    // A memo, so only device changes reload the list.
    let revision = use_memo(move || app.state.read().devices_revision);
    let mut devices = use_resource(move || async move {
        revision();
        app.api()
            .get::<Vec<Device>>("/api/devices")
            .await
            .map_err(|e| e.to_string())
    });
    rsx! {
        p { class: "muted", "Every place this account is signed in. Sign out any you do not recognise." }
        match &*devices.read() {
            None => rsx! { p { class: "muted", role: "status", "Loading devices" } },
            Some(Err(message)) => rsx! {
                p { class: "form-error", role: "alert", "{message}" }
                button { class: "button", r#type: "button", onclick: move |_| devices.restart(), "Try again" }
            },
            Some(Ok(list)) => rsx! {
                ul { class: "people",
                    for device in list.iter().filter(|d| d.revoked_at.is_none()).cloned() {
                        li { key: "{device.id}", class: "person",
                            span { class: "member-names",
                                span { class: "member-name", "{device.name}" }
                                small {
                                    if device.current { "This device" } else { "Last active {when(device.last_seen_at)}" }
                                }
                            }
                            if !device.current {
                                button {
                                    class: "button danger-outline",
                                    r#type: "button",
                                    onclick: move |_| {
                                        let client = app.api();
                                        let id = device.id;
                                        spawn(async move {
                                            match client.delete(&format!("/api/devices/{id}")).await {
                                                Ok(()) => devices.restart(),
                                                Err(err) => app.error(&err),
                                            }
                                        });
                                    },
                                    "Sign out"
                                }
                            }
                        }
                    }
                }
            },
        }
    }
}

#[component]
fn Appearance() -> Element {
    let app = use_app();
    let current = (app.theme)();
    rsx! {
        fieldset { class: "choices",
            legend { "Theme" }
            for (theme, label) in [(Theme::Dark, "Dark"), (Theme::Light, "Light")] {
                label { key: "{label}", class: "choice",
                    input { r#type: "radio", name: "theme", checked: current == theme, onchange: move |_| app.set_theme(theme) }
                    span { "{label}" }
                }
            }
        }
    }
}
