//! Sign in, create an account, and the forced password change.

use bu_client::Client;
use bu_client::proto::auth::{AuthProviders, OAuthProvider, RegisterRequest, RegistrationMode};
use dioxus::prelude::*;

use super::{Field, Logo, UsernameStatus};
use crate::app::{self, Phase, use_app};
use crate::platform;

const MIN_PASSWORD: usize = 8;

/// The brand panel beside every sign-in form.
#[component]
fn AuthFrame(children: Element) -> Element {
    rsx! {
        main { class: "auth",
            aside { class: "auth-brand",
                div { class: "auth-brand-name",
                    Logo { size: 40 }
                    span { "BetweenUs" }
                }
                div { class: "auth-art", "aria-hidden": "true", Logo { size: 440 } }
                p { class: "auth-claim", "Your own server for chat. Messages are stored encrypted." }
            }
            section { class: "auth-main",
                div { class: "auth-card", {children} }
            }
        }
    }
}

#[component]
pub fn SignIn() -> Element {
    let app = use_app();
    let mut server = use_signal(app::server_address);
    let mut server_draft = use_signal(app::server_address);
    let mut editing_server = use_signal(|| false);
    let mut creating = use_signal(|| false);
    let mut login = use_signal(String::new);
    let mut password = use_signal(String::new);
    let mut email = use_signal(String::new);
    let mut display_name = use_signal(String::new);
    let mut invite = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let mut error = app.sign_in_error;

    let mut providers = use_resource(move || async move {
        Client::new(&server(), bu_client::SessionStore::NONE)
            .providers()
            .await
            .map_err(|e| e.to_string())
    });
    let loaded: Option<Result<AuthProviders, String>> = providers.read().clone();

    let submit = move |event: FormEvent| {
        event.prevent_default();
        if busy() {
            return;
        }
        if creating() && password.peek().chars().count() < MIN_PASSWORD {
            error.set(Some(format!(
                "Use at least {MIN_PASSWORD} characters for the password."
            )));
            return;
        }
        busy.set(true);
        error.set(None);
        let client = Client::new(&server.peek(), platform::session_store());
        let optional = |s: Signal<String>| {
            let text = s.peek().trim().to_owned();
            (!text.is_empty()).then_some(text)
        };
        let request = creating().then(|| RegisterRequest {
            username: login.peek().trim().to_owned(),
            password: password.peek().clone(),
            email: optional(email),
            display_name: optional(display_name),
            invite: optional(invite),
            device_name: Some(platform::DEVICE_NAME.to_owned()),
        });
        let name = login.peek().clone();
        let secret = password.peek().clone();
        app.run(async move {
            let attempt = match request {
                Some(request) => client.register(request).await,
                None => client.login(&name, &secret, platform::DEVICE_NAME).await,
            };
            let result = match attempt {
                Ok(tokens) => app::enter(app, client, tokens, Some(&secret)).await,
                Err(err) => Err(err),
            };
            // On success this screen is gone and its signals with it.
            if let Err(err) = result {
                error.set(Some(err.to_string()));
                busy.set(false);
            }
            Ok(())
        });
    };

    let oauth = move |provider: OAuthProvider| {
        let client = Client::new(&server.peek(), platform::session_store());
        app::remember_server(&server.peek());
        let nonce = uuid::Uuid::now_v7().simple().to_string();
        platform::set_pref(platform::OAUTH_NONCE, Some(&nonce));
        let back = format!("{}/?oauth={nonce}", platform::origin());
        platform::redirect(&client.oauth_start_url(provider, &back));
    };

    let registration = loaded
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .map(|p| p.registration);

    rsx! {
        AuthFrame {
            h1 { if creating() { "Create your account" } else { "Welcome back" } }
            p { class: "muted",
                if creating() { "Pick a name people on this server will see." } else { "Sign in to your server." }
            }
            if let Some(message) = error() {
                p { class: "form-error", role: "alert", "{message}" }
            }
            match loaded {
                None => rsx! { p { class: "muted", role: "status", "Contacting {server}" } },
                Some(Err(message)) => rsx! {
                    p { class: "form-error", role: "alert", "{message}" }
                    button { class: "button", r#type: "button", onclick: move |_| providers.restart(), "Try again" }
                },
                Some(Ok(offered)) => rsx! {
                    if offered.password || !creating() {
                        form { class: "form", onsubmit: submit,
                            Field {
                                label: if creating() { "Username" } else { "Username or email" },
                                value: login(),
                                autocomplete: "username",
                                required: true,
                                autofocus: true,
                                max: if creating() { 32 } else { 254 },
                                hint: creating().then(|| "Lower-case letters, digits, and _ . - only.".to_owned()),
                                // Usernames are lower case, so show them that way.
                                oninput: move |v: String| login.set(if creating() { v.to_lowercase() } else { v }),
                            }
                            if creating() {
                                UsernameStatus { server: server(), username: login, own: None }
                                Field {
                                    label: "Display name",
                                    value: display_name(),
                                    autocomplete: "nickname",
                                    oninput: move |v| display_name.set(v),
                                }
                                Field {
                                    label: "Email",
                                    kind: "email",
                                    value: email(),
                                    autocomplete: "email",
                                    required: offered.email_domains_restricted,
                                    hint: offered.email_domains_restricted.then(|| "This server only accepts certain email domains.".to_owned()),
                                    oninput: move |v| email.set(v),
                                }
                                if offered.registration == RegistrationMode::InviteOnly {
                                    Field {
                                        label: "Invite code",
                                        value: invite(),
                                        required: true,
                                        oninput: move |v| invite.set(v),
                                    }
                                }
                            }
                            Field {
                                label: "Password",
                                kind: "password",
                                value: password(),
                                autocomplete: if creating() { "new-password" } else { "current-password" },
                                required: true,
                                hint: creating().then(|| format!("At least {MIN_PASSWORD} characters.")),
                                oninput: move |v| password.set(v),
                            }
                            button { class: "button primary wide", r#type: "submit", disabled: busy(),
                                match (busy(), creating()) {
                                    (true, true) => "Creating account",
                                    (true, false) => "Signing in",
                                    (false, true) => "Create account",
                                    (false, false) => "Sign in",
                                }
                            }
                        }
                    }
                    if platform::OAUTH && (offered.github || offered.google) {
                        div { class: "oauth",
                            if offered.github {
                                button { class: "button wide", r#type: "button", onclick: move |_| oauth(OAuthProvider::Github), "Continue with GitHub" }
                            }
                            if offered.google {
                                button { class: "button wide", r#type: "button", onclick: move |_| oauth(OAuthProvider::Google), "Continue with Google" }
                            }
                        }
                    }
                },
            }
            if registration.is_some_and(|r| r != RegistrationMode::Closed) {
                p { class: "switch",
                    if creating() { "Already have an account? " } else { "New here? " }
                    button {
                        class: "link",
                        r#type: "button",
                        onclick: move |_| {
                            creating.toggle();
                            error.set(None);
                            if creating() {
                                let lower = login.peek().to_lowercase();
                                login.set(lower);
                            }
                        },
                        if creating() { "Sign in" } else { "Create an account" }
                    }
                }
            }
            div { class: "server",
                if editing_server() {
                    form {
                        class: "form",
                        onsubmit: move |e| {
                            e.prevent_default();
                            let address = server_draft.peek().trim().trim_end_matches('/').to_owned();
                            if !address.is_empty() {
                                app::remember_server(&address);
                                server.set(address);
                                error.set(None);
                                editing_server.set(false);
                            }
                        },
                        Field {
                            label: "Server address",
                            kind: "url",
                            value: server_draft(),
                            required: true,
                            oninput: move |v| server_draft.set(v),
                        }
                        button { class: "button", r#type: "submit", "Use this server" }
                    }
                } else {
                    span { class: "muted", "Server: {server}" }
                    button { class: "link", r#type: "button", onclick: move |_| editing_server.set(true), "Change" }
                }
            }
        }
    }
}

#[component]
pub fn SetPassword() -> Element {
    let mut app = use_app();
    let mut password = use_signal(String::new);
    let mut again = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| None::<String>);

    let submit = move |event: FormEvent| {
        event.prevent_default();
        let new = password.peek().clone();
        if new.chars().count() < MIN_PASSWORD {
            error.set(Some(format!("Use at least {MIN_PASSWORD} characters.")));
            return;
        }
        if new != *again.peek() {
            error.set(Some("The two passwords differ.".into()));
            return;
        }
        busy.set(true);
        let client = app.api();
        app.run(async move {
            let result = async {
                let tokens = client.set_password(&new).await?;
                // The escrow reopens the vault; the password door is re-sealed.
                client.open_vault(tokens.user.id, Some(&new)).await?;
                client.seal_password_factor(&new).await?;
                app.state.write().me = Some(tokens.user);
                bu_client::Result::Ok(())
            }
            .await;
            match result {
                Ok(()) => app.phase.set(Phase::Ready),
                Err(err) => {
                    error.set(Some(err.to_string()));
                    busy.set(false);
                }
            }
            Ok(())
        });
    };

    rsx! {
        AuthFrame {
            h1 { "Set a new password" }
            p { class: "muted", "An administrator reset your password. Your message history stays." }
            if let Some(message) = error() {
                p { class: "form-error", role: "alert", "{message}" }
            }
            form { class: "form", onsubmit: submit,
                Field {
                    label: "New password",
                    kind: "password",
                    value: password(),
                    autocomplete: "new-password",
                    required: true,
                    autofocus: true,
                    oninput: move |v| password.set(v),
                }
                Field {
                    label: "Repeat the password",
                    kind: "password",
                    value: again(),
                    autocomplete: "new-password",
                    required: true,
                    oninput: move |v| again.set(v),
                }
                button { class: "button primary wide", r#type: "submit", disabled: busy(), "Save password" }
            }
            p { class: "switch",
                button { class: "link", r#type: "button", onclick: move |_| app.sign_out(), "Sign out" }
            }
        }
    }
}
