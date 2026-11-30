//! Server admin panel: numbers, accounts, sign-in providers and the log.

use bu_client::Method;
use bu_client::proto::admin::{
    AdminResetPassword, AdminUser, AuditEntry, AuthSettings, ProviderSettings, PutAuthSettings,
    PutProvider, SetAdmin, Stats,
};
use bu_client::proto::auth::RegistrationMode;
use dioxus::prelude::*;
use uuid::Uuid;

use super::{Field, bytes, when};
use crate::app::use_app;

/// The loading and failure states every page shares.
fn pending(error: Option<&str>, mut retry: impl FnMut() + 'static) -> Element {
    match error {
        None => rsx! { p { class: "muted", role: "status", "Loading" } },
        Some(message) => rsx! {
            p { class: "form-error", role: "alert", "{message}" }
            button { class: "button", r#type: "button", onclick: move |_| retry(), "Try again" }
        },
    }
}

#[component]
pub fn Overview() -> Element {
    let app = use_app();
    let mut stats = use_resource(move || async move {
        app.api()
            .get::<Stats>("/api/admin/stats")
            .await
            .map_err(|e| e.to_string())
    });
    match &*stats.read() {
        None => pending(None, move || stats.restart()),
        Some(Err(message)) => pending(Some(message), move || stats.restart()),
        Some(Ok(s)) => rsx! {
            dl { class: "stats",
                for (label, value) in [
                    ("Accounts", s.users.to_string()),
                    ("Online now", s.online_users.to_string()),
                    ("Servers", s.guilds.to_string()),
                    ("Channels", s.channels.to_string()),
                    ("Messages", s.messages.to_string()),
                    ("Files", s.blobs.to_string()),
                    ("File storage", bytes(s.blob_bytes)),
                    ("Database size", bytes(s.db_bytes)),
                ] {
                    div { key: "{label}", dt { "{label}" } dd { "{value}" } }
                }
            }
        },
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Pending {
    Reset(Uuid),
    Delete(Uuid),
}

#[component]
pub fn Users() -> Element {
    let app = use_app();
    let mut query = use_signal(String::new);
    // The row that is asking for a password or a confirmation.
    let mut asking = use_signal(|| None::<Pending>);
    let mut temporary = use_signal(String::new);
    let mut users = use_resource(move || {
        let q: String = query()
            .chars()
            .filter(|c| c.is_alphanumeric() || matches!(c, '_' | '.' | '-' | '@'))
            .collect();
        async move {
            let path = if q.is_empty() {
                "/api/admin/users?limit=100".to_owned()
            } else {
                format!("/api/admin/users?limit=100&q={}", bu_client::segment(&q))
            };
            app.api()
                .get::<Vec<AdminUser>>(&path)
                .await
                .map_err(|e| e.to_string())
        }
    });
    let me = app.state.peek().my_id();
    let act = move |method: Method, path: String, body: Option<serde_json::Value>| {
        let client = app.api();
        spawn(async move {
            match client.act(method, &path, body.as_ref()).await {
                Ok(()) => {
                    asking.set(None);
                    temporary.set(String::new());
                    users.restart();
                }
                Err(err) => app.error(&err),
            }
        });
    };

    rsx! {
        Field { label: "Search accounts", value: query(), oninput: move |v| query.set(v) }
        match &*users.read() {
            None => pending(None, move || users.restart()),
            Some(Err(message)) => pending(Some(message), move || users.restart()),
            Some(Ok(list)) if list.is_empty() => rsx! { p { class: "muted", "No account matches." } },
            Some(Ok(list)) => rsx! {
                ul { class: "people",
                    for user in list.iter().cloned() {
                        li { key: "{user.id}", class: "person admin-user",
                            span { class: "member-names",
                                span { class: "member-name",
                                    "{user.username}"
                                    if user.is_admin { span { class: "tag", "Admin" } }
                                    if user.disabled { span { class: "tag warn", "Disabled" } }
                                    if user.must_change_password { span { class: "tag", "Password reset" } }
                                }
                                small {
                                    if let Some(email) = &user.email { "{email}. " }
                                    "{user.device_count} signed-in devices. "
                                    match user.last_seen_at {
                                        Some(at) => rsx! { "Last seen {when(at)}." },
                                        None => rsx! { "Never connected." },
                                    }
                                }
                            }
                            if me == Some(user.id) {
                                span { class: "muted", "You" }
                            } else {
                                div { class: "actions",
                                    button { class: "button", r#type: "button", onclick: move |_| { temporary.set(String::new()); asking.set(Some(Pending::Reset(user.id))) }, "Reset password" }
                                    button {
                                        class: "button",
                                        r#type: "button",
                                        onclick: {
                                            let verb = if user.disabled { "enable" } else { "disable" };
                                            move |_| act(Method::POST, format!("/api/admin/users/{}/{verb}", user.id), None)
                                        },
                                        if user.disabled { "Enable" } else { "Disable" }
                                    }
                                    button {
                                        class: "button",
                                        r#type: "button",
                                        onclick: {
                                            move |_| {
                                                let body = serde_json::to_value(SetAdmin { is_admin: !user.is_admin }).expect("request serializes");
                                                act(Method::PUT, format!("/api/admin/users/{}/admin", user.id), Some(body))
                                            }
                                        },
                                        if user.is_admin { "Remove admin" } else { "Make admin" }
                                    }
                                    button { class: "button danger-outline", r#type: "button", onclick: move |_| asking.set(Some(Pending::Delete(user.id))), "Delete" }
                                }
                            }
                            if asking() == Some(Pending::Reset(user.id)) {
                                form {
                                    class: "form row-form",
                                    onsubmit: {
                                        move |e: FormEvent| {
                                            e.prevent_default();
                                            let body = serde_json::to_value(AdminResetPassword { temporary_password: temporary.peek().clone() })
                                                .expect("request serializes");
                                            act(Method::POST, format!("/api/admin/users/{}/reset-password", user.id), Some(body));
                                        }
                                    },
                                    Field {
                                        label: "Temporary password",
                                        value: temporary(),
                                        autocomplete: "off",
                                        required: true,
                                        autofocus: true,
                                        hint: "At least 8 characters. Tell them; they must change it at next sign-in.".to_owned(),
                                        oninput: move |v| temporary.set(v),
                                    }
                                    div { class: "actions",
                                        button { class: "button primary", r#type: "submit", "Reset password" }
                                        button { class: "button", r#type: "button", onclick: move |_| asking.set(None), "Cancel" }
                                    }
                                }
                            }
                            if asking() == Some(Pending::Delete(user.id)) {
                                div { class: "row-form",
                                    p { "Delete {user.username} for good? This cannot be undone." }
                                    div { class: "actions",
                                        button {
                                            class: "button danger",
                                            r#type: "button",
                                            onclick: {
                                                move |_| act(Method::DELETE, format!("/api/admin/users/{}", user.id), None)
                                            },
                                            "Delete account"
                                        }
                                        button { class: "button", r#type: "button", autofocus: true, onclick: move |_| asking.set(None), "Cancel" }
                                    }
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
pub fn SignInSettings() -> Element {
    let app = use_app();
    let mut settings = use_resource(move || async move {
        app.api()
            .get::<AuthSettings>("/api/admin/auth")
            .await
            .map_err(|e| e.to_string())
    });
    match &*settings.read() {
        None => pending(None, move || settings.restart()),
        Some(Err(message)) => pending(Some(message), move || settings.restart()),
        Some(Ok(current)) => rsx! { SignInForm { current: Loaded(current.clone()) } },
    }
}

/// Compared by content, so the form resets only when the server's copy changes.
#[derive(Clone)]
struct Loaded(AuthSettings);

impl PartialEq for Loaded {
    fn eq(&self, other: &Self) -> bool {
        serde_json::to_value(&self.0).ok() == serde_json::to_value(&other.0).ok()
    }
}

#[derive(Clone, PartialEq, Default)]
struct ProviderForm {
    enabled: bool,
    client_id: String,
    secret: String,
    secret_set: bool,
    callback: String,
}

impl From<&ProviderSettings> for ProviderForm {
    fn from(p: &ProviderSettings) -> Self {
        Self {
            enabled: p.enabled,
            client_id: p.client_id.clone(),
            secret: String::new(),
            secret_set: p.client_secret_set,
            callback: p.callback_url.clone(),
        }
    }
}

impl ProviderForm {
    fn request(&self) -> PutProvider {
        PutProvider {
            enabled: Some(self.enabled),
            client_id: Some(self.client_id.trim().to_owned()),
            // An empty box keeps the stored secret.
            client_secret: (!self.secret.is_empty()).then(|| self.secret.clone()),
        }
    }
}

#[component]
fn SignInForm(current: Loaded) -> Element {
    let app = use_app();
    let current = current.0;
    let mut password = use_signal(|| current.password_enabled);
    let mut registration = use_signal(|| current.registration);
    let mut domains = use_signal(|| current.allowed_email_domains.join(", "));
    let github = use_signal(|| ProviderForm::from(&current.github));
    let google = use_signal(|| ProviderForm::from(&current.google));
    let mut saved = use_signal(|| false);

    let submit = move |e: FormEvent| {
        e.prevent_default();
        saved.set(false);
        let body = PutAuthSettings {
            password_enabled: Some(*password.peek()),
            registration: Some(*registration.peek()),
            allowed_email_domains: Some(
                domains
                    .peek()
                    .split([',', ' ', '\n'])
                    .filter(|d| !d.is_empty())
                    .map(str::to_owned)
                    .collect(),
            ),
            github: Some(github.peek().request()),
            google: Some(google.peek().request()),
        };
        let client = app.api();
        let mut github = github;
        let mut google = google;
        spawn(async move {
            match client.put("/api/admin/auth", &body).await {
                Ok(()) => {
                    for form in [&mut github, &mut google] {
                        let mut form = form.write();
                        form.secret_set |= !form.secret.is_empty();
                        form.secret.clear();
                    }
                    saved.set(true);
                }
                Err(err) => app.error(&err),
            }
        });
    };

    rsx! {
        form { class: "form", onsubmit: submit,
            div { class: "card form",
                h3 { "Accounts" }
                label { class: "choice",
                    input { r#type: "checkbox", checked: password(), onchange: move |e| password.set(e.checked()) }
                    span { "Allow sign-in with a password (administrators always can)" }
                }
                label { class: "field",
                    span { class: "field-label", "Who can create an account" }
                    select {
                        onchange: move |e| registration.set(match e.value().as_str() {
                            "open" => RegistrationMode::Open,
                            "closed" => RegistrationMode::Closed,
                            _ => RegistrationMode::InviteOnly,
                        }),
                        option { value: "open", selected: registration() == RegistrationMode::Open, "Anyone" }
                        option { value: "invite_only", selected: registration() == RegistrationMode::InviteOnly, "People with an invite" }
                        option { value: "closed", selected: registration() == RegistrationMode::Closed, "Nobody" }
                    }
                }
                Field {
                    label: "Allowed email domains",
                    value: domains(),
                    hint: "Separate with commas. Empty allows any domain.".to_owned(),
                    max: 2000,
                    oninput: move |v| domains.set(v),
                }
            }
            Provider { name: "GitHub", form: github }
            Provider { name: "Google", form: google }
            button { class: "button primary", r#type: "submit", "Save changes" }
            if saved() {
                p { class: "form-ok", role: "status", "Changes saved." }
            }
        }
    }
}

#[component]
fn Provider(name: String, form: Signal<ProviderForm>) -> Element {
    let mut form = form;
    let now = form();
    rsx! {
        fieldset { class: "card form",
            legend { "{name}" }
            label { class: "choice",
                input { r#type: "checkbox", checked: now.enabled, onchange: move |e| form.write().enabled = e.checked() }
                span { "Offer {name} sign-in" }
            }
            Field { label: "Client ID", value: now.client_id, autocomplete: "off", max: 512, oninput: move |v| form.write().client_id = v }
            Field {
                label: "Client secret",
                kind: "password",
                value: now.secret,
                autocomplete: "new-password",
                max: 512,
                hint: if now.secret_set { "A secret is stored. Leave empty to keep it.".to_owned() } else { "No secret stored yet.".to_owned() },
                oninput: move |v| form.write().secret = v,
            }
            label { class: "field",
                span { class: "field-label", "Callback URL to register with {name}" }
                input { readonly: true, value: "{now.callback}" }
            }
        }
    }
}

#[component]
pub fn Audit() -> Element {
    let app = use_app();
    let mut log = use_resource(move || async move {
        app.api()
            .get::<Vec<AuditEntry>>("/api/admin/audit")
            .await
            .map_err(|e| e.to_string())
    });
    match &*log.read() {
        None => pending(None, move || log.restart()),
        Some(Err(message)) => pending(Some(message), move || log.restart()),
        Some(Ok(entries)) if entries.is_empty() => {
            rsx! { p { class: "muted", "No admin actions recorded yet." } }
        }
        Some(Ok(entries)) => rsx! {
            div { class: "table-wrap",
                table {
                    thead { tr { th { "When" } th { "Action" } th { "Target" } th { "Details" } } }
                    tbody {
                        for entry in entries.iter() {
                            tr { key: "{entry.id}",
                                td { "{when(entry.created_at)}" }
                                td { "{entry.action}" }
                                td { class: "mono", {entry.target_id.map(|id| id.to_string()).unwrap_or_default()} }
                                td { class: "mono", "{entry.details}" }
                            }
                        }
                    }
                }
            }
        },
    }
}
