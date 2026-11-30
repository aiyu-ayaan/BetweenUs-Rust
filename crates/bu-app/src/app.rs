//! App-wide signals, the sign-in session and the gateway connection.

use std::collections::HashMap;
use std::future::Future;
use std::time::Duration;

use bu_client::proto::auth::TokenResponse;
use bu_client::proto::chat::ChannelKind;
use bu_client::proto::gateway::{ClientFrame, PresenceStatus};
use bu_client::state::Effect;
use bu_client::{Client, Error, State, gateway};
use dioxus::core::spawn_forever;
use dioxus::prelude::*;
use futures::channel::mpsc::{UnboundedSender, unbounded};
use uuid::Uuid;

use crate::platform;
use crate::ui::modals::Modal;

const SERVER_PREF: &str = "bu.server";
const THEME_PREF: &str = "bu.theme";
const MAX_BACKOFF_SECS: u64 = 30;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Starting,
    SignedOut,
    MustChangePassword,
    Ready,
}

/// What the main pane shows. No guild means home: friends and DMs.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct View {
    pub guild: Option<Uuid>,
    pub channel: Option<Uuid>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Theme {
    Dark,
    Light,
}

impl Theme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }
}

/// Every signal lives in the root scope, so tasks may outlive the component
/// that started them.
#[derive(Clone, Copy)]
pub struct App {
    pub phase: Signal<Phase>,
    pub client: Signal<Option<Client>>,
    pub state: Signal<State>,
    pub view: Signal<View>,
    pub modal: Signal<Option<Modal>>,
    pub settings: Signal<bool>,
    pub toast: Signal<Option<String>>,
    /// Why the sign-in screen is showing.
    pub sign_in_error: Signal<Option<String>>,
    pub connected: Signal<bool>,
    pub outbox: Signal<Option<UnboundedSender<ClientFrame>>>,
    /// Channels whose history was fetched, and whether older pages remain.
    pub history: Signal<HashMap<Uuid, bool>>,
    /// In-memory addresses of previewed pictures, by blob id.
    // shortcut: kept until sign-out; evict the oldest if memory shows up.
    pub previews: Signal<HashMap<Uuid, String>>,
    /// Unsent text per channel.
    pub drafts: Signal<HashMap<Uuid, String>>,
    /// The slide-in navigation on narrow screens.
    pub drawer: Signal<bool>,
    pub status: Signal<PresenceStatus>,
    pub theme: Signal<Theme>,
}

pub fn use_app_provider() -> App {
    let app = App {
        phase: use_signal(|| Phase::Starting),
        client: use_signal(|| None),
        state: use_signal(State::default),
        view: use_signal(View::default),
        modal: use_signal(|| None),
        settings: use_signal(|| false),
        toast: use_signal(|| None),
        sign_in_error: use_signal(|| None),
        connected: use_signal(|| false),
        outbox: use_signal(|| None),
        history: use_signal(HashMap::new),
        previews: use_signal(HashMap::new),
        drafts: use_signal(HashMap::new),
        drawer: use_signal(|| false),
        status: use_signal(|| PresenceStatus::Online),
        theme: use_signal(|| match platform::pref(THEME_PREF).as_deref() {
            Some("light") => Theme::Light,
            _ => Theme::Dark,
        }),
    };
    use_context_provider(|| app)
}

pub fn use_app() -> App {
    use_context()
}

impl App {
    /// The signed-in client. Only screens behind sign-in may call this.
    pub fn api(self) -> Client {
        self.client
            .peek()
            .clone()
            .expect("a signed-in screen without a client")
    }

    pub fn error(mut self, err: &Error) {
        if matches!(err, Error::SignedOut) {
            self.reset(Some(err.to_string()));
        } else {
            self.toast.set(Some(err.to_string()));
        }
    }

    /// Runs a request that must finish even if its component goes away.
    pub fn run(self, task: impl Future<Output = bu_client::Result<()>> + 'static) {
        spawn_forever(async move {
            if let Err(err) = task.await {
                self.error(&err);
            }
        });
    }

    pub fn send_frame(self, frame: ClientFrame) {
        if let Some(outbox) = self.outbox.peek().as_ref() {
            // A closed channel means the socket is reconnecting.
            let _ = outbox.unbounded_send(frame);
        }
    }

    pub fn open(mut self, guild: Option<Uuid>, channel: Option<Uuid>) {
        self.view.set(View { guild, channel });
        self.drawer.set(false);
    }

    pub fn set_theme(mut self, theme: Theme) {
        platform::set_pref(THEME_PREF, Some(theme.as_str()));
        self.theme.set(theme);
    }

    pub fn set_status(mut self, status: PresenceStatus) {
        self.status.set(status);
        self.send_frame(ClientFrame::Presence { status });
    }

    /// Back to the sign-in screen with nothing of the old account left.
    pub fn reset(mut self, why: Option<String>) {
        self.phase.set(Phase::SignedOut);
        self.sign_in_error.set(why);
        self.client.set(None);
        self.outbox.set(None);
        self.state.set(State::default());
        self.view.set(View::default());
        self.modal.set(None);
        self.settings.set(false);
        self.history.set(HashMap::new());
        for url in self.previews.peek().values() {
            platform::revoke_url(url);
        }
        self.previews.set(HashMap::new());
        self.drafts.set(HashMap::new());
        self.connected.set(false);
    }

    pub fn sign_out(self) {
        let client = self.client.peek().clone();
        self.reset(None);
        if let Some(client) = client {
            spawn_forever(async move { client.logout().await });
        }
    }
}

/// The server the sign-in screen starts with.
pub fn server_address() -> String {
    platform::pref(SERVER_PREF).unwrap_or_else(platform::origin)
}

pub fn remember_server(address: &str) {
    // The default needs no memory, and may change with the page's origin.
    let custom = (address != platform::origin()).then_some(address);
    platform::set_pref(SERVER_PREF, custom);
}

/// Finishes any sign-in: opens the vault and shows the app.
pub async fn enter(
    mut app: App,
    client: Client,
    tokens: TokenResponse,
    password: Option<&str>,
) -> bu_client::Result<()> {
    if tokens.must_change_password {
        client.open_vault(tokens.user.id, password).await.ok();
        app.client.set(Some(client));
        app.phase.set(Phase::MustChangePassword);
        return Ok(());
    }
    client.open_vault(tokens.user.id, password).await?;
    app.state.write().me = Some(tokens.user);
    app.client.set(Some(client));
    app.sign_in_error.set(None);
    app.phase.set(Phase::Ready);
    Ok(())
}

/// On launch: finish an OAuth redirect, or resume the stored session.
pub async fn boot(mut app: App) {
    let store = platform::session_store();
    let oauth = platform::take_oauth_result();
    let server = match &oauth {
        Some(_) => server_address(),
        None => store.server().unwrap_or_else(server_address),
    };
    let client = Client::new(&server, store);
    let attempt = match oauth {
        Some(Ok(code)) => client.oauth_exchange(&code, platform::DEVICE_NAME).await,
        Some(Err(code)) => {
            app.reset(Some(format!("Sign-in was not completed ({code}).")));
            return;
        }
        None if store.server().is_some() => client.restore().await,
        None => {
            app.phase.set(Phase::SignedOut);
            return;
        }
    };
    let result = match attempt {
        Ok(tokens) => enter(app, client, tokens, None).await,
        Err(err) => Err(err),
    };
    if let Err(err) = result {
        app.reset(Some(err.to_string()));
    }
}

fn handle_effect(mut app: App, client: Client, effect: Effect) {
    match effect {
        Effect::SyncKeys(channel_id) => {
            spawn_forever(async move {
                if client.sync_keys(channel_id).await.is_ok() {
                    app.state.write().reopen(channel_id, |m| client.open(m));
                }
            });
        }
        Effect::ShareKeys(channels) => {
            // Channels that never had a key have nothing to share.
            let keyed: Vec<Uuid> = {
                let state = app.state.peek();
                channels
                    .into_iter()
                    .filter(|id| {
                        state
                            .channel(*id)
                            .is_some_and(|c| c.key_epoch > 0 && c.kind != ChannelKind::Category)
                    })
                    .collect()
            };
            spawn_forever(async move {
                for channel_id in keyed {
                    // Best effort: opening the channel tries again.
                    let _ = client.share_keys(channel_id).await;
                }
            });
        }
        Effect::LoadPins(channel_id) => {
            let shown = {
                let state = app.state.peek();
                state.pinned.contains_key(&channel_id) || state.messages.contains_key(&channel_id)
            };
            if shown {
                spawn_forever(async move {
                    // Best effort: opening the pin list loads it again.
                    if let Ok(pins) = client.pins(channel_id).await {
                        app.state.write().set_pins(channel_id, pins);
                    }
                });
            }
        }
    }
}

/// Keeps one gateway connection alive while the app is signed in.
pub async fn connect(mut app: App) {
    let client = app.api();
    let mut backoff = 1;
    loop {
        // Also refreshes an expired access token before identifying.
        match client.me().await {
            Ok(me) => app.state.write().me = Some(me),
            Err(Error::SignedOut) => return app.error(&Error::SignedOut),
            Err(_) => {
                gateway::sleep(Duration::from_secs(backoff)).await;
                backoff = (backoff * 2).min(MAX_BACKOFF_SECS);
                continue;
            }
        }
        let Some(token) = client.access_token() else {
            return;
        };
        let (outbox, mut frames) = unbounded();
        app.outbox.set(Some(outbox.clone()));
        let status = *app.status.peek();
        let result = gateway::run(&gateway::url(client.base()), token, &mut frames, |event| {
            let ready = matches!(event, bu_client::proto::gateway::ServerEvent::Ready(_));
            let effect = app.state.write().apply(event, |m| client.open(m));
            if ready {
                backoff = 1;
                app.connected.set(true);
                let _ = outbox.unbounded_send(ClientFrame::Presence { status });
            }
            if let Some(effect) = effect {
                handle_effect(app, client.clone(), effect);
            }
        })
        .await;
        app.connected.set(false);
        if result.is_ok() {
            return;
        }
        gateway::sleep(Duration::from_secs(backoff)).await;
        backoff = (backoff * 2).min(MAX_BACKOFF_SECS);
    }
}
