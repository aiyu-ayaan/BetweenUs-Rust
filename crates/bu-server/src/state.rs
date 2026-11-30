use std::collections::HashMap;
use std::ops::Deref;
use std::sync::{Arc, Mutex};

use bu_proto::gateway::{PresenceStatus, ServerEvent, VoiceState};
use sqlx::PgPool;
use uuid::Uuid;

use crate::bus::{Audience, Bus};
use crate::config::Config;

#[derive(Clone)]
pub struct AppState(Arc<Inner>);

pub struct Inner {
    pub db: PgPool,
    pub cfg: Config,
    pub bus: Bus,
    pub presence: Presence,
    pub http: reqwest::Client,
}

impl Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl AppState {
    pub fn new(db: PgPool, cfg: Config) -> Self {
        let http = reqwest::Client::builder()
            .user_agent("betweenus-server")
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .expect("reqwest client");
        Self(Arc::new(Inner {
            db,
            cfg,
            bus: Bus::default(),
            presence: Presence::default(),
            http,
        }))
    }

    /// Publish a gateway event; see [`Bus::publish`].
    pub async fn emit(&self, audience: Audience, event: ServerEvent) {
        self.bus.event(&self.db, audience, event).await;
    }
}

/// Live presence and voice states (in memory; one gateway node).
#[derive(Default)]
pub struct Presence {
    online: Mutex<HashMap<Uuid, (PresenceStatus, u32)>>,
    voice: Mutex<HashMap<Uuid, VoiceState>>,
}

impl Presence {
    /// A socket identified. Returns the status to announce if it changed.
    pub fn connect(&self, user: Uuid) -> Option<PresenceStatus> {
        let mut map = self.online.lock().expect("presence lock");
        let entry = map.entry(user).or_insert((PresenceStatus::Online, 0));
        entry.1 += 1;
        (entry.1 == 1).then_some(entry.0)
    }

    /// A socket closed. Returns `Offline` when it was the last one.
    pub fn disconnect(&self, user: Uuid) -> Option<PresenceStatus> {
        let mut map = self.online.lock().expect("presence lock");
        let entry = map.get_mut(&user)?;
        entry.1 = entry.1.saturating_sub(1);
        if entry.1 == 0 {
            map.remove(&user);
            self.voice.lock().expect("voice lock").remove(&user);
            return Some(PresenceStatus::Offline);
        }
        None
    }

    pub fn set_status(&self, user: Uuid, status: PresenceStatus) {
        if let Some(entry) = self.online.lock().expect("presence lock").get_mut(&user) {
            entry.0 = status;
        }
    }

    /// What others see: invisible reads as offline.
    pub fn visible(&self, user: Uuid) -> PresenceStatus {
        match self.online.lock().expect("presence lock").get(&user) {
            Some((PresenceStatus::Invisible, _)) | None => PresenceStatus::Offline,
            Some((status, _)) => *status,
        }
    }

    pub fn online_count(&self) -> usize {
        self.online.lock().expect("presence lock").len()
    }

    pub fn set_voice(&self, state: VoiceState) {
        let mut voice = self.voice.lock().expect("voice lock");
        if state.channel_id.is_some() {
            voice.insert(state.user_id, state);
        } else {
            voice.remove(&state.user_id);
        }
    }

    pub fn voice_states(&self, users: &[Uuid]) -> Vec<VoiceState> {
        let voice = self.voice.lock().expect("voice lock");
        users.iter().filter_map(|u| voice.get(u).cloned()).collect()
    }
}
