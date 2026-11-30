//! The few things that differ between the browser and the desktop.

use bu_client::SessionStore;

#[cfg(target_arch = "wasm32")]
mod imp {
    use bu_client::SessionStore;
    use web_sys::{Storage, Window, window};

    pub const DEVICE_NAME: &str = "Web browser";
    /// GitHub and Google redirect back to the page.
    pub const OAUTH: bool = true;

    fn win() -> Option<Window> {
        window()
    }

    fn storage() -> Option<Storage> {
        win()?.local_storage().ok()?
    }

    pub fn pref(key: &str) -> Option<String> {
        storage()?.get_item(key).ok()?
    }

    pub fn set_pref(key: &str, value: Option<&str>) {
        // Storage can be full or blocked; the app then forgets on reload.
        if let Some(storage) = storage() {
            let _ = match value {
                Some(value) => storage.set_item(key, value),
                None => storage.remove_item(key),
            };
        }
    }

    pub fn session_store() -> SessionStore {
        SessionStore {
            load: || pref("bu.session"),
            save: |value| set_pref("bu.session", value),
        }
    }

    pub fn origin() -> String {
        win()
            .and_then(|w| w.location().origin().ok())
            .unwrap_or_default()
    }

    /// The `?code=` or `?error=` an OAuth redirect left, removed from the
    /// address bar so a reload or a shared link does not carry it.
    pub fn take_oauth_result() -> Option<Result<String, String>> {
        let window = win()?;
        let search = window.location().search().ok()?;
        let mut result = None;
        for pair in search.trim_start_matches('?').split('&') {
            match pair.split_once('=') {
                Some(("code", code)) => result = Some(Ok(code.to_owned())),
                Some(("error", error)) => result = Some(Err(error.to_owned())),
                _ => {}
            }
        }
        if result.is_some() {
            let path = window.location().pathname().ok()?;
            let _ = window
                .history()
                .ok()?
                .replace_state_with_url(&"".into(), "", Some(&path));
        }
        result
    }

    pub fn redirect(url: &str) {
        if let Some(window) = win() {
            let _ = window.location().assign(url);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod imp {
    use bu_client::SessionStore;

    pub const DEVICE_NAME: &str = "Desktop";
    // shortcut: desktop OAuth needs a loopback listener for the redirect.
    pub const OAUTH: bool = false;

    // shortcut: nothing is saved on desktop until the keychain store exists
    // (ENCRYPTION.md §11), so each launch signs in again.
    pub fn pref(_key: &str) -> Option<String> {
        None
    }

    pub fn set_pref(_key: &str, _value: Option<&str>) {}

    pub fn session_store() -> SessionStore {
        SessionStore::NONE
    }

    pub fn origin() -> String {
        "http://localhost:8080".into()
    }

    pub fn take_oauth_result() -> Option<Result<String, String>> {
        None
    }

    pub fn redirect(_url: &str) {}
}

pub use imp::{DEVICE_NAME, OAUTH, origin, pref, redirect, set_pref, take_oauth_result};

pub fn session_store() -> SessionStore {
    imp::session_store()
}
