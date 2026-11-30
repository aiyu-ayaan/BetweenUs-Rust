//! The few things that differ between the browser and the desktop.

use bu_client::SessionStore;

#[cfg(target_arch = "wasm32")]
mod imp {
    use bu_client::SessionStore;
    use web_sys::wasm_bindgen::JsCast;
    use web_sys::{Blob, BlobPropertyBag, HtmlAnchorElement, Storage, Url, Window, window};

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

    /// Set before leaving for the provider; the redirect must bring it back.
    pub const OAUTH_NONCE: &str = "bu.oauth";

    /// The `?code=` or `?error=` an OAuth redirect left, removed from the
    /// address bar so a reload or a shared link does not carry it. A code from
    /// a sign-in this browser did not start is refused: it could be a link
    /// that signs you into someone else's account.
    pub fn take_oauth_result() -> Option<Result<String, String>> {
        let window = win()?;
        let search = window.location().search().ok()?;
        let mut result = None;
        let mut returned = None;
        for pair in search.trim_start_matches('?').split('&') {
            match pair.split_once('=') {
                Some(("code", code)) => result = Some(Ok(code.to_owned())),
                Some(("error", error)) => result = Some(Err(error.to_owned())),
                Some(("oauth", nonce)) => returned = Some(nonce.to_owned()),
                _ => {}
            }
        }
        if result.is_some() {
            let expected = pref(OAUTH_NONCE);
            set_pref(OAUTH_NONCE, None);
            if expected.is_none() || expected != returned {
                result = Some(Err("not_started_here".to_owned()));
            }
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

    /// An address for bytes held in memory. `mime` must come from the app's own
    /// list: a page opened from it runs with this origin.
    pub fn object_url(bytes: &[u8], mime: &str) -> Option<String> {
        let parts = js_sys::Array::of1(&js_sys::Uint8Array::from(bytes));
        let options = BlobPropertyBag::new();
        options.set_type(mime);
        let blob = Blob::new_with_u8_array_sequence_and_options(&parts, &options).ok()?;
        Url::create_object_url_with_blob(&blob).ok()
    }

    pub fn revoke_url(url: &str) {
        let _ = Url::revoke_object_url(url);
    }

    /// Hands a file to the browser's download manager.
    pub fn save_file(name: &str, url: &str) -> Option<()> {
        let anchor: HtmlAnchorElement = win()?
            .document()?
            .create_element("a")
            .ok()?
            .dyn_into()
            .ok()?;
        anchor.set_href(url);
        anchor.set_download(name);
        anchor.click();
        Some(())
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

    pub const OAUTH_NONCE: &str = "bu.oauth";

    pub fn take_oauth_result() -> Option<Result<String, String>> {
        None
    }

    pub fn redirect(_url: &str) {}

    // shortcut: saving and previewing files is browser-only until the desktop
    // build has a save dialog.
    pub fn object_url(_bytes: &[u8], _mime: &str) -> Option<String> {
        None
    }

    pub fn revoke_url(_url: &str) {}

    pub fn save_file(_name: &str, _url: &str) -> Option<()> {
        None
    }
}

pub use imp::{
    DEVICE_NAME, OAUTH, OAUTH_NONCE, object_url, origin, pref, redirect, revoke_url, save_file,
    set_pref, take_oauth_result,
};

pub fn session_store() -> SessionStore {
    imp::session_store()
}
