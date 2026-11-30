//! Encrypted attachments: shown on messages, downloaded and opened on demand.

use bu_client::FileRef;
use dioxus::prelude::*;

use super::{Icon, Svg, bytes};
use crate::app::use_app;
use crate::platform;

/// Larger pictures wait for a click.
const PREVIEW_BYTES: u64 = 8 * 1024 * 1024;
const PLAIN_BYTES: &str = "application/octet-stream";

/// The picture types shown inline. Never SVG or HTML: those can run script.
fn image_type(content_type: &str) -> Option<&'static str> {
    ["image/png", "image/jpeg", "image/gif", "image/webp"]
        .into_iter()
        .find(|known| *known == content_type)
}

/// What a message shows for one file.
#[derive(Clone, PartialEq)]
pub struct File(pub FileRef);

#[component]
pub fn Attachment(file: File) -> Element {
    let app = use_app();
    let file = file.0;
    let image = image_type(&file.content_type);
    let mut busy = use_signal(|| false);
    let name = file.name.clone();
    let size = bytes(i64::try_from(file.size).unwrap_or(i64::MAX));
    let blob_id = file.blob_id;
    let preview = app.previews.read().get(&blob_id).cloned();

    // Fetched once per session, however often the row is shown.
    let source = file.clone();
    use_future(move || {
        let file = source.clone();
        let mut previews = app.previews;
        async move {
            let Some(mime) = image.filter(|_| file.size <= PREVIEW_BYTES) else {
                return;
            };
            if previews.peek().contains_key(&blob_id) {
                return;
            }
            // A failed preview still leaves the download button.
            if let Ok(data) = app.api().download_file(&file).await
                && let Some(url) = platform::object_url(&data, mime)
            {
                previews.write().insert(blob_id, url);
            }
        }
    });

    let save = move |_| {
        let file = file.clone();
        busy.set(true);
        spawn(async move {
            match app.api().download_file(&file).await {
                Ok(data) => {
                    let saved = platform::object_url(&data, PLAIN_BYTES).and_then(|url| {
                        platform::save_file(&file.name, &url)?;
                        // Revoked once the download has had time to start.
                        spawn_forever_revoke(url);
                        Some(())
                    });
                    if saved.is_none() {
                        let mut toast = app.toast;
                        toast.set(Some("This app cannot save files yet.".to_owned()));
                    }
                }
                Err(err) => app.error(&err),
            }
            busy.set(false);
        });
    };

    rsx! {
        div { class: "attachment",
            if let Some(url) = preview {
                img { src: "{url}", alt: "{name}" }
            }
            button {
                class: "file",
                r#type: "button",
                disabled: busy(),
                "aria-label": "Download {name}, {size}",
                onclick: save,
                Svg { icon: Icon::Download, size: 16 }
                span { class: "file-name", "{name}" }
                small { if busy() { "Downloading" } else { "{size}" } }
            }
        }
    }
}

fn spawn_forever_revoke(url: String) {
    dioxus::core::spawn_forever(async move {
        bu_client::gateway::sleep(std::time::Duration::from_secs(60)).await;
        platform::revoke_url(&url);
    });
}

#[cfg(test)]
mod tests {
    use super::image_type;

    #[test]
    fn only_inert_pictures_are_previewed() {
        assert_eq!(image_type("image/png"), Some("image/png"));
        for risky in ["image/svg+xml", "text/html", "image/png; x", ""] {
            assert_eq!(image_type(risky), None, "{risky}");
        }
    }
}
