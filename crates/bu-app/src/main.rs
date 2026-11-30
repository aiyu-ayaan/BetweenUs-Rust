//! BetweenUs desktop and web app (`development/docs/UI.md`).

mod app;
mod platform;
mod ui;

use dioxus::prelude::*;

const CSS: Asset = asset!("/assets/main.css");
const FAVICON: Asset = asset!("/assets/favicon.svg");

fn main() {
    dioxus::launch(Root);
}

#[component]
fn Root() -> Element {
    let app = app::use_app_provider();
    use_future(move || app::boot(app));
    let theme = app.theme;

    rsx! {
        document::Title { "BetweenUs" }
        document::Meta { name: "viewport", content: "width=device-width, initial-scale=1" }
        document::Link { rel: "icon", r#type: "image/svg+xml", href: FAVICON }
        document::Stylesheet { href: CSS }
        div { class: "root", "data-theme": theme().as_str(),
            match (app.phase)() {
                app::Phase::Starting => rsx! { ui::Splash { label: "Opening BetweenUs" } },
                app::Phase::SignedOut => rsx! { ui::auth::SignIn {} },
                app::Phase::MustChangePassword => rsx! { ui::auth::SetPassword {} },
                app::Phase::Ready => rsx! { ui::shell::Shell {} },
            }
            ui::Toast {}
        }
    }
}
