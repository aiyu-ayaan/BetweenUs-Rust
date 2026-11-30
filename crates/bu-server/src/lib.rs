//! BetweenUs server: every service in one binary; `BU_SERVICES` picks which
//! routers mount. See `development/docs/ARCHITECTURE.md`.

pub mod admin;
pub mod auth;
pub mod bus;
pub mod chat;
pub mod config;
pub mod crypto;
pub mod db;
pub mod e2ee;
pub mod error;
pub mod gateway;
pub mod health;
pub mod media;
pub mod relationships;
pub mod search;
pub mod state;
pub mod users;

use axum::Router;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use utoipa::openapi::security::{Http, HttpAuthScheme, SecurityScheme};
use utoipa::{Modify, OpenApi};
use utoipa_axum::router::OpenApiRouter;
use utoipa_swagger_ui::SwaggerUi;

pub use config::{Config, Service};
pub use state::AppState;

pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

#[derive(OpenApi)]
#[openapi(
    info(
        title = "BetweenUs API",
        description = "REST API of bu-server. Live updates use the WebSocket gateway at \
            `/api/gateway` (JSON frames, see the `ClientFrame` and `ServerFrame` schemas). \
            Message bodies are end-to-end encrypted envelopes.",
        version = env!("CARGO_PKG_VERSION"),
    ),
    modifiers(&BearerAuth),
    components(schemas(
        bu_proto::ErrorBody,
        bu_proto::gateway::ClientFrame,
        bu_proto::gateway::ServerFrame,
        bu_proto::gateway::ServerEvent,
    )),
    tags(
        (name = "health"),
        (name = "auth", description = "Sign-in: password, GitHub, Google"),
        (name = "users", description = "Profile, password, relationships, devices"),
        (name = "e2ee", description = "Account vault and channel key directory"),
        (name = "guilds", description = "Servers, channels, members, invites"),
        (name = "dms", description = "Direct and group messages"),
        (name = "messages", description = "History, send, edit, reactions, pins, read receipts"),
        (name = "media", description = "Chunked encrypted uploads"),
        (name = "gateway", description = "WebSocket"),
        (name = "search", description = "User directory"),
        (name = "admin", description = "Server admin panel"),
    )
)]
pub struct ApiDoc;

struct BearerAuth;

impl Modify for BearerAuth {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer",
            SecurityScheme::Http(
                Http::builder()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .build(),
            ),
        );
    }
}

/// The full HTTP app for the configured services.
pub fn app(state: AppState) -> Router {
    let cfg = &state.cfg;
    let mut api = OpenApiRouter::with_openapi(ApiDoc::openapi()).merge(health::router());
    if cfg.runs(Service::Auth) {
        api = api
            .merge(auth::router())
            .merge(users::router())
            .merge(relationships::router());
    }
    if cfg.runs(Service::Search) {
        api = api.merge(search::router());
    }
    if cfg.runs(Service::E2ee) {
        api = api.merge(e2ee::router());
    }
    if cfg.runs(Service::Api) {
        api = api.merge(chat::router());
    }
    if cfg.runs(Service::Gateway) {
        api = api.merge(gateway::router());
    }
    if cfg.runs(Service::Admin) {
        api = api.merge(admin::router());
    }
    if cfg.runs(Service::Media) {
        api = api.merge(media::router(cfg));
    }

    let (router, openapi) = api.split_for_parts();
    router
        .merge(SwaggerUi::new("/api/docs").url("/api/openapi.json", openapi))
        .layer(TraceLayer::new_for_http())
        .layer(CorsLayer::permissive())
        .with_state(state)
}
