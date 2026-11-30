mod common;

use common::TestApp;
use sqlx::PgPool;

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn health_and_docs(pool: PgPool) {
    let app = TestApp::new(pool).await;
    assert_eq!(app.get("/healthz", None).await.ok(), "ok");
    assert_eq!(app.get("/readyz", None).await.ok(), "ok");
    let spec = app.get("/api/openapi.json", None).await.ok();
    assert!(spec["paths"]["/healthz"].is_object());
    assert!(spec["components"]["schemas"]["ClientFrame"].is_object());
    assert!(spec["components"]["securitySchemes"]["bearer"].is_object());
}
