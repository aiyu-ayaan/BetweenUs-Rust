mod common;

use common::TestApp;
use serde_json::json;
use sqlx::PgPool;

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn register_login_and_first_admin(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let providers = app.get("/api/auth/providers", None).await.ok();
    assert_eq!(
        providers,
        json!({"password": true, "github": false, "google": false, "registration": "open", "email_domains_restricted": false})
    );

    let ada = app.register("ada").await;
    assert_eq!(ada["user"]["is_admin"], true, "first account is admin");
    let bob = app.register("bob").await;
    assert_eq!(bob["user"]["is_admin"], false);

    app.post(
        "/api/auth/register",
        None,
        json!({"username": "ADA", "password": "password123"}),
    )
    .await
    .status(409);
    app.post(
        "/api/auth/register",
        None,
        json!({"username": "x y", "password": "password123"}),
    )
    .await
    .status(400);
    app.post(
        "/api/auth/register",
        None,
        json!({"username": "carol", "password": "short"}),
    )
    .await
    .status(400);

    let by_email = app
        .post(
            "/api/auth/login",
            None,
            json!({"login": "BOB@example.com", "password": "password123", "device_name": "laptop"}),
        )
        .await
        .ok();
    assert_eq!(by_email["user"]["username"], "bob");
    app.post(
        "/api/auth/login",
        None,
        json!({"login": "bob", "password": "wrong-password"}),
    )
    .await
    .status(401);
    app.post(
        "/api/auth/login",
        None,
        json!({"login": "nobody", "password": "password123"}),
    )
    .await
    .status(401);

    let token = by_email["access_token"].as_str().unwrap();
    let me = app.get("/api/users/@me", Some(token)).await.ok();
    assert_eq!(me["username"], "bob");
    app.get("/api/users/@me", None).await.status(401);
    app.get("/api/users/@me", Some("garbage")).await.status(401);
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn refresh_rotation_and_reuse_detection(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let first = app.register("ada").await;
    let r1 = first["refresh_token"].as_str().unwrap();

    let second = app
        .post("/api/auth/refresh", None, json!({"refresh_token": r1}))
        .await
        .ok();
    assert_eq!(second["device_id"], first["device_id"], "same device");
    let r2 = second["refresh_token"].as_str().unwrap();

    // Reusing the rotated token revokes the device: both tokens die.
    app.post("/api/auth/refresh", None, json!({"refresh_token": r1}))
        .await
        .status(401);
    app.post("/api/auth/refresh", None, json!({"refresh_token": r2}))
        .await
        .status(401);
    app.get(
        "/api/users/@me",
        Some(second["access_token"].as_str().unwrap()),
    )
    .await
    .status(401);
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn logout_and_devices(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let a = app.register("ada").await;
    let b = app
        .post(
            "/api/auth/login",
            None,
            json!({"login": "ada", "password": "password123", "device_name": "phone"}),
        )
        .await
        .ok();
    let ta = a["access_token"].as_str().unwrap();
    let tb = b["access_token"].as_str().unwrap();

    let devices = app.get("/api/devices", Some(ta)).await.ok();
    assert_eq!(devices.as_array().unwrap().len(), 2);

    // Remote sign-out of the phone.
    app.delete(
        &format!("/api/devices/{}", b["device_id"].as_str().unwrap()),
        Some(ta),
    )
    .await
    .status(204);
    app.get("/api/users/@me", Some(tb)).await.status(401);

    app.post("/api/auth/logout", Some(ta), json!({}))
        .await
        .status(204);
    app.get("/api/users/@me", Some(ta)).await.status(401);
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn profile_update_and_password_change(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let (ta, _) = app.user("ada").await;
    let (_, bob_id) = app.user("bob").await;
    let other = app
        .post(
            "/api/auth/login",
            None,
            json!({"login": "ada", "password": "password123"}),
        )
        .await
        .ok();

    let me = app
        .patch(
            "/api/users/@me",
            Some(&ta),
            json!({"display_name": "Ada L", "bio": "hi", "custom_status": "coding", "banner_color": 255}),
        )
        .await
        .ok();
    assert_eq!(me["display_name"], "Ada L");
    assert_eq!(me["custom_status"], "coding");
    let me = app
        .patch("/api/users/@me", Some(&ta), json!({"custom_status": null}))
        .await
        .ok();
    assert!(me["custom_status"].is_null());
    assert_eq!(me["display_name"], "Ada L", "absent fields are kept");
    app.patch("/api/users/@me", Some(&ta), json!({"username": "bob"}))
        .await
        .status(409);

    let profile = app
        .get(&format!("/api/users/{bob_id}"), Some(&ta))
        .await
        .ok();
    assert_eq!(profile["user"]["username"], "bob");
    assert!(
        profile["user"].get("email").is_none(),
        "public profile hides email"
    );

    app.put(
        "/api/users/@me/password",
        Some(&ta),
        json!({"current_password": "nope", "new_password": "newpassword1"}),
    )
    .await
    .status(401);
    app.put(
        "/api/users/@me/password",
        Some(&ta),
        json!({"current_password": "password123", "new_password": "newpassword1"}),
    )
    .await
    .status(204);
    // Other device signed out, this one kept.
    app.get(
        "/api/users/@me",
        Some(other["access_token"].as_str().unwrap()),
    )
    .await
    .status(401);
    app.get("/api/users/@me", Some(&ta)).await.ok();
    app.post(
        "/api/auth/login",
        None,
        json!({"login": "ada", "password": "newpassword1"}),
    )
    .await
    .ok();
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn admin_sign_in_settings(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let (admin, _) = app.user("admin").await;
    let (user, _) = app.user("user").await;

    app.get("/api/admin/auth", Some(&user)).await.status(403);
    let s = app.get("/api/admin/auth", Some(&admin)).await.ok();
    assert_eq!(
        s["github"]["callback_url"],
        "http://localhost:8080/api/auth/oauth/github/callback"
    );

    // A provider needs credentials before it can be enabled.
    app.put(
        "/api/admin/auth",
        Some(&admin),
        json!({"github": {"enabled": true}}),
    )
    .await
    .status(400);
    let s = app
        .put(
            "/api/admin/auth",
            Some(&admin),
            json!({"github": {"enabled": true, "client_id": "gh-id", "client_secret": "gh-secret"}}),
        )
        .await
        .ok();
    assert_eq!(s["github"]["enabled"], true);
    assert_eq!(s["github"]["client_secret_set"], true);
    assert!(
        !s.to_string().contains("gh-secret"),
        "secret never returned"
    );
    let stored: serde_json::Value =
        sqlx::query_scalar("SELECT value FROM server_settings WHERE key = 'auth'")
            .fetch_one(&app.state.db)
            .await
            .unwrap();
    assert!(
        !stored.to_string().contains("gh-secret"),
        "secret encrypted at rest"
    );
    assert_eq!(
        app.get("/api/auth/providers", None).await.ok()["github"],
        true
    );

    // Domain allowlist.
    app.put(
        "/api/admin/auth",
        Some(&admin),
        json!({"allowed_email_domains": ["@Uni.edu", "example.org"]}),
    )
    .await
    .ok();
    app.post(
        "/api/auth/register",
        None,
        json!({"username": "nomail", "password": "password123"}),
    )
    .await
    .status(400);
    let r = app
        .post(
            "/api/auth/register",
            None,
            json!({"username": "outsider", "password": "password123", "email": "x@gmail.com"}),
        )
        .await
        .status(400);
    assert_eq!(r["code"], "domain_not_allowed");
    app.post(
        "/api/auth/register",
        None,
        json!({"username": "student", "password": "password123", "email": "s@uni.edu"}),
    )
    .await
    .ok();

    // Registration modes.
    app.put(
        "/api/admin/auth",
        Some(&admin),
        json!({"registration": "invite_only"}),
    )
    .await
    .ok();
    let r = app
        .post(
            "/api/auth/register",
            None,
            json!({"username": "late", "password": "password123", "email": "l@uni.edu"}),
        )
        .await
        .status(403);
    assert_eq!(r["code"], "invite_required");
    app.put(
        "/api/admin/auth",
        Some(&admin),
        json!({"registration": "closed"}),
    )
    .await
    .ok();
    app.post(
        "/api/auth/register",
        None,
        json!({"username": "late", "password": "password123", "email": "l@uni.edu"}),
    )
    .await
    .status(403);

    // Password sign-in off: users refused, admins still allowed (lockout guard).
    app.put(
        "/api/admin/auth",
        Some(&admin),
        json!({"password_enabled": false}),
    )
    .await
    .ok();
    app.post(
        "/api/auth/login",
        None,
        json!({"login": "user", "password": "password123"}),
    )
    .await
    .status(403);
    app.post(
        "/api/auth/login",
        None,
        json!({"login": "admin", "password": "password123"}),
    )
    .await
    .ok();

    let audit = app.get("/api/admin/audit", Some(&admin)).await.ok();
    assert!(
        audit
            .as_array()
            .unwrap()
            .iter()
            .all(|e| !e.to_string().contains("gh-secret"))
    );
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn admin_reset_forces_new_password(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let (admin, _) = app.user("admin").await;
    let (old_token, bob) = app.user("bob").await;

    app.post(
        &format!("/api/admin/users/{bob}/reset-password"),
        Some(&admin),
        json!({"temporary_password": "temporary1"}),
    )
    .await
    .status(204);
    app.get("/api/users/@me", Some(&old_token))
        .await
        .status(401);

    let login = app
        .post(
            "/api/auth/login",
            None,
            json!({"login": "bob", "password": "temporary1"}),
        )
        .await
        .ok();
    assert_eq!(login["must_change_password"], true);
    let t = login["access_token"].as_str().unwrap();
    app.get("/api/users/@me", Some(t)).await.ok();
    let r = app
        .patch("/api/users/@me", Some(t), json!({"bio": "x"}))
        .await
        .status(403);
    assert_eq!(r["code"], "password_change_required");

    let fresh = app
        .post(
            "/api/auth/set-password",
            Some(t),
            json!({"new_password": "brandnew123"}),
        )
        .await
        .ok();
    assert_eq!(fresh["must_change_password"], false);
    let ft = fresh["access_token"].as_str().unwrap();
    app.patch("/api/users/@me", Some(ft), json!({"bio": "x"}))
        .await
        .ok();

    // Disable drops sessions and blocks sign-in.
    app.post(
        &format!("/api/admin/users/{bob}/disable"),
        Some(&admin),
        json!({}),
    )
    .await
    .status(204);
    app.get("/api/users/@me", Some(ft)).await.status(403);
    app.post(
        "/api/auth/login",
        None,
        json!({"login": "bob", "password": "brandnew123"}),
    )
    .await
    .status(403);
    app.post(
        &format!("/api/admin/users/{bob}/enable"),
        Some(&admin),
        json!({}),
    )
    .await
    .status(204);
    app.post(
        "/api/auth/login",
        None,
        json!({"login": "bob", "password": "brandnew123"}),
    )
    .await
    .ok();

    let users = app.get("/api/admin/users?q=bo", Some(&admin)).await.ok();
    assert_eq!(users.as_array().unwrap().len(), 1);
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn oauth_start_and_exchange(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let (admin, admin_id) = app.user("admin").await;

    app.get(
        "/api/auth/oauth/github/start?redirect_uri=http://127.0.0.1:9000/cb",
        None,
    )
    .await
    .status(403);
    app.put(
        "/api/admin/auth",
        Some(&admin),
        json!({"google": {"enabled": true, "client_id": "g-id", "client_secret": "g-secret"}}),
    )
    .await
    .ok();
    app.get(
        "/api/auth/oauth/google/start?redirect_uri=https://evil.example/cb",
        None,
    )
    .await
    .status(400);
    let res = app
        .get(
            "/api/auth/oauth/google/start?redirect_uri=http://127.0.0.1:9000/cb",
            None,
        )
        .await;
    assert_eq!(res.status.as_u16(), 303);

    // Exchange: a code minted by the callback becomes tokens, once.
    let code = "test-login-code";
    sqlx::query(
        "INSERT INTO one_time_codes (code_hash, purpose, user_id, expires_at)
         VALUES ($1, 'oauth_login', $2, now() + interval '1 minute')",
    )
    .bind(bu_server::crypto::sha256(code.as_bytes()))
    .bind(uuid::Uuid::parse_str(&admin_id).unwrap())
    .execute(&app.state.db)
    .await
    .unwrap();
    let tokens = app
        .post("/api/auth/oauth/exchange", None, json!({"code": code}))
        .await
        .ok();
    assert_eq!(tokens["user"]["username"], "admin");
    app.post("/api/auth/oauth/exchange", None, json!({"code": code}))
        .await
        .status(401);
}
