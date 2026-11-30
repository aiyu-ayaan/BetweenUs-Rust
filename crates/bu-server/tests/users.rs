//! Usernames, friends, blocks and user search.

mod common;

use common::TestApp;
use serde_json::{Value, json};
use sqlx::PgPool;

fn kinds(list: &Value) -> Vec<(String, String)> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["user"]["username"].as_str().unwrap().to_owned(),
                r["kind"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn usernames_are_lower_case_and_unique(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let free = app
        .get("/api/auth/username-available?username=Ada", None)
        .await
        .ok();
    assert_eq!(
        free,
        json!({"username": "ada", "available": true, "reason": null})
    );

    let created = app.register("Ada").await;
    assert_eq!(created["user"]["username"], "ada");

    let taken = app
        .get("/api/auth/username-available?username=ADA", None)
        .await
        .ok();
    assert_eq!(taken["available"], false);
    assert_eq!(taken["reason"], "taken");
    for bad in ["a", "has%20space", "%C3%A9mile"] {
        let answer = app
            .get(
                &format!("/api/auth/username-available?username={bad}"),
                None,
            )
            .await
            .ok();
        assert_eq!(answer["reason"], "invalid", "{bad}");
    }
    app.post(
        "/api/auth/register",
        None,
        json!({"username": "aDa", "password": "password123"}),
    )
    .await
    .status(409);

    let (bo, _) = app.user("bo").await;
    let renamed = app
        .patch("/api/users/@me", Some(&bo), json!({"username": "Bo_B"}))
        .await
        .ok();
    assert_eq!(renamed["username"], "bo_b");
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn friend_requests_and_blocks(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let (ada, ada_id) = app.user("ada").await;
    let (bo, bo_id) = app.user("bo").await;
    let list = "/api/users/@me/relationships";
    let on = |id: &str| format!("{list}/{id}");

    app.post(list, Some(&ada), json!({"username": "nobody"}))
        .await
        .status(404);
    app.post(list, Some(&ada), json!({"username": "ada"}))
        .await
        .status(400);

    let sent = app
        .post(list, Some(&ada), json!({"username": "@Bo"}))
        .await
        .ok();
    assert_eq!(sent["kind"], "pending_out");
    // Asking twice changes nothing.
    app.post(list, Some(&ada), json!({"username": "bo"}))
        .await
        .ok();
    let bos = app.get(list, Some(&bo)).await.ok();
    assert_eq!(kinds(&bos), [("ada".into(), "pending_in".into())]);

    let accepted = app
        .put(&on(&ada_id), Some(&bo), json!({"type": "friend"}))
        .await
        .ok();
    assert_eq!(accepted["kind"], "friend");
    let adas = app.get(list, Some(&ada)).await.ok();
    assert_eq!(kinds(&adas), [("bo".into(), "friend".into())]);

    app.delete(&on(&bo_id), Some(&ada)).await.status(204);
    assert!(kinds(&app.get(list, Some(&bo)).await.ok()).is_empty());
    app.delete(&on(&bo_id), Some(&ada)).await.status(404);

    // A block is invisible to the blocked account.
    app.put(&on(&bo_id), Some(&ada), json!({"type": "block"}))
        .await
        .ok();
    assert!(kinds(&app.get(list, Some(&bo)).await.ok()).is_empty());
    app.post(list, Some(&bo), json!({"username": "ada"}))
        .await
        .status(404);
    app.post(list, Some(&ada), json!({"username": "bo"}))
        .await
        .status(409);
    // The blocked account cannot lift or reveal it.
    app.delete(&on(&ada_id), Some(&bo)).await.status(404);
    // A block of their own does not clear the first one when removed.
    app.put(&on(&ada_id), Some(&bo), json!({"type": "block"}))
        .await
        .ok();
    app.delete(&on(&ada_id), Some(&bo)).await.status(204);
    let adas = app.get(list, Some(&ada)).await.ok();
    assert_eq!(kinds(&adas), [("bo".into(), "blocked".into())]);
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn a_block_closes_the_open_dm(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let (ada, ada_id) = app.user("ada").await;
    let (bo, bo_id) = app.user("bo").await;
    let dm = app
        .post("/api/dms", Some(&ada), json!({"recipients": [bo_id]}))
        .await
        .status(201);
    app.put(
        &format!("/api/users/@me/relationships/{ada_id}"),
        Some(&bo),
        json!({"type": "block"}),
    )
    .await
    .ok();
    // Refused before the envelope is even read.
    let refused = app
        .post(
            &format!("/api/channels/{}/messages", dm["id"].as_str().unwrap()),
            Some(&ada),
            json!({"content": "{}"}),
        )
        .await
        .status(403);
    assert_eq!(refused["code"], "blocked");
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn search_finds_people_but_not_blocked_ones(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let (ada, ada_id) = app.user("ada").await;
    app.user("bo_chan").await;
    app.user("boxer").await;
    let (blocker, _) = app.user("bo_hidden").await;
    app.put(
        &format!("/api/users/@me/relationships/{ada_id}"),
        Some(&blocker),
        json!({"type": "block"}),
    )
    .await
    .ok();
    let names = |found: Value| -> Vec<String> {
        found
            .as_array()
            .unwrap()
            .iter()
            .map(|u| u["username"].as_str().unwrap().to_owned())
            .collect()
    };

    let found = app.get("/api/search/users?q=BO", Some(&ada)).await.ok();
    assert!(found[0].get("email").is_none(), "public fields only");
    assert_eq!(names(found), ["boxer", "bo_chan"]);
    // `_` is a letter here, not a wildcard.
    let found = app.get("/api/search/users?q=o_", Some(&ada)).await.ok();
    assert_eq!(names(found), ["bo_chan"]);
    app.get("/api/search/users?q=b", Some(&ada))
        .await
        .status(400);
    app.get("/api/search/users?q=bo", None).await.status(401);
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn a_block_stops_edits_and_reactions_too(pool: PgPool) {
    let app = TestApp::new(pool.clone()).await;
    let (ada, ada_id) = app.user("ada").await;
    let (bo, bo_id) = app.user("bo").await;
    let dm = app
        .post("/api/dms", Some(&ada), json!({"recipients": [bo_id]}))
        .await
        .status(201);
    let channel = dm["id"].as_str().unwrap();
    // A message sent before the block, stored directly: its content is opaque.
    let message = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO messages (id, channel_id, author_id, content, epoch)
         VALUES ($1, $2::uuid, $3::uuid, '{}', 1)",
    )
    .bind(message)
    .bind(channel)
    .bind(&ada_id)
    .execute(&pool)
    .await
    .unwrap();
    app.put(
        &format!("/api/users/@me/relationships/{ada_id}"),
        Some(&bo),
        json!({"type": "block"}),
    )
    .await
    .ok();

    let base = format!("/api/channels/{channel}");
    for refused in [
        app.patch(
            &format!("{base}/messages/{message}"),
            Some(&ada),
            json!({"content": "{}"}),
        )
        .await,
        app.put(
            &format!("{base}/messages/{message}/reactions/x"),
            Some(&ada),
            json!({}),
        )
        .await,
        app.put(&format!("{base}/pins/{message}"), Some(&ada), json!({}))
            .await,
    ] {
        assert_eq!(refused.status(403)["code"], "blocked");
    }
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn deleting_an_account_clears_every_list_naming_it(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let (ada, _) = app.user("ada").await;
    let (bo, bo_id) = app.user("bo").await;
    let (cy, cy_id) = app.user("cy").await;
    // ada owns a group; bo is the longest-standing other member.
    let group = app
        .post(
            "/api/dms",
            Some(&ada),
            json!({"recipients": [bo_id, cy_id], "name": "three"}),
        )
        .await
        .status(201);
    app.post(
        "/api/users/@me/relationships",
        Some(&bo),
        json!({"username": "ada"}),
    )
    .await
    .ok();
    app.call(
        axum::http::Method::DELETE,
        "/api/users/@me",
        Some(&ada),
        Some(json!({"password": "password123"})),
    )
    .await
    .status(204);
    assert!(
        kinds(
            &app.get("/api/users/@me/relationships", Some(&bo))
                .await
                .ok()
        )
        .is_empty()
    );
    let after = app
        .get(
            &format!("/api/channels/{}", group["id"].as_str().unwrap()),
            Some(&cy),
        )
        .await
        .ok();
    assert!(
        after["owner_id"].is_string(),
        "the group has an owner again"
    );
    assert_eq!(after["recipients"].as_array().unwrap().len(), 2);
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn a_picture_blob_cannot_become_an_attachment(pool: PgPool) {
    let app = TestApp::new(pool.clone()).await;
    let (ada, ada_id) = app.user("ada").await;
    let (_, bo_id) = app.user("bo").await;
    let dm = app
        .post("/api/dms", Some(&ada), json!({"recipients": [bo_id]}))
        .await
        .status(201);
    let channel = dm["id"].as_str().unwrap();
    sqlx::query("UPDATE channels SET key_epoch = 1 WHERE id = $1::uuid")
        .bind(channel)
        .execute(&pool)
        .await
        .unwrap();
    let blob = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO attachments (id, uploader_id, purpose, size, complete)
         VALUES ($1, $2::uuid, 'avatar', 1, true)",
    )
    .bind(blob)
    .bind(&ada_id)
    .execute(&pool)
    .await
    .unwrap();
    let envelope =
        json!({"v": 1, "epoch": 1, "nonce": "A".repeat(32), "ct": "AAAAAAAAAAAAAAAAAAAAAA=="})
            .to_string();
    let refused = app
        .post(
            &format!("/api/channels/{channel}/messages"),
            Some(&ada),
            json!({"content": envelope, "attachments": [blob]}),
        )
        .await
        .status(400);
    assert_eq!(refused["code"], "invalid_blob");
}
