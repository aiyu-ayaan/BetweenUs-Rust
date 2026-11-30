mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bu_proto::gateway::ServerEvent;
use bu_server::bus::Payload;
use common::TestApp;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

fn make_envelope(epoch: i32, text_tag: &str) -> String {
    let nonce = STANDARD.encode([7u8; 24]);
    let mut ct_bytes = vec![0xAAu8; 16];
    ct_bytes.extend_from_slice(text_tag.as_bytes());
    let ct = STANDARD.encode(ct_bytes);
    json!({"v": 1, "epoch": epoch, "nonce": nonce, "ct": ct}).to_string()
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn guilds_and_channels_crud_and_events(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let (ada_tok, ada_id) = app.user("ada").await;
    let (bob_tok, bob_id) = app.user("bob").await;

    let mut rx = app.state.bus.subscribe();

    // Create guild -> default categories + general + Lounge.
    let guild = app
        .post("/api/guilds", Some(&ada_tok), json!({"name": "Home"}))
        .await
        .status(201);
    let gid = guild["id"].as_str().unwrap();
    assert_eq!(guild["name"], "Home");
    assert_eq!(guild["owner_id"], ada_id);

    let ev = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
        .await
        .expect("guild_create timeout")
        .expect("guild_create event");
    assert!(matches!(
        ev.payload,
        Payload::Event(ServerEvent::GuildCreate(_))
    ));

    let guilds = app.get("/api/guilds", Some(&ada_tok)).await.ok();
    assert_eq!(guilds.as_array().unwrap().len(), 1);

    // Non-member cannot read guild or channels.
    app.get(&format!("/api/guilds/{gid}"), Some(&bob_tok))
        .await
        .status(403);
    app.get(&format!("/api/guilds/{gid}/channels"), Some(&bob_tok))
        .await
        .status(403);

    let channels = app
        .get(&format!("/api/guilds/{gid}/channels"), Some(&ada_tok))
        .await
        .ok();
    let ch_arr = channels.as_array().unwrap();
    assert_eq!(ch_arr.len(), 4);
    let text_cat = ch_arr
        .iter()
        .find(|c| c["name"] == "Text Channels" && c["kind"] == "category")
        .expect("Text Channels category");
    let general = ch_arr
        .iter()
        .find(|c| c["name"] == "general" && c["kind"] == "text")
        .expect("general channel");
    assert_eq!(general["parent_id"], text_cat["id"]);
    assert!(
        ch_arr
            .iter()
            .any(|c| c["name"] == "Voice Channels" && c["kind"] == "category")
    );
    assert!(
        ch_arr
            .iter()
            .any(|c| c["name"] == "Lounge" && c["kind"] == "voice")
    );

    // Create a new text channel under Text Channels.
    let created = app
        .post(
            &format!("/api/guilds/{gid}/channels"),
            Some(&ada_tok),
            json!({
                "name": "random",
                "kind": "text",
                "parent_id": text_cat["id"],
                "topic": "off-topic"
            }),
        )
        .await
        .status(201);
    let cid = created["id"].as_str().unwrap();
    assert_eq!(created["topic"], "off-topic");
    assert_eq!(created["parent_id"], text_cat["id"]);

    // Reject creating a DM kind inside a guild.
    app.post(
        &format!("/api/guilds/{gid}/channels"),
        Some(&ada_tok),
        json!({"name": "bad", "kind": "dm"}),
    )
    .await
    .status(400);

    // Edit channel: update name & clear topic.
    let edited = app
        .patch(
            &format!("/api/channels/{cid}"),
            Some(&ada_tok),
            json!({"name": "memes", "topic": null, "position": 5}),
        )
        .await
        .ok();
    assert_eq!(edited["name"], "memes");
    assert!(edited["topic"].is_null());
    assert_eq!(edited["position"], 5);

    // Delete channel.
    app.delete(&format!("/api/channels/{cid}"), Some(&ada_tok))
        .await
        .status(204);
    app.get(&format!("/api/channels/{cid}"), Some(&ada_tok))
        .await
        .status(404);

    // Edit guild: rename, and reject transferring ownership to a non-member.
    let renamed = app
        .patch(
            &format!("/api/guilds/{gid}"),
            Some(&ada_tok),
            json!({"name": "Cozy Home"}),
        )
        .await
        .ok();
    assert_eq!(renamed["name"], "Cozy Home");
    app.patch(
        &format!("/api/guilds/{gid}"),
        Some(&ada_tok),
        json!({"owner_id": bob_id}),
    )
    .await
    .status(400);

    // Delete guild.
    app.delete(&format!("/api/guilds/{gid}"), Some(&ada_tok))
        .await
        .status(204);
    app.get(&format!("/api/guilds/{gid}"), Some(&ada_tok))
        .await
        .status(404);
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn members_and_invites_flow(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let (ada_tok, ada_id) = app.user("ada").await;
    let (bob_tok, bob_id) = app.user("bob").await;
    let (carol_tok, carol_id) = app.user("carol").await;

    let guild = app
        .post("/api/guilds", Some(&ada_tok), json!({"name": "Club"}))
        .await
        .status(201);
    let gid = guild["id"].as_str().unwrap();

    // Create a single-use invite.
    let inv = app
        .post(
            &format!("/api/guilds/{gid}/invites"),
            Some(&ada_tok),
            json!({"max_uses": 1, "max_age_secs": 3600}),
        )
        .await
        .status(201);
    let code = inv["code"].as_str().unwrap();
    assert_eq!(inv["uses"], 0);
    assert_eq!(inv["max_uses"], 1);

    // Preview works without auth and shows member_count = 1.
    let preview = app.get(&format!("/api/invites/{code}"), None).await.ok();
    assert_eq!(preview["guild_name"], "Club");
    assert_eq!(preview["member_count"], 1);

    // Bob joins using the invite.
    let joined = app
        .post(&format!("/api/invites/{code}"), Some(&bob_tok), json!({}))
        .await
        .ok();
    assert_eq!(joined["id"], gid);

    // Invite is now exhausted (410) for Carol.
    app.get(&format!("/api/invites/{code}"), None)
        .await
        .status(410);
    app.post(&format!("/api/invites/{code}"), Some(&carol_tok), json!({}))
        .await
        .status(410);

    // Create an unlimited invite so Carol can join, then revoke it.
    let inv2 = app
        .post(
            &format!("/api/guilds/{gid}/invites"),
            Some(&bob_tok),
            json!({}),
        )
        .await
        .status(201);
    let code2 = inv2["code"].as_str().unwrap();
    app.post(
        &format!("/api/invites/{code2}"),
        Some(&carol_tok),
        json!({}),
    )
    .await
    .ok();
    // Re-accepting by existing member is idempotent.
    app.post(
        &format!("/api/invites/{code2}"),
        Some(&carol_tok),
        json!({}),
    )
    .await
    .ok();

    let invites = app
        .get(&format!("/api/guilds/{gid}/invites"), Some(&ada_tok))
        .await
        .ok();
    assert_eq!(invites.as_array().unwrap().len(), 2);

    // Carol cannot revoke Bob's invite, but Bob (creator) can.
    app.delete(&format!("/api/invites/{code2}"), Some(&carol_tok))
        .await
        .status(403);
    app.delete(&format!("/api/invites/{code2}"), Some(&bob_tok))
        .await
        .status(204);

    // Members list.
    let members = app
        .get(&format!("/api/guilds/{gid}/members"), Some(&bob_tok))
        .await
        .ok();
    assert_eq!(members.as_array().unwrap().len(), 3);

    // Bob sets own nickname; cannot set share_history or Carol's nickname.
    let bob_m = app
        .patch(
            &format!("/api/guilds/{gid}/members/{bob_id}"),
            Some(&bob_tok),
            json!({"nickname": "Bobby"}),
        )
        .await
        .ok();
    assert_eq!(bob_m["nickname"], "Bobby");

    app.patch(
        &format!("/api/guilds/{gid}/members/{bob_id}"),
        Some(&bob_tok),
        json!({"share_history": true}),
    )
    .await
    .status(403);
    app.patch(
        &format!("/api/guilds/{gid}/members/{carol_id}"),
        Some(&bob_tok),
        json!({"nickname": "C"}),
    )
    .await
    .status(403);

    // Owner sets Bob's share_history and clears nickname.
    let bob_m2 = app
        .patch(
            &format!("/api/guilds/{gid}/members/{bob_id}"),
            Some(&ada_tok),
            json!({"nickname": null, "share_history": true}),
        )
        .await
        .ok();
    assert!(bob_m2["nickname"].is_null());
    assert_eq!(bob_m2["share_history"], true);

    // Owner cannot leave; non-owner cannot kick.
    app.delete(
        &format!("/api/guilds/{gid}/members/{ada_id}"),
        Some(&ada_tok),
    )
    .await
    .status(409);
    app.delete(
        &format!("/api/guilds/{gid}/members/{carol_id}"),
        Some(&bob_tok),
    )
    .await
    .status(403);

    // Owner kicks Carol; Bob leaves voluntarily.
    app.delete(
        &format!("/api/guilds/{gid}/members/{carol_id}"),
        Some(&ada_tok),
    )
    .await
    .status(204);
    app.delete(
        &format!("/api/guilds/{gid}/members/{bob_id}"),
        Some(&bob_tok),
    )
    .await
    .status(204);

    let remaining = app
        .get(&format!("/api/guilds/{gid}/members"), Some(&ada_tok))
        .await
        .ok();
    assert_eq!(remaining.as_array().unwrap().len(), 1);
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn dms_and_group_dms(pool: PgPool) {
    let app = TestApp::new(pool.clone()).await;
    let (ada_tok, ada_id) = app.user("ada").await;
    let (bob_tok, bob_id) = app.user("bob").await;
    let (carol_tok, carol_id) = app.user("carol").await;
    let (_dave_tok, dave_id) = app.user("dave").await;

    // 1:1 DM creates on first call (201) and reuses on second call (200).
    let dm = app
        .post("/api/dms", Some(&ada_tok), json!({"recipients": [bob_id]}))
        .await
        .status(201);
    let dm_id = dm["id"].as_str().unwrap();
    assert_eq!(dm["kind"], "dm");
    assert_eq!(dm["recipients"].as_array().unwrap().len(), 2);

    let dm_again = app
        .post("/api/dms", Some(&bob_tok), json!({"recipients": [ada_id]}))
        .await
        .status(200);
    assert_eq!(dm_again["id"], dm_id);

    // 1:1 DM cannot be edited or deleted.
    app.patch(
        &format!("/api/channels/{dm_id}"),
        Some(&ada_tok),
        json!({"name": "nope"}),
    )
    .await
    .status(403);
    app.delete(&format!("/api/channels/{dm_id}"), Some(&ada_tok))
        .await
        .status(403);

    // Group DM with Bob and Carol.
    let gdm = app
        .post(
            "/api/dms",
            Some(&ada_tok),
            json!({"recipients": [bob_id, carol_id], "name": "Trip"}),
        )
        .await
        .status(201);
    let gdm_id = gdm["id"].as_str().unwrap();
    assert_eq!(gdm["kind"], "group_dm");
    assert_eq!(gdm["name"], "Trip");
    assert_eq!(gdm["owner_id"], ada_id);
    assert_eq!(gdm["recipients"].as_array().unwrap().len(), 3);

    // Listed in /api/users/@me/channels.
    let my_dms = app
        .get("/api/users/@me/channels", Some(&ada_tok))
        .await
        .ok();
    assert_eq!(my_dms.as_array().unwrap().len(), 2);

    // Add Dave (owner only).
    app.put(
        &format!("/api/channels/{gdm_id}/recipients/{dave_id}"),
        Some(&bob_tok),
        json!({}),
    )
    .await
    .status(403);
    let with_dave = app
        .put(
            &format!("/api/channels/{gdm_id}/recipients/{dave_id}"),
            Some(&ada_tok),
            json!({}),
        )
        .await
        .ok();
    assert_eq!(with_dave["recipients"].as_array().unwrap().len(), 4);

    // Owner kicks Dave; Carol leaves; Ada (owner) leaves -> Bob inherits ownership.
    app.delete(
        &format!("/api/channels/{gdm_id}/recipients/{dave_id}"),
        Some(&ada_tok),
    )
    .await
    .status(204);
    app.delete(
        &format!("/api/channels/{gdm_id}/recipients/{carol_id}"),
        Some(&carol_tok),
    )
    .await
    .status(204);
    app.delete(
        &format!("/api/channels/{gdm_id}/recipients/{ada_id}"),
        Some(&ada_tok),
    )
    .await
    .status(204);

    let after_transfer = app
        .get(&format!("/api/channels/{gdm_id}"), Some(&bob_tok))
        .await
        .ok();
    assert_eq!(after_transfer["owner_id"], bob_id);

    // Blocked user cannot open a DM.
    sqlx::query("INSERT INTO relationships (user_id, target_id, kind) VALUES ($1, $2, 'blocked')")
        .bind(Uuid::parse_str(&carol_id).unwrap())
        .bind(Uuid::parse_str(&dave_id).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    app.post(
        "/api/dms",
        Some(&carol_tok),
        json!({"recipients": [dave_id]}),
    )
    .await
    .status(403);
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn messages_pagination_edit_delete_reactions_pins(pool: PgPool) {
    let app = TestApp::new(pool.clone()).await;
    let (ada_tok, ada_id) = app.user("ada").await;
    let (bob_tok, _bob_id) = app.user("bob").await;

    let guild = app
        .post("/api/guilds", Some(&ada_tok), json!({"name": "Chat"}))
        .await
        .status(201);
    let gid = guild["id"].as_str().unwrap();
    let inv = app
        .post(
            &format!("/api/guilds/{gid}/invites"),
            Some(&ada_tok),
            json!({}),
        )
        .await
        .status(201);
    app.post(
        &format!("/api/invites/{}", inv["code"].as_str().unwrap()),
        Some(&bob_tok),
        json!({}),
    )
    .await
    .ok();

    let channels = app
        .get(&format!("/api/guilds/{gid}/channels"), Some(&ada_tok))
        .await
        .ok();
    let general_id = channels
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "general")
        .unwrap()["id"]
        .as_str()
        .unwrap();

    // Epoch 0 refuses sends with 409 epoch_mismatch.
    let err = app
        .post(
            &format!("/api/channels/{general_id}/messages"),
            Some(&ada_tok),
            json!({"content": make_envelope(1, "hello")}),
        )
        .await
        .status(409);
    assert_eq!(err["code"], "epoch_mismatch");

    // Advance channel key_epoch to 1 (normally done by e2ee key publish).
    sqlx::query("UPDATE channels SET key_epoch = 1 WHERE id = $1")
        .bind(Uuid::parse_str(general_id).unwrap())
        .execute(&pool)
        .await
        .unwrap();

    // Invalid envelopes rejected with 400.
    app.post(
        &format!("/api/channels/{general_id}/messages"),
        Some(&ada_tok),
        json!({"content": "plaintext"}),
    )
    .await
    .status(400);
    app.post(
        &format!("/api/channels/{general_id}/messages"),
        Some(&ada_tok),
        json!({"content": make_envelope(2, "wrong-epoch")}),
    )
    .await
    .status(409);

    // Create a completed attachment owned by Ada.
    let blob_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO attachments (id, uploader_id, purpose, size, complete) VALUES ($1, $2, 'attachment', 123, true)",
    )
    .bind(blob_id)
    .bind(Uuid::parse_str(&ada_id).unwrap())
    .execute(&pool)
    .await
    .unwrap();

    // Send 3 messages (m1 with attachment + nonce, m2 reply to m1 by Bob, m3 by Ada).
    let m1 = app
        .post(
            &format!("/api/channels/{general_id}/messages"),
            Some(&ada_tok),
            json!({
                "content": make_envelope(1, "m1"),
                "attachments": [blob_id],
                "nonce": "client-1"
            }),
        )
        .await
        .status(201);
    let m1_id = m1["id"].as_str().unwrap();
    assert_eq!(m1["nonce"], "client-1");
    assert_eq!(m1["attachments"], json!([blob_id]));

    // Reusing the same attachment blob fails.
    app.post(
        &format!("/api/channels/{general_id}/messages"),
        Some(&ada_tok),
        json!({"content": make_envelope(1, "dup"), "attachments": [blob_id]}),
    )
    .await
    .status(400);

    let m2 = app
        .post(
            &format!("/api/channels/{general_id}/messages"),
            Some(&bob_tok),
            json!({"content": make_envelope(1, "m2"), "reply_to": m1_id}),
        )
        .await
        .status(201);
    let m2_id = m2["id"].as_str().unwrap();
    assert_eq!(m2["reply_to"], m1_id);

    let m3 = app
        .post(
            &format!("/api/channels/{general_id}/messages"),
            Some(&ada_tok),
            json!({"content": make_envelope(1, "m3")}),
        )
        .await
        .status(201);
    let m3_id = m3["id"].as_str().unwrap();

    // History pagination: newest first.
    let all = app
        .get(
            &format!("/api/channels/{general_id}/messages"),
            Some(&ada_tok),
        )
        .await
        .ok();
    let ids: Vec<&str> = all
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec![m3_id, m2_id, m1_id]);

    let before_m3 = app
        .get(
            &format!("/api/channels/{general_id}/messages?before={m3_id}&limit=1"),
            Some(&ada_tok),
        )
        .await
        .ok();
    assert_eq!(before_m3.as_array().unwrap().len(), 1);
    assert_eq!(before_m3[0]["id"], m2_id);

    let after_m1 = app
        .get(
            &format!("/api/channels/{general_id}/messages?after={m1_id}&limit=1"),
            Some(&ada_tok),
        )
        .await
        .ok();
    assert_eq!(after_m1.as_array().unwrap().len(), 1);
    assert_eq!(after_m1[0]["id"], m2_id);

    app.get(
        &format!("/api/channels/{general_id}/messages?before={m3_id}&after={m1_id}"),
        Some(&ada_tok),
    )
    .await
    .status(400);

    // Edit: author only.
    app.patch(
        &format!("/api/channels/{general_id}/messages/{m1_id}"),
        Some(&bob_tok),
        json!({"content": make_envelope(1, "hijack")}),
    )
    .await
    .status(403);
    let edited = app
        .patch(
            &format!("/api/channels/{general_id}/messages/{m1_id}"),
            Some(&ada_tok),
            json!({"content": make_envelope(1, "m1-edited")}),
        )
        .await
        .ok();
    assert!(edited["edited_at"].is_string());

    // Reactions.
    app.put(
        &format!("/api/channels/{general_id}/messages/{m1_id}/reactions/thumbsup"),
        Some(&ada_tok),
        json!({}),
    )
    .await
    .status(204);
    app.put(
        &format!("/api/channels/{general_id}/messages/{m1_id}/reactions/thumbsup"),
        Some(&bob_tok),
        json!({}),
    )
    .await
    .status(204);
    let list_for_bob = app
        .get(
            &format!("/api/channels/{general_id}/messages"),
            Some(&bob_tok),
        )
        .await
        .ok();
    let m1_view = list_for_bob
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == m1_id)
        .unwrap();
    assert_eq!(
        m1_view["reactions"],
        json!([{"emoji": "thumbsup", "count": 2, "me": true}])
    );

    app.delete(
        &format!("/api/channels/{general_id}/messages/{m1_id}/reactions/thumbsup"),
        Some(&bob_tok),
    )
    .await
    .status(204);

    // Pins.
    app.put(
        &format!("/api/channels/{general_id}/pins/{m1_id}"),
        Some(&ada_tok),
        json!({}),
    )
    .await
    .status(204);
    let pins = app
        .get(&format!("/api/channels/{general_id}/pins"), Some(&bob_tok))
        .await
        .ok();
    assert_eq!(pins.as_array().unwrap().len(), 1);
    assert_eq!(pins[0]["id"], m1_id);
    assert_eq!(pins[0]["pinned"], true);

    app.delete(
        &format!("/api/channels/{general_id}/pins/{m1_id}"),
        Some(&ada_tok),
    )
    .await
    .status(204);
    let pins_after = app
        .get(&format!("/api/channels/{general_id}/pins"), Some(&bob_tok))
        .await
        .ok();
    assert_eq!(pins_after.as_array().unwrap().len(), 0);

    // Delete: Bob cannot delete Ada's m3, but Ada (owner) can delete Bob's m2.
    app.delete(
        &format!("/api/channels/{general_id}/messages/{m3_id}"),
        Some(&bob_tok),
    )
    .await
    .status(403);
    app.delete(
        &format!("/api/channels/{general_id}/messages/{m2_id}"),
        Some(&ada_tok),
    )
    .await
    .status(204);
    app.delete(
        &format!("/api/channels/{general_id}/messages/{m3_id}"),
        Some(&ada_tok),
    )
    .await
    .status(204);

    // Channel's last_message_id updated to m1_id.
    let ch = app
        .get(&format!("/api/channels/{general_id}"), Some(&ada_tok))
        .await
        .ok();
    assert_eq!(ch["last_message_id"], m1_id);
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn read_states_and_receipts(pool: PgPool) {
    let app = TestApp::new(pool.clone()).await;
    let (ada_tok, ada_id) = app.user("ada").await;
    let (bob_tok, bob_id) = app.user("bob").await;

    let dm = app
        .post("/api/dms", Some(&ada_tok), json!({"recipients": [bob_id]}))
        .await
        .status(201);
    let cid = dm["id"].as_str().unwrap();

    sqlx::query("UPDATE channels SET key_epoch = 1 WHERE id = $1")
        .bind(Uuid::parse_str(cid).unwrap())
        .execute(&pool)
        .await
        .unwrap();

    let m1 = app
        .post(
            &format!("/api/channels/{cid}/messages"),
            Some(&ada_tok),
            json!({"content": make_envelope(1, "one")}),
        )
        .await
        .status(201);
    let m1_id = m1["id"].as_str().unwrap();

    let m2 = app
        .post(
            &format!("/api/channels/{cid}/messages"),
            Some(&ada_tok),
            json!({"content": make_envelope(1, "two")}),
        )
        .await
        .status(201);
    let m2_id = m2["id"].as_str().unwrap();

    // Ada marks read at m2; Bob marks read at m1.
    let rs_ada = app
        .put(
            &format!("/api/channels/{cid}/read"),
            Some(&ada_tok),
            json!({"message_id": m2_id}),
        )
        .await
        .ok();
    assert_eq!(rs_ada["last_message_id"], m2_id);

    // Marking an older message does not move read_state backward.
    let rs_ada_back = app
        .put(
            &format!("/api/channels/{cid}/read"),
            Some(&ada_tok),
            json!({"message_id": m1_id}),
        )
        .await
        .ok();
    assert_eq!(rs_ada_back["last_message_id"], m2_id);

    app.put(
        &format!("/api/channels/{cid}/read"),
        Some(&bob_tok),
        json!({"message_id": m1_id}),
    )
    .await
    .ok();

    let states = app
        .get(&format!("/api/channels/{cid}/read-states"), Some(&ada_tok))
        .await
        .ok();
    assert_eq!(states.as_array().unwrap().len(), 2);

    // Receipts for m1: both Ada and Bob have seen it.
    let r1 = app
        .get(
            &format!("/api/channels/{cid}/messages/{m1_id}/receipts"),
            Some(&ada_tok),
        )
        .await
        .ok();
    assert_eq!(r1["seen_by"].as_array().unwrap().len(), 2);
    assert_eq!(r1["not_seen"].as_array().unwrap().len(), 0);

    // Receipts for m2: Ada has seen it, Bob has not.
    let r2 = app
        .get(
            &format!("/api/channels/{cid}/messages/{m2_id}/receipts"),
            Some(&ada_tok),
        )
        .await
        .ok();
    assert_eq!(r2["seen_by"].as_array().unwrap().len(), 1);
    assert_eq!(r2["seen_by"][0]["user"]["id"], ada_id);
    assert_eq!(r2["not_seen"].as_array().unwrap().len(), 1);
    assert_eq!(r2["not_seen"][0]["id"], bob_id);
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn openapi_includes_chat_routes(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let spec = app.get("/api/openapi.json", None).await.ok();
    let paths = spec["paths"].as_object().unwrap();
    for expected in [
        "/api/guilds",
        "/api/guilds/{id}",
        "/api/guilds/{id}/channels",
        "/api/channels/{id}",
        "/api/guilds/{id}/members",
        "/api/guilds/{id}/members/{user}",
        "/api/guilds/{id}/invites",
        "/api/invites/{code}",
        "/api/users/@me/channels",
        "/api/dms",
        "/api/channels/{id}/recipients/{user}",
        "/api/channels/{id}/messages",
        "/api/channels/{id}/messages/{mid}",
        "/api/channels/{id}/messages/{mid}/reactions/{emoji}",
        "/api/channels/{id}/pins",
        "/api/channels/{id}/pins/{mid}",
        "/api/channels/{id}/read",
        "/api/channels/{id}/read-states",
        "/api/channels/{id}/messages/{mid}/receipts",
    ] {
        assert!(
            paths.contains_key(expected),
            "missing OpenAPI path {expected}"
        );
    }
}
