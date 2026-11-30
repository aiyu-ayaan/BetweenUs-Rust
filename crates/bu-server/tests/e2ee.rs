mod common;

use bu_proto::gateway::ServerEvent;
use bu_server::bus::Payload;
use bu_server::crypto::{b64, random_bytes, seal};
use common::TestApp;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

fn fake_pubkey() -> String {
    b64(&random_bytes::<32>())
}

fn fake_wrap() -> String {
    b64(&random_bytes::<88>())
}

fn make_vault_materials() -> ([u8; 32], String, String, String) {
    let mk = random_bytes::<32>();
    let mk_b64 = b64(&mk);
    let pk = fake_pubkey();
    let keyring_ct = seal(&mk, br#"{"generations":[{"gen":1,"priv":"secret"}]}"#);
    (mk, mk_b64, pk, keyring_ct)
}

async fn create_escrowed_vault(app: &TestApp, token: &str) -> ([u8; 32], String, String) {
    let (mk, mk_b64, pk, keyring_ct) = make_vault_materials();
    app.post(
        "/api/e2ee/vault",
        Some(token),
        json!({
            "public_key": pk,
            "keyring_ct": keyring_ct,
            "escrow": mk_b64,
            "factors": [{
                "kind": "password",
                "device_id": null,
                "data": {"kdf": "argon2id", "m": 65536, "t": 3, "p": 1, "salt": "aa", "nonce": "bb", "ct": "cc"}
            }]
        }),
    )
    .await
    .status(201);
    (mk, mk_b64, pk)
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn device_key_registration_and_revocation(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let ada = app.register("ada").await;
    let token = ada["access_token"].as_str().unwrap();
    let device_id = ada["device_id"].as_str().unwrap();

    // Bad base64 and wrong length rejected.
    app.post(
        "/api/e2ee/devices",
        Some(token),
        json!({"public_key": "!!!not-base64!!!"}),
    )
    .await
    .status(400);
    app.post(
        "/api/e2ee/devices",
        Some(token),
        json!({"public_key": b64(&[1u8; 16])}),
    )
    .await
    .status(400);

    let pk = fake_pubkey();
    app.post("/api/e2ee/devices", Some(token), json!({"public_key": pk}))
        .await
        .status(204);

    let devices = app.get("/api/devices", Some(token)).await.ok();
    assert_eq!(devices[0]["id"], device_id);
    assert_eq!(devices[0]["public_key"], pk);

    // Revoking the device blocks further key registration.
    app.delete(&format!("/api/devices/{device_id}"), Some(token))
        .await
        .status(204);
    app.post(
        "/api/e2ee/devices",
        Some(token),
        json!({"public_key": fake_pubkey()}),
    )
    .await
    .status(401);
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn vault_crud_escrow_rotate_and_reset(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let (token, _) = app.user("ada").await;

    // No vault yet -> 404 no_vault.
    let err = app.get("/api/e2ee/vault", Some(&token)).await.status(404);
    assert_eq!(err["code"], "no_vault");
    let err = app
        .get("/api/e2ee/vault/escrow", Some(&token))
        .await
        .status(404);
    assert_eq!(err["code"], "no_vault");

    let (mk, mk_b64, pk, keyring_ct) = make_vault_materials();
    let wrong_mk_b64 = b64(&random_bytes::<32>());

    // Wrong escrow master key rejected.
    let err = app
        .post(
            "/api/e2ee/vault",
            Some(&token),
            json!({
                "public_key": pk,
                "keyring_ct": keyring_ct,
                "escrow": wrong_mk_b64,
                "factors": []
            }),
        )
        .await
        .status(400);
    assert_eq!(err["code"], "wrong_master_key");

    // Neither escrow nor portable factor rejected.
    let err = app
        .post(
            "/api/e2ee/vault",
            Some(&token),
            json!({
                "public_key": pk,
                "keyring_ct": keyring_ct,
                "escrow": null,
                "factors": []
            }),
        )
        .await
        .status(400);
    assert_eq!(err["code"], "no_unlock_factor");

    // Create vault with escrow + password factor.
    let created = app
        .post(
            "/api/e2ee/vault",
            Some(&token),
            json!({
                "public_key": pk,
                "keyring_ct": keyring_ct,
                "escrow": mk_b64,
                "factors": [{
                    "kind": "password",
                    "device_id": null,
                    "data": {"kdf": "argon2id", "salt": "s", "nonce": "n", "ct": "c"}
                }]
            }),
        )
        .await
        .status(201);
    assert_eq!(created["generation"], 1);
    assert_eq!(created["public_key"], pk);
    assert_eq!(created["escrowed"], true);

    // Escrow ciphertext is never leaked in GET /api/e2ee/vault.
    let fetched = app.get("/api/e2ee/vault", Some(&token)).await.ok();
    let escrow_factor = fetched["factors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["kind"] == "escrow")
        .unwrap();
    assert_eq!(escrow_factor["data"], json!({}));

    // Duplicate create -> 409 vault_exists.
    let err = app
        .post(
            "/api/e2ee/vault",
            Some(&token),
            json!({
                "public_key": pk,
                "keyring_ct": keyring_ct,
                "escrow": mk_b64,
                "factors": []
            }),
        )
        .await
        .status(409);
    assert_eq!(err["code"], "vault_exists");

    // Escrow returns the original master key.
    let escrow = app.get("/api/e2ee/vault/escrow", Some(&token)).await.ok();
    assert_eq!(escrow["master_key"], mk_b64);

    // Reset refused while escrow still opens the vault.
    let err = app
        .post("/api/e2ee/vault/reset", Some(&token), json!({}))
        .await
        .status(409);
    assert_eq!(err["code"], "escrow_available");

    // Rotation enforces generation + 1 and valid keyring under escrowed master key.
    let pk2 = fake_pubkey();
    let bad_keyring2 = seal(&random_bytes::<32>(), b"wrong key");
    let keyring2 = seal(&mk, br#"{"generations":[{"gen":1},{"gen":2}]}"#);

    app.post(
        "/api/e2ee/vault/rotate",
        Some(&token),
        json!({"generation": 3, "public_key": pk2, "keyring_ct": keyring2}),
    )
    .await
    .status(409);
    app.post(
        "/api/e2ee/vault/rotate",
        Some(&token),
        json!({"generation": 2, "public_key": pk2, "keyring_ct": bad_keyring2}),
    )
    .await
    .status(400);

    let rotated = app
        .post(
            "/api/e2ee/vault/rotate",
            Some(&token),
            json!({"generation": 2, "public_key": pk2, "keyring_ct": keyring2}),
        )
        .await
        .ok();
    assert_eq!(rotated["generation"], 2);
    assert_eq!(rotated["public_key"], pk2);
    assert_eq!(rotated["keyring_ct"], keyring2);
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn vault_without_escrow_can_add_escrow_or_reset(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let (token, _) = app.user("bob").await;

    let (_mk, mk_b64, pk, keyring_ct) = make_vault_materials();
    app.post(
        "/api/e2ee/vault",
        Some(&token),
        json!({
            "public_key": pk,
            "keyring_ct": keyring_ct,
            "escrow": null,
            "factors": [{
                "kind": "password",
                "device_id": null,
                "data": {"kdf": "argon2id", "ct": "x"}
            }]
        }),
    )
    .await
    .status(201);

    let escrow = app.get("/api/e2ee/vault/escrow", Some(&token)).await.ok();
    assert!(escrow["master_key"].is_null());

    // Cannot delete the last portable factor while not escrowed.
    let err = app
        .delete("/api/e2ee/vault/factors/password", Some(&token))
        .await
        .status(409);
    assert_eq!(err["code"], "last_factor");

    // Reset succeeds when not escrowed.
    app.post("/api/e2ee/vault/reset", Some(&token), json!({}))
        .await
        .status(204);
    app.get("/api/e2ee/vault", Some(&token)).await.status(404);

    // Recreate without escrow, then add escrow via PUT /api/e2ee/vault/escrow.
    app.post(
        "/api/e2ee/vault",
        Some(&token),
        json!({
            "public_key": pk,
            "keyring_ct": keyring_ct,
            "escrow": null,
            "factors": [{
                "kind": "recovery_code",
                "device_id": null,
                "data": {"kdf": "argon2id", "ct": "rc"}
            }]
        }),
    )
    .await
    .status(201);

    // Wrong key rejected.
    app.put(
        "/api/e2ee/vault/escrow",
        Some(&token),
        json!({"master_key": b64(&random_bytes::<32>())}),
    )
    .await
    .status(400);

    // Valid key accepted.
    app.put(
        "/api/e2ee/vault/escrow",
        Some(&token),
        json!({"master_key": mk_b64}),
    )
    .await
    .status(204);

    let escrow = app.get("/api/e2ee/vault/escrow", Some(&token)).await.ok();
    assert_eq!(escrow["master_key"], mk_b64);

    // Now that escrow exists, deleting the last portable factor is allowed.
    app.delete("/api/e2ee/vault/factors/recovery_code", Some(&token))
        .await
        .status(204);
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn factors_and_device_grants_flow(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let d1 = app.register("ada").await;
    let t1 = d1["access_token"].as_str().unwrap();
    let d2 = app
        .post(
            "/api/auth/login",
            None,
            json!({"login": "ada", "password": "password123", "device_name": "phone"}),
        )
        .await
        .ok();
    let t2 = d2["access_token"].as_str().unwrap();
    let d2_id = d2["device_id"].as_str().unwrap();

    // Another user's device for cross-user authz check.
    let bob = app.register("bob").await;
    let bob_device = bob["device_id"].as_str().unwrap();

    create_escrowed_vault(&app, t1).await;

    // Device 2 registers its key and requests a grant.
    let d2_pk = fake_pubkey();
    app.post("/api/e2ee/devices", Some(t2), json!({"public_key": d2_pk}))
        .await
        .status(204);

    let mut rx = app.state.bus.subscribe();
    let grant_req = app
        .post("/api/e2ee/vault/grants", Some(t2), json!({}))
        .await
        .status(201);
    assert_eq!(grant_req["device_id"], d2_id);
    assert_eq!(grant_req["device_name"], "phone");
    assert_eq!(grant_req["public_key"], d2_pk);

    // Bus emitted VaultGrantRequest to Ada.
    let dispatch = rx.recv().await.expect("bus event");
    assert!(matches!(
        &dispatch.payload,
        Payload::Event(ServerEvent::VaultGrantRequest(ev))
            if ev.device_id.to_string() == d2_id && ev.device_name == "phone"
    ));

    // Device 1 sees the pending grant.
    let pending = app.get("/api/e2ee/vault/grants", Some(t1)).await.ok();
    assert_eq!(pending.as_array().unwrap().len(), 1);
    assert_eq!(pending[0]["device_id"], d2_id);

    // Cannot grant another user's device.
    app.put(
        "/api/e2ee/vault/factors/device",
        Some(t1),
        json!({
            "kind": "device",
            "device_id": bob_device,
            "data": {"nonce": "n", "ct": "c", "ephemeral_key": "e"}
        }),
    )
    .await
    .status(404);

    // Cannot put escrow via /factors/escrow or mismatch kind.
    app.put(
        "/api/e2ee/vault/factors/escrow",
        Some(t1),
        json!({"kind": "escrow", "device_id": null, "data": {}}),
    )
    .await
    .status(400);
    app.put(
        "/api/e2ee/vault/factors/password",
        Some(t1),
        json!({"kind": "passphrase", "device_id": null, "data": {}}),
    )
    .await
    .status(400);

    // Device 1 grants device 2.
    app.put(
        "/api/e2ee/vault/factors/device",
        Some(t1),
        json!({
            "kind": "device",
            "device_id": d2_id,
            "data": {"nonce": "n", "ct": "c", "ephemeral_key": "e"}
        }),
    )
    .await
    .status(204);

    // Pending grant request is cleared once fulfilled.
    let pending = app.get("/api/e2ee/vault/grants", Some(t1)).await.ok();
    assert_eq!(pending.as_array().unwrap().len(), 0);

    // /api/devices reflects vault_granted = true for device 2.
    let devices = app.get("/api/devices", Some(t1)).await.ok();
    let phone = devices
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == d2_id)
        .unwrap();
    assert_eq!(phone["vault_granted"], true);

    // Deleting the device factor works.
    app.delete(
        &format!("/api/e2ee/vault/factors/device?device_id={d2_id}"),
        Some(t1),
    )
    .await
    .status(204);

    // Revoking device 2 blocks granting it again.
    app.delete(&format!("/api/devices/{d2_id}"), Some(t1))
        .await
        .status(204);
    let err = app
        .put(
            "/api/e2ee/vault/factors/device",
            Some(t1),
            json!({
                "kind": "device",
                "device_id": d2_id,
                "data": {"nonce": "n", "ct": "c", "ephemeral_key": "e"}
            }),
        )
        .await
        .status(409);
    assert_eq!(err["code"], "device_revoked");
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn channel_key_directory_guild_epochs_gaps_and_authz(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let (ta, ada_id) = app.user("ada").await;
    let (tb, bob_id) = app.user("bob").await;
    let (tc, carol_id) = app.user("carol").await;
    let (to, _outsider_id) = app.user("outsider").await;

    let ada_uuid = Uuid::parse_str(&ada_id).unwrap();
    let bob_uuid = Uuid::parse_str(&bob_id).unwrap();
    let carol_uuid = Uuid::parse_str(&carol_id).unwrap();

    // Ada and Bob create vaults; Carol has none yet.
    create_escrowed_vault(&app, &ta).await;
    create_escrowed_vault(&app, &tb).await;

    // Seed a guild with a text channel and a category channel.
    let guild_id = Uuid::now_v7();
    let chan_id = Uuid::now_v7();
    let cat_id = Uuid::now_v7();
    sqlx::query("INSERT INTO guilds (id, name, owner_id) VALUES ($1, 'Test Guild', $2)")
        .bind(guild_id)
        .bind(ada_uuid)
        .execute(&app.state.db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO members (guild_id, user_id) VALUES ($1, $2), ($1, $3)")
        .bind(guild_id)
        .bind(ada_uuid)
        .bind(bob_uuid)
        .execute(&app.state.db)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO channels (id, guild_id, kind, name) VALUES ($1, $2, 'text', 'general'), ($3, $2, 'category', 'Text')",
    )
    .bind(chan_id)
    .bind(guild_id)
    .bind(cat_id)
    .execute(&app.state.db)
    .await
    .unwrap();

    // Outsider gets 403 everywhere.
    app.get(
        &format!("/api/e2ee/recipients?channel_id={chan_id}"),
        Some(&to),
    )
    .await
    .status(403);
    app.get(&format!("/api/e2ee/keys/{chan_id}"), Some(&to))
        .await
        .status(403);
    app.post(
        "/api/e2ee/keys",
        Some(&to),
        json!({"channel_id": chan_id, "epoch": 1, "wraps": [{"user_id": ada_id, "generation": 1, "ciphertext": fake_wrap()}]}),
    )
    .await
    .status(403);

    // Category channel rejected.
    app.get(&format!("/api/e2ee/keys/{cat_id}"), Some(&ta))
        .await
        .status(400);

    // Recipients lists Ada and Bob with their vault keys.
    let recips = app
        .get(
            &format!("/api/e2ee/recipients?channel_id={chan_id}"),
            Some(&ta),
        )
        .await
        .ok();
    assert_eq!(recips.as_array().unwrap().len(), 2);
    assert!(
        recips
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["generation"] == 1)
    );

    // Initially epoch 0.
    let keys0 = app
        .get(&format!("/api/e2ee/keys/{chan_id}"), Some(&ta))
        .await
        .ok();
    assert_eq!(keys0["current_epoch"], 0);
    assert_eq!(keys0["wraps"], json!([]));
    assert_eq!(keys0["missing_recipients"], json!([]));
    assert_eq!(keys0["gaps"], json!([]));

    // Skipping epoch 1 -> 409.
    app.post(
        "/api/e2ee/keys",
        Some(&ta),
        json!({"channel_id": chan_id, "epoch": 2, "wraps": [{"user_id": ada_id, "generation": 1, "ciphertext": fake_wrap()}]}),
    )
    .await
    .status(409);

    // Wrapping for non-member -> 400.
    app.post(
        "/api/e2ee/keys",
        Some(&ta),
        json!({"channel_id": chan_id, "epoch": 1, "wraps": [{"user_id": carol_id, "generation": 1, "ciphertext": fake_wrap()}]}),
    )
    .await
    .status(400);

    // Mint epoch 1 for Ada and Bob -> emits ChannelKeysUpdate.
    let mut rx = app.state.bus.subscribe();
    let wrap_ada_1 = fake_wrap();
    let wrap_bob_1 = fake_wrap();
    let pub1 = app
        .post(
            "/api/e2ee/keys",
            Some(&ta),
            json!({
                "channel_id": chan_id,
                "epoch": 1,
                "wraps": [
                    {"user_id": ada_id, "generation": 1, "ciphertext": wrap_ada_1},
                    {"user_id": bob_id, "generation": 1, "ciphertext": wrap_bob_1},
                ]
            }),
        )
        .await
        .ok();
    assert_eq!(pub1, json!({"epoch": 1, "stored": 2}));

    let dispatch = rx.recv().await.expect("channel_keys_update event");
    assert!(matches!(
        &dispatch.payload,
        Payload::Event(ServerEvent::ChannelKeysUpdate(ev))
            if ev.channel_id == chan_id && ev.epoch == 1
    ));

    // Re-publishing epoch 1 does not overwrite existing wraps.
    let dup = app
        .post(
            "/api/e2ee/keys",
            Some(&ta),
            json!({
                "channel_id": chan_id,
                "epoch": 1,
                "wraps": [{"user_id": ada_id, "generation": 1, "ciphertext": fake_wrap()}]
            }),
        )
        .await
        .ok();
    assert_eq!(dup, json!({"epoch": 1, "stored": 0}));
    let ada_keys = app
        .get(&format!("/api/e2ee/keys/{chan_id}"), Some(&ta))
        .await
        .ok();
    assert_eq!(ada_keys["wraps"][0]["ciphertext"], wrap_ada_1);

    // Carol joins the guild AFTER epoch 1 with share_history = false, without a vault first.
    sqlx::query(
        "INSERT INTO members (guild_id, user_id, share_history, joined_at)
         VALUES ($1, $2, false, now() + interval '1 second')",
    )
    .bind(guild_id)
    .bind(carol_uuid)
    .execute(&app.state.db)
    .await
    .unwrap();

    // Carol has no vault yet, so she is not in missing_recipients and cannot be wrapped for.
    let ada_keys = app
        .get(&format!("/api/e2ee/keys/{chan_id}"), Some(&ta))
        .await
        .ok();
    assert_eq!(ada_keys["missing_recipients"], json!([]));
    app.post(
        "/api/e2ee/keys",
        Some(&ta),
        json!({"channel_id": chan_id, "epoch": 1, "wraps": [{"user_id": carol_id, "generation": 1, "ciphertext": fake_wrap()}]}),
    )
    .await
    .status(400);

    // Carol creates a vault -> now she appears in missing_recipients for epoch 1.
    create_escrowed_vault(&app, &tc).await;
    let ada_keys = app
        .get(&format!("/api/e2ee/keys/{chan_id}"), Some(&ta))
        .await
        .ok();
    assert_eq!(ada_keys["missing_recipients"], json!([carol_id]));

    // Carol cannot publish wraps for epoch 1 because she does not hold epoch 1.
    let err = app
        .post(
            "/api/e2ee/keys",
            Some(&tc),
            json!({"channel_id": chan_id, "epoch": 1, "wraps": [{"user_id": carol_id, "generation": 1, "ciphertext": fake_wrap()}]}),
        )
        .await
        .status(403);
    assert_eq!(err["code"], "missing_epoch_key");

    // Ada mints epoch 2 covering Ada, Bob, Carol.
    let pub2 = app
        .post(
            "/api/e2ee/keys",
            Some(&ta),
            json!({
                "channel_id": chan_id,
                "epoch": 2,
                "wraps": [
                    {"user_id": ada_id, "generation": 1, "ciphertext": fake_wrap()},
                    {"user_id": bob_id, "generation": 1, "ciphertext": fake_wrap()},
                    {"user_id": carol_id, "generation": 1, "ciphertext": fake_wrap()},
                ]
            }),
        )
        .await
        .ok();
    assert_eq!(pub2, json!({"epoch": 2, "stored": 3}));

    // With share_history = false, Carol does NOT appear in gaps for epoch 1.
    let ada_keys = app
        .get(&format!("/api/e2ee/keys/{chan_id}"), Some(&ta))
        .await
        .ok();
    assert_eq!(ada_keys["current_epoch"], 2);
    assert_eq!(ada_keys["missing_recipients"], json!([]));
    assert_eq!(ada_keys["gaps"], json!([]));

    // Enabling share_history on Carol surfaces (carol, epoch 1) in Ada's gaps.
    sqlx::query("UPDATE members SET share_history = true WHERE guild_id = $1 AND user_id = $2")
        .bind(guild_id)
        .bind(carol_uuid)
        .execute(&app.state.db)
        .await
        .unwrap();

    let ada_keys = app
        .get(&format!("/api/e2ee/keys/{chan_id}"), Some(&ta))
        .await
        .ok();
    assert_eq!(ada_keys["gaps"], json!([{"user_id": carol_id, "epoch": 1}]));

    // Ada backfills epoch 1 for Carol -> gaps become empty, Carol holds both epochs.
    let fill = app
        .post(
            "/api/e2ee/keys",
            Some(&ta),
            json!({
                "channel_id": chan_id,
                "epoch": 1,
                "wraps": [{"user_id": carol_id, "generation": 1, "ciphertext": fake_wrap()}]
            }),
        )
        .await
        .ok();
    assert_eq!(fill, json!({"epoch": 1, "stored": 1}));

    let ada_keys = app
        .get(&format!("/api/e2ee/keys/{chan_id}"), Some(&ta))
        .await
        .ok();
    assert_eq!(ada_keys["gaps"], json!([]));

    let carol_keys = app
        .get(&format!("/api/e2ee/keys/{chan_id}"), Some(&tc))
        .await
        .ok();
    let epochs: Vec<i64> = carol_keys["wraps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["epoch"].as_i64().unwrap())
        .collect();
    assert_eq!(epochs, vec![1, 2]);
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn dm_channel_keys_and_openapi_docs(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let (ta, ada_id) = app.user("ada").await;
    let (tb, bob_id) = app.user("bob").await;
    let (tc, _) = app.user("carol").await;

    let ada_uuid = Uuid::parse_str(&ada_id).unwrap();
    let bob_uuid = Uuid::parse_str(&bob_id).unwrap();
    create_escrowed_vault(&app, &ta).await;
    create_escrowed_vault(&app, &tb).await;

    let dm_id = Uuid::now_v7();
    sqlx::query("INSERT INTO channels (id, guild_id, kind) VALUES ($1, NULL, 'dm')")
        .bind(dm_id)
        .execute(&app.state.db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO channel_recipients (channel_id, user_id) VALUES ($1, $2), ($1, $3)")
        .bind(dm_id)
        .bind(ada_uuid)
        .bind(bob_uuid)
        .execute(&app.state.db)
        .await
        .unwrap();

    // Non-recipient Carol gets 403.
    app.get(&format!("/api/e2ee/keys/{dm_id}"), Some(&tc))
        .await
        .status(403);

    let recips = app
        .get(
            &format!("/api/e2ee/recipients?channel_id={dm_id}"),
            Some(&ta),
        )
        .await
        .ok();
    assert_eq!(recips.as_array().unwrap().len(), 2);

    app.post(
        "/api/e2ee/keys",
        Some(&ta),
        json!({
            "channel_id": dm_id,
            "epoch": 1,
            "wraps": [
                {"user_id": ada_id, "generation": 1, "ciphertext": fake_wrap()},
                {"user_id": bob_id, "generation": 1, "ciphertext": fake_wrap()},
            ]
        }),
    )
    .await
    .ok();

    let bob_keys = app
        .get(&format!("/api/e2ee/keys/{dm_id}"), Some(&tb))
        .await
        .ok();
    assert_eq!(bob_keys["current_epoch"], 1);
    assert_eq!(bob_keys["wraps"].as_array().unwrap().len(), 1);

    // Verify OpenAPI spec exposes the e2ee paths.
    let spec: Value = app.get("/api/openapi.json", None).await.ok();
    let paths = spec["paths"].as_object().unwrap();
    for expected in [
        "/api/e2ee/devices",
        "/api/e2ee/vault",
        "/api/e2ee/vault/escrow",
        "/api/e2ee/vault/reset",
        "/api/e2ee/vault/rotate",
        "/api/e2ee/vault/factors/{kind}",
        "/api/e2ee/vault/grants",
        "/api/e2ee/recipients",
        "/api/e2ee/keys/{channel}",
        "/api/e2ee/keys",
    ] {
        assert!(
            paths.contains_key(expected),
            "missing OpenAPI path {expected}"
        );
    }
}
