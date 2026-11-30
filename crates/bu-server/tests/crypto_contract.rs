//! What `bu-crypto` produces, the server accepts and hands back unchanged
//! enough to open.

mod common;

use bu_crypto::{
    Keyring, MessageBody, PortableFactor, b64, envelope_epoch, new_key, open_message,
    open_with_secret, seal_message, seal_with_secret, unwrap_channel_key, wrap_channel_key,
};
use common::TestApp;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn real_client_crypto_is_accepted_by_the_server(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let (token, user_id) = app.user("ada").await;
    let token = Some(token.as_str());
    let user_id: Uuid = user_id.parse().unwrap();

    // Create the vault.
    let master = new_key();
    let ring = Keyring::generate();
    let (generation, identity) = ring.current();
    let factor = seal_with_secret("password123", &master).unwrap();
    app.post(
        "/api/e2ee/vault",
        token,
        json!({
            "public_key": identity.public().to_base64(),
            "keyring_ct": ring.seal(&master),
            "escrow": b64(&*master),
            "factors": [{"kind": "password", "device_id": null, "data": factor}],
        }),
    )
    .await
    .status(201);

    // Open it the way a new device would: through escrow, then through the password.
    let vault = app.get("/api/e2ee/vault", token).await.ok();
    let keyring_ct = vault["keyring_ct"].as_str().unwrap();
    let escrow = app.get("/api/e2ee/vault/escrow", token).await.ok();
    let escrowed: [u8; 32] = bu_crypto::unb64(escrow["master_key"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let reopened = Keyring::open(&escrowed.into(), keyring_ct).unwrap();
    assert_eq!(reopened.current().1.public(), identity.public());

    let stored = vault["factors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["kind"] == "password")
        .unwrap();
    let stored: PortableFactor = serde_json::from_value(stored["data"].clone()).unwrap();
    assert_eq!(*open_with_secret("password123", &stored).unwrap(), *master);

    // Publish a channel key.
    let guild = app
        .post("/api/guilds", token, json!({"name": "Lab"}))
        .await
        .ok();
    let guild_id = guild["id"].as_str().unwrap();
    let channels = app
        .get(&format!("/api/guilds/{guild_id}/channels"), token)
        .await
        .ok();
    let channel = channels
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["kind"] == "text")
        .unwrap();
    let channel_id: Uuid = channel["id"].as_str().unwrap().parse().unwrap();
    let recipients = app
        .get(
            &format!("/api/e2ee/recipients?channel_id={channel_id}"),
            token,
        )
        .await
        .ok();
    let public =
        bu_crypto::PublicKey::from_base64(recipients[0]["public_key"].as_str().unwrap()).unwrap();
    let channel_key = new_key();
    let wrap = wrap_channel_key(&channel_key, &public, channel_id, 1, user_id).unwrap();
    app.post(
        "/api/e2ee/keys",
        token,
        json!({
            "channel_id": channel_id,
            "epoch": 1,
            "wraps": [{"user_id": user_id, "generation": generation, "ciphertext": wrap}],
        }),
    )
    .await
    .ok();

    // Someone else minting the same epoch is told so, not merged into it.
    app.post(
        "/api/e2ee/keys",
        token,
        json!({
            "channel_id": channel_id,
            "epoch": 1,
            "mint": true,
            "wraps": [{"user_id": user_id, "generation": generation, "ciphertext": wrap}],
        }),
    )
    .await
    .status(409);

    let keys = app
        .get(&format!("/api/e2ee/keys/{channel_id}"), token)
        .await
        .ok();
    assert_eq!(keys["stale"], false);
    let row = &keys["wraps"][0];
    let secret = reopened
        .get(row["generation"].as_i64().unwrap().try_into().unwrap())
        .unwrap();
    let unwrapped = unwrap_channel_key(
        secret,
        row["ciphertext"].as_str().unwrap(),
        channel_id,
        1,
        user_id,
    )
    .unwrap();
    assert_eq!(*unwrapped, *channel_key);

    // Send and read a message.
    let body = MessageBody {
        text: "hello from bu-crypto".into(),
        attachments: vec![],
        reply_to: None,
    };
    let content = seal_message(&unwrapped, channel_id, 1, &body).unwrap();
    let messages = format!("/api/channels/{channel_id}/messages");
    app.post(
        &messages,
        token,
        json!({"content": content, "attachments": [], "reply_to": null, "nonce": null}),
    )
    .await
    .ok();
    let history = app.get(&messages, token).await.ok();
    let received = history[0]["content"].as_str().unwrap();
    assert_eq!(envelope_epoch(received).unwrap(), 1);
    assert!(open_message(&unwrapped, channel_id, received).unwrap() == body);
}
