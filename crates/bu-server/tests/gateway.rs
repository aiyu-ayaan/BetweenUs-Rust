mod common;

use std::net::SocketAddr;
use std::time::Duration;

use common::TestApp;
use futures::{SinkExt, StreamExt};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};
use uuid::Uuid;

type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// A well-formed ciphertext envelope; the server cannot tell it is empty.
fn envelope(epoch: i32) -> String {
    json!({"v": 1, "epoch": epoch, "nonce": "A".repeat(32), "ct": "AAAAAAAAAAAAAAAAAAAAAA=="})
        .to_string()
}

async fn connect_ws(addr: SocketAddr) -> WsStream {
    let url = format!("ws://{addr}/api/gateway");
    let (ws, _) = connect_async(&url).await.expect("connect ws");
    ws
}

async fn send_json(ws: &mut WsStream, val: Value) {
    ws.send(Message::Text(val.to_string().into()))
        .await
        .expect("send ws text");
}

async fn recv_json(ws: &mut WsStream) -> Value {
    let msg = timeout(Duration::from_secs(3), ws.next())
        .await
        .expect("ws recv timeout")
        .expect("ws stream ended")
        .expect("ws recv error");
    match msg {
        Message::Text(t) => serde_json::from_str(&t).expect("valid json frame"),
        other => panic!("expected text frame, got {other:?}"),
    }
}

/// Reads frames until one matches `event_type` (skipping unrelated events like presence).
async fn recv_event(ws: &mut WsStream, event_type: &str) -> Value {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for event {event_type:?}"
        );
        let msg = timeout(remaining, ws.next())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for event {event_type:?}"))
            .unwrap_or_else(|| panic!("stream closed while waiting for {event_type:?}"))
            .expect("ws recv error");
        if let Message::Text(t) = msg {
            let v: Value = serde_json::from_str(&t).expect("valid json");
            if v["t"] == event_type {
                return v;
            }
        }
    }
}

async fn expect_no_event(ws: &mut WsStream, event_type: &str) {
    let res = timeout(Duration::from_millis(200), async {
        while let Some(Ok(msg)) = ws.next().await {
            if let Message::Text(t) = msg {
                let v: Value = serde_json::from_str(&t).expect("valid json");
                if v["t"] == event_type {
                    return Some(v);
                }
            }
        }
        None
    })
    .await;
    if let Ok(Some(v)) = res {
        panic!("unexpectedly received {event_type:?}: {v}");
    }
}

async fn identify(addr: SocketAddr, token: &str) -> (WsStream, Value) {
    let mut ws = connect_ws(addr).await;
    send_json(&mut ws, json!({"op": "identify", "d": {"token": token}})).await;
    let ready = recv_event(&mut ws, "ready").await;
    (ws, ready)
}

async fn create_guild_with_channel(
    pool: &PgPool,
    owner_id: Uuid,
    members: &[Uuid],
    kind: &str,
    key_epoch: i32,
) -> (Uuid, Uuid) {
    let guild_id = Uuid::now_v7();
    let channel_id = Uuid::now_v7();
    sqlx::query("INSERT INTO guilds (id, name, owner_id) VALUES ($1, 'Test Guild', $2)")
        .bind(guild_id)
        .bind(owner_id)
        .execute(pool)
        .await
        .unwrap();
    for &uid in members {
        sqlx::query("INSERT INTO members (guild_id, user_id) VALUES ($1, $2)")
            .bind(guild_id)
            .bind(uid)
            .execute(pool)
            .await
            .unwrap();
    }
    sqlx::query(
        "INSERT INTO channels (id, guild_id, kind, name, key_epoch) VALUES ($1, $2, $3, 'general', $4)",
    )
    .bind(channel_id)
    .bind(guild_id)
    .bind(kind)
    .bind(key_epoch)
    .execute(pool)
    .await
    .unwrap();
    (guild_id, channel_id)
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn identify_and_heartbeat_ack(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let addr = app.serve().await;
    let ada = app.register("ada").await;
    let token = ada["access_token"].as_str().unwrap();

    let (mut ws, ready) = identify(addr, token).await;
    assert_eq!(ready["s"], 1);
    assert_eq!(ready["d"]["user"]["username"], "ada");
    assert_eq!(ready["d"]["device_id"], ada["device_id"]);
    assert!(ready["d"]["session_id"].as_str().is_some());

    // Heartbeat -> HeartbeatAck with matching seq.
    send_json(&mut ws, json!({"op": "heartbeat", "d": {"seq": 1}})).await;
    let ack = recv_event(&mut ws, "heartbeat_ack").await;
    assert_eq!(ack["d"]["seq"], 1);
    assert!(ack["s"].as_u64().unwrap() >= 2);

    // Malformed frame returns error without dropping the socket.
    ws.send(Message::Text("not json".into())).await.unwrap();
    let err = recv_event(&mut ws, "error").await;
    assert_eq!(err["d"]["code"], "invalid_frame");

    // Duplicate identify returns already_identified.
    send_json(&mut ws, json!({"op": "identify", "d": {"token": token}})).await;
    let err = recv_event(&mut ws, "error").await;
    assert_eq!(err["d"]["code"], "already_identified");

    // Socket still answers heartbeats.
    send_json(&mut ws, json!({"op": "heartbeat", "d": {"seq": 4}})).await;
    let ack = recv_event(&mut ws, "heartbeat_ack").await;
    assert_eq!(ack["d"]["seq"], 4);
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn invalid_auth_and_protocol_rejection(pool: PgPool) {
    let app = TestApp::new(pool).await;
    let addr = app.serve().await;

    // 1. Invalid token -> error + close.
    let mut ws = connect_ws(addr).await;
    send_json(
        &mut ws,
        json!({"op": "identify", "d": {"token": "garbage"}}),
    )
    .await;
    let err = recv_json(&mut ws).await;
    assert_eq!(err["t"], "error");
    assert_eq!(err["d"]["code"], "unauthorized");
    let closed = timeout(Duration::from_secs(2), ws.next()).await.unwrap();
    assert!(matches!(closed, Some(Ok(Message::Close(_))) | None));

    // 2. Non-identify first frame -> identify_required + close.
    let mut ws = connect_ws(addr).await;
    send_json(&mut ws, json!({"op": "heartbeat", "d": {"seq": null}})).await;
    let err = recv_json(&mut ws).await;
    assert_eq!(err["t"], "error");
    assert_eq!(err["d"]["code"], "identify_required");
    let closed = timeout(Duration::from_secs(2), ws.next()).await.unwrap();
    assert!(matches!(closed, Some(Ok(Message::Close(_))) | None));

    // 3. Revoking the device disconnects its live socket and rejects reconnect.
    let (token, _) = app.user("ada").await;
    let (mut ws, _) = identify(addr, &token).await;
    app.post("/api/auth/logout", Some(&token), json!({}))
        .await
        .status(204);
    let closed = timeout(Duration::from_secs(2), async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Close(_))) | None => return true,
                Some(Ok(_)) => continue,
                Some(Err(_)) => return true,
            }
        }
    })
    .await
    .expect("socket should close after logout");
    assert!(closed);

    let mut ws2 = connect_ws(addr).await;
    send_json(&mut ws2, json!({"op": "identify", "d": {"token": token}})).await;
    let err = recv_json(&mut ws2).await;
    assert_eq!(err["t"], "error");
    assert_eq!(err["d"]["code"], "unauthorized");
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn presence_updates_and_disconnect(pool: PgPool) {
    let app = TestApp::new(pool.clone()).await;
    let addr = app.serve().await;
    let (ta, ada_id) = app.user("ada").await;
    let (tb, bob_id) = app.user("bob").await;
    let ada_uuid = Uuid::parse_str(&ada_id).unwrap();
    let bob_uuid = Uuid::parse_str(&bob_id).unwrap();

    create_guild_with_channel(&pool, ada_uuid, &[ada_uuid, bob_uuid], "text", 1).await;

    let (mut ws_ada, _) = identify(addr, &ta).await;
    let (mut ws_bob, _) = identify(addr, &tb).await;

    // Ada sees Bob come online.
    let p = recv_event(&mut ws_ada, "presence_update").await;
    assert_eq!(p["d"]["user_id"], bob_id);
    assert_eq!(p["d"]["status"], "online");

    // Bob switches to dnd.
    send_json(
        &mut ws_bob,
        json!({"op": "presence", "d": {"status": "dnd"}}),
    )
    .await;
    let p = recv_event(&mut ws_ada, "presence_update").await;
    assert_eq!(p["d"]["user_id"], bob_id);
    assert_eq!(p["d"]["status"], "dnd");
    let p_bob_dnd = recv_event(&mut ws_bob, "presence_update").await;
    assert_eq!(p_bob_dnd["d"]["status"], "dnd");

    // Bob switches to invisible: Ada sees offline, Bob sees invisible.
    send_json(
        &mut ws_bob,
        json!({"op": "presence", "d": {"status": "invisible"}}),
    )
    .await;
    let p_ada = recv_event(&mut ws_ada, "presence_update").await;
    assert_eq!(p_ada["d"]["user_id"], bob_id);
    assert_eq!(p_ada["d"]["status"], "offline");
    let p_bob = recv_event(&mut ws_bob, "presence_update").await;
    assert_eq!(p_bob["d"]["user_id"], bob_id);
    assert_eq!(p_bob["d"]["status"], "invisible");

    // Setting offline directly is rejected.
    send_json(
        &mut ws_bob,
        json!({"op": "presence", "d": {"status": "offline"}}),
    )
    .await;
    let err = recv_event(&mut ws_bob, "error").await;
    assert_eq!(err["d"]["code"], "invalid_status");

    // Bob switches back to online, then disconnects -> Ada sees offline.
    send_json(
        &mut ws_bob,
        json!({"op": "presence", "d": {"status": "online"}}),
    )
    .await;
    let _ = recv_event(&mut ws_ada, "presence_update").await;
    ws_bob.close(None).await.unwrap();
    let p_off = recv_event(&mut ws_ada, "presence_update").await;
    assert_eq!(p_off["d"]["user_id"], bob_id);
    assert_eq!(p_off["d"]["status"], "offline");
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn typing_send_message_and_ack(pool: PgPool) {
    let app = TestApp::new(pool.clone()).await;
    let addr = app.serve().await;
    let (ta, ada_id) = app.user("ada").await;
    let (tb, bob_id) = app.user("bob").await;
    let (tc, _) = app.user("carol").await;
    let ada_uuid = Uuid::parse_str(&ada_id).unwrap();
    let bob_uuid = Uuid::parse_str(&bob_id).unwrap();

    let (guild_id, channel_id) =
        create_guild_with_channel(&pool, ada_uuid, &[ada_uuid, bob_uuid], "text", 1).await;

    let (mut ws_ada, ready_ada) = identify(addr, &ta).await;
    assert_eq!(ready_ada["d"]["guilds"][0]["id"], guild_id.to_string());
    assert_eq!(
        ready_ada["d"]["guilds"][0]["channels"][0]["id"],
        channel_id.to_string()
    );
    let (mut ws_bob, _) = identify(addr, &tb).await;
    let (mut ws_carol, _) = identify(addr, &tc).await;

    // Typing: Bob receives it, Carol (non-member) does not.
    send_json(
        &mut ws_ada,
        json!({"op": "typing", "d": {"channel_id": channel_id}}),
    )
    .await;
    let typing = recv_event(&mut ws_bob, "typing_start").await;
    assert_eq!(typing["d"]["channel_id"], channel_id.to_string());
    assert_eq!(typing["d"]["user_id"], ada_id);
    expect_no_event(&mut ws_carol, "typing_start").await;

    // Non-member typing is rejected.
    send_json(
        &mut ws_carol,
        json!({"op": "typing", "d": {"channel_id": channel_id}}),
    )
    .await;
    let err = recv_event(&mut ws_carol, "error").await;
    assert_eq!(err["d"]["code"], "forbidden");

    // SendMessage with stale epoch is rejected and echoes nonce.
    let stale_env = envelope(2);
    send_json(
        &mut ws_ada,
        json!({
            "op": "send_message",
            "d": {
                "channel_id": channel_id,
                "content": stale_env,
                "nonce": "bad-epoch"
            }
        }),
    )
    .await;
    let err = recv_event(&mut ws_ada, "error").await;
    assert_eq!(err["d"]["code"], "stale_epoch");
    assert_eq!(err["d"]["nonce"], "bad-epoch");

    // SendMessage with valid current epoch fans out to channel members.
    let valid_env = envelope(1);
    send_json(
        &mut ws_ada,
        json!({
            "op": "send_message",
            "d": {
                "channel_id": channel_id,
                "content": valid_env,
                "nonce": "msg-1"
            }
        }),
    )
    .await;
    let m_ada = recv_event(&mut ws_ada, "message_create").await;
    let m_bob = recv_event(&mut ws_bob, "message_create").await;
    assert_eq!(m_ada["d"]["id"], m_bob["d"]["id"]);
    assert_eq!(m_bob["d"]["content"], valid_env);
    assert_eq!(m_bob["d"]["nonce"], "msg-1");
    assert_eq!(m_bob["d"]["epoch"], 1);
    assert_eq!(m_bob["d"]["author"]["username"], "ada");
    expect_no_event(&mut ws_carol, "message_create").await;

    let msg_id = m_bob["d"]["id"].as_str().unwrap();

    // Ack updates read_states and broadcasts read_state_update.
    send_json(
        &mut ws_bob,
        json!({"op": "ack", "d": {"channel_id": channel_id, "message_id": msg_id}}),
    )
    .await;
    let rs = recv_event(&mut ws_ada, "read_state_update").await;
    assert_eq!(rs["d"]["channel_id"], channel_id.to_string());
    assert_eq!(rs["d"]["user_id"], bob_id);
    assert_eq!(rs["d"]["last_message_id"], msg_id);

    // Reconnecting Bob sees his read_state in Ready.
    let (_ws_bob2, ready_bob2) = identify(addr, &tb).await;
    assert_eq!(ready_bob2["d"]["read_states"].as_array().unwrap().len(), 1);
    assert_eq!(ready_bob2["d"]["read_states"][0]["last_message_id"], msg_id);
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn bus_fanout_and_private_channels_in_ready(pool: PgPool) {
    let app = TestApp::new(pool.clone()).await;
    let addr = app.serve().await;
    let (ta, ada_id) = app.user("ada").await;
    let (tb, bob_id) = app.user("bob").await;
    let ada_uuid = Uuid::parse_str(&ada_id).unwrap();
    let bob_uuid = Uuid::parse_str(&bob_id).unwrap();

    // Create a DM channel between Ada and Bob.
    let dm_id = Uuid::now_v7();
    sqlx::query("INSERT INTO channels (id, kind, key_epoch) VALUES ($1, 'dm', 1)")
        .bind(dm_id)
        .execute(&pool)
        .await
        .unwrap();
    for uid in [ada_uuid, bob_uuid] {
        sqlx::query("INSERT INTO channel_recipients (channel_id, user_id) VALUES ($1, $2)")
            .bind(dm_id)
            .bind(uid)
            .execute(&pool)
            .await
            .unwrap();
    }

    let (mut ws_bob, ready_bob) = identify(addr, &tb).await;
    let dms = ready_bob["d"]["private_channels"].as_array().unwrap();
    assert_eq!(dms.len(), 1);
    assert_eq!(dms[0]["id"], dm_id.to_string());
    assert_eq!(dms[0]["recipients"].as_array().unwrap().len(), 2);

    // REST profile update by Ada fans out `user_update` over the bus to Bob.
    app.patch(
        "/api/users/@me",
        Some(&ta),
        json!({"display_name": "Ada Lovelace"}),
    )
    .await
    .ok();

    let upd = recv_event(&mut ws_bob, "user_update").await;
    assert_eq!(upd["d"]["id"], ada_id);
    assert_eq!(upd["d"]["display_name"], "Ada Lovelace");
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn call_signaling_relay_and_voice_state(pool: PgPool) {
    let app = TestApp::new(pool.clone()).await;
    let addr = app.serve().await;

    let ada1 = app.register("ada").await;
    let ada2 = app
        .post(
            "/api/auth/login",
            None,
            json!({"login": "ada", "password": "password123", "device_name": "ada-phone"}),
        )
        .await
        .ok();
    let bob1 = app.register("bob").await;
    let bob2 = app
        .post(
            "/api/auth/login",
            None,
            json!({"login": "bob", "password": "password123", "device_name": "bob-phone"}),
        )
        .await
        .ok();
    let (tc, carol_id) = app.user("carol").await;

    let ada_uuid = Uuid::parse_str(ada1["user"]["id"].as_str().unwrap()).unwrap();
    let bob_uuid = Uuid::parse_str(bob1["user"]["id"].as_str().unwrap()).unwrap();
    let carol_uuid = Uuid::parse_str(&carol_id).unwrap();

    let (_, voice_ch) =
        create_guild_with_channel(&pool, ada_uuid, &[ada_uuid, bob_uuid], "voice", 1).await;

    let (mut ws_ada1, _) = identify(addr, ada1["access_token"].as_str().unwrap()).await;
    let (mut ws_ada2, _) = identify(addr, ada2["access_token"].as_str().unwrap()).await;
    let (mut ws_bob1, _) = identify(addr, bob1["access_token"].as_str().unwrap()).await;
    let (mut ws_bob2, _) = identify(addr, bob2["access_token"].as_str().unwrap()).await;
    let (mut ws_carol, _) = identify(addr, &tc).await;

    let call_id = Uuid::now_v7();
    let offer = json!({"type": "invite", "sdp": "v=0...", "fp_mac": "deadbeef"});

    // 1. Broadcast signal to all of Bob's devices (to_device: null).
    send_json(
        &mut ws_ada1,
        json!({
            "op": "signal",
            "d": {
                "to_user": bob_uuid,
                "to_device": null,
                "channel_id": voice_ch,
                "call_id": call_id,
                "payload": offer
            }
        }),
    )
    .await;

    for ws_bob in [&mut ws_bob1, &mut ws_bob2] {
        let sig = recv_event(ws_bob, "signal").await;
        assert_eq!(sig["d"]["from_user"], ada_uuid.to_string());
        assert_eq!(sig["d"]["from_device"], ada1["device_id"]);
        assert_eq!(sig["d"]["channel_id"], voice_ch.to_string());
        assert_eq!(sig["d"]["call_id"], call_id.to_string());
        assert_eq!(sig["d"]["payload"], offer);
    }

    // 2. Targeted signal from Bob's phone to Ada's first device only.
    let answer = json!({"type": "answer", "sdp": "v=0...", "fp_mac": "cafebabe"});
    send_json(
        &mut ws_bob2,
        json!({
            "op": "signal",
            "d": {
                "to_user": ada_uuid,
                "to_device": ada1["device_id"],
                "channel_id": voice_ch,
                "call_id": call_id,
                "payload": answer
            }
        }),
    )
    .await;

    let sig_ada1 = recv_event(&mut ws_ada1, "signal").await;
    assert_eq!(sig_ada1["d"]["from_user"], bob_uuid.to_string());
    assert_eq!(sig_ada1["d"]["from_device"], bob2["device_id"]);
    assert_eq!(sig_ada1["d"]["payload"], answer);
    expect_no_event(&mut ws_ada2, "signal").await;

    // 3. Non-member signaling is rejected in both directions.
    send_json(
        &mut ws_carol,
        json!({
            "op": "signal",
            "d": {
                "to_user": bob_uuid,
                "to_device": null,
                "channel_id": voice_ch,
                "call_id": call_id,
                "payload": {"type": "invite"}
            }
        }),
    )
    .await;
    let err = recv_event(&mut ws_carol, "error").await;
    assert_eq!(err["d"]["code"], "forbidden");

    send_json(
        &mut ws_ada1,
        json!({
            "op": "signal",
            "d": {
                "to_user": carol_uuid,
                "to_device": null,
                "channel_id": voice_ch,
                "call_id": call_id,
                "payload": {"type": "invite"}
            }
        }),
    )
    .await;
    let err = recv_event(&mut ws_ada1, "error").await;
    assert_eq!(err["d"]["code"], "forbidden");

    // 4. Voice state join & leave broadcast to channel members.
    send_json(
        &mut ws_ada1,
        json!({
            "op": "voice_state",
            "d": {
                "channel_id": voice_ch,
                "mute": false,
                "deaf": false,
                "video": true,
                "screen": false
            }
        }),
    )
    .await;
    let vs = recv_event(&mut ws_bob1, "voice_state_update").await;
    assert_eq!(vs["d"]["user_id"], ada_uuid.to_string());
    assert_eq!(vs["d"]["channel_id"], voice_ch.to_string());
    assert_eq!(vs["d"]["video"], true);

    send_json(
        &mut ws_ada1,
        json!({
            "op": "voice_state",
            "d": {
                "channel_id": null,
                "mute": false,
                "deaf": false,
                "video": false,
                "screen": false
            }
        }),
    )
    .await;
    let vs_leave = recv_event(&mut ws_bob1, "voice_state_update").await;
    assert_eq!(vs_leave["d"]["user_id"], ada_uuid.to_string());
    assert!(vs_leave["d"]["channel_id"].is_null());
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn redis_pubsub_and_presence_across_instances(pool: PgPool) {
    let redis_url = std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://localhost:56379".into());
    let shared_prefix = format!("test:{}:", Uuid::now_v7());

    let app_a =
        TestApp::with_redis(pool.clone(), redis_url.clone(), Some(shared_prefix.clone())).await;
    let app_b = TestApp::with_redis(pool.clone(), redis_url, Some(shared_prefix)).await;
    let addr_a = app_a.serve().await;
    let addr_b = app_b.serve().await;

    let (ada_tok, ada_id) = app_a.user("ada").await;
    let (bob_tok, bob_id) = app_b.user("bob").await;
    let ada_uuid: Uuid = ada_id.parse().unwrap();
    let bob_uuid: Uuid = bob_id.parse().unwrap();

    let (_guild_id, voice_ch) =
        create_guild_with_channel(&pool, ada_uuid, &[ada_uuid, bob_uuid], "voice", 1).await;

    // Connect Ada to instance A, then Bob to instance B.
    let (mut ws_ada, _) = identify(addr_a, &ada_tok).await;
    let (mut ws_bob, ready_bob) = identify(addr_b, &bob_tok).await;

    // Instance B's Ready snapshot sees Ada online via Redis presence.
    let presences = ready_bob["d"]["presences"].as_array().unwrap();
    assert!(
        presences
            .iter()
            .any(|p| p["user_id"] == ada_id && p["status"] == "online"),
        "expected ada online in bob's ready on instance B: {presences:?}"
    );
    assert_eq!(app_b.state.presence.online_count().await, 2);

    // Presence change on instance A fans out to Bob on instance B over Redis pub/sub.
    send_json(
        &mut ws_ada,
        json!({"op": "presence", "d": {"status": "dnd"}}),
    )
    .await;
    let p_dnd = recv_event(&mut ws_bob, "presence_update").await;
    assert_eq!(p_dnd["d"]["user_id"], ada_id);
    assert_eq!(p_dnd["d"]["status"], "dnd");

    // Invisible masking holds across instances.
    send_json(
        &mut ws_ada,
        json!({"op": "presence", "d": {"status": "invisible"}}),
    )
    .await;
    let p_inv = recv_event(&mut ws_bob, "presence_update").await;
    assert_eq!(p_inv["d"]["user_id"], ada_id);
    assert_eq!(p_inv["d"]["status"], "offline");

    // Voice state set on instance A fans out to instance B and is visible in Redis.
    send_json(
        &mut ws_ada,
        json!({
            "op": "voice_state",
            "d": {
                "channel_id": voice_ch,
                "mute": true,
                "deaf": false,
                "video": false,
                "screen": false
            }
        }),
    )
    .await;
    let vs = recv_event(&mut ws_bob, "voice_state_update").await;
    assert_eq!(vs["d"]["user_id"], ada_id);
    assert_eq!(vs["d"]["channel_id"], voice_ch.to_string());
    assert_eq!(vs["d"]["mute"], true);
    assert_eq!(
        app_b.state.presence.voice_states(&[ada_uuid]).await.len(),
        1
    );

    // Disconnecting Ada on instance A cleans up voice & presence in Redis and notifies instance B.
    let _ = ws_ada.close(None).await;
    let vs_leave = recv_event(&mut ws_bob, "voice_state_update").await;
    assert_eq!(vs_leave["d"]["user_id"], ada_id);
    assert!(vs_leave["d"]["channel_id"].is_null());

    let p_off = recv_event(&mut ws_bob, "presence_update").await;
    assert_eq!(p_off["d"]["user_id"], ada_id);
    assert_eq!(p_off["d"]["status"], "offline");

    assert_eq!(app_b.state.presence.online_count().await, 1);
}
