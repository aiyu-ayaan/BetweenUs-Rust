//! Two real clients against a real server: sign up, share keys, exchange
//! encrypted messages, and receive them over the gateway.
//! Needs Postgres and Redis: `docker compose -f docker-compose.test.yml up -d` and
//! `DATABASE_URL=postgres://betweenus:betweenus@localhost:55432/betweenus`.

use std::time::Duration;

use bu_client::proto::auth::RegisterRequest;
use bu_client::proto::chat::{
    Channel, CreateDm, CreateGuild, CreateInvite, Guild, HistoryQuery, Invite,
};
use bu_client::proto::gateway::{ClientFrame, PresenceStatus, ServerEvent};
use bu_client::proto::users::{
    CurrentUser, PutRelationship, RelationshipAction, RelationshipKind, UpdateProfile,
};
use bu_client::{Client, Error, Method, SessionStore, State, gateway};
use bu_server::{AppState, Config, app};
use futures::StreamExt;
use futures::channel::mpsc::unbounded;
use sqlx::PgPool;

async fn serve(pool: PgPool) -> String {
    let redis = std::env::var("REDIS_URL").unwrap_or_else(|_| "redis://localhost:56379".into());
    let media = std::env::temp_dir().join(format!("bu-client-test-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&media).unwrap();
    let mut config = Config::for_tests(String::new(), redis, media);
    config.redis_prefix = format!("client-{}", uuid::Uuid::now_v7());
    let state = AppState::new(pool, config).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app(state)).await.unwrap() });
    format!("http://{address}")
}

async fn sign_up(base: &str, name: &str) -> Client {
    let client = Client::new(base, SessionStore::NONE);
    let tokens = client
        .register(RegisterRequest {
            username: name.into(),
            password: "password123".into(),
            email: None,
            display_name: None,
            invite: None,
            device_name: Some("test".into()),
        })
        .await
        .unwrap();
    client
        .open_vault(tokens.user.id, Some("password123"))
        .await
        .unwrap();
    client
}

#[sqlx::test(migrator = "bu_server::MIGRATOR")]
async fn two_accounts_talk_end_to_end(pool: PgPool) {
    let base = serve(pool).await;
    let ada = sign_up(&base, "ada").await;
    let guild: Guild = ada
        .post(
            "/api/guilds",
            &CreateGuild {
                name: "Lab".into(),
                icon_blob: None,
            },
        )
        .await
        .unwrap();
    let channels: Vec<Channel> = ada
        .get(&format!("/api/guilds/{}/channels", guild.id))
        .await
        .unwrap();
    let general = channels
        .iter()
        .find(|c| c.name.as_deref() == Some("general"))
        .unwrap()
        .id;
    ada.send_text(general, "before bo joined", None)
        .await
        .unwrap();

    let invite: Invite = ada
        .post(
            &format!("/api/guilds/{}/invites", guild.id),
            &CreateInvite::default(),
        )
        .await
        .unwrap();
    let bo = sign_up(&base, "bo").await;
    bo.act(Method::POST, &format!("/api/invites/{}", invite.code), None)
        .await
        .unwrap();

    // Friend requests, presence and profile changes all arrive on one socket.
    live_social(&base, &ada, &bo).await;

    // Nobody has shared the key with bo yet.
    assert!(matches!(
        bo.send_text(general, "too early", None).await,
        Err(Error::NoChannelKey)
    ));
    ada.share_keys(general).await.unwrap();

    // bo listens on the gateway while ada sends.
    let (outbox, mut frames) = unbounded::<ClientFrame>();
    let (events, mut received) = unbounded();
    let url = gateway::url(&base);
    let token = bo.access_token().unwrap();
    let listen = gateway::run(&url, token, &mut frames, |event| {
        let _ = events.unbounded_send(event);
    });
    let drive = async {
        let mut state = State::default();
        let ready = received.next().await.unwrap();
        state.apply(ready, |m| bo.open(m));
        state.messages.insert(general, Vec::new());
        let sent = ada.send_text(general, "hello bo", None).await.unwrap();
        loop {
            let event = received.next().await.unwrap();
            state.apply(event, |m| bo.open(m));
            if state.messages[&general]
                .iter()
                .any(|m| m.message.id == sent.message.id)
            {
                break;
            }
        }
        // The live event may land before bo has read the key.
        bo.sync_keys(general).await.unwrap();
        state.reopen(general, |m| bo.open(m));
        let last = state.messages[&general].last().unwrap();
        assert_eq!(last.body.as_ref().unwrap().text, "hello bo");
        assert!(
            !sent.message.content.contains("hello bo"),
            "server saw plaintext"
        );
        drop(outbox);
    };
    let (listened, ()) = tokio::time::timeout(Duration::from_secs(30), async {
        futures::join!(listen, drive)
    })
    .await
    .expect("gateway delivered in time");
    listened.unwrap();

    // bo reads from the epoch current at join (ENCRYPTION.md §6), and a reply
    // opens for both.
    let history = bo.history(general, &HistoryQuery::default()).await.unwrap();
    assert_eq!(history[0].body.as_ref().unwrap().text, "before bo joined");
    let reply = bo
        .send_text(general, "hi ada", Some(history[1].message.id))
        .await
        .unwrap();
    let edited = bo.edit_text(&reply, "hi ada!").await.unwrap();
    let history = ada
        .history(general, &HistoryQuery::default())
        .await
        .unwrap();
    let last = history.last().unwrap();
    assert_eq!(last.message.id, edited.message.id);
    assert_eq!(last.body.as_ref().unwrap().text, "hi ada!");

    // A file crosses encrypted, spanning two chunks.
    let data: Vec<u8> = (0..9_000_000_u32).map(|i| (i % 251) as u8).collect();
    let file = ada
        .upload_file("film.bin", "application/octet-stream", &data)
        .await
        .unwrap();
    let sent = ada
        .send_message(general, "", vec![file], None)
        .await
        .unwrap();
    bo.sync_keys(general).await.unwrap();
    let body = bo.open(&sent.message).unwrap();
    let got = bo.download_file(&body.attachments[0]).await.unwrap();
    assert!(got == data, "file arrived changed");

    // A blocked account cannot send over the gateway either.
    blocked_over_gateway(&base, &ada, &bo).await;

    // After a member leaves, the next message uses a new key they never get.
    let me = bo.me().await.unwrap().id;
    bo.delete(&format!("/api/guilds/{}/members/{me}", guild.id))
        .await
        .unwrap();
    let after = ada.send_text(general, "bo is gone", None).await.unwrap();
    assert_eq!(after.message.epoch, Some(2));
    assert!(bo.open(&after.message).is_none());

    // A new install of the same account reads the history through escrow.
    let again = Client::new(&base, SessionStore::NONE);
    let tokens = again.login("ada", "password123", "second").await.unwrap();
    again.open_vault(tokens.user.id, None).await.unwrap();
    let history = again
        .history(general, &HistoryQuery::default())
        .await
        .unwrap();
    assert_eq!(history[0].body.as_ref().unwrap().text, "before bo joined");
}

/// bo watches its gateway while ada acts over REST: nothing is reloaded.
async fn live_social(base: &str, ada: &Client, bo: &Client) {
    let url = gateway::url(base);
    let (outbox, mut frames) = unbounded::<ClientFrame>();
    let (events, mut received) = unbounded();
    let listen = gateway::run(&url, bo.access_token().unwrap(), &mut frames, |event| {
        let _ = events.unbounded_send(event);
    });
    let (listen_ada, mut ada_frames) = unbounded::<ClientFrame>();
    let drive = async {
        let mut state = State::default();
        state.apply(received.next().await.unwrap(), |_| None);
        let ada_id = ada.me().await.unwrap().id;
        let bo_id = state.my_id().unwrap();

        let ada_online = gateway::run(&url, ada.access_token().unwrap(), &mut ada_frames, |_| {});
        let act = async {
            ada.put(
                &format!("/api/users/@me/relationships/{bo_id}"),
                &PutRelationship {
                    kind: RelationshipAction::Friend,
                },
            )
            .await
            .unwrap();
            while !state
                .relationships
                .iter()
                .any(|r| r.user.id == ada_id && r.kind == RelationshipKind::PendingIn)
            {
                state.apply(received.next().await.unwrap(), |_| None);
            }
            bo.put(
                &format!("/api/users/@me/relationships/{ada_id}"),
                &PutRelationship {
                    kind: RelationshipAction::Friend,
                },
            )
            .await
            .unwrap();
            // Friendship arrives, and so does who is online.
            while !(state.status(ada_id) == PresenceStatus::Online
                && state.relationships[0].kind == RelationshipKind::Friend)
            {
                state.apply(received.next().await.unwrap(), |_| None);
            }
            let _: CurrentUser = bo
                .patch(
                    "/api/users/@me",
                    &UpdateProfile {
                        custom_status: Some(Some("watching".into())),
                        ..UpdateProfile::default()
                    },
                )
                .await
                .unwrap();
            while state.me.as_ref().unwrap().custom_status.as_deref() != Some("watching") {
                state.apply(received.next().await.unwrap(), |_| None);
            }
            drop(listen_ada);
        };
        let (online, ()) = futures::join!(ada_online, act);
        online.unwrap();
        drop(outbox);
    };
    let (listened, ()) = tokio::time::timeout(Duration::from_secs(30), async {
        futures::join!(listen, drive)
    })
    .await
    .expect("social events arrived in time");
    listened.unwrap();
}

async fn blocked_over_gateway(base: &str, ada: &Client, bo: &Client) {
    let ada_id = ada.me().await.unwrap().id;
    let bo_id = bo.me().await.unwrap().id;
    let dm: Channel = ada
        .post(
            "/api/dms",
            &CreateDm {
                recipients: vec![bo_id],
                name: None,
            },
        )
        .await
        .unwrap();
    ada.send_text(dm.id, "before", None).await.unwrap();
    bo.put(
        &format!("/api/users/@me/relationships/{ada_id}"),
        &PutRelationship {
            kind: RelationshipAction::Block,
        },
    )
    .await
    .unwrap();

    let url = gateway::url(base);
    let (outbox, mut frames) = unbounded::<ClientFrame>();
    let (events, mut received) = unbounded();
    let listen = gateway::run(&url, ada.access_token().unwrap(), &mut frames, |event| {
        let _ = events.unbounded_send(event);
    });
    let drive = async {
        received.next().await.unwrap();
        outbox
            .unbounded_send(ClientFrame::SendMessage {
                channel_id: dm.id,
                content: r#"{"v":1,"epoch":1,"nonce":"AA","ct":"AA"}"#.into(),
                attachments: Vec::new(),
                reply_to: None,
                nonce: None,
            })
            .unwrap();
        loop {
            match received.next().await.unwrap() {
                ServerEvent::Error(error) => break assert_eq!(error.code, "blocked"),
                ServerEvent::MessageCreate(_) => panic!("a blocked send went through"),
                _ => {}
            }
        }
        drop(outbox);
    };
    let (listened, ()) = tokio::time::timeout(Duration::from_secs(30), async {
        futures::join!(listen, drive)
    })
    .await
    .expect("gateway answered in time");
    listened.unwrap();
}
