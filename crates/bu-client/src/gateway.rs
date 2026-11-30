//! One gateway connection (PROTOCOL.md §3). The caller reconnects.

use std::pin::Pin;
use std::time::Duration;

use bu_proto::gateway::{ClientFrame, ServerEvent, ServerFrame};
use futures::channel::mpsc::UnboundedReceiver;
use futures::{FutureExt, Sink, SinkExt, Stream, StreamExt, select};

use crate::{Error, Result};

const HEARTBEAT: Duration = Duration::from_secs(30);

type Out = Pin<Box<dyn Sink<String, Error = Error>>>;
type In = Pin<Box<dyn Stream<Item = String>>>;

#[cfg(not(target_arch = "wasm32"))]
mod platform {
    use std::future::Future;
    use std::time::Duration;

    use futures::{SinkExt, StreamExt, future};
    use tokio_tungstenite::tungstenite::Message;

    use super::{In, Out};
    use crate::{Error, Result};

    pub async fn connect(url: &str) -> Result<(Out, In)> {
        let (socket, _) = tokio_tungstenite::connect_async(url)
            .await
            .map_err(|e| Error::Network(e.to_string()))?;
        let (sink, stream) = socket.split();
        let sink = sink
            .sink_map_err(|e| Error::Network(e.to_string()))
            .with(|text: String| future::ok::<_, Error>(Message::text(text)));
        let stream = stream
            .take_while(|m| future::ready(m.as_ref().is_ok_and(|m| !m.is_close())))
            .filter_map(|m| {
                future::ready(match m {
                    Ok(Message::Text(text)) => Some(text.to_string()),
                    _ => None,
                })
            });
        Ok((Box::pin(sink), Box::pin(stream)))
    }

    pub async fn sleep(duration: Duration) {
        tokio::time::sleep(duration).await;
    }

    pub fn detach(task: impl Future<Output = ()> + Send + 'static) {
        tokio::spawn(task);
    }
}

#[cfg(target_arch = "wasm32")]
mod platform {
    use std::future::Future;
    use std::time::Duration;

    use futures::{SinkExt, StreamExt, future};
    use gloo_net::websocket::Message;
    use gloo_net::websocket::futures::WebSocket;

    use super::{In, Out};
    use crate::{Error, Result};

    pub async fn connect(url: &str) -> Result<(Out, In)> {
        let socket = WebSocket::open(url).map_err(|e| Error::Network(e.to_string()))?;
        let (sink, stream) = socket.split();
        let sink = sink
            .sink_map_err(|e| Error::Network(e.to_string()))
            .with(|text: String| future::ok::<_, Error>(Message::Text(text)));
        let stream = stream
            .take_while(|m| future::ready(m.is_ok()))
            .filter_map(|m| {
                future::ready(match m {
                    Ok(Message::Text(text)) => Some(text),
                    _ => None,
                })
            });
        Ok((Box::pin(sink), Box::pin(stream)))
    }

    pub async fn sleep(duration: Duration) {
        gloo_timers::future::sleep(duration).await;
    }

    pub fn detach(task: impl Future<Output = ()> + 'static) {
        wasm_bindgen_futures::spawn_local(task);
    }
}

pub(crate) use platform::detach;
/// Timer that works natively and in the browser.
pub use platform::sleep;

/// The gateway address of a server origin.
pub fn url(base: &str) -> String {
    match base.strip_prefix("https://") {
        Some(rest) => format!("wss://{rest}/api/gateway"),
        None => format!(
            "ws://{}/api/gateway",
            base.strip_prefix("http://").unwrap_or(base)
        ),
    }
}

async fn write(sink: &mut Out, frame: &ClientFrame) -> Result<()> {
    let text = serde_json::to_string(frame).expect("frame serializes");
    sink.send(text).await
}

/// Identifies, then passes events to `on_event` and frames from `outbox` to the
/// server until the connection ends. Returns `Ok` only when `outbox` closes.
pub async fn run(
    url: &str,
    token: String,
    outbox: &mut UnboundedReceiver<ClientFrame>,
    mut on_event: impl FnMut(ServerEvent),
) -> Result<()> {
    let (mut sink, incoming) = platform::connect(url).await?;
    let mut incoming = incoming.fuse();
    write(&mut sink, &ClientFrame::Identify { token }).await?;

    let mut seq = None;
    let mut unanswered = 0;
    let mut tick = Box::pin(sleep(HEARTBEAT).fuse());
    loop {
        select! {
            text = incoming.next() => {
                let Some(text) = text else {
                    return Err(Error::Network("connection closed".into()));
                };
                unanswered = 0;
                // An event this build does not know is skipped, not fatal.
                if let Ok(frame) = serde_json::from_str::<ServerFrame>(&text) {
                    seq = Some(frame.s);
                    let behind = matches!(frame.event, ServerEvent::Resync);
                    on_event(frame.event);
                    // Events were dropped: only a fresh `ready` recovers them.
                    if behind {
                        return Err(Error::Network("fell behind, reconnecting".into()));
                    }
                }
            }
            frame = outbox.next() => match frame {
                Some(frame) => write(&mut sink, &frame).await?,
                None => return Ok(()),
            },
            () = tick => {
                // Two heartbeats with no reply: the link is dead.
                if unanswered >= 2 {
                    return Err(Error::Network("server stopped answering".into()));
                }
                unanswered += 1;
                write(&mut sink, &ClientFrame::Heartbeat { seq }).await?;
                tick = Box::pin(sleep(HEARTBEAT).fuse());
            }
        }
    }
}
