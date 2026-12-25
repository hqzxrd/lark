//! Reconnecting WebSocket stream consumers for live `mihomo` traffic and active connections.
//!
//! [`MihomoStreamHandle`] aborts its background task cleanly on drop or explicit stop.

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, warn};

use lark_core::models::{AppRule, EnrichedConnection, TrafficSample};

use super::enrichment::{enrich_connection, MihomoConnectionsPayload};
use super::MihomoClient;

const WS_IO_TIMEOUT: Duration = Duration::from_secs(5);
const WS_CLOSE_TIMEOUT: Duration = Duration::from_millis(500);
const WS_INITIAL_BACKOFF_MS: u64 = 400;
const WS_MAX_BACKOFF_MS: u64 = 3_000;

#[derive(Debug, Clone, Default, Deserialize)]
struct MihomoTrafficPayload {
    #[serde(default)]
    up: u64,
    #[serde(default)]
    down: u64,
}

/// Enriched snapshot emitted by the `/connections` WebSocket stream.
#[derive(Debug, Clone, Default)]
pub struct ConnectionsSnapshot {
    pub total_upload: u64,
    pub total_download: u64,
    pub connections: Vec<EnrichedConnection>,
}

/// Handle controlling a background mihomo WebSocket stream task.
/// Signals shutdown and aborts the background task when stopped or dropped.
pub struct MihomoStreamHandle {
    cancel_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl MihomoStreamHandle {
    pub fn stop(&mut self) {
        let _ = self.cancel_tx.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Drop for MihomoStreamHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

impl MihomoClient {
    /// Spawns a reconnecting WebSocket task streaming `ws://127.0.0.1:<port>/traffic?token=<secret>`.
    pub fn spawn_traffic_stream<F>(&self, on_sample: F) -> MihomoStreamHandle
    where
        F: Fn(TrafficSample) + Send + Sync + 'static,
    {
        let ws_url = self.build_ws_url("traffic");
        let callback = Arc::new(on_sample);
        let mut total_upload: u64 = 0;
        let mut total_download: u64 = 0;

        spawn_reconnecting_ws(ws_url, "/traffic", move |text| {
            let Ok(payload) = serde_json::from_str::<MihomoTrafficPayload>(text) else {
                return;
            };
            total_upload = total_upload.saturating_add(payload.up);
            total_download = total_download.saturating_add(payload.down);
            callback(TrafficSample {
                up_bytes_per_sec: payload.up,
                down_bytes_per_sec: payload.down,
                total_upload,
                total_download,
            });
        })
    }

    /// Spawns a reconnecting WebSocket task streaming `ws://127.0.0.1:<port>/connections?token=<secret>`
    /// and enriching each connection snapshot with the latest `AppRule` list from `rules_provider`.
    pub fn spawn_connections_stream<P, F>(&self, rules_provider: P, on_snapshot: F) -> MihomoStreamHandle
    where
        P: Fn() -> Vec<AppRule> + Send + Sync + 'static,
        F: Fn(ConnectionsSnapshot) + Send + Sync + 'static,
    {
        let ws_url = self.build_ws_url("connections");
        let rules_provider = Arc::new(rules_provider);
        let callback = Arc::new(on_snapshot);

        spawn_reconnecting_ws(ws_url, "/connections", move |text| {
            let payload = match serde_json::from_str::<MihomoConnectionsPayload>(text) {
                Ok(p) => p,
                Err(err) => {
                    warn!(
                        error = %err,
                        "Failed to decode /connections WebSocket payload"
                    );
                    return;
                }
            };
            let rules = rules_provider();
            let connections = payload
                .connections
                .iter()
                .map(|raw| enrich_connection(raw, &rules))
                .collect();
            callback(ConnectionsSnapshot {
                total_upload: payload.upload_total,
                total_download: payload.download_total,
                connections,
            });
        })
    }
}

fn spawn_reconnecting_ws<H>(ws_url: String, stream_label: &'static str, mut on_text: H) -> MihomoStreamHandle
where
    H: FnMut(&str) + Send + 'static,
{
    let (cancel_tx, mut cancel_rx) = watch::channel(false);

    let task = tokio::spawn(async move {
        let mut backoff_ms = WS_INITIAL_BACKOFF_MS;

        while !*cancel_rx.borrow() {
            let connected = connect_and_pump(ws_url.as_str(), stream_label, &mut cancel_rx, &mut on_text).await;

            if connected == PumpExit::Cancelled {
                break;
            }
            if connected == PumpExit::DisconnectedAfterOpen {
                backoff_ms = WS_INITIAL_BACKOFF_MS;
            }

            tokio::select! {
                _ = cancel_rx.changed() => break,
                _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
            }
            backoff_ms = (backoff_ms * 2).min(WS_MAX_BACKOFF_MS);
        }
    });

    MihomoStreamHandle {
        cancel_tx,
        task: Some(task),
    }
}

#[derive(Eq, PartialEq)]
enum PumpExit {
    Cancelled,
    ConnectFailed,
    DisconnectedAfterOpen,
}

async fn connect_and_pump<H>(
    ws_url: &str,
    stream_label: &'static str,
    cancel_rx: &mut watch::Receiver<bool>,
    on_text: &mut H,
) -> PumpExit
where
    H: FnMut(&str),
{
    let connect_result = tokio::select! {
        _ = cancel_rx.changed() => return PumpExit::Cancelled,
        res = tokio::time::timeout(WS_IO_TIMEOUT, tokio_tungstenite::connect_async(ws_url)) => res,
    };

    let (ws_stream, _) = match connect_result {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => {
            debug!(error = %err, stream = stream_label, "Failed to connect to mihomo WebSocket");
            return PumpExit::ConnectFailed;
        }
        Err(_) => {
            debug!(stream = stream_label, "Timed out connecting to mihomo WebSocket");
            return PumpExit::ConnectFailed;
        }
    };

    debug!(stream = stream_label, "Connected to mihomo WebSocket");
    let (mut write, mut read) = ws_stream.split();

    loop {
        let next_msg = tokio::select! {
            _ = cancel_rx.changed() => {
                let _ = tokio::time::timeout(WS_CLOSE_TIMEOUT, write.close()).await;
                return PumpExit::Cancelled;
            }
            res = tokio::time::timeout(WS_IO_TIMEOUT, read.next()) => match res {
                Ok(msg) => msg,
                Err(_) => {
                    debug!(stream = stream_label, "Timed out reading mihomo WebSocket; reconnecting");
                    return PumpExit::DisconnectedAfterOpen;
                }
            },
        };

        match next_msg {
            Some(Ok(Message::Text(text))) => on_text(text.as_str()),
            Some(Ok(Message::Ping(data))) => {
                let _ = tokio::time::timeout(WS_IO_TIMEOUT, write.send(Message::Pong(data))).await;
            }
            Some(Ok(Message::Close(_))) | None => return PumpExit::DisconnectedAfterOpen,
            Some(Ok(_)) => {}
            Some(Err(err)) => {
                debug!(error = %err, stream = stream_label, "mihomo WebSocket read error");
                return PumpExit::DisconnectedAfterOpen;
            }
        }
    }
}
