use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Deserializer};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tracing::{debug, warn};
use url::Url;

use crate::core::error::{AppError, AppResult};
use crate::core::models::{AppRule, EnrichedConnection, TrafficSample};

const APP_USER_PREFIX: &str = "app:";
const WS_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Deserializes a JSON `null` or missing array as an empty `Vec<T>`.
fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MihomoConnectionMetadata {
    #[serde(default)]
    pub network: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub sniff_host: String,
    #[serde(default)]
    pub destination_ip: String,
    #[serde(default)]
    pub destination_port: String,
    #[serde(default)]
    pub process: String,
    #[serde(default)]
    pub process_path: String,
    #[serde(default)]
    pub inbound_name: String,
    #[serde(default)]
    pub inbound_user: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MihomoRawConnection {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub metadata: MihomoConnectionMetadata,
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
    #[serde(default)]
    pub start: String,
    #[serde(default)]
    pub chains: Vec<String>,
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub rule_payload: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MihomoConnectionsPayload {
    #[serde(default)]
    download_total: u64,
    #[serde(default)]
    upload_total: u64,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    connections: Vec<MihomoRawConnection>,
}

#[derive(Debug, Clone, Default, Deserialize)]
struct MihomoTrafficPayload {
    #[serde(default)]
    up: u64,
    #[serde(default)]
    down: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct MihomoVersionPayload {
    version: String,
}

#[derive(Debug, Clone, Deserialize)]
struct MihomoDelayPayload {
    delay: u32,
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

/// REST & WebSocket client for the local mihomo `external-controller` (`127.0.0.1:<port>`).
/// Always disables system proxies (`.no_proxy()`) and attaches `Authorization: Bearer <secret>`.
#[derive(Clone)]
pub struct MihomoClient {
    http: Client,
    port: u16,
    secret: String,
    base_url: String,
}

impl MihomoClient {
    pub fn new(port: u16, secret: String) -> AppResult<Self> {
        let mut headers = HeaderMap::new();
        if !secret.is_empty() {
            let value = HeaderValue::from_str(&format!("Bearer {secret}")).map_err(|err| {
                AppError::Mihomo(format!("Invalid mihomo API secret header value: {err}"))
            })?;
            headers.insert(AUTHORIZATION, value);
        }

        let http = Client::builder()
            .no_proxy()
            .default_headers(headers)
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|err| {
                AppError::Mihomo(format!("Failed to build mihomo HTTP client: {err}"))
            })?;

        Ok(Self {
            http,
            port,
            secret,
            base_url: format!("http://127.0.0.1:{port}"),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn secret(&self) -> &str {
        &self.secret
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Polls `GET /version` until the local mihomo controller responds or `timeout` elapses.
    pub async fn wait_ready(&self, timeout: Duration) -> AppResult<String> {
        self.wait_ready_with_check(timeout, || true).await
    }

    /// Polls `GET /version` until the local mihomo controller responds, `is_alive()` returns
    /// `false` (indicating the process exited early), or `timeout` elapses.
    pub async fn wait_ready_with_check<F>(
        &self,
        timeout: Duration,
        mut is_alive: F,
    ) -> AppResult<String>
    where
        F: FnMut() -> bool,
    {
        let deadline = Instant::now() + timeout;

        loop {
            match self.get_version().await {
                Ok(version) => return Ok(version),
                Err(err) => {
                    if !is_alive() {
                        return Err(AppError::Mihomo(
                            "mihomo process exited before controller became ready".to_string(),
                        ));
                    }

                    let now = Instant::now();
                    if now >= deadline {
                        return Err(AppError::Mihomo(format!(
                            "mihomo controller on 127.0.0.1:{} did not become ready within {}ms: {}",
                            self.port,
                            timeout.as_millis(),
                            err
                        )));
                    }

                    let remaining = deadline.saturating_duration_since(now);
                    tokio::time::sleep(remaining.min(Duration::from_millis(100))).await;
                }
            }
        }
    }

    /// Fetches the running core version string via `GET /version`.
    pub async fn get_version(&self) -> AppResult<String> {
        let url = format!("{}/version", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|err| AppError::Mihomo(format!("GET /version failed: {err}")))?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(AppError::Mihomo(format!(
                "GET /version returned HTTP {status}: {body}"
            )));
        }

        let payload: MihomoVersionPayload = resp
            .json()
            .await
            .map_err(|err| AppError::Mihomo(format!("Failed to parse /version JSON: {err}")))?;

        Ok(payload.version)
    }

    /// Measures proxy latency via `GET /proxies/<name>/delay?timeout=<ms>&url=<url>`.
    /// Returns `Ok(None)` when the proxy times out or is unreachable during the test.
    pub async fn test_proxy_delay(
        &self,
        proxy_name: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> AppResult<Option<u32>> {
        let url = self.build_proxy_delay_url(proxy_name, test_url, timeout_ms)?;

        let request_timeout = Duration::from_millis(u64::from(timeout_ms).saturating_add(3_000));
        let resp = match self.http.get(url).timeout(request_timeout).send().await {
            Ok(resp) => resp,
            Err(err) if err.is_timeout() => return Ok(None),
            Err(err) => {
                return Err(AppError::Mihomo(format!(
                    "Proxy delay test request failed for '{proxy_name}': {err}"
                )))
            }
        };

        let status = resp.status();
        if status.is_success() {
            let payload: MihomoDelayPayload = resp.json().await.map_err(|err| {
                AppError::Mihomo(format!("Failed to parse delay response JSON: {err}"))
            })?;
            return Ok(Some(payload.delay));
        }

        if status == StatusCode::NOT_FOUND {
            return Err(AppError::NotFound(format!(
                "Proxy '{proxy_name}' not found in mihomo"
            )));
        }
        if status == StatusCode::UNAUTHORIZED {
            return Err(AppError::Mihomo(
                "Unauthorized mihomo controller request".to_string(),
            ));
        }

        // 408 / 500 / 503 / 504 indicate proxy timeout or upstream failure during delay probe.
        if matches!(
            status,
            StatusCode::REQUEST_TIMEOUT
                | StatusCode::INTERNAL_SERVER_ERROR
                | StatusCode::BAD_GATEWAY
                | StatusCode::SERVICE_UNAVAILABLE
                | StatusCode::GATEWAY_TIMEOUT
        ) {
            return Ok(None);
        }

        let body = resp.text().await.unwrap_or_default();
        Err(AppError::Mihomo(format!(
            "Unexpected HTTP {status} during delay test for '{proxy_name}': {body}"
        )))
    }

    /// Lists all active connections via `GET /connections` enriched with `AppRule` metadata.
    pub async fn list_connections(
        &self,
        app_rules: &[AppRule],
    ) -> AppResult<Vec<EnrichedConnection>> {
        let url = format!("{}/connections", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|err| AppError::Mihomo(format!("GET /connections failed: {err}")))?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(AppError::Mihomo(format!(
                "GET /connections returned HTTP {status}: {body}"
            )));
        }

        let payload: MihomoConnectionsPayload = resp.json().await.map_err(|err| {
            AppError::Mihomo(format!("Failed to parse /connections JSON: {err}"))
        })?;

        Ok(payload
            .connections
            .iter()
            .map(|raw| enrich_connection(raw, app_rules))
            .collect())
    }

    /// Closes a single active connection by ID via `DELETE /connections/<id>`.
    pub async fn close_connection(&self, id: &str) -> AppResult<()> {
        let url = self.build_close_connection_url(id)?;

        let resp = self
            .http
            .delete(url)
            .send()
            .await
            .map_err(|err| AppError::Mihomo(format!("DELETE /connections/{id} failed: {err}")))?;

        let status = resp.status();
        if status.is_success() || status == StatusCode::NOT_FOUND {
            return Ok(());
        }

        let body = resp.text().await.unwrap_or_default();
        Err(AppError::Mihomo(format!(
            "DELETE /connections/{id} returned HTTP {status}: {body}"
        )))
    }

    /// Hot-reloads the running mihomo configuration via `PUT /configs?force=true` using an
    /// in-memory YAML payload without killing `mihomo.exe`, interrupting `ProxiFyreService`,
    /// or prematurely overwriting `runtime/mihomo.yaml` before `mihomo` accepts the new config.
    pub async fn reload_config_payload(&self, yaml_payload: &str) -> AppResult<()> {
        let url = format!("{}/configs?force=true", self.base_url);
        let body = serde_json::json!({
            "path": "",
            "payload": yaml_payload,
        });
        let resp = self
            .http
            .put(&url)
            .json(&body)
            .send()
            .await
            .map_err(|err| AppError::Mihomo(format!("PUT /configs?force=true failed: {err}")))?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }

        let resp_body = resp.text().await.unwrap_or_default();
        Err(AppError::Mihomo(format!(
            "PUT /configs?force=true returned HTTP {status}: {resp_body}"
        )))
    }

    /// Closes all active connections via `DELETE /connections`.
    pub async fn close_all_connections(&self) -> AppResult<()> {
        let url = format!("{}/connections", self.base_url);
        let resp = self
            .http
            .delete(&url)
            .send()
            .await
            .map_err(|err| AppError::Mihomo(format!("DELETE /connections failed: {err}")))?;

        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }

        let body = resp.text().await.unwrap_or_default();
        Err(AppError::Mihomo(format!(
            "DELETE /connections returned HTTP {status}: {body}"
        )))
    }

    /// Spawns a reconnecting WebSocket task streaming `ws://127.0.0.1:<port>/traffic?token=<secret>`.
    pub fn spawn_traffic_stream<F>(&self, on_sample: F) -> MihomoStreamHandle
    where
        F: Fn(TrafficSample) + Send + Sync + 'static,
    {
        let ws_url = self.build_ws_url("traffic");
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let callback = Arc::new(on_sample);

        let task = tokio::spawn(async move {
            let mut total_upload: u64 = 0;
            let mut total_download: u64 = 0;
            let mut backoff_ms: u64 = 400;

            loop {
                if *cancel_rx.borrow() {
                    break;
                }

                let connect_result = tokio::select! {
                    _ = cancel_rx.changed() => break,
                    res = tokio::time::timeout(
                        WS_IO_TIMEOUT,
                        tokio_tungstenite::connect_async(ws_url.as_str()),
                    ) => res,
                };

                match connect_result {
                    Ok(Ok((ws_stream, _))) => {
                        backoff_ms = 400;
                        debug!("Connected to mihomo /traffic WebSocket");
                        let (mut write, mut read) = ws_stream.split();

                        loop {
                            let next_msg = tokio::select! {
                                _ = cancel_rx.changed() => {
                                    let _ = tokio::time::timeout(
                                        Duration::from_millis(500),
                                        write.close(),
                                    )
                                    .await;
                                    return;
                                }
                                res = tokio::time::timeout(WS_IO_TIMEOUT, read.next()) => match res {
                                    Ok(msg) => msg,
                                    Err(_) => {
                                        debug!("Timed out reading mihomo /traffic WebSocket; reconnecting");
                                        break;
                                    }
                                },
                            };

                            match next_msg {
                                Some(Ok(Message::Text(text))) => {
                                    if let Ok(payload) =
                                        serde_json::from_str::<MihomoTrafficPayload>(text.as_str())
                                    {
                                        total_upload = total_upload.saturating_add(payload.up);
                                        total_download =
                                            total_download.saturating_add(payload.down);
                                        callback(TrafficSample {
                                            up_bytes_per_sec: payload.up,
                                            down_bytes_per_sec: payload.down,
                                            total_upload,
                                            total_download,
                                        });
                                    }
                                }
                                Some(Ok(Message::Ping(data))) => {
                                    let _ = tokio::time::timeout(
                                        WS_IO_TIMEOUT,
                                        write.send(Message::Pong(data)),
                                    )
                                    .await;
                                }
                                Some(Ok(Message::Close(_))) | None => break,
                                Some(Ok(_)) => {}
                                Some(Err(err)) => {
                                    debug!(error = %err, "mihomo /traffic WebSocket read error");
                                    break;
                                }
                            }
                        }
                    }
                    Ok(Err(err)) => {
                        debug!(error = %err, "Failed to connect to mihomo /traffic WebSocket");
                    }
                    Err(_) => {
                        debug!("Timed out connecting to mihomo /traffic WebSocket");
                    }
                }

                tokio::select! {
                    _ = cancel_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                }
                backoff_ms = (backoff_ms * 2).min(3_000);
            }
        });

        MihomoStreamHandle {
            cancel_tx,
            task: Some(task),
        }
    }

    /// Spawns a reconnecting WebSocket task streaming `ws://127.0.0.1:<port>/connections?token=<secret>`
    /// and enriching each connection snapshot with the latest `AppRule` list from `rules_provider`.
    pub fn spawn_connections_stream<P, F>(
        &self,
        rules_provider: P,
        on_snapshot: F,
    ) -> MihomoStreamHandle
    where
        P: Fn() -> Vec<AppRule> + Send + Sync + 'static,
        F: Fn(ConnectionsSnapshot) + Send + Sync + 'static,
    {
        let ws_url = self.build_ws_url("connections");
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let rules_provider = Arc::new(rules_provider);
        let callback = Arc::new(on_snapshot);

        let task = tokio::spawn(async move {
            let mut backoff_ms: u64 = 400;

            loop {
                if *cancel_rx.borrow() {
                    break;
                }

                let connect_result = tokio::select! {
                    _ = cancel_rx.changed() => break,
                    res = tokio::time::timeout(
                        WS_IO_TIMEOUT,
                        tokio_tungstenite::connect_async(ws_url.as_str()),
                    ) => res,
                };

                match connect_result {
                    Ok(Ok((ws_stream, _))) => {
                        backoff_ms = 400;
                        debug!("Connected to mihomo /connections WebSocket");
                        let (mut write, mut read) = ws_stream.split();

                        loop {
                            let next_msg = tokio::select! {
                                _ = cancel_rx.changed() => {
                                    let _ = tokio::time::timeout(
                                        Duration::from_millis(500),
                                        write.close(),
                                    )
                                    .await;
                                    return;
                                }
                                res = tokio::time::timeout(WS_IO_TIMEOUT, read.next()) => match res {
                                    Ok(msg) => msg,
                                    Err(_) => {
                                        debug!("Timed out reading mihomo /connections WebSocket; reconnecting");
                                        break;
                                    }
                                },
                            };

                            match next_msg {
                                Some(Ok(Message::Text(text))) => {
                                    match serde_json::from_str::<MihomoConnectionsPayload>(
                                        text.as_str(),
                                    ) {
                                        Ok(payload) => {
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
                                        }
                                        Err(err) => {
                                            warn!(
                                                error = %err,
                                                "Failed to decode /connections WebSocket payload"
                                            );
                                        }
                                    }
                                }
                                Some(Ok(Message::Ping(data))) => {
                                    let _ = tokio::time::timeout(
                                        WS_IO_TIMEOUT,
                                        write.send(Message::Pong(data)),
                                    )
                                    .await;
                                }
                                Some(Ok(Message::Close(_))) | None => break,
                                Some(Ok(_)) => {}
                                Some(Err(err)) => {
                                    debug!(error = %err, "mihomo /connections WebSocket read error");
                                    break;
                                }
                            }
                        }
                    }
                    Ok(Err(err)) => {
                        debug!(error = %err, "Failed to connect to mihomo /connections WebSocket");
                    }
                    Err(_) => {
                        debug!("Timed out connecting to mihomo /connections WebSocket");
                    }
                }

                tokio::select! {
                    _ = cancel_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                }
                backoff_ms = (backoff_ms * 2).min(3_000);
            }
        });

        MihomoStreamHandle {
            cancel_tx,
            task: Some(task),
        }
    }

    fn build_proxy_delay_url(
        &self,
        proxy_name: &str,
        test_url: &str,
        timeout_ms: u32,
    ) -> AppResult<Url> {
        if proxy_name.is_empty() || matches!(proxy_name, "." | "..") {
            return Err(AppError::Validation(format!(
                "Invalid proxy name for delay test: '{proxy_name}'"
            )));
        }
        let encoded_name = encode_path_segment(proxy_name);
        let raw = format!("{}/proxies/{encoded_name}/delay", self.base_url);
        let mut url = Url::parse(&raw)
            .map_err(|err| AppError::Mihomo(format!("Failed to construct proxy delay URL: {err}")))?;
        url.query_pairs_mut()
            .append_pair("timeout", &timeout_ms.to_string())
            .append_pair("url", test_url);
        Ok(url)
    }

    fn build_close_connection_url(&self, id: &str) -> AppResult<Url> {
        if id.is_empty() || matches!(id, "." | "..") {
            return Err(AppError::Validation(format!(
                "Invalid connection ID: '{id}'"
            )));
        }
        let encoded_id = encode_path_segment(id);
        let raw = format!("{}/connections/{encoded_id}", self.base_url);
        Url::parse(&raw)
            .map_err(|err| AppError::Mihomo(format!("Failed to construct close connection URL: {err}")))
    }

    fn build_ws_url(&self, endpoint: &str) -> String {
        let base = format!("ws://127.0.0.1:{}/{endpoint}", self.port);
        match Url::parse(&base) {
            Ok(mut url) => {
                if !self.secret.is_empty() {
                    url.query_pairs_mut().append_pair("token", &self.secret);
                }
                url.into()
            }
            Err(_) => base,
        }
    }
}

/// Strictly RFC 3986 percent-encodes a single URL path segment so slashes, `%`, `#`, `?`,
/// spaces, Cyrillic, emojis, and `.`/`..` are always encoded safely as one path segment.
fn encode_path_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len() * 3 / 2 + 4);
    for &b in segment.as_bytes() {
        let is_unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'~');
        if is_unreserved {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

/// Maps a raw mihomo connection record into an `EnrichedConnection`.
///
/// Resolves real per-app identity (`display_name`, `icon_data_url`) from `metadata.inboundUser`
/// (`"app:<id>"`) emitted by per-app SOCKS5 authentication, falling back to `metadata.process`
/// when untagged.
pub fn enrich_connection(raw: &MihomoRawConnection, app_rules: &[AppRule]) -> EnrichedConnection {
    let meta = &raw.metadata;

    let source_process = if !meta.process.trim().is_empty() {
        meta.process.clone()
    } else if !meta.process_path.trim().is_empty() {
        meta.process_path
            .rsplit(['\\', '/'])
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown")
            .to_string()
    } else {
        "unknown".to_string()
    };

    let (app_id, app_name, app_icon) = match meta.inbound_user.strip_prefix(APP_USER_PREFIX) {
        Some(slug) if !slug.is_empty() => {
            if let Some(rule) = app_rules.iter().find(|r| r.id == slug) {
                (
                    Some(rule.id.clone()),
                    rule.display_name.clone(),
                    rule.icon_data_url.clone(),
                )
            } else {
                (Some(slug.to_string()), slug.to_string(), None)
            }
        }
        _ => (None, source_process.clone(), None),
    };

    let sniff_host = if meta.sniff_host.trim().is_empty() {
        None
    } else {
        Some(meta.sniff_host.clone())
    };

    let host = if !meta.host.trim().is_empty() {
        meta.host.clone()
    } else if let Some(ref sniffed) = sniff_host {
        sniffed.clone()
    } else {
        meta.destination_ip.clone()
    };

    let rule = if !raw.rule_payload.is_empty() {
        format!("{},{}", raw.rule, raw.rule_payload)
    } else {
        raw.rule.clone()
    };

    EnrichedConnection {
        id: raw.id.clone(),
        app_id,
        app_name,
        app_icon,
        source_process,
        host,
        sniff_host,
        destination_ip: meta.destination_ip.clone(),
        destination_port: meta.destination_port.clone(),
        network: meta.network.clone(),
        inbound_name: meta.inbound_name.clone(),
        rule,
        chains: raw.chains.clone(),
        upload: raw.upload,
        download: raw.download,
        start: raw.start.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::models::AppTarget;

    #[test]
    fn enrich_connection_resolves_app_tag_and_sniff_host() {
        let rules = vec![AppRule {
            id: "discord".to_string(),
            display_name: "Discord".to_string(),
            target: AppTarget::ExactPath {
                path: r"C:\Apps\Discord\Discord.exe".to_string(),
            },
            enabled: true,
            kill_switch: false,
            kill_switch_persistent: false,
            tcp_only: false,
            pinned: true,
            icon_data_url: Some("data:image/png;base64,AAA".to_string()),
        }];

        let raw = MihomoRawConnection {
            id: "conn-1".to_string(),
            metadata: MihomoConnectionMetadata {
                network: "tcp".to_string(),
                host: String::new(),
                sniff_host: "gateway.discord.gg".to_string(),
                destination_ip: "162.159.135.234".to_string(),
                destination_port: "443".to_string(),
                process: "ProxiFyre.exe".to_string(),
                process_path: r"C:\Program Files\ProxiFyre\ProxiFyre.exe".to_string(),
                inbound_name: "vpn-standard".to_string(),
                inbound_user: "app:discord".to_string(),
            },
            upload: 512,
            download: 2048,
            start: "2026-12-24T10:00:00Z".to_string(),
            chains: vec!["PROXY".to_string()],
            rule: "MATCH".to_string(),
            rule_payload: String::new(),
        };

        let enriched = enrich_connection(&raw, &rules);
        assert_eq!(enriched.app_id.as_deref(), Some("discord"));
        assert_eq!(enriched.app_name, "Discord");
        assert_eq!(
            enriched.app_icon.as_deref(),
            Some("data:image/png;base64,AAA")
        );
        assert_eq!(enriched.source_process, "ProxiFyre.exe");
        assert_eq!(enriched.host, "gateway.discord.gg");
        assert_eq!(enriched.sniff_host.as_deref(), Some("gateway.discord.gg"));
    }

    #[test]
    fn enrich_connection_falls_back_to_process_when_untagged() {
        let raw = MihomoRawConnection {
            id: "conn-2".to_string(),
            metadata: MihomoConnectionMetadata {
                network: "udp".to_string(),
                host: "vk.ru".to_string(),
                sniff_host: String::new(),
                destination_ip: "87.240.132.72".to_string(),
                destination_port: "443".to_string(),
                process: "chrome.exe".to_string(),
                process_path: String::new(),
                inbound_name: "vpn-standard".to_string(),
                inbound_user: String::new(),
            },
            upload: 10,
            download: 20,
            start: "2026-12-24T10:00:00Z".to_string(),
            chains: vec!["DIRECT".to_string()],
            rule: "DOMAIN-SUFFIX".to_string(),
            rule_payload: "ru".to_string(),
        };

        let enriched = enrich_connection(&raw, &[]);
        assert!(enriched.app_id.is_none());
        assert_eq!(enriched.app_name, "chrome.exe");
        assert!(enriched.app_icon.is_none());
        assert_eq!(enriched.rule, "DOMAIN-SUFFIX,ru");
    }

    #[test]
    fn handles_null_connections_array_in_mihomo_json() {
        let payload: MihomoConnectionsPayload =
            serde_json::from_str(r#"{"downloadTotal":100,"uploadTotal":50,"connections":null}"#)
                .expect("decode null connections");
        assert_eq!(payload.download_total, 100);
        assert_eq!(payload.upload_total, 50);
        assert!(payload.connections.is_empty());
    }

    #[test]
    fn encodes_proxy_delay_and_ws_urls_safely_for_unicode_slashes_and_dot_segments() {
        let client = MihomoClient::new(19090, "tok+en/1=2&3%".to_string()).expect("client");

        let ws = client.build_ws_url("traffic");
        assert_eq!(
            ws,
            "ws://127.0.0.1:19090/traffic?token=tok%2Ben%2F1%3D2%263%25"
        );

        let delay_url = client
            .build_proxy_delay_url(
                "Москва / RU #1 100% 🚀",
                "https://www.gstatic.com/generate_204",
                5000,
            )
            .expect("delay url");
        assert_eq!(
            delay_url.path(),
            "/proxies/%D0%9C%D0%BE%D1%81%D0%BA%D0%B2%D0%B0%20%2F%20RU%20%231%20100%25%20%F0%9F%9A%80/delay"
        );

        let percent_url = client
            .build_proxy_delay_url("node%20name", "https://www.gstatic.com/generate_204", 5000)
            .expect("percent url");
        assert_eq!(percent_url.path(), "/proxies/node%2520name/delay");

        // Dot-only segments must be rejected so WHATWG URL parsing cannot traverse paths
        // (e.g. turning `DELETE /connections/.` into `DELETE /connections`).
        assert!(client
            .build_proxy_delay_url("..", "https://www.gstatic.com/generate_204", 5000)
            .is_err());
        assert!(client.build_close_connection_url(".").is_err());
        assert!(client.build_close_connection_url("..").is_err());

        let close_url = client.build_close_connection_url("../evil").expect("close url");
        assert_eq!(close_url.path(), "/connections/%2E%2E%2Fevil");
    }
}
