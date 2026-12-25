//! HTTP client for `mihomo`'s loopback external controller API (config reload, delay tests,
//! connection inspection, and health probes).

mod enrichment;
mod streams;

use std::time::{Duration, Instant};

use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use url::Url;

use lark_core::config_generator::LOOPBACK_IPV4;
use lark_core::error::{AppError, AppResult};
use lark_core::models::{AppRule, EnrichedConnection};

use self::enrichment::MihomoConnectionsPayload;
#[cfg(test)]
pub(crate) use self::enrichment::MihomoConnectionsPayload as MihomoConnectionsPayloadForTest;

pub use self::enrichment::{enrich_connection, MihomoConnectionMetadata, MihomoRawConnection};
pub use self::streams::{ConnectionsSnapshot, MihomoStreamHandle};

const CLIENT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const CLIENT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const READY_POLL_INTERVAL: Duration = Duration::from_millis(100);
const DELAY_PROBE_TIMEOUT_SLACK_MS: u64 = 3_000;

const API_PATH_VERSION: &str = "/version";
const API_PATH_CONNECTIONS: &str = "/connections";
const API_PATH_PROXIES: &str = "/proxies";
const API_PATH_CONFIGS_FORCE: &str = "/configs?force=true";
const QUERY_TIMEOUT: &str = "timeout";
const QUERY_URL: &str = "url";
const QUERY_TOKEN: &str = "token";

#[derive(Debug, Clone, Deserialize)]
struct MihomoVersionPayload {
    version: String,
}

#[derive(Debug, Clone, Deserialize)]
struct MihomoDelayPayload {
    delay: u32,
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
            let value = HeaderValue::from_str(&format!("Bearer {secret}"))
                .map_err(|err| AppError::Mihomo(format!("Invalid mihomo API secret header value: {err}")))?;
            headers.insert(AUTHORIZATION, value);
        }

        let http = Client::builder()
            .no_proxy()
            .default_headers(headers)
            .connect_timeout(CLIENT_CONNECT_TIMEOUT)
            .timeout(CLIENT_REQUEST_TIMEOUT)
            .build()
            .map_err(|err| AppError::Mihomo(format!("Failed to build mihomo HTTP client: {err}")))?;

        Ok(Self {
            http,
            port,
            secret,
            base_url: format!("http://{LOOPBACK_IPV4}:{port}"),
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
    pub async fn wait_ready_with_check<F>(&self, timeout: Duration, mut is_alive: F) -> AppResult<String>
    where
        F: FnMut() -> bool,
    {
        let deadline = Instant::now() + timeout;

        loop {
            let err = match self.get_version().await {
                Ok(version) => return Ok(version),
                Err(e) => e,
            };
            if !is_alive() {
                return Err(AppError::Mihomo(
                    "mihomo process exited before controller became ready".to_string(),
                ));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(AppError::Mihomo(format!(
                    "mihomo controller on {LOOPBACK_IPV4}:{} did not become ready within {}ms: {err}",
                    self.port,
                    timeout.as_millis(),
                )));
            }
            let remaining = deadline.saturating_duration_since(now);
            tokio::time::sleep(remaining.min(READY_POLL_INTERVAL)).await;
        }
    }

    /// Fetches the running core version string via `GET /version`.
    pub async fn get_version(&self) -> AppResult<String> {
        let url = format!("{}{API_PATH_VERSION}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|err| AppError::Mihomo(format!("GET /version failed: {err}")))?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(AppError::Mihomo(format!("GET /version returned HTTP {status}: {body}")));
        }

        let payload: MihomoVersionPayload = resp
            .json()
            .await
            .map_err(|err| AppError::Mihomo(format!("Failed to parse /version JSON: {err}")))?;

        Ok(payload.version)
    }

    /// Measures proxy latency via `GET /proxies/<name>/delay?timeout=<ms>&url=<url>`.
    /// Returns `Ok(None)` when the proxy times out or is unreachable during the test.
    pub async fn test_proxy_delay(&self, proxy_name: &str, test_url: &str, timeout_ms: u32) -> AppResult<Option<u32>> {
        let url = self.build_proxy_delay_url(proxy_name, test_url, timeout_ms)?;

        let request_timeout = Duration::from_millis(u64::from(timeout_ms).saturating_add(DELAY_PROBE_TIMEOUT_SLACK_MS));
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
            let payload: MihomoDelayPayload = resp
                .json()
                .await
                .map_err(|err| AppError::Mihomo(format!("Failed to parse delay response JSON: {err}")))?;
            return Ok(Some(payload.delay));
        }

        if status == StatusCode::NOT_FOUND {
            return Err(AppError::NotFound(format!("Proxy '{proxy_name}' not found in mihomo")));
        }
        if status == StatusCode::UNAUTHORIZED {
            return Err(AppError::Mihomo("Unauthorized mihomo controller request".to_string()));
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
    pub async fn list_connections(&self, app_rules: &[AppRule]) -> AppResult<Vec<EnrichedConnection>> {
        let url = format!("{}{API_PATH_CONNECTIONS}", self.base_url);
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

        let payload: MihomoConnectionsPayload = resp
            .json()
            .await
            .map_err(|err| AppError::Mihomo(format!("Failed to parse /connections JSON: {err}")))?;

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
        let url = format!("{}{API_PATH_CONFIGS_FORCE}", self.base_url);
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
        let url = format!("{}{API_PATH_CONNECTIONS}", self.base_url);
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

    pub(crate) fn build_proxy_delay_url(&self, proxy_name: &str, test_url: &str, timeout_ms: u32) -> AppResult<Url> {
        if proxy_name.is_empty() || matches!(proxy_name, "." | "..") {
            return Err(AppError::Validation(format!(
                "Invalid proxy name for delay test: '{proxy_name}'"
            )));
        }
        let encoded_name = encode_path_segment(proxy_name);
        let raw = format!("{}{API_PATH_PROXIES}/{encoded_name}/delay", self.base_url);
        let mut url =
            Url::parse(&raw).map_err(|err| AppError::Mihomo(format!("Failed to construct proxy delay URL: {err}")))?;
        url.query_pairs_mut()
            .append_pair(QUERY_TIMEOUT, &timeout_ms.to_string())
            .append_pair(QUERY_URL, test_url);
        Ok(url)
    }

    pub(crate) fn build_close_connection_url(&self, id: &str) -> AppResult<Url> {
        if id.is_empty() || matches!(id, "." | "..") {
            return Err(AppError::Validation(format!("Invalid connection ID: '{id}'")));
        }
        let encoded_id = encode_path_segment(id);
        let raw = format!("{}{API_PATH_CONNECTIONS}/{encoded_id}", self.base_url);
        Url::parse(&raw).map_err(|err| AppError::Mihomo(format!("Failed to construct close connection URL: {err}")))
    }

    pub(crate) fn build_ws_url(&self, endpoint: &str) -> String {
        let base = format!("ws://{LOOPBACK_IPV4}:{}/{endpoint}", self.port);
        match Url::parse(&base) {
            Ok(mut url) => {
                if !self.secret.is_empty() {
                    url.query_pairs_mut().append_pair(QUERY_TOKEN, &self.secret);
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
