//! Lightweight DNS-over-HTTPS JSON resolver for pre-connect diagnostics with bounded timeouts.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use reqwest::header::ACCEPT;
use serde::Deserialize;
use thiserror::Error;

const DOH_CONNECT_TIMEOUT: Duration = Duration::from_millis(1_500);
const DOH_REQUEST_TIMEOUT: Duration = Duration::from_millis(1_800);
const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_AAAA: u16 = 28;
const DOH_ACCEPT_JSON: &str = "application/dns-json";

#[derive(Debug, Deserialize)]
struct SharedDohAnswer {
    #[serde(rename = "type")]
    record_type: u16,
    data: String,
}

#[derive(Debug, Deserialize)]
struct SharedDohResponse {
    #[serde(rename = "Status", default)]
    status: u32,
    #[serde(rename = "Answer", default)]
    answer: Vec<SharedDohAnswer>,
}

#[derive(Debug, Error)]
pub enum DohResolveError {
    #[error("No safe DoH endpoints available for resolution")]
    NoEndpoints,
    #[error("Failed to build DoH HTTP client: {0}")]
    ClientBuild(String),
    #[error("Invalid DoH endpoint '{endpoint}': {detail}")]
    InvalidEndpoint { endpoint: String, detail: String },
    #[error("DoH request to {endpoint} ({rr_type}) failed: {detail}")]
    RequestFailed {
        endpoint: String,
        rr_type: &'static str,
        detail: String,
    },
    #[error("DoH endpoint {endpoint} ({rr_type}) returned HTTP {status}")]
    HttpStatus {
        endpoint: String,
        rr_type: &'static str,
        status: reqwest::StatusCode,
    },
    #[error("DoH body read from {endpoint} failed: {detail}")]
    BodyRead { endpoint: String, detail: String },
    #[error("Invalid DoH JSON payload: {0}")]
    InvalidPayload(String),
    #[error("Encrypted DoH resolution failed for '{host}': {last_error}")]
    AllUpstreamsFailed { host: String, last_error: String },
}

/// Resolves a hostname strictly via IP-addressed DoH (`1.1.1.1` / `8.8.8.8`), optionally binding
/// the outbound TCP socket to `local_addr` so queries never leak through OS `Dnscache` or a VPN.
pub async fn resolve_hostname_via_doh_async(
    host: &str,
    local_addr: Option<IpAddr>,
    endpoints: Option<&[&str]>,
) -> Result<Vec<IpAddr>, DohResolveError> {
    const DEFAULT_DOH_ENDPOINTS: &[&str] = &["https://1.1.1.1/dns-query", "https://8.8.8.8/resolve"];
    let target_endpoints = endpoints.unwrap_or(DEFAULT_DOH_ENDPOINTS);
    if target_endpoints.is_empty() {
        return Err(DohResolveError::NoEndpoints);
    }

    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(DOH_CONNECT_TIMEOUT)
        .timeout(DOH_REQUEST_TIMEOUT);
    if let Some(ip) = local_addr {
        builder = builder.local_address(ip);
    }
    let client = builder
        .build()
        .map_err(|e| DohResolveError::ClientBuild(e.to_string()))?;

    let mut last_err: Option<DohResolveError> = None;
    for &endpoint in target_endpoints {
        let (a_res, aaaa_res) = tokio::join!(
            query_doh_rr(&client, endpoint, host, "A"),
            query_doh_rr(&client, endpoint, host, "AAAA")
        );
        let mut ips = Vec::new();
        let mut any_ok = false;
        match a_res {
            Ok(v) => {
                any_ok = true;
                ips.extend(v);
            }
            Err(e) => last_err = Some(e),
        }
        match aaaa_res {
            Ok(v) => {
                any_ok = true;
                ips.extend(v);
            }
            Err(e) => {
                if last_err.is_none() {
                    last_err = Some(e);
                }
            }
        }
        if any_ok {
            return Ok(ips);
        }
    }

    Err(DohResolveError::AllUpstreamsFailed {
        host: host.to_string(),
        last_error: last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "all DoH upstreams unreachable".to_string()),
    })
}

async fn query_doh_rr(
    client: &reqwest::Client,
    endpoint: &str,
    host: &str,
    rr_type: &'static str,
) -> Result<Vec<IpAddr>, DohResolveError> {
    let mut url = url::Url::parse(endpoint).map_err(|e| DohResolveError::InvalidEndpoint {
        endpoint: endpoint.to_string(),
        detail: e.to_string(),
    })?;
    url.query_pairs_mut()
        .append_pair("name", host)
        .append_pair("type", rr_type);
    let resp = client
        .get(url)
        .header(ACCEPT, DOH_ACCEPT_JSON)
        .send()
        .await
        .map_err(|e| DohResolveError::RequestFailed {
            endpoint: endpoint.to_string(),
            rr_type,
            detail: e.to_string(),
        })?;
    if !resp.status().is_success() {
        return Err(DohResolveError::HttpStatus {
            endpoint: endpoint.to_string(),
            rr_type,
            status: resp.status(),
        });
    }
    let body = resp.text().await.map_err(|e| DohResolveError::BodyRead {
        endpoint: endpoint.to_string(),
        detail: e.to_string(),
    })?;
    let parsed: SharedDohResponse =
        serde_json::from_str(&body).map_err(|e| DohResolveError::InvalidPayload(e.to_string()))?;
    if parsed.status != 0 {
        return Ok(Vec::new());
    }
    let mut ips = Vec::new();
    for ans in parsed.answer {
        if ans.record_type == DNS_TYPE_A {
            if let Ok(v4) = ans.data.trim().parse::<Ipv4Addr>() {
                ips.push(IpAddr::V4(v4));
            }
        } else if ans.record_type == DNS_TYPE_AAAA {
            if let Ok(v6) = ans.data.trim().parse::<Ipv6Addr>() {
                ips.push(IpAddr::V6(v6));
            }
        }
    }
    Ok(ips)
}
