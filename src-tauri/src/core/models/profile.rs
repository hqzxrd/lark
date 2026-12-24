use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Represents fields such as AmneziaWG `h1`-`h4` which are integers in AWG 1.5
/// and hyphenated range strings (`"100000-200000"`) in AWG 2.0 / 3.1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum StringOrInt {
    Int(i64),
    String(String),
}

impl StringOrInt {
    pub fn as_yaml_string(&self) -> String {
        match self {
            Self::Int(n) => n.to_string(),
            Self::String(s) => s.clone(),
        }
    }
}

/// Lossless universal proxy profile (`Raw + Typed Overlay`).
///
/// Typed top-level fields power UI rendering, sorting, latency testing, and IPv6 checks,
/// while `extra_fields` preserves every protocol-specific mihomo YAML key verbatim so
/// editing or re-saving a profile never drops fields (e.g., AWG 3.1 options, Reality PQ,
/// XHTTP extra options, or future mihomo extensions).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub id: String,
    pub name: String,
    /// Exact mihomo proxy `type` (e.g. `vless`, `wireguard`, `hysteria2`, `tuic`, `trojan`, `ss`, `socks5`).
    pub protocol: String,
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub supports_ipv6: bool,
    #[serde(default)]
    pub source_format: Option<String>,
    #[serde(default)]
    pub subscription_url: Option<String>,
    #[serde(default)]
    pub latency_ms: Option<u32>,
    /// Lossless mihomo proxy keys beyond `name`, `type`, `server`, `port`.
    #[serde(default)]
    pub extra_fields: Map<String, Value>,
    #[serde(default)]
    pub updated_at: String,
}
