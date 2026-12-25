//! Deserializes raw `mihomo` connection entries and maps proxy user tags back to `AppRule`s.

use serde::{Deserialize, Deserializer};

use lark_core::config_generator::APP_USER_PREFIX;
use lark_core::models::{AppRule, EnrichedConnection};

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
pub(crate) struct MihomoConnectionsPayload {
    #[serde(default)]
    pub(crate) download_total: u64,
    #[serde(default)]
    pub(crate) upload_total: u64,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub(crate) connections: Vec<MihomoRawConnection>,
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
            if let Some(rule) = app_rules.iter().find(|r| r.id.as_str() == slug) {
                (
                    Some(rule.id.clone()),
                    rule.display_name.clone(),
                    rule.icon_data_url.clone(),
                )
            } else {
                (Some(slug.into()), slug.to_string(), None)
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
