//! Top-level import dispatcher for raw text, URIs, base64 subscriptions, WireGuard configs, and YAML.
//! Also owns `ProfileDraft` construction into validated `Profile` records.

use chrono::Utc;
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::models::{Profile, ProfileId};

use super::amnezia_vpn::parse_amnezia_vpn_uri;
use super::hysteria2::parse_hysteria2_uri;
use super::shadowsocks::parse_shadowsocks_uri;
use super::socks::parse_socks_uri;
use super::trojan::parse_trojan_uri;
use super::tuic::parse_tuic_uri;
use super::uri_query::{decode_base64_flexible, strip_bom};
use super::vless::parse_vless_uri;
use super::wireguard::parse_wireguard_uri;
use super::wireguard_config::{looks_like_wireguard_conf, parse_wireguard_config};
use super::yaml_codec::{looks_like_yaml_proxies_config, parse_yaml_profiles};

const MAX_BASE64_SUBSCRIPTION_BYTES: usize = 16 * 1024 * 1024;

const SUPPORTED_URI_SCHEMES: &[&str] = &[
    "vless://",
    "hysteria2://",
    "hy2://",
    "trojan://",
    "tuic://",
    "ss://",
    "socks5://",
    "socks://",
    "wireguard://",
    "wg://",
    "vpn://",
];

pub(super) struct ProfileDraft<'a> {
    pub(super) name: String,
    pub(super) protocol: &'a str,
    pub(super) server: String,
    pub(super) port: u16,
    pub(super) supports_ipv6: bool,
    pub(super) source_format: &'a str,
    pub(super) extra_fields: Map<String, Value>,
}

/// Parses any supported proxy import payload (URIs, multi-line URI lists,
/// base64 subscriptions, Amnezia `vpn://` containers, WireGuard / AmneziaWG `.conf`,
/// or raw Clash / mihomo YAML) into one or more lossless `Profile` entries.
pub fn parse_import_input(input: &str) -> AppResult<Vec<Profile>> {
    parse_import_inner(input, true)
}

pub(super) fn now_timestamp() -> String {
    Utc::now().to_rfc3339()
}

pub(super) fn make_profile(draft: ProfileDraft<'_>) -> Profile {
    Profile {
        id: ProfileId::new(Uuid::new_v4().to_string()),
        name: draft.name,
        protocol: draft.protocol.to_string(),
        server: draft.server,
        port: draft.port,
        supports_ipv6: draft.supports_ipv6,
        source_format: Some(draft.source_format.to_string()),
        subscription_url: None,
        latency_ms: None,
        extra_fields: draft.extra_fields,
        updated_at: now_timestamp(),
    }
}

fn parse_import_inner(input: &str, allow_base64_sub: bool) -> AppResult<Vec<Profile>> {
    let trimmed = strip_bom(input).trim();
    if trimmed.is_empty() {
        return Err(AppError::ProfileParse("Import input is empty".to_string()));
    }

    if looks_like_wireguard_conf(trimmed) {
        let profile = parse_wireguard_config(trimmed, None, "wg-conf")?;
        return Ok(vec![profile]);
    }
    if looks_like_uri_list(trimmed) {
        return parse_uri_list(trimmed);
    }

    if allow_base64_sub && is_oversized_base64_blob(trimmed) {
        return Err(AppError::ProfileParse(
            "Base64 subscription exceeds 16 MB limit".to_string(),
        ));
    }

    match parse_yaml_profiles(trimmed) {
        Ok(profiles) if !profiles.is_empty() => return Ok(profiles),
        Ok(_) => {}
        Err(yaml_err) => {
            if allow_base64_sub {
                if let Some(profiles) = try_parse_base64_subscription(trimmed)? {
                    return Ok(profiles);
                }
            }
            return Err(yaml_err);
        }
    }

    if allow_base64_sub {
        if let Some(profiles) = try_parse_base64_subscription(trimmed)? {
            return Ok(profiles);
        }
    }

    Err(AppError::ProfileParse("Unrecognized proxy import format".to_string()))
}

fn is_oversized_base64_blob(input: &str) -> bool {
    input.len() > MAX_BASE64_SUBSCRIPTION_BYTES && input.bytes().all(|b| b.is_ascii_whitespace() || is_base64_char(b))
}

fn try_parse_base64_subscription(input: &str) -> AppResult<Option<Vec<Profile>>> {
    if is_oversized_base64_blob(input) {
        return Err(AppError::ProfileParse(
            "Base64 subscription exceeds 16 MB limit".to_string(),
        ));
    }

    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() < 8 || compact.len() > MAX_BASE64_SUBSCRIPTION_BYTES || !compact.bytes().all(is_base64_char) {
        return Ok(None);
    }

    let Ok(decoded) = decode_base64_flexible(&compact) else {
        return Ok(None);
    };
    if decoded.len() > MAX_BASE64_SUBSCRIPTION_BYTES {
        return Err(AppError::ProfileParse(
            "Decoded base64 subscription exceeds 16 MB limit".to_string(),
        ));
    }

    let Ok(decoded_str) = String::from_utf8(decoded) else {
        return Ok(None);
    };
    let inner = strip_bom(&decoded_str).trim();
    if inner.is_empty() {
        return Ok(None);
    }

    if looks_like_wireguard_conf(inner)
        || looks_like_uri_list(inner)
        || inner.contains("proxies:")
        || inner.contains("type:")
    {
        let profiles = parse_import_inner(inner, false)?;
        if !profiles.is_empty() {
            return Ok(Some(profiles));
        }
    }

    Ok(None)
}

fn is_base64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
}

fn looks_like_uri_list(text: &str) -> bool {
    if looks_like_yaml_proxies_config(text) {
        return false;
    }
    text.lines().any(|line| {
        let t = line.trim();
        !t.is_empty() && !t.starts_with('#') && starts_with_supported_scheme(t)
    })
}

fn starts_with_supported_scheme(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    SUPPORTED_URI_SCHEMES.iter().any(|s| lower.starts_with(s))
}

fn parse_uri_list(text: &str) -> AppResult<Vec<Profile>> {
    let mut profiles = Vec::new();
    let mut first_error: Option<AppError> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match parse_single_uri(trimmed) {
            Ok(mut parsed) => profiles.append(&mut parsed),
            Err(err) => {
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }
    }

    if profiles.is_empty() {
        return Err(
            first_error.unwrap_or_else(|| AppError::ProfileParse("No valid proxy URIs found in input".to_string()))
        );
    }

    Ok(profiles)
}

fn parse_single_uri(raw: &str) -> AppResult<Vec<Profile>> {
    let lower = raw.to_ascii_lowercase();
    if lower.starts_with("vless://") {
        Ok(vec![parse_vless_uri(raw)?])
    } else if lower.starts_with("hysteria2://") || lower.starts_with("hy2://") {
        Ok(vec![parse_hysteria2_uri(raw)?])
    } else if lower.starts_with("trojan://") {
        Ok(vec![parse_trojan_uri(raw)?])
    } else if lower.starts_with("tuic://") {
        Ok(vec![parse_tuic_uri(raw)?])
    } else if lower.starts_with("ss://") {
        Ok(vec![parse_shadowsocks_uri(raw)?])
    } else if lower.starts_with("socks5://") || lower.starts_with("socks://") {
        Ok(vec![parse_socks_uri(raw)?])
    } else if lower.starts_with("wireguard://") || lower.starts_with("wg://") {
        Ok(vec![parse_wireguard_uri(raw)?])
    } else if lower.starts_with("vpn://") {
        parse_amnezia_vpn_uri(raw)
    } else {
        Err(AppError::ProfileParse(format!(
            "Unsupported proxy URI scheme: {}",
            raw.split("://").next().unwrap_or("<unknown>")
        )))
    }
}
