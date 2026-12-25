//! Parser for `hysteria2://` / `hy2://` URIs including port-hopping specs and obfuscation fields.

use std::fmt::Write as _;

use serde_json::{Map, Value};
use url::Url;

use crate::error::{AppError, AppResult};
use crate::models::Profile;

use super::import::{make_profile, ProfileDraft};
use super::uri_authority::{
    encode_unencoded_userinfo_slashes, extract_uri_name, extract_url_host, extract_url_port, extract_userinfo_password,
    find_authority_bounds,
};
use super::uri_query::{
    decode_base64_flexible, parse_query_params, query_get_non_empty, query_is_truthy, resolve_uri_supports_ipv6,
    split_csv_values,
};

pub(super) fn parse_hysteria2_uri(raw: &str) -> AppResult<Profile> {
    let (normalized_raw, authority_ports) = preprocess_hysteria2_port_hopping(raw);
    let sanitized = encode_unencoded_userinfo_slashes(&normalized_raw);
    let url = Url::parse(&sanitized).map_err(|e| AppError::ProfileParse(format!("Invalid Hysteria2 URI: {e}")))?;

    let password = extract_userinfo_password(&url);
    if password.is_empty() {
        return Err(AppError::ProfileParse(
            "Hysteria2 URI is missing authentication password".to_string(),
        ));
    }

    let server = extract_url_host(&url)?;
    let port = extract_url_port(&url, 443)?;
    let name = extract_uri_name(&url, &format!("Hysteria2 {server}"));
    let params = parse_query_params(&url);

    let mut extra = Map::new();
    extra.insert("password".to_string(), Value::String(password));

    if let Some(sni) = query_get_non_empty(&params, &["sni"]) {
        extra.insert("sni".to_string(), Value::String(sni.to_string()));
    }
    if query_is_truthy(&params, &["insecure", "allowinsecure"]) {
        extra.insert("skip-cert-verify".to_string(), Value::Bool(true));
    }
    if let Some(obfs) = query_get_non_empty(&params, &["obfs"]) {
        if !obfs.eq_ignore_ascii_case("none") {
            extra.insert("obfs".to_string(), Value::String(obfs.to_string()));
        }
    }
    if let Some(obfs_pass) = query_get_non_empty(&params, &["obfs-password", "obfspassword"]) {
        extra.insert("obfs-password".to_string(), Value::String(obfs_pass.to_string()));
    }
    if let Some(pin) = query_get_non_empty(&params, &["pinsha256"]) {
        extra.insert(
            "fingerprint".to_string(),
            Value::String(normalize_sha256_fingerprint(pin)),
        );
    }
    if let Some(alpn_raw) = query_get_non_empty(&params, &["alpn"]) {
        let list = split_csv_values(alpn_raw);
        if !list.is_empty() {
            extra.insert("alpn".to_string(), Value::Array(list));
        }
    }
    if let Some(ports) = query_get_non_empty(&params, &["mport", "ports"]) {
        extra.insert("ports".to_string(), Value::String(ports.to_string()));
    } else if let Some(ports) = authority_ports {
        extra.insert("ports".to_string(), Value::String(ports));
    }

    // Critical for BBR vs Brutal: only emit `up`/`down` when explicitly present and non-zero.
    if let Some(up) = query_get_non_empty(&params, &["upmbps", "up"]) {
        if let Some(formatted) = format_hy2_bandwidth(up) {
            extra.insert("up".to_string(), Value::String(formatted));
        }
    }
    if let Some(down) = query_get_non_empty(&params, &["downmbps", "down"]) {
        if let Some(formatted) = format_hy2_bandwidth(down) {
            extra.insert("down".to_string(), Value::String(formatted));
        }
    }

    let supports_ipv6 = resolve_uri_supports_ipv6(&params, &server);
    Ok(make_profile(ProfileDraft {
        name,
        protocol: "hysteria2",
        server,
        port,
        supports_ipv6,
        source_format: "hysteria2-uri",
        extra_fields: extra,
    }))
}

pub(super) fn normalize_hysteria2_fingerprint_field(extra: &mut Map<String, Value>) {
    if let Some(Value::String(fp)) = extra.get_mut("fingerprint") {
        let normalized = normalize_sha256_fingerprint(fp);
        if !normalized.is_empty() {
            *fp = normalized;
        }
    }
}

/// Pre-extract Hysteria2 port-hopping authority syntax such as `host:20000-30000` or
/// `host:443,20000-30000` into a standard `Url`-parseable single-port URI plus `ports` spec.
fn preprocess_hysteria2_port_hopping(raw: &str) -> (String, Option<String>) {
    let Some(scheme_end) = raw.find("://") else {
        return (raw.to_string(), None);
    };
    let after_scheme = &raw[scheme_end + 3..];
    let qf_end = after_scheme.find(['?', '#']).unwrap_or(after_scheme.len());
    let before_qf = &after_scheme[..qf_end];

    let (userinfo_at, authority_end) = find_authority_bounds(before_qf, true);
    let (user_prefix, host_port) = match userinfo_at {
        Some(at) => (&before_qf[..=at], &before_qf[at + 1..authority_end]),
        None => ("", &before_qf[..authority_end]),
    };
    let rest = &after_scheme[authority_end..];

    // Locate port separator outside IPv6 brackets `[::1]:port`.
    let colon_pos = if let Some(bracket_end) = host_port.rfind(']') {
        host_port[bracket_end..].find(':').map(|p| bracket_end + p)
    } else {
        host_port.rfind(':')
    };
    let Some(cpos) = colon_pos else {
        return (raw.to_string(), None);
    };
    let port_spec = &host_port[cpos + 1..];
    if !port_spec.contains('-') && !port_spec.contains(',') {
        return (raw.to_string(), None);
    }

    let first_port = port_spec
        .split([',', '-'])
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&p| p > 0);
    let Some(primary_port) = first_port else {
        return (raw.to_string(), None);
    };

    let host_only = &host_port[..cpos];
    let normalized = format!("{}://{user_prefix}{host_only}:{primary_port}{rest}", &raw[..scheme_end]);
    (normalized, Some(port_spec.to_string()))
}

fn format_hy2_bandwidth(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        if trimmed.parse::<u64>().ok() == Some(0) {
            return None;
        }
        return Some(format!("{trimmed} Mbps"));
    }
    let leading_digits: String = trimmed.chars().take_while(|c| c.is_ascii_digit()).collect();
    if !leading_digits.is_empty() && leading_digits.parse::<u64>().ok() == Some(0) {
        return None;
    }
    Some(trimmed.to_string())
}

/// Normalizes Hysteria2 `pinSHA256` values into the hex SHA-256 format required by mihomo.
/// Accepts `sha256/<base64>`, `sha256/<hex>`, `sha256:<hex>`, colon-separated hex, or raw hex.
fn normalize_sha256_fingerprint(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = match trimmed.get(..7) {
        Some(prefix) if prefix.eq_ignore_ascii_case("sha256/") || prefix.eq_ignore_ascii_case("sha256:") => {
            trimmed.get(7..).unwrap_or("")
        }
        _ => trimmed,
    }
    .trim();

    let hex_only: String = stripped.chars().filter(|c| !matches!(c, ':' | ' ' | '\t')).collect();
    if !hex_only.is_empty() && hex_only.chars().all(|c| c.is_ascii_hexdigit()) {
        return hex_only.to_ascii_lowercase();
    }

    if let Ok(bytes) = decode_base64_flexible(stripped) {
        if bytes.len() == 32 {
            let mut hex = String::with_capacity(64);
            for b in bytes {
                let _ = write!(&mut hex, "{b:02x}");
            }
            return hex;
        }
    }

    stripped.to_string()
}
