//! Parser for Amnezia `vpn://` base64url/qCompress payloads with strict size and JSON-depth caps.
//! Extracts embedded WireGuard configs or nested VPN JSON configurations into `Profile` values.

use std::io::Read;

use flate2::read::ZlibDecoder;
use serde_json::Value;

use crate::error::{AppError, AppResult};
use crate::models::Profile;

use super::uri_query::{decode_base64_flexible, strip_bom};
use super::wireguard_config::{looks_like_wireguard_conf, parse_wireguard_config};

const MAX_BASE64_VPN_PAYLOAD_BYTES: usize = 24 * 1024 * 1024;
const MAX_DECOMPRESSED_VPN_BYTES: usize = 16 * 1024 * 1024;
const MAX_AMNEZIA_JSON_DEPTH: usize = 8;

pub(super) fn parse_amnezia_vpn_uri(raw: &str) -> AppResult<Vec<Profile>> {
    let payload = raw
        .get(6..)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::ProfileParse("Amnezia vpn:// URI is empty".to_string()))?;

    if payload.len() > MAX_BASE64_VPN_PAYLOAD_BYTES {
        return Err(AppError::ProfileParse(
            "Amnezia vpn:// payload exceeds size limit".to_string(),
        ));
    }

    let compressed = decode_base64_flexible(payload)
        .map_err(|e| AppError::ProfileParse(format!("Invalid base64url in Amnezia vpn:// URI: {e}")))?;

    let text = inflate_qcompress_payload(&compressed)?;
    let trimmed = strip_bom(&text).trim();

    if looks_like_wireguard_conf(trimmed) {
        let profile = parse_wireguard_config(trimmed, None, "amnezia-vpn")?;
        return Ok(vec![profile]);
    }

    let root: Value = serde_json::from_str(trimmed)
        .map_err(|e| AppError::ProfileParse(format!("Invalid JSON inside Amnezia vpn:// payload: {e}")))?;

    let name_hint = root
        .get("description")
        .or_else(|| root.get("name"))
        .or_else(|| root.get("hostName"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut conf_strings = Vec::new();
    collect_amnezia_configs(&root, &mut conf_strings);

    if conf_strings.is_empty() {
        return Err(AppError::ProfileParse(
            "No WireGuard/AmneziaWG configuration found inside Amnezia vpn:// JSON".to_string(),
        ));
    }

    let mut profiles = Vec::with_capacity(conf_strings.len());
    for (idx, conf) in conf_strings.iter().enumerate() {
        let numbered = match (&name_hint, conf_strings.len()) {
            (Some(base), 1) => Some(base.clone()),
            (Some(base), _) => Some(format!("{base} #{}", idx + 1)),
            (None, _) => None,
        };
        let profile = parse_wireguard_config(conf, numbered.as_deref(), "amnezia-vpn")?;
        profiles.push(profile);
    }

    Ok(profiles)
}

fn inflate_qcompress_payload(compressed: &[u8]) -> AppResult<String> {
    if compressed.len() < 5 {
        return Err(AppError::ProfileParse(
            "Amnezia vpn:// payload is too short for qCompress header".to_string(),
        ));
    }

    let expected_len = u32::from_be_bytes([compressed[0], compressed[1], compressed[2], compressed[3]]) as usize;
    if expected_len == 0 || expected_len > MAX_DECOMPRESSED_VPN_BYTES {
        return Err(AppError::ProfileParse(format!(
            "Invalid Amnezia vpn:// qCompress length header: {expected_len}"
        )));
    }

    let mut decoder = ZlibDecoder::new(&compressed[4..]);
    let mut inflated = Vec::with_capacity(expected_len.min(64 * 1024));
    let read_limit = (expected_len as u64).saturating_add(1);
    decoder
        .by_ref()
        .take(read_limit)
        .read_to_end(&mut inflated)
        .map_err(|e| AppError::ProfileParse(format!("Failed to zlib-inflate Amnezia vpn:// payload: {e}")))?;

    if inflated.len() != expected_len {
        return Err(AppError::ProfileParse(format!(
            "Amnezia vpn:// qCompress length mismatch: expected {expected_len}, got {}",
            inflated.len()
        )));
    }

    String::from_utf8(inflated)
        .map_err(|_| AppError::ProfileParse("Inflated Amnezia vpn:// payload is not valid UTF-8".to_string()))
}

fn collect_amnezia_configs(root: &Value, out: &mut Vec<String>) {
    if let Some(containers) = root.get("containers").and_then(Value::as_array) {
        for container in containers {
            collect_protocol_configs(container, out);
        }
    }
    if !out.is_empty() {
        return;
    }
    collect_protocol_configs(root, out);
    if out.is_empty() {
        if let Some(conf) = extract_amnezia_conf_from_value_depth(root, 0) {
            out.push(conf);
        }
    }
}

fn collect_protocol_configs(obj: &Value, out: &mut Vec<String>) {
    for proto_key in ["awg", "wireguard"] {
        let Some(proto_val) = obj.get(proto_key) else {
            continue;
        };
        if let Some(conf) = extract_amnezia_conf_from_value_depth(proto_val, 0) {
            out.push(conf);
        }
    }
}

fn extract_amnezia_conf_from_value_depth(val: &Value, depth: usize) -> Option<String> {
    if depth >= MAX_AMNEZIA_JSON_DEPTH {
        return None;
    }
    match val {
        Value::String(s) => extract_conf_from_string(s, depth),
        Value::Object(obj) => {
            for key in ["last_config", "config"] {
                let Some(inner) = obj.get(key) else {
                    continue;
                };
                if let Some(found) = extract_amnezia_conf_from_value_depth(inner, depth + 1) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn extract_conf_from_string(raw: &str, depth: usize) -> Option<String> {
    let trimmed = raw.trim();
    if looks_like_wireguard_conf(trimmed) {
        return Some(trimmed.to_string());
    }
    if !trimmed.starts_with('{') {
        return None;
    }
    let nested = serde_json::from_str::<Value>(trimmed).ok()?;
    extract_amnezia_conf_from_value_depth(&nested, depth + 1)
}
