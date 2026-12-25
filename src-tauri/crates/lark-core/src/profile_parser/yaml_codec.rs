//! Lossless conversion between `Profile` values and mihomo proxy YAML mappings.
//! Preserves unknown extra fields, identity metadata, and quoted `reality-opts.short-id` strings.

use serde_json::{Map, Number as JsonNumber, Value};
use serde_yaml::{Mapping as YamlMapping, Number as YamlNumber, Value as YamlValue};

use crate::error::{AppError, AppResult};
use crate::models::Profile;

use super::hysteria2::normalize_hysteria2_fingerprint_field;
use super::import::{make_profile, now_timestamp, ProfileDraft};
use super::uri_authority::{is_ipv6_literal, strip_ipv6_brackets};
use super::uri_query::strip_bom;
use super::wireguard::{normalize_awg_random_trailers_field, parse_wg_addresses};
use super::yaml_short_id::{ensure_quoted_short_id_lines, normalize_reality_short_id, prequote_short_id_in_yaml_input};

const MAX_YAML_INPUT_BYTES: usize = 16 * 1024 * 1024;

/// Renders a single `Profile` losslessly to a clean mihomo proxy YAML mapping.
/// Guarantees `reality-opts.short-id` is always serialized as a quoted YAML string.
pub fn profile_to_yaml_snippet(profile: &Profile) -> AppResult<String> {
    let mapping = profile_to_yaml_mapping(profile, None, None);
    let yaml = serde_yaml::to_string(&YamlValue::Mapping(mapping))
        .map_err(|e| AppError::ProfileParse(format!("Failed to serialize profile YAML: {e}")))?;
    Ok(ensure_quoted_short_id_lines(&yaml))
}

/// Updates an existing `Profile` from edited YAML while preserving identity
/// metadata (`id`, `subscription_url`, `latency_ms`) and all unknown YAML keys.
pub fn update_profile_from_yaml(existing: &Profile, yaml_text: &str) -> AppResult<Profile> {
    let cleaned = strip_bom(yaml_text).trim();
    if cleaned.is_empty() {
        return Err(AppError::ProfileParse("Profile YAML cannot be empty".to_string()));
    }
    ensure_yaml_size_limit(cleaned)?;

    let preprocessed = prequote_short_id_in_yaml_input(cleaned);
    let parsed: YamlValue = serde_yaml::from_str(&preprocessed)
        .map_err(|e| AppError::ProfileParse(format!("Invalid profile YAML: {e}")))?;

    let mapping = match parsed {
        YamlValue::Mapping(map) => map,
        YamlValue::Sequence(mut seq) => {
            if seq.len() != 1 {
                return Err(AppError::ProfileParse(
                    "Expected a single proxy YAML mapping".to_string(),
                ));
            }
            match seq.pop() {
                Some(YamlValue::Mapping(map)) => map,
                _ => {
                    return Err(AppError::ProfileParse(
                        "Proxy YAML list entry must be a mapping".to_string(),
                    ))
                }
            }
        }
        _ => {
            return Err(AppError::ProfileParse(
                "Profile YAML must be a proxy mapping".to_string(),
            ))
        }
    };

    let source_fmt = existing.source_format.as_deref().unwrap_or("yaml");
    let mut updated = parse_yaml_proxy_mapping(&mapping, source_fmt)?;
    updated.id = existing.id.clone();
    updated.subscription_url = existing.subscription_url.clone();
    updated.latency_ms = existing.latency_ms;
    updated.source_format = existing.source_format.clone().or_else(|| Some("yaml".to_string()));
    updated.updated_at = now_timestamp();
    Ok(updated)
}

/// Converts a `Profile` to a `serde_yaml::Mapping` with deterministic core keys
/// followed by all `extra_fields` losslessly.
pub(crate) fn profile_to_yaml_mapping(
    profile: &Profile,
    name_override: Option<&str>,
    interface_override: Option<&str>,
) -> YamlMapping {
    let mut map = YamlMapping::new();
    let effective_name = name_override.unwrap_or(&profile.name);

    map.insert(
        YamlValue::String("name".to_string()),
        YamlValue::String(effective_name.to_string()),
    );
    map.insert(
        YamlValue::String("type".to_string()),
        YamlValue::String(profile.protocol.clone()),
    );
    map.insert(
        YamlValue::String("server".to_string()),
        YamlValue::String(profile.server.clone()),
    );
    map.insert(
        YamlValue::String("port".to_string()),
        YamlValue::Number(YamlNumber::from(profile.port)),
    );

    let mut normalized_extra = profile.extra_fields.clone();
    normalize_reality_short_id(&mut normalized_extra);
    if profile.protocol.eq_ignore_ascii_case("hysteria2") {
        normalize_hysteria2_fingerprint_field(&mut normalized_extra);
    }
    if profile.protocol.eq_ignore_ascii_case("wireguard") {
        normalize_awg_random_trailers_field(&mut normalized_extra);
    }

    let has_iface_override = interface_override.map(|s| !s.trim().is_empty()).unwrap_or(false);

    for (key, value) in &normalized_extra {
        if matches!(key.as_str(), "name" | "type" | "server" | "port") {
            continue;
        }
        if has_iface_override && key == "interface-name" {
            continue;
        }
        map.insert(YamlValue::String(key.clone()), json_to_yaml(value));
    }

    if let Some(iface) = interface_override {
        let trimmed = iface.trim();
        if !trimmed.is_empty() {
            map.insert(
                YamlValue::String("interface-name".to_string()),
                YamlValue::String(trimmed.to_string()),
            );
        }
    }

    map
}

pub(super) fn looks_like_yaml_proxies_config(text: &str) -> bool {
    text.lines().any(|line| {
        let t = line.trim();
        !t.starts_with('#')
            && t.strip_prefix("proxies:").is_some_and(|rest| {
                let r = rest.trim_start();
                r.is_empty() || r.starts_with('#') || r.starts_with('[')
            })
    })
}

pub(super) fn parse_yaml_profiles(input: &str) -> AppResult<Vec<Profile>> {
    ensure_yaml_size_limit(input)?;
    let preprocessed = prequote_short_id_in_yaml_input(input);
    let root: YamlValue =
        serde_yaml::from_str(&preprocessed).map_err(|e| AppError::ProfileParse(format!("Invalid YAML: {e}")))?;

    match root {
        YamlValue::Mapping(map) => {
            if let Some(proxies_val) = yaml_map_get(&map, "proxies") {
                let seq = proxies_val
                    .as_sequence()
                    .ok_or_else(|| AppError::ProfileParse("YAML 'proxies' key must be a sequence".to_string()))?;
                parse_yaml_proxy_sequence(seq, "yaml-config")
            } else if yaml_map_get(&map, "type").is_some() {
                Ok(vec![parse_yaml_proxy_mapping(&map, "yaml")?])
            } else {
                Err(AppError::ProfileParse(
                    "YAML mapping must contain a 'proxies' list or a proxy 'type' field".to_string(),
                ))
            }
        }
        YamlValue::Sequence(seq) => parse_yaml_proxy_sequence(&seq, "yaml-list"),
        _ => Err(AppError::ProfileParse(
            "YAML input must be a proxy mapping, proxy list, or mihomo config".to_string(),
        )),
    }
}

fn ensure_yaml_size_limit(input: &str) -> AppResult<()> {
    if input.len() > MAX_YAML_INPUT_BYTES {
        return Err(AppError::ProfileParse("YAML input exceeds 16 MB limit".to_string()));
    }
    Ok(())
}

fn parse_yaml_proxy_sequence(seq: &[YamlValue], source_format: &str) -> AppResult<Vec<Profile>> {
    let mut profiles = Vec::with_capacity(seq.len());
    for item in seq {
        let map = item
            .as_mapping()
            .ok_or_else(|| AppError::ProfileParse("Every entry in YAML proxy list must be a mapping".to_string()))?;
        profiles.push(parse_yaml_proxy_mapping(map, source_format)?);
    }
    if profiles.is_empty() {
        return Err(AppError::ProfileParse("YAML proxy list is empty".to_string()));
    }
    Ok(profiles)
}

fn parse_yaml_proxy_mapping(map: &YamlMapping, source_format: &str) -> AppResult<Profile> {
    let mut json_map = yaml_mapping_to_json(map)?;

    let protocol = match json_map.remove("type") {
        Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_ascii_lowercase(),
        _ => {
            return Err(AppError::ProfileParse(
                "Proxy YAML is missing required 'type' field".to_string(),
            ))
        }
    };

    let server = match json_map.remove("server") {
        Some(Value::String(s)) if !s.trim().is_empty() => strip_ipv6_brackets(s.trim()),
        _ => {
            return Err(AppError::ProfileParse(
                "Proxy YAML is missing required 'server' field".to_string(),
            ))
        }
    };
    if server.is_empty() || server.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AppError::ProfileParse(format!("Invalid proxy server host '{server}'")));
    }

    let port = match json_map.remove("port") {
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .filter(|&p| p > 0)
            .ok_or_else(|| AppError::ProfileParse(format!("Invalid proxy port '{n}'")))?,
        Some(Value::String(s)) => s
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| AppError::ProfileParse(format!("Invalid proxy port '{s}'")))?,
        _ => {
            return Err(AppError::ProfileParse(
                "Proxy YAML is missing required 'port' field".to_string(),
            ))
        }
    };

    let name = match json_map.remove("name") {
        Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_string(),
        _ => format!("{protocol} {server}"),
    };

    normalize_reality_short_id(&mut json_map);
    if protocol == "hysteria2" {
        normalize_hysteria2_fingerprint_field(&mut json_map);
    }
    if protocol == "wireguard" {
        normalize_awg_random_trailers_field(&mut json_map);
    }
    let supports_ipv6 = detect_supports_ipv6(&protocol, &json_map, &server);

    Ok(make_profile(ProfileDraft {
        name,
        protocol: &protocol,
        server,
        port,
        supports_ipv6,
        source_format,
        extra_fields: json_map,
    }))
}

fn detect_supports_ipv6(protocol: &str, extra: &Map<String, Value>, server: &str) -> bool {
    let is_wg = protocol.eq_ignore_ascii_case("wireguard");
    match extra.get("ipv6") {
        Some(Value::Bool(b)) => !is_wg && *b,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || matches!(trimmed.to_ascii_lowercase().as_str(), "false" | "0" | "no" | "off") {
                false
            } else if is_wg {
                parse_wg_addresses(trimmed).ok().and_then(|addrs| addrs.ipv6).is_some()
            } else {
                true
            }
        }
        _ => !is_wg && is_ipv6_literal(server),
    }
}

/// Converts a `serde_json::Value` into a `serde_yaml::Value` losslessly.
fn json_to_yaml(value: &Value) -> YamlValue {
    match value {
        Value::Null => YamlValue::Null,
        Value::Bool(b) => YamlValue::Bool(*b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                YamlValue::Number(YamlNumber::from(i))
            } else if let Some(u) = n.as_u64() {
                YamlValue::Number(YamlNumber::from(u))
            } else if let Some(f) = n.as_f64() {
                YamlValue::Number(YamlNumber::from(f))
            } else {
                YamlValue::String(n.to_string())
            }
        }
        Value::String(s) => YamlValue::String(s.clone()),
        Value::Array(items) => YamlValue::Sequence(items.iter().map(json_to_yaml).collect()),
        Value::Object(obj) => {
            let mut map = YamlMapping::new();
            for (k, v) in obj {
                map.insert(YamlValue::String(k.clone()), json_to_yaml(v));
            }
            YamlValue::Mapping(map)
        }
    }
}

fn yaml_map_get<'a>(map: &'a YamlMapping, key: &str) -> Option<&'a YamlValue> {
    map.iter().find(|(k, _)| k.as_str() == Some(key)).map(|(_, v)| v)
}

fn yaml_mapping_to_json(map: &YamlMapping) -> AppResult<Map<String, Value>> {
    let mut out = Map::new();
    for (k, v) in map {
        let key_str = yaml_key_to_string(k)?;
        let json_val = yaml_to_json(v)?;
        out.insert(key_str, json_val);
    }
    Ok(out)
}

fn yaml_key_to_string(key: &YamlValue) -> AppResult<String> {
    match key {
        YamlValue::String(s) => Ok(s.clone()),
        YamlValue::Number(n) => Ok(n.to_string()),
        YamlValue::Bool(b) => Ok(b.to_string()),
        _ => Err(AppError::ProfileParse(
            "YAML mapping keys must be scalar values".to_string(),
        )),
    }
}

fn yaml_to_json(val: &YamlValue) -> AppResult<Value> {
    match val {
        YamlValue::Null => Ok(Value::Null),
        YamlValue::Bool(b) => Ok(Value::Bool(*b)),
        YamlValue::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(Value::Number(JsonNumber::from(i)))
            } else if let Some(u) = n.as_u64() {
                Ok(Value::Number(JsonNumber::from(u)))
            } else if let Some(f) = n.as_f64() {
                JsonNumber::from_f64(f)
                    .map(Value::Number)
                    .ok_or_else(|| AppError::ProfileParse(format!("Non-finite floating point number in YAML: {n}")))
            } else {
                Ok(Value::String(n.to_string()))
            }
        }
        YamlValue::String(s) => Ok(Value::String(s.clone())),
        YamlValue::Sequence(items) => {
            let mut arr = Vec::with_capacity(items.len());
            for item in items {
                arr.push(yaml_to_json(item)?);
            }
            Ok(Value::Array(arr))
        }
        YamlValue::Mapping(map) => Ok(Value::Object(yaml_mapping_to_json(map)?)),
        YamlValue::Tagged(tagged) => yaml_to_json(&tagged.value),
    }
}
