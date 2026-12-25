//! Shared URI query-string, percent-decoding, flexible base64, and transport-option helpers.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{Map, Number as JsonNumber, Value};
use url::Url;

use crate::error::{AppError, AppResult};

use super::uri_authority::is_ipv6_literal;

pub(super) fn resolve_uri_supports_ipv6(params: &[(String, String)], server: &str) -> bool {
    if query_is_falsy(params, &["ipv6"]) {
        false
    } else if query_is_truthy(params, &["ipv6"]) {
        true
    } else {
        is_ipv6_literal(server)
    }
}

pub(super) fn parse_bool_flag(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

pub(super) fn parse_scalar_value(raw: &str) -> Value {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("true") {
        Value::Bool(true)
    } else if trimmed.eq_ignore_ascii_case("false") {
        Value::Bool(false)
    } else if let Ok(i) = trimmed.parse::<i64>() {
        Value::Number(JsonNumber::from(i))
    } else {
        Value::String(trimmed.to_string())
    }
}

pub(super) fn to_kebab_case(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 4);
    let mut prev_was_lower_or_digit = false;

    for ch in input.chars() {
        if ch == '_' || ch == '-' || ch.is_whitespace() {
            if !out.is_empty() && !out.ends_with('-') {
                out.push('-');
            }
            prev_was_lower_or_digit = false;
        } else if ch.is_ascii_uppercase() {
            if prev_was_lower_or_digit && !out.is_empty() && !out.ends_with('-') {
                out.push('-');
            }
            out.push(ch.to_ascii_lowercase());
            prev_was_lower_or_digit = false;
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_was_lower_or_digit = ch.is_ascii_lowercase() || ch.is_ascii_digit();
        }
    }

    out.trim_matches('-').to_string()
}

pub(super) fn decode_base64_flexible(input: &str) -> AppResult<Vec<u8>> {
    let normalized: String = input
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect();
    let unpadded = normalized.trim_end_matches('=');

    URL_SAFE_NO_PAD
        .decode(unpadded)
        .map_err(|e| AppError::ProfileParse(format!("Base64 decode failed: {e}")))
}

pub(super) fn parse_query_params(url: &Url) -> Vec<(String, String)> {
    match url.query() {
        Some(q) => parse_raw_query_string(q),
        None => Vec::new(),
    }
}

pub(super) fn parse_raw_query_string(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(pair), String::new()),
        })
        .collect()
}

pub(super) fn query_get<'a>(params: &'a [(String, String)], keys: &[&str]) -> Option<&'a str> {
    for target in keys {
        if let Some((_, val)) = params.iter().find(|(k, _)| k.eq_ignore_ascii_case(target)) {
            return Some(val.as_str());
        }
    }
    None
}

pub(super) fn query_get_non_empty<'a>(params: &'a [(String, String)], keys: &[&str]) -> Option<&'a str> {
    query_get(params, keys).map(str::trim).filter(|s| !s.is_empty())
}

pub(super) fn query_is_truthy(params: &[(String, String)], keys: &[&str]) -> bool {
    matches!(
        query_get(params, keys)
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("1" | "true" | "yes")
    )
}

pub(super) fn query_is_falsy(params: &[(String, String)], keys: &[&str]) -> bool {
    matches!(
        query_get(params, keys)
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("0" | "false" | "no")
    )
}

pub(super) fn split_csv_values(raw: &str) -> Vec<Value> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Value::String(s.to_string()))
        .collect()
}

pub(super) fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }

    String::from_utf8_lossy(&out).into_owned()
}

pub(super) fn strip_bom(input: &str) -> &str {
    input.strip_prefix('\u{feff}').unwrap_or(input)
}

pub(super) fn build_ws_opts(path: Option<&str>, host: Option<&str>, http_upgrade: bool) -> Map<String, Value> {
    let mut ws_opts = Map::new();
    if http_upgrade {
        ws_opts.insert("v2ray-http-upgrade".to_string(), Value::Bool(true));
    }
    if let Some(p) = path {
        ws_opts.insert("path".to_string(), Value::String(p.to_string()));
    }
    if let Some(h) = host {
        let mut headers = Map::new();
        headers.insert("Host".to_string(), Value::String(h.to_string()));
        ws_opts.insert("headers".to_string(), Value::Object(headers));
    }
    ws_opts
}

pub(super) fn build_grpc_opts(service_name: &str) -> Map<String, Value> {
    let mut grpc_opts = Map::new();
    grpc_opts.insert("grpc-service-name".to_string(), Value::String(service_name.to_string()));
    grpc_opts
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
