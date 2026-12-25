use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::Utc;
use flate2::read::ZlibDecoder;
use serde_json::{Map, Number as JsonNumber, Value};
use serde_yaml::{Mapping as YamlMapping, Number as YamlNumber, Value as YamlValue};
use url::Url;
use uuid::Uuid;

use crate::core::error::{AppError, AppResult};
use crate::core::models::{Profile, StringOrInt};

const MAX_DECOMPRESSED_VPN_BYTES: usize = 16 * 1024 * 1024;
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

/// Parses any supported proxy import payload (URIs, multi-line URI lists,
/// base64 subscriptions, Amnezia `vpn://` containers, WireGuard / AmneziaWG `.conf`,
/// or raw Clash / mihomo YAML) into one or more lossless `Profile` entries.
pub fn parse_import_input(input: &str) -> AppResult<Vec<Profile>> {
    parse_import_inner(input, true)
}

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
        return Err(AppError::ProfileParse(
            "Profile YAML cannot be empty".to_string(),
        ));
    }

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
    updated.source_format = existing
        .source_format
        .clone()
        .or_else(|| Some("yaml".to_string()));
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

    let has_iface_override = interface_override
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);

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

/// Ensures every `short-id:` scalar line in rendered YAML is double-quoted
/// (e.g., `short-id: "00a1b2"`, `short-id: "01234567"`, `short-id: "78901234"`).
pub(crate) fn ensure_quoted_short_id_lines(yaml: &str) -> String {
    let trailing_newline = yaml.ends_with('\n');
    let mut out = String::with_capacity(yaml.len() + 16);

    for (idx, line) in yaml.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if let Some(rewritten) = rewrite_short_id_line_quoted(line) {
            out.push_str(&rewritten);
        } else {
            out.push_str(line);
        }
    }

    if trailing_newline {
        out.push('\n');
    }
    out
}

fn rewrite_short_id_line_quoted(line: &str) -> Option<String> {
    let (prefix, after_key) = split_short_id_key_prefix(line)?;
    let raw_val = after_key.trim();

    if raw_val.is_empty() || raw_val == "~" || raw_val == "null" {
        return Some(format!("{prefix}short-id: \"\""));
    }

    if matches!(raw_val.chars().next(), Some('|' | '>' | '[' | '{')) {
        return None;
    }

    let decoded = if raw_val.starts_with('"') || raw_val.starts_with('\'') {
        match serde_yaml::from_str::<YamlValue>(raw_val) {
            Ok(YamlValue::String(s)) => s,
            Ok(YamlValue::Number(n)) => n.to_string(),
            Ok(YamlValue::Bool(b)) => b.to_string(),
            Ok(YamlValue::Null) => String::new(),
            _ => return None,
        }
    } else {
        // Preserve unquoted hex short-ids verbatim so YAML 1.2 scalars like `0e1234`,
        // `0x12`, `01234567`, or `true` are never coerced into floats/ints/bools.
        let scalar = match raw_val.find(" #") {
            Some(pos) => raw_val[..pos].trim_end(),
            None => raw_val,
        };
        scalar.to_string()
    };

    Some(format!(
        "{prefix}short-id: {}",
        quote_yaml_double(&decoded)
    ))
}

/// Pre-quotes unquoted `short-id:` scalar values in raw user YAML before `serde_yaml`
/// parses them so leading zeros (e.g. `short-id: 01234567`) are never stripped as integers.
fn prequote_short_id_in_yaml_input(yaml: &str) -> String {
    let trailing_newline = yaml.ends_with('\n');
    let mut out = String::with_capacity(yaml.len() + 16);

    for (idx, line) in yaml.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        if let Some(rewritten) = prequote_single_short_id_line(line) {
            out.push_str(&rewritten);
        } else if let Some(rewritten) = prequote_flow_short_id_in_line(line) {
            out.push_str(&rewritten);
        } else {
            out.push_str(line);
        }
    }

    if trailing_newline {
        out.push('\n');
    }
    out
}

fn prequote_single_short_id_line(line: &str) -> Option<String> {
    let (prefix, after_key) = split_short_id_key_prefix(line)?;
    let trimmed = after_key.trim();

    if trimmed.is_empty() {
        return None;
    }
    if matches!(
        trimmed.chars().next(),
        Some('"' | '\'' | '|' | '>' | '[' | '{' | '#')
    ) {
        return None;
    }

    // Separate optional trailing inline comment (` # ...`) if present.
    let (scalar, comment) = match trimmed.find(" #") {
        Some(pos) => (trimmed[..pos].trim_end(), &trimmed[pos..]),
        None => (trimmed, ""),
    };

    if scalar.is_empty() || scalar == "~" || scalar == "null" {
        return None;
    }

    Some(format!(
        "{prefix}short-id: {}{comment}",
        quote_yaml_double(scalar)
    ))
}

fn split_short_id_key_prefix(line: &str) -> Option<(&str, &str)> {
    let indent_len = line.len() - line.trim_start_matches([' ', '\t']).len();
    let rest = &line[indent_len..];

    if let Some(after) = rest.strip_prefix("short-id:") {
        if after.is_empty() || after.starts_with([' ', '\t']) {
            return Some((&line[..indent_len], after));
        }
    }

    if let Some(after_dash) = rest.strip_prefix("- short-id:") {
        if after_dash.is_empty() || after_dash.starts_with([' ', '\t']) {
            return Some((&line[..indent_len + 2], after_dash));
        }
    }

    None
}

/// Pre-quote unquoted `short-id:` scalars inside flow-style YAML mappings such as
/// `- {name: N, type: vless, reality-opts: {public-key: ..., short-id: 01234567}}`,
/// while ignoring matches inside single/double-quoted strings or `#` comments.
fn prequote_flow_short_id_in_line(line: &str) -> Option<String> {
    if !line.contains("short-id:") {
        return None;
    }
    let bytes = line.as_bytes();
    let needle = b"short-id:";
    let mut out = String::with_capacity(line.len() + 8);
    let mut i = 0usize;
    let mut changed = false;
    let mut in_single_quote = false;
    let mut in_double_quote = false;

    while i < bytes.len() {
        if in_single_quote {
            if bytes[i] == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    out.push_str("''");
                    i += 2;
                    continue;
                }
                in_single_quote = false;
                out.push('\'');
                i += 1;
                continue;
            }
            let ch = line[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if in_double_quote {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                out.push('\\');
                i += 1;
                let ch = line[i..].chars().next()?;
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
            if bytes[i] == b'"' {
                in_double_quote = false;
                out.push('"');
                i += 1;
                continue;
            }
            let ch = line[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if bytes[i] == b'\'' {
            in_single_quote = true;
            out.push('\'');
            i += 1;
            continue;
        }
        if bytes[i] == b'"' {
            in_double_quote = true;
            out.push('"');
            i += 1;
            continue;
        }
        if bytes[i] == b'#' && (i == 0 || matches!(bytes[i - 1], b' ' | b'\t')) {
            out.push_str(&line[i..]);
            break;
        }

        if bytes[i..].starts_with(needle) {
            let prev_ok = i == 0 || matches!(bytes[i - 1], b' ' | b'\t' | b'{' | b',' | b'[');
            if prev_ok {
                let after_key = i + needle.len();
                let mut val_start = after_key;
                while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t') {
                    val_start += 1;
                }
                if val_start < bytes.len()
                    && !matches!(bytes[val_start], b'"' | b'\'' | b',' | b'}' | b']' | b'#')
                {
                    let mut val_end = val_start;
                    while val_end < bytes.len()
                        && !matches!(bytes[val_end], b',' | b'}' | b']')
                        && !(bytes[val_end] == b'#'
                            && matches!(bytes[val_end - 1], b' ' | b'\t'))
                    {
                        val_end += 1;
                    }
                    let scalar = line[val_start..val_end].trim_end();
                    if !scalar.is_empty() && scalar != "~" && scalar != "null" {
                        out.push_str(&line[i..val_start]);
                        out.push_str(&quote_yaml_double(scalar));
                        out.push_str(&line[val_start + scalar.len()..val_end]);
                        i = val_end;
                        changed = true;
                        continue;
                    }
                }
            }
        }
        let ch = line[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }

    changed.then_some(out)
}

fn quote_yaml_double(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| {
        let escaped = s
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
            .replace('\t', "\\t");
        format!("\"{escaped}\"")
    })
}

fn parse_import_inner(input: &str, allow_base64_sub: bool) -> AppResult<Vec<Profile>> {
    let trimmed = strip_bom(input).trim();
    if trimmed.is_empty() {
        return Err(AppError::ProfileParse(
            "Import input is empty".to_string(),
        ));
    }

    if looks_like_wireguard_conf(trimmed) {
        let profile = parse_wireguard_conf(trimmed, None, "wg-conf")?;
        return Ok(vec![profile]);
    }

    if looks_like_uri_list(trimmed) {
        return parse_uri_list(trimmed);
    }

    if allow_base64_sub
        && trimmed.len() > MAX_BASE64_SUBSCRIPTION_BYTES
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_whitespace() || is_base64_char(b))
    {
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

    Err(AppError::ProfileParse(
        "Unrecognized proxy import format".to_string(),
    ))
}

fn try_parse_base64_subscription(input: &str) -> AppResult<Option<Vec<Profile>>> {
    if input.len() > MAX_BASE64_SUBSCRIPTION_BYTES {
        if input
            .bytes()
            .all(|b| b.is_ascii_whitespace() || is_base64_char(b))
        {
            return Err(AppError::ProfileParse(
                "Base64 subscription exceeds 16 MB limit".to_string(),
            ));
        }
        return Ok(None);
    }

    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() < 8
        || compact.len() > MAX_BASE64_SUBSCRIPTION_BYTES
        || !compact.bytes().all(is_base64_char)
    {
        return Ok(None);
    }

    let decoded = match decode_base64_flexible(&compact) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(None),
    };
    if decoded.len() > MAX_BASE64_SUBSCRIPTION_BYTES {
        return Err(AppError::ProfileParse(
            "Decoded base64 subscription exceeds 16 MB limit".to_string(),
        ));
    }

    let decoded_str = match String::from_utf8(decoded) {
        Ok(s) => s,
        Err(_) => return Ok(None),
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

/// Strips inline `#` or `;` comments from a WireGuard/AmneziaWG `.conf` line while preserving
/// any characters inside `<...>` AmneziaWG CPS tags or quoted values.
fn strip_wg_inline_comment(line: &str) -> &str {
    let mut angle_depth = 0usize;
    let mut active_quote: Option<char> = None;
    let mut escaped = false;

    for (idx, ch) in line.char_indices() {
        if let Some(q) = active_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                active_quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' if angle_depth == 0 => active_quote = Some(ch),
            '<' => angle_depth += 1,
            '>' => angle_depth = angle_depth.saturating_sub(1),
            '#' | ';' if angle_depth == 0 => return line[..idx].trim_end(),
            _ => {}
        }
    }
    line
}

fn looks_like_wireguard_conf(text: &str) -> bool {
    let mut has_interface = false;
    let mut has_peer_or_key = false;

    for raw_line in text.lines() {
        let t = strip_wg_inline_comment(raw_line).trim();
        if t.eq_ignore_ascii_case("[interface]") {
            has_interface = true;
        } else if t.eq_ignore_ascii_case("[peer]") {
            has_peer_or_key = true;
        } else if let Some((k, _)) = t.split_once('=') {
            if k.trim().eq_ignore_ascii_case("privatekey") {
                has_peer_or_key = true;
            }
        }
    }

    has_interface && has_peer_or_key
}

fn looks_like_yaml_proxies_config(text: &str) -> bool {
    text.lines().any(|line| {
        let t = line.trim();
        !t.starts_with('#')
            && t.strip_prefix("proxies:").is_some_and(|rest| {
                let r = rest.trim_start();
                r.is_empty() || r.starts_with('#') || r.starts_with('[')
            })
    })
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
        return Err(first_error.unwrap_or_else(|| {
            AppError::ProfileParse("No valid proxy URIs found in input".to_string())
        }));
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

fn parse_vless_uri(raw: &str) -> AppResult<Profile> {
    let sanitized = encode_unencoded_userinfo_slashes(raw);
    let url = Url::parse(&sanitized)
        .map_err(|e| AppError::ProfileParse(format!("Invalid VLESS URI: {e}")))?;
    let uuid = percent_decode(url.username());
    if uuid.is_empty() {
        return Err(AppError::ProfileParse(
            "VLESS URI is missing UUID".to_string(),
        ));
    }

    let server = extract_url_host(&url)?;
    let port = url.port().unwrap_or(443);
    let name = extract_uri_name(&url, &format!("VLESS {server}"));
    let params = parse_query_params(&url);

    let mut extra = Map::new();
    extra.insert("uuid".to_string(), Value::String(uuid));
    extra.insert(
        "udp".to_string(),
        Value::Bool(!query_is_falsy(&params, &["udp"])),
    );

    if let Some(flow) = query_get_non_empty(&params, &["flow"]) {
        extra.insert("flow".to_string(), Value::String(flow.to_string()));
    }

    if let Some(enc) = query_get_non_empty(&params, &["encryption"]) {
        if !enc.eq_ignore_ascii_case("none") {
            extra.insert("encryption".to_string(), Value::String(enc.to_string()));
        }
    }

    if let Some(sni) = query_get_non_empty(&params, &["sni", "peer"]) {
        extra.insert("servername".to_string(), Value::String(sni.to_string()));
    }

    if let Some(alpn_raw) = query_get_non_empty(&params, &["alpn"]) {
        let list = split_csv_values(alpn_raw);
        if !list.is_empty() {
            extra.insert("alpn".to_string(), Value::Array(list));
        }
    }

    if query_is_truthy(&params, &["allowinsecure", "insecure"]) {
        extra.insert("skip-cert-verify".to_string(), Value::Bool(true));
    }

    let security = query_get_non_empty(&params, &["security"])
        .unwrap_or("none")
        .to_ascii_lowercase();
    let fp = query_get_non_empty(&params, &["fp", "fingerprint"]);

    match security.as_str() {
        "reality" => {
            extra.insert("tls".to_string(), Value::Bool(true));

            let pbk = query_get_non_empty(&params, &["pbk", "publickey", "public-key"])
                .ok_or_else(|| {
                    AppError::ProfileParse(
                        "VLESS Reality URI is missing 'pbk' (public-key)".to_string(),
                    )
                })?;

            let mut reality_opts = Map::new();
            reality_opts.insert("public-key".to_string(), Value::String(pbk.to_string()));

            if let Some(sid) = query_get(&params, &["sid", "shortid", "short-id"]) {
                reality_opts.insert("short-id".to_string(), Value::String(sid.to_string()));
            }

            let pq_enabled = !query_is_falsy(&params, &["support-x25519mlkem768"]);
            reality_opts.insert(
                "support-x25519mlkem768".to_string(),
                Value::Bool(pq_enabled),
            );
            extra.insert("reality-opts".to_string(), Value::Object(reality_opts));

            let client_fp = fp.unwrap_or("chrome");
            extra.insert(
                "client-fingerprint".to_string(),
                Value::String(client_fp.to_string()),
            );
        }
        "tls" => {
            extra.insert("tls".to_string(), Value::Bool(true));
            if let Some(client_fp) = fp {
                extra.insert(
                    "client-fingerprint".to_string(),
                    Value::String(client_fp.to_string()),
                );
            }
        }
        _ => {
            if let Some(client_fp) = fp {
                extra.insert(
                    "client-fingerprint".to_string(),
                    Value::String(client_fp.to_string()),
                );
            }
        }
    }

    apply_vless_transport(&params, &mut extra)?;

    let supports_ipv6 = resolve_uri_supports_ipv6(&params, &server);
    Ok(make_profile(
        name,
        "vless",
        server,
        port,
        supports_ipv6,
        "vless-uri",
        extra,
    ))
}

fn apply_vless_transport(
    params: &[(String, String)],
    extra: &mut Map<String, Value>,
) -> AppResult<()> {
    let raw_network = match query_get_non_empty(params, &["type", "network"]) {
        Some(n) => n.to_ascii_lowercase(),
        None => return Ok(()),
    };

    let path = query_get_non_empty(params, &["path"]);
    let host = query_get_non_empty(params, &["host"]);
    let service_name = query_get_non_empty(params, &["servicename", "service-name"]);
    let mode = query_get_non_empty(params, &["mode"]);

    match raw_network.as_str() {
        "xhttp" | "splithttp" => {
            extra.insert("network".to_string(), Value::String("xhttp".to_string()));
            let mut xhttp_opts = Map::new();
            if let Some(p) = path {
                xhttp_opts.insert("path".to_string(), Value::String(p.to_string()));
            }
            if let Some(h) = host {
                xhttp_opts.insert("host".to_string(), Value::String(h.to_string()));
            }
            if let Some(m) = mode {
                xhttp_opts.insert("mode".to_string(), Value::String(m.to_string()));
            }
            if let Some(extra_raw) = query_get_non_empty(params, &["extra"]) {
                let parsed_extra: Value = serde_json::from_str(extra_raw).map_err(|e| {
                    AppError::ProfileParse(format!(
                        "Invalid JSON in VLESS xhttp 'extra' parameter: {e}"
                    ))
                })?;
                // Map Xray camelCase `extra` JSON keys into mihomo's flattened kebab-case `xhttp-opts` fields.
                if let Some(obj) = parsed_extra.as_object() {
                    for (k, v) in obj {
                        let mapped_key = match k.as_str() {
                            "xPaddingBytes" => "x-padding-bytes".to_string(),
                            "noGRPCHeader" => "no-grpc-header".to_string(),
                            "scMaxEachPostBytes" => "sc-max-each-post-bytes".to_string(),
                            "scMinPostsIntervalMs" => "sc-min-posts-interval-ms".to_string(),
                            "scMaxBufferedPosts" => "sc-max-buffered-posts".to_string(),
                            "xmux" => "reuse-settings".to_string(),
                            "downloadSettings" => "download-settings".to_string(),
                            other => other.to_string(),
                        };
                        let mapped_val = if mapped_key == "reuse-settings" {
                            remap_xhttp_reuse_settings(v)
                        } else {
                            v.clone()
                        };
                        xhttp_opts.insert(mapped_key, mapped_val);
                    }
                }
            }
            if !xhttp_opts.is_empty() {
                extra.insert("xhttp-opts".to_string(), Value::Object(xhttp_opts));
            }
        }
        "ws" => {
            extra.insert("network".to_string(), Value::String("ws".to_string()));
            let mut ws_opts = Map::new();
            if let Some(p) = path {
                ws_opts.insert("path".to_string(), Value::String(p.to_string()));
            }
            if let Some(h) = host {
                let mut headers = Map::new();
                headers.insert("Host".to_string(), Value::String(h.to_string()));
                ws_opts.insert("headers".to_string(), Value::Object(headers));
            }
            if !ws_opts.is_empty() {
                extra.insert("ws-opts".to_string(), Value::Object(ws_opts));
            }
        }
        "httpupgrade" => {
            extra.insert("network".to_string(), Value::String("ws".to_string()));
            let mut ws_opts = Map::new();
            ws_opts.insert("v2ray-http-upgrade".to_string(), Value::Bool(true));
            if let Some(p) = path {
                ws_opts.insert("path".to_string(), Value::String(p.to_string()));
            }
            if let Some(h) = host {
                let mut headers = Map::new();
                headers.insert("Host".to_string(), Value::String(h.to_string()));
                ws_opts.insert("headers".to_string(), Value::Object(headers));
            }
            extra.insert("ws-opts".to_string(), Value::Object(ws_opts));
        }
        "grpc" => {
            extra.insert("network".to_string(), Value::String("grpc".to_string()));
            if let Some(svc) = service_name {
                let mut grpc_opts = Map::new();
                grpc_opts.insert(
                    "grpc-service-name".to_string(),
                    Value::String(svc.to_string()),
                );
                extra.insert("grpc-opts".to_string(), Value::Object(grpc_opts));
            }
        }
        "h2" | "http" => {
            extra.insert("network".to_string(), Value::String("h2".to_string()));
            let mut h2_opts = Map::new();
            if let Some(p) = path {
                h2_opts.insert("path".to_string(), Value::String(p.to_string()));
            }
            if let Some(h) = host {
                h2_opts.insert(
                    "host".to_string(),
                    Value::Array(vec![Value::String(h.to_string())]),
                );
            }
            if !h2_opts.is_empty() {
                extra.insert("h2-opts".to_string(), Value::Object(h2_opts));
            }
        }
        "tcp" | "raw" => {
            extra.insert("network".to_string(), Value::String("tcp".to_string()));
        }
        other => {
            extra.insert("network".to_string(), Value::String(other.to_string()));
        }
    }

    Ok(())
}

fn remap_xhttp_reuse_settings(val: &Value) -> Value {
    let Some(obj) = val.as_object() else {
        return val.clone();
    };
    let mut mapped = Map::new();
    for (k, v) in obj {
        let key = match k.as_str() {
            "maxConcurrency" => "max-concurrency",
            "maxConnections" => "max-connections",
            "cMaxReuseTimes" => "c-max-reuse-times",
            "hMaxRequestTimes" => "h-max-request-times",
            "hMaxReusableSecs" => "h-max-reusable-secs",
            "hKeepAlivePeriod" => "h-keep-alive-period",
            other => other,
        };
        mapped.insert(key.to_string(), v.clone());
    }
    Value::Object(mapped)
}

/// Pre-extract Hysteria2 port-hopping authority syntax such as `host:20000-30000` or
/// `host:443,20000-30000` into a standard `Url`-parseable single-port URI plus `ports` spec.
fn preprocess_hysteria2_port_hopping(raw: &str) -> (String, Option<String>) {
    let Some(scheme_end) = raw.find("://") else {
        return (raw.to_string(), None);
    };
    let after_scheme = &raw[scheme_end + 3..];
    let qf_end = after_scheme
        .find(['?', '#'])
        .unwrap_or(after_scheme.len());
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
    let normalized = format!(
        "{}://{user_prefix}{host_only}:{primary_port}{rest}",
        &raw[..scheme_end]
    );
    (normalized, Some(port_spec.to_string()))
}

fn parse_hysteria2_uri(raw: &str) -> AppResult<Profile> {
    let (normalized_raw, authority_ports) = preprocess_hysteria2_port_hopping(raw);
    let sanitized = encode_unencoded_userinfo_slashes(&normalized_raw);
    let url = Url::parse(&sanitized)
        .map_err(|e| AppError::ProfileParse(format!("Invalid Hysteria2 URI: {e}")))?;

    let password = extract_userinfo_password(&url);
    if password.is_empty() {
        return Err(AppError::ProfileParse(
            "Hysteria2 URI is missing authentication password".to_string(),
        ));
    }

    let server = extract_url_host(&url)?;
    let port = url.port().unwrap_or(443);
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
        extra.insert(
            "obfs-password".to_string(),
            Value::String(obfs_pass.to_string()),
        );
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
    Ok(make_profile(
        name,
        "hysteria2",
        server,
        port,
        supports_ipv6,
        "hysteria2-uri",
        extra,
    ))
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
        Some(format!("{trimmed} Mbps"))
    } else {
        let leading_digits: String = trimmed
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if !leading_digits.is_empty() && leading_digits.parse::<u64>().ok() == Some(0) {
            return None;
        }
        Some(trimmed.to_string())
    }
}

fn parse_trojan_uri(raw: &str) -> AppResult<Profile> {
    let sanitized = encode_unencoded_userinfo_slashes(raw);
    let url = Url::parse(&sanitized)
        .map_err(|e| AppError::ProfileParse(format!("Invalid Trojan URI: {e}")))?;

    let password = extract_userinfo_password(&url);
    if password.is_empty() {
        return Err(AppError::ProfileParse(
            "Trojan URI is missing password".to_string(),
        ));
    }

    let server = extract_url_host(&url)?;
    let port = url.port().unwrap_or(443);
    let name = extract_uri_name(&url, &format!("Trojan {server}"));
    let params = parse_query_params(&url);

    let mut extra = Map::new();
    extra.insert("password".to_string(), Value::String(password));
    extra.insert(
        "udp".to_string(),
        Value::Bool(!query_is_falsy(&params, &["udp"])),
    );

    if let Some(sni) = query_get_non_empty(&params, &["sni", "peer"]) {
        extra.insert("sni".to_string(), Value::String(sni.to_string()));
    }

    if query_is_truthy(&params, &["allowinsecure", "insecure"]) {
        extra.insert("skip-cert-verify".to_string(), Value::Bool(true));
    }

    if let Some(fp) = query_get_non_empty(&params, &["fp", "fingerprint"]) {
        extra.insert(
            "client-fingerprint".to_string(),
            Value::String(fp.to_string()),
        );
    }

    if let Some(alpn_raw) = query_get_non_empty(&params, &["alpn"]) {
        let list = split_csv_values(alpn_raw);
        if !list.is_empty() {
            extra.insert("alpn".to_string(), Value::Array(list));
        }
    }

    if let Some(net) = query_get_non_empty(&params, &["type", "network"]) {
        match net.to_ascii_lowercase().as_str() {
            "ws" => {
                extra.insert("network".to_string(), Value::String("ws".to_string()));
                let mut ws_opts = Map::new();
                if let Some(p) = query_get_non_empty(&params, &["path"]) {
                    ws_opts.insert("path".to_string(), Value::String(p.to_string()));
                }
                if let Some(h) = query_get_non_empty(&params, &["host"]) {
                    let mut headers = Map::new();
                    headers.insert("Host".to_string(), Value::String(h.to_string()));
                    ws_opts.insert("headers".to_string(), Value::Object(headers));
                }
                if !ws_opts.is_empty() {
                    extra.insert("ws-opts".to_string(), Value::Object(ws_opts));
                }
            }
            "grpc" => {
                extra.insert("network".to_string(), Value::String("grpc".to_string()));
                if let Some(svc) = query_get_non_empty(&params, &["servicename", "service-name"]) {
                    let mut grpc_opts = Map::new();
                    grpc_opts.insert(
                        "grpc-service-name".to_string(),
                        Value::String(svc.to_string()),
                    );
                    extra.insert("grpc-opts".to_string(), Value::Object(grpc_opts));
                }
            }
            "tcp" => {}
            other => {
                extra.insert("network".to_string(), Value::String(other.to_string()));
            }
        }
    }

    let supports_ipv6 = resolve_uri_supports_ipv6(&params, &server);
    Ok(make_profile(
        name,
        "trojan",
        server,
        port,
        supports_ipv6,
        "trojan-uri",
        extra,
    ))
}

fn parse_tuic_uri(raw: &str) -> AppResult<Profile> {
    let sanitized = encode_unencoded_userinfo_slashes(raw);
    let url = Url::parse(&sanitized)
        .map_err(|e| AppError::ProfileParse(format!("Invalid TUIC URI: {e}")))?;

    let uuid = percent_decode(url.username());
    let raw_password = url.password().map(percent_decode);
    if uuid.is_empty() {
        return Err(AppError::ProfileParse(
            "TUIC URI is missing UUID or token".to_string(),
        ));
    }

    let server = extract_url_host(&url)?;
    let port = url.port().unwrap_or(443);
    let name = extract_uri_name(&url, &format!("TUIC {server}"));
    let params = parse_query_params(&url);

    let mut extra = Map::new();
    if !raw_password.as_deref().is_some_and(|p| !p.is_empty()) && Uuid::parse_str(&uuid).is_err() {
        extra.insert("token".to_string(), Value::String(uuid));
    } else {
        extra.insert("uuid".to_string(), Value::String(uuid));
        if let Some(password) = raw_password.filter(|p| !p.is_empty()) {
            extra.insert("password".to_string(), Value::String(password));
        }
    }
    extra.insert(
        "udp".to_string(),
        Value::Bool(!query_is_falsy(&params, &["udp"])),
    );

    if let Some(sni) = query_get_non_empty(&params, &["sni"]) {
        extra.insert("sni".to_string(), Value::String(sni.to_string()));
    }

    if let Some(alpn_raw) = query_get_non_empty(&params, &["alpn"]) {
        let list = split_csv_values(alpn_raw);
        if !list.is_empty() {
            extra.insert("alpn".to_string(), Value::Array(list));
        }
    }

    if let Some(cc) = query_get_non_empty(&params, &["congestion_control", "congestion-control"]) {
        extra.insert(
            "congestion-control".to_string(),
            Value::String(cc.to_string()),
        );
    }

    if let Some(mode) = query_get_non_empty(&params, &["udp_relay_mode", "udp-relay-mode"]) {
        extra.insert(
            "udp-relay-mode".to_string(),
            Value::String(mode.to_string()),
        );
    }

    if query_is_truthy(&params, &["allow_insecure", "allowinsecure", "insecure"]) {
        extra.insert("skip-cert-verify".to_string(), Value::Bool(true));
    }

    if query_is_truthy(&params, &["disable_sni", "disable-sni"]) {
        extra.insert("disable-sni".to_string(), Value::Bool(true));
    }

    if query_is_truthy(&params, &["reduce_rtt", "reduce-rtt"]) {
        extra.insert("reduce-rtt".to_string(), Value::Bool(true));
    }

    if let Some(token) = query_get_non_empty(&params, &["token"]) {
        extra.insert("token".to_string(), Value::String(token.to_string()));
    }

    let supports_ipv6 = resolve_uri_supports_ipv6(&params, &server);
    Ok(make_profile(
        name,
        "tuic",
        server,
        port,
        supports_ipv6,
        "tuic-uri",
        extra,
    ))
}

fn parse_shadowsocks_uri(raw: &str) -> AppResult<Profile> {
    let without_scheme = raw
        .get(5..)
        .ok_or_else(|| AppError::ProfileParse("Invalid Shadowsocks URI".to_string()))?;

    let (without_fragment, fragment) = match without_scheme.split_once('#') {
        Some((before, frag)) => (before, Some(percent_decode(frag))),
        None => (without_scheme, None),
    };

    let (authority_part, query_str) = match without_fragment.split_once('?') {
        Some((before, q)) => (before, Some(q)),
        None => (without_fragment, None),
    };

    let (cipher, password, server, port) = if let Some((userinfo, hostport)) =
        authority_part.rsplit_once('@')
    {
        // SIP002: ss://<base64(method:password)>@host:port or ss://method:password@host:port
        let (cipher, password) = if let Some((m, p)) = userinfo.split_once(':') {
            (percent_decode(m), percent_decode(p))
        } else {
            let decoded_bytes = decode_base64_flexible(&percent_decode(userinfo))?;
            let decoded = String::from_utf8(decoded_bytes).map_err(|_| {
                AppError::ProfileParse("Invalid UTF-8 in Shadowsocks userinfo".to_string())
            })?;
            let (m, p) = decoded.split_once(':').ok_or_else(|| {
                AppError::ProfileParse("Shadowsocks userinfo must be method:password".to_string())
            })?;
            (m.to_string(), p.to_string())
        };
        let hostport_clean = hostport.trim_end_matches('/');
        let (server, port) = parse_host_port(hostport_clean)?;
        (cipher, password, server, port)
    } else {
        // Legacy full-base64: ss://<base64(method:password@host:port)>
        let encoded = percent_decode(authority_part.trim_end_matches('/'));
        let decoded_bytes = decode_base64_flexible(&encoded)?;
        let decoded = String::from_utf8(decoded_bytes).map_err(|_| {
            AppError::ProfileParse("Invalid UTF-8 in legacy Shadowsocks URI".to_string())
        })?;
        let (cred, hostport) = decoded.rsplit_once('@').ok_or_else(|| {
            AppError::ProfileParse(
                "Legacy Shadowsocks payload must contain method:password@host:port".to_string(),
            )
        })?;
        let (m, p) = cred.split_once(':').ok_or_else(|| {
            AppError::ProfileParse("Shadowsocks credentials must be method:password".to_string())
        })?;
        let (server, port) = parse_host_port(hostport)?;
        (m.to_string(), p.to_string(), server, port)
    };

    if cipher.trim().is_empty() {
        return Err(AppError::ProfileParse(
            "Shadowsocks URI is missing cipher/method".to_string(),
        ));
    }
    if password.is_empty() {
        return Err(AppError::ProfileParse(
            "Shadowsocks URI is missing password".to_string(),
        ));
    }

    let name = fragment
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("SS {server}"));

    let params = query_str.map(parse_raw_query_string).unwrap_or_default();
    let mut extra = Map::new();
    extra.insert("cipher".to_string(), Value::String(cipher));
    extra.insert("password".to_string(), Value::String(password));
    extra.insert(
        "udp".to_string(),
        Value::Bool(!query_is_falsy(&params, &["udp"])),
    );

    if let Some(plugin_raw) = query_get_non_empty(&params, &["plugin"]) {
        apply_ss_plugin(plugin_raw, &mut extra);
    }

    let supports_ipv6 = resolve_uri_supports_ipv6(&params, &server);
    Ok(make_profile(
        name,
        "ss",
        server,
        port,
        supports_ipv6,
        "ss-uri",
        extra,
    ))
}

fn is_ss_plugin_bool_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "tls" | "mux" | "skip-cert-verify" | "v2ray-http-upgrade"
    )
}

fn parse_ss_plugin_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn apply_ss_plugin(plugin_raw: &str, extra: &mut Map<String, Value>) {
    let mut parts = plugin_raw.split(';');
    let Some(raw_name) = parts.next().map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };

    let plugin_name = match raw_name {
        "obfs-local" | "simple-obfs" => "obfs",
        other => other,
    };
    extra.insert(
        "plugin".to_string(),
        Value::String(plugin_name.to_string()),
    );

    let mut opts = Map::new();
    for item in parts {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = match (plugin_name, k.trim()) {
                ("obfs", "obfs") => "mode".to_string(),
                ("obfs", "obfs-host") => "host".to_string(),
                (_, other) if is_ss_plugin_bool_key(other) => other.to_ascii_lowercase(),
                (_, other) => other.to_string(),
            };
            let val = if is_ss_plugin_bool_key(&key) {
                parse_ss_plugin_bool(v).map_or_else(|| parse_scalar_value(v.trim()), Value::Bool)
            } else {
                parse_scalar_value(v.trim())
            };
            opts.insert(key, val);
        } else {
            let key = if is_ss_plugin_bool_key(trimmed) {
                trimmed.to_ascii_lowercase()
            } else {
                trimmed.to_string()
            };
            opts.insert(key, Value::Bool(true));
        }
    }

    if !opts.is_empty() {
        extra.insert("plugin-opts".to_string(), Value::Object(opts));
    }
}

fn parse_socks_uri(raw: &str) -> AppResult<Profile> {
    let sanitized = encode_unencoded_userinfo_slashes(raw);
    let url = Url::parse(&sanitized)
        .map_err(|e| AppError::ProfileParse(format!("Invalid SOCKS URI: {e}")))?;

    let server = extract_url_host(&url)?;
    let port = url.port().unwrap_or(1080);
    let name = extract_uri_name(&url, &format!("SOCKS5 {server}"));
    let params = parse_query_params(&url);

    let mut extra = Map::new();
    let username = percent_decode(url.username());
    if !username.is_empty() {
        extra.insert("username".to_string(), Value::String(username));
    }
    if let Some(pass) = url.password() {
        let decoded = percent_decode(pass);
        if !decoded.is_empty() {
            extra.insert("password".to_string(), Value::String(decoded));
        }
    }

    extra.insert(
        "udp".to_string(),
        Value::Bool(!query_is_falsy(&params, &["udp"])),
    );
    if query_is_truthy(&params, &["tls"]) {
        extra.insert("tls".to_string(), Value::Bool(true));
    }
    if query_is_truthy(&params, &["skip-cert-verify", "allowinsecure", "insecure"]) {
        extra.insert("skip-cert-verify".to_string(), Value::Bool(true));
    }

    let supports_ipv6 = resolve_uri_supports_ipv6(&params, &server);
    Ok(make_profile(
        name,
        "socks5",
        server,
        port,
        supports_ipv6,
        "socks5-uri",
        extra,
    ))
}

fn parse_wireguard_uri(raw: &str) -> AppResult<Profile> {
    let sanitized = encode_unencoded_userinfo_slashes(raw);
    let url = Url::parse(&sanitized)
        .map_err(|e| AppError::ProfileParse(format!("Invalid WireGuard URI: {e}")))?;

    let private_key = percent_decode(url.username());
    if private_key.is_empty() {
        return Err(AppError::ProfileParse(
            "WireGuard URI is missing private key".to_string(),
        ));
    }

    let server = extract_url_host(&url)?;
    let port = url.port().unwrap_or(51820);
    let name = extract_uri_name(&url, &format!("WireGuard {server}"));
    let params = parse_query_params(&url);

    let mut extra = Map::new();
    extra.insert("private-key".to_string(), Value::String(private_key));
    extra.insert("udp".to_string(), Value::Bool(true));
    extra.insert("remote-dns-resolve".to_string(), Value::Bool(true));

    if let Some(pub_key) = query_get_non_empty(&params, &["publickey", "public-key", "pub"]) {
        extra.insert("public-key".to_string(), Value::String(pub_key.to_string()));
    } else {
        return Err(AppError::ProfileParse(
            "WireGuard URI is missing 'publickey'".to_string(),
        ));
    }

    if let Some(psk) = query_get_non_empty(&params, &["presharedkey", "pre-shared-key", "psk"]) {
        extra.insert("pre-shared-key".to_string(), Value::String(psk.to_string()));
    }

    let mut ip_v4: Option<String> = None;
    let mut ip_v6: Option<String> = None;
    if let Some(addr_raw) = query_get_non_empty(&params, &["address", "ip"]) {
        let (v4, v6) = parse_wg_addresses(addr_raw)?;
        ip_v4 = v4;
        ip_v6 = v6;
    }
    if ip_v6.is_none() {
        if let Some(v6_raw) = query_get_non_empty(&params, &["ipv6"]) {
            if !matches!(
                v6_raw.to_ascii_lowercase().as_str(),
                "0" | "1" | "true" | "false" | "yes" | "no"
            ) {
                let (_, v6) = parse_wg_addresses(v6_raw)?;
                ip_v6 = v6;
            }
        }
    }
    if ip_v4.is_none() && ip_v6.is_none() {
        return Err(AppError::ProfileParse(
            "WireGuard URI is missing valid client 'address'".to_string(),
        ));
    }
    if let Some(ip4) = ip_v4 {
        extra.insert("ip".to_string(), Value::String(ip4));
    }
    let has_v6_addr = if let Some(ip6) = ip_v6 {
        extra.insert("ipv6".to_string(), Value::String(ip6));
        true
    } else {
        false
    };
    let supports_ipv6 = has_v6_addr;

    if let Some(mtu_raw) = query_get_non_empty(&params, &["mtu"]) {
        let mtu: u16 = mtu_raw
            .parse()
            .map_err(|_| AppError::ProfileParse(format!("Invalid WireGuard MTU '{mtu_raw}'")))?;
        extra.insert("mtu".to_string(), Value::Number(JsonNumber::from(mtu)));
    }

    let dns_list = query_get_non_empty(&params, &["dns"])
        .map(parse_wg_dns_ip_literals)
        .unwrap_or_default();
    if !dns_list.is_empty() {
        extra.insert("dns".to_string(), Value::Array(dns_list));
    } else {
        extra.insert(
            "dns".to_string(),
            Value::Array(vec![
                Value::String("1.1.1.1".to_string()),
                Value::String("1.0.0.1".to_string()),
            ]),
        );
    }

    if let Some(reserved_raw) = query_get_non_empty(&params, &["reserved"]) {
        if let Some(arr) = parse_wg_reserved(reserved_raw) {
            extra.insert("reserved".to_string(), Value::Array(arr));
        }
    }

    let mut awg_opts = Map::new();
    for (k, v) in &params {
        if v.trim().is_empty() {
            continue;
        }
        if is_known_awg_key(k) {
            insert_awg_option(&mut awg_opts, k, v);
        }
    }
    if !awg_opts.is_empty() {
        extra.insert("amnezia-wg-option".to_string(), Value::Object(awg_opts));
    }

    Ok(make_profile(
        name,
        "wireguard",
        server,
        port,
        supports_ipv6,
        "wireguard-uri",
        extra,
    ))
}

fn looks_like_hostname_chars(host: &str) -> bool {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    !trimmed.is_empty()
        && trimmed.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn looks_like_port_or_spec(port_str: &str, allow_port_spec: bool) -> bool {
    if port_str.parse::<u16>().is_ok_and(|p| p > 0) {
        return true;
    }
    if !allow_port_spec || (!port_str.contains('-') && !port_str.contains(',')) {
        return false;
    }
    let mut any = false;
    for part in port_str.split(',') {
        if part.is_empty() {
            return false;
        }
        any = true;
        if let Some((start, end)) = part.split_once('-') {
            if !start.parse::<u16>().is_ok_and(|p| p > 0)
                || !end.parse::<u16>().is_ok_and(|p| p > 0)
            {
                return false;
            }
        } else if !part.parse::<u16>().is_ok_and(|p| p > 0) {
            return false;
        }
    }
    any
}

fn looks_like_host_with_port(s: &str, allow_port_spec: bool) -> bool {
    if let Some(rest) = s.strip_prefix('[') {
        let Some((ip_part, after)) = rest.split_once(']') else {
            return false;
        };
        let Some(port_str) = after.strip_prefix(':') else {
            return false;
        };
        return ip_part.parse::<Ipv6Addr>().is_ok()
            && looks_like_port_or_spec(port_str, allow_port_spec);
    }
    let Some((host, port_str)) = s.rsplit_once(':') else {
        return false;
    };
    !host.contains(':')
        && looks_like_hostname_chars(host)
        && looks_like_port_or_spec(port_str, allow_port_spec)
}

fn looks_like_bare_host(s: &str) -> bool {
    if let Some(inner) = s.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        return inner.parse::<Ipv6Addr>().is_ok();
    }
    if s.parse::<Ipv4Addr>().is_ok() || s.eq_ignore_ascii_case("localhost") {
        return true;
    }
    s.contains('.') && looks_like_hostname_chars(s)
}

/// Locates `(userinfo_at_pos, authority_end_pos)` within the URI slice after `scheme://`
/// and before `?`/`#`, tolerating unencoded `/` in userinfo while never mistaking an `@`
/// inside the URL path (e.g. `socks5://127.0.0.1:1080/@public` or
/// `hy2://pw@hy2.example.org:443,20000-30000/@v1`) for the userinfo delimiter.
fn find_authority_bounds(before_qf: &str, allow_port_spec: bool) -> (Option<usize>, usize) {
    let first_slash = before_qf.find('/').unwrap_or(before_qf.len());
    let before_first_slash = &before_qf[..first_slash];

    if let Some(at_pos) = before_first_slash.rfind('@') {
        let host_part = &before_first_slash[at_pos + 1..];
        if first_slash == before_qf.len()
            || looks_like_host_with_port(host_part, allow_port_spec)
            || looks_like_bare_host(host_part)
        {
            return (Some(at_pos), first_slash);
        }
    }

    if first_slash == before_qf.len() || !before_qf.contains('@') {
        return (None, first_slash);
    }

    if looks_like_host_with_port(before_first_slash, allow_port_spec) {
        return (None, first_slash);
    }

    let prefix_is_bare_host = looks_like_bare_host(before_first_slash);
    for (rel_idx, ch) in before_qf[first_slash..].char_indices() {
        if ch != '@' {
            continue;
        }
        let at_pos = first_slash + rel_idx;
        let after_at = &before_qf[at_pos + 1..];
        let host_len = after_at.find('/').unwrap_or(after_at.len());
        let host_part = &after_at[..host_len];
        let is_valid_host = looks_like_host_with_port(host_part, allow_port_spec)
            || (!prefix_is_bare_host && looks_like_bare_host(host_part));
        if is_valid_host {
            return (Some(at_pos), at_pos + 1 + host_len);
        }
    }

    (None, first_slash)
}

fn encode_unencoded_userinfo_slashes(uri: &str) -> String {
    let Some(scheme_pos) = uri.find("://") else {
        return uri.to_string();
    };
    let after_scheme = &uri[scheme_pos + 3..];
    let qf_end = after_scheme
        .find(['?', '#'])
        .unwrap_or(after_scheme.len());
    let before_qf = &after_scheme[..qf_end];

    let (Some(at_pos), _) = find_authority_bounds(before_qf, false) else {
        return uri.to_string();
    };
    let userinfo = &before_qf[..at_pos];
    if !userinfo.contains('/') {
        return uri.to_string();
    }

    let encoded_userinfo = userinfo.replace('/', "%2F");
    format!(
        "{}{}{}",
        &uri[..scheme_pos + 3],
        encoded_userinfo,
        &after_scheme[at_pos..]
    )
}

fn parse_amnezia_vpn_uri(raw: &str) -> AppResult<Vec<Profile>> {
    let payload = raw
        .get(6..)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::ProfileParse("Amnezia vpn:// URI is empty".to_string()))?;

    let compressed = decode_base64_flexible(payload).map_err(|e| {
        AppError::ProfileParse(format!("Invalid base64url in Amnezia vpn:// URI: {e}"))
    })?;

    if compressed.len() < 5 {
        return Err(AppError::ProfileParse(
            "Amnezia vpn:// payload is too short for qCompress header".to_string(),
        ));
    }

    let expected_len =
        u32::from_be_bytes([compressed[0], compressed[1], compressed[2], compressed[3]]) as usize;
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
        .map_err(|e| {
            AppError::ProfileParse(format!("Failed to zlib-inflate Amnezia vpn:// payload: {e}"))
        })?;

    if inflated.len() != expected_len {
        return Err(AppError::ProfileParse(format!(
            "Amnezia vpn:// qCompress length mismatch: expected {expected_len}, got {}",
            inflated.len()
        )));
    }

    let text = String::from_utf8(inflated).map_err(|_| {
        AppError::ProfileParse("Inflated Amnezia vpn:// payload is not valid UTF-8".to_string())
    })?;
    let trimmed = strip_bom(&text).trim();

    if looks_like_wireguard_conf(trimmed) {
        let profile = parse_wireguard_conf(trimmed, None, "amnezia-vpn")?;
        return Ok(vec![profile]);
    }

    let root: Value = serde_json::from_str(trimmed).map_err(|e| {
        AppError::ProfileParse(format!("Invalid JSON inside Amnezia vpn:// payload: {e}"))
    })?;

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
        let hint = match (&name_hint, conf_strings.len()) {
            (Some(base), 1) => Some(base.as_str()),
            (Some(base), _) => {
                let numbered = format!("{base} #{}", idx + 1);
                let profile = parse_wireguard_conf(conf, Some(&numbered), "amnezia-vpn")?;
                profiles.push(profile);
                continue;
            }
            (None, _) => None,
        };
        let profile = parse_wireguard_conf(conf, hint, "amnezia-vpn")?;
        profiles.push(profile);
    }

    Ok(profiles)
}

fn collect_amnezia_configs(root: &Value, out: &mut Vec<String>) {
    if let Some(containers) = root.get("containers").and_then(Value::as_array) {
        for container in containers {
            for proto_key in ["awg", "wireguard"] {
                if let Some(proto_val) = container.get(proto_key) {
                    if let Some(conf) = extract_amnezia_conf_from_value(proto_val) {
                        out.push(conf);
                    }
                }
            }
        }
    }

    if !out.is_empty() {
        return;
    }

    for proto_key in ["awg", "wireguard"] {
        if let Some(proto_val) = root.get(proto_key) {
            if let Some(conf) = extract_amnezia_conf_from_value(proto_val) {
                out.push(conf);
            }
        }
    }

    if out.is_empty() {
        if let Some(conf) = extract_amnezia_conf_from_value(root) {
            out.push(conf);
        }
    }
}

const MAX_AMNEZIA_JSON_DEPTH: usize = 8;

fn extract_amnezia_conf_from_value(val: &Value) -> Option<String> {
    extract_amnezia_conf_from_value_depth(val, 0)
}

fn extract_amnezia_conf_from_value_depth(val: &Value, depth: usize) -> Option<String> {
    if depth >= MAX_AMNEZIA_JSON_DEPTH {
        return None;
    }
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if looks_like_wireguard_conf(trimmed) {
                return Some(trimmed.to_string());
            }
            if trimmed.starts_with('{') {
                if let Ok(nested) = serde_json::from_str::<Value>(trimmed) {
                    return extract_amnezia_conf_from_value_depth(&nested, depth + 1);
                }
            }
            None
        }
        Value::Object(obj) => {
            for key in ["last_config", "config"] {
                if let Some(inner) = obj.get(key) {
                    if let Some(found) = extract_amnezia_conf_from_value_depth(inner, depth + 1) {
                        return Some(found);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WgSection {
    None,
    Interface,
    Peer,
}

#[derive(Default)]
struct WgPeerBlock {
    public_key: Option<String>,
    preshared_key: Option<String>,
    endpoint: Option<(String, u16)>,
    keepalive: Option<u16>,
    reserved: Option<Vec<Value>>,
    extra_fields: Map<String, Value>,
}

impl WgPeerBlock {
    fn is_complete(&self) -> bool {
        self.public_key.is_some() && self.endpoint.is_some()
    }
}

fn is_ignored_wg_interface_key(key_lower: &str) -> bool {
    let normalized = key_lower.replace(['-', '_'], "");
    matches!(
        normalized.as_str(),
        "listenport"
            | "table"
            | "preup"
            | "postup"
            | "predown"
            | "postdown"
            | "saveconfig"
            | "fwmark"
            | "includedapplications"
            | "excludedapplications"
            | "name"
            | "description"
            | "blockuntunneledtraffic"
            | "netshield"
            | "moderatenat"
    )
}

fn parse_wireguard_conf(
    text: &str,
    name_hint: Option<&str>,
    source_format: &str,
) -> AppResult<Profile> {
    let mut section = WgSection::None;
    let mut private_key: Option<String> = None;
    let mut ip_v4: Option<String> = None;
    let mut ip_v6: Option<String> = None;
    let mut dns_entries: Vec<Value> = Vec::new();
    let mut mtu: Option<u16> = None;
    let mut interface_reserved: Option<Vec<Value>> = None;
    let mut awg_opts = Map::new();
    let mut peers: Vec<WgPeerBlock> = Vec::new();
    let mut current_peer: Option<WgPeerBlock> = None;

    for raw_line in text.lines() {
        let line = strip_wg_inline_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if let Some(sec_raw) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            if let Some(peer) = current_peer.take() {
                peers.push(peer);
            }
            let sec_name = sec_raw.trim();
            if sec_name.eq_ignore_ascii_case("interface") {
                section = WgSection::Interface;
            } else if sec_name.eq_ignore_ascii_case("peer") {
                section = WgSection::Peer;
                current_peer = Some(WgPeerBlock::default());
            } else {
                section = WgSection::None;
            }
            continue;
        }

        let Some((raw_key, raw_val)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        if key.is_empty() || val.is_empty() {
            continue;
        }

        let key_lower = key.to_ascii_lowercase();
        match section {
            WgSection::Interface => match key_lower.as_str() {
                "privatekey" => private_key = Some(val.to_string()),
                "address" => {
                    let (v4, v6) = parse_wg_addresses(val)?;
                    if ip_v4.is_none() {
                        ip_v4 = v4;
                    }
                    if ip_v6.is_none() {
                        ip_v6 = v6;
                    }
                }
                "dns" => {
                    dns_entries.extend(parse_wg_dns_ip_literals(val));
                }
                "mtu" => {
                    let parsed: u16 = val.parse().map_err(|_| {
                        AppError::ProfileParse(format!("Invalid WireGuard MTU '{val}'"))
                    })?;
                    mtu = Some(parsed);
                }
                "reserved" => {
                    interface_reserved = parse_wg_reserved(val);
                }
                _ if is_ignored_wg_interface_key(&key_lower) => {}
                _ => {
                    insert_awg_option(&mut awg_opts, key, val);
                }
            },
            WgSection::Peer => {
                let peer = current_peer.get_or_insert_with(WgPeerBlock::default);
                match key_lower.as_str() {
                    "publickey" => peer.public_key = Some(val.to_string()),
                    "presharedkey" => peer.preshared_key = Some(val.to_string()),
                    "endpoint" => peer.endpoint = Some(parse_host_port(val)?),
                    "persistentkeepalive" => {
                        let parsed: u16 = val.parse().map_err(|_| {
                            AppError::ProfileParse(format!(
                                "Invalid PersistentKeepalive value '{val}'"
                            ))
                        })?;
                        peer.keepalive = Some(parsed);
                    }
                    "allowedips" => {}
                    "reserved" => {
                        peer.reserved = parse_wg_reserved(val);
                    }
                    _ => {
                        peer.extra_fields
                            .insert(to_kebab_case(key), parse_scalar_value(val));
                    }
                }
            }
            WgSection::None => {}
        }
    }
    if let Some(peer) = current_peer.take() {
        peers.push(peer);
    }

    let private_key = private_key.ok_or_else(|| {
        AppError::ProfileParse("WireGuard .conf is missing [Interface] PrivateKey".to_string())
    })?;
    if ip_v4.is_none() && ip_v6.is_none() {
        return Err(AppError::ProfileParse(
            "WireGuard .conf is missing valid [Interface] Address".to_string(),
        ));
    }

    let chosen_peer = match peers.iter().position(WgPeerBlock::is_complete) {
        Some(idx) => peers.swap_remove(idx),
        None => peers.into_iter().next().unwrap_or_default(),
    };
    let public_key = chosen_peer.public_key.ok_or_else(|| {
        AppError::ProfileParse("WireGuard .conf is missing [Peer] PublicKey".to_string())
    })?;
    let (server, port) = chosen_peer.endpoint.ok_or_else(|| {
        AppError::ProfileParse("WireGuard .conf is missing [Peer] Endpoint".to_string())
    })?;

    let mut extra = Map::new();
    extra.insert("private-key".to_string(), Value::String(private_key));
    extra.insert("public-key".to_string(), Value::String(public_key));
    extra.insert("udp".to_string(), Value::Bool(true));
    extra.insert("remote-dns-resolve".to_string(), Value::Bool(true));

    if let Some(psk) = chosen_peer.preshared_key {
        extra.insert("pre-shared-key".to_string(), Value::String(psk));
    }
    if let Some(ip4) = ip_v4 {
        extra.insert("ip".to_string(), Value::String(ip4));
    }

    let has_v6_addr = if let Some(ip6) = ip_v6 {
        extra.insert("ipv6".to_string(), Value::String(ip6));
        true
    } else {
        false
    };
    let supports_ipv6 = has_v6_addr;

    if !dns_entries.is_empty() {
        extra.insert("dns".to_string(), Value::Array(dns_entries));
    } else {
        extra.insert(
            "dns".to_string(),
            Value::Array(vec![
                Value::String("1.1.1.1".to_string()),
                Value::String("1.0.0.1".to_string()),
            ]),
        );
    }
    if let Some(m) = mtu {
        extra.insert("mtu".to_string(), Value::Number(JsonNumber::from(m)));
    }
    if let Some(ka) = chosen_peer.keepalive {
        extra.insert(
            "persistent-keepalive".to_string(),
            Value::Number(JsonNumber::from(ka)),
        );
    }
    if let Some(res) = chosen_peer.reserved.or(interface_reserved) {
        extra.insert("reserved".to_string(), Value::Array(res));
    }
    for (k, v) in chosen_peer.extra_fields {
        extra.entry(k).or_insert(v);
    }

    let is_awg = !awg_opts.is_empty();
    if is_awg {
        extra.insert("amnezia-wg-option".to_string(), Value::Object(awg_opts));
    }

    let default_name = if is_awg {
        format!("AmneziaWG {server}")
    } else {
        format!("WireGuard {server}")
    };
    let name = name_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or(default_name);

    Ok(make_profile(
        name,
        "wireguard",
        server,
        port,
        supports_ipv6,
        source_format,
        extra,
    ))
}

fn is_known_awg_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "jc" | "jmin"
            | "jmax"
            | "s1"
            | "s2"
            | "s3"
            | "s4"
            | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "i1"
            | "i2"
            | "i3"
            | "i4"
            | "i5"
            | "headerprotectionkey"
            | "header-protection-key"
            | "randomtrailers"
            | "random-trailers"
            | "version"
    )
}

fn insert_awg_option(awg_opts: &mut Map<String, Value>, raw_key: &str, raw_val: &str) {
    let lower = raw_key.to_ascii_lowercase();
    match lower.as_str() {
        "jc" | "jmin" | "jmax" | "s1" | "s2" | "s3" | "s4" | "version" => {
            let val = match raw_val.parse::<i64>() {
                Ok(n) => Value::Number(JsonNumber::from(n)),
                Err(_) => Value::String(raw_val.to_string()),
            };
            awg_opts.insert(lower, val);
        }
        "h1" | "h2" | "h3" | "h4" => {
            let parsed = parse_string_or_int(raw_val);
            let val = match parsed {
                StringOrInt::Int(n) => Value::Number(JsonNumber::from(n)),
                StringOrInt::String(s) => Value::String(s),
            };
            awg_opts.insert(lower, val);
        }
        "i1" | "i2" | "i3" | "i4" | "i5" => {
            awg_opts.insert(lower, Value::String(raw_val.to_string()));
        }
        "headerprotectionkey" | "header-protection-key" => {
            awg_opts.insert(
                "header-protection-key".to_string(),
                Value::String(raw_val.to_string()),
            );
        }
        "randomtrailers" | "random-trailers" => {
            // mihomo >= 1.19.34 expects `amnezia-wg-option.random-trailers` to be a boolean.
            awg_opts.insert(
                "random-trailers".to_string(),
                Value::Bool(parse_awg_bool(raw_val)),
            );
        }
        _ => {
            awg_opts.insert(to_kebab_case(raw_key), parse_scalar_value(raw_val));
        }
    }
}

fn parse_string_or_int(raw: &str) -> StringOrInt {
    let trimmed = raw.trim();
    match trimmed.parse::<i64>() {
        Ok(n) => StringOrInt::Int(n),
        Err(_) => StringOrInt::String(trimmed.to_string()),
    }
}

fn parse_wg_addresses(raw: &str) -> AppResult<(Option<String>, Option<String>)> {
    let mut v4: Option<String> = None;
    let mut v6: Option<String> = None;

    for part in raw.split(',') {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        let ip_part = token.split('/').next().unwrap_or(token).trim();
        let addr: IpAddr = ip_part.parse().map_err(|_| {
            AppError::ProfileParse(format!("Invalid WireGuard Address entry '{token}'"))
        })?;
        match addr {
            IpAddr::V4(ip) if v4.is_none() => v4 = Some(ip.to_string()),
            IpAddr::V6(ip) if v6.is_none() => v6 = Some(ip.to_string()),
            _ => {}
        }
    }

    Ok((v4, v6))
}

fn parse_wg_dns_ip_literals(raw: &str) -> Vec<Value> {
    raw.split(',')
        .filter_map(|part| {
            let trimmed = strip_ipv6_brackets(part.trim());
            trimmed
                .parse::<IpAddr>()
                .ok()
                .map(|ip| Value::String(ip.to_string()))
        })
        .collect()
}

fn parse_wg_reserved(raw: &str) -> Option<Vec<Value>> {
    let nums: Vec<Value> = raw
        .split(',')
        .filter_map(|part| part.trim().parse::<u8>().ok())
        .map(|n| Value::Number(JsonNumber::from(n)))
        .collect();
    if nums.is_empty() {
        None
    } else {
        Some(nums)
    }
}

fn parse_yaml_profiles(input: &str) -> AppResult<Vec<Profile>> {
    let preprocessed = prequote_short_id_in_yaml_input(input);
    let root: YamlValue = serde_yaml::from_str(&preprocessed)
        .map_err(|e| AppError::ProfileParse(format!("Invalid YAML: {e}")))?;

    match root {
        YamlValue::Mapping(map) => {
            if let Some(proxies_val) = yaml_map_get(&map, "proxies") {
                let seq = proxies_val.as_sequence().ok_or_else(|| {
                    AppError::ProfileParse("YAML 'proxies' key must be a sequence".to_string())
                })?;
                parse_yaml_proxy_sequence(seq, "yaml-config")
            } else if yaml_map_get(&map, "type").is_some() {
                Ok(vec![parse_yaml_proxy_mapping(&map, "yaml")?])
            } else {
                Err(AppError::ProfileParse(
                    "YAML mapping must contain a 'proxies' list or a proxy 'type' field"
                        .to_string(),
                ))
            }
        }
        YamlValue::Sequence(seq) => parse_yaml_proxy_sequence(&seq, "yaml-list"),
        _ => Err(AppError::ProfileParse(
            "YAML input must be a proxy mapping, proxy list, or mihomo config".to_string(),
        )),
    }
}

fn parse_yaml_proxy_sequence(seq: &[YamlValue], source_format: &str) -> AppResult<Vec<Profile>> {
    let mut profiles = Vec::with_capacity(seq.len());
    for item in seq {
        let map = item.as_mapping().ok_or_else(|| {
            AppError::ProfileParse("Every entry in YAML proxy list must be a mapping".to_string())
        })?;
        profiles.push(parse_yaml_proxy_mapping(map, source_format)?);
    }
    if profiles.is_empty() {
        return Err(AppError::ProfileParse(
            "YAML proxy list is empty".to_string(),
        ));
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
        return Err(AppError::ProfileParse(format!(
            "Invalid proxy server host '{server}'"
        )));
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

    Ok(make_profile(
        name,
        &protocol,
        server,
        port,
        supports_ipv6,
        source_format,
        json_map,
    ))
}

fn normalize_reality_short_id(extra: &mut Map<String, Value>) {
    let Some(Value::Object(reality)) = extra.get_mut("reality-opts") else {
        return;
    };
    let Some(sid_val) = reality.get_mut("short-id") else {
        return;
    };
    match sid_val {
        Value::String(_) => {}
        Value::Number(n) => {
            *sid_val = Value::String(n.to_string());
        }
        Value::Null => {
            *sid_val = Value::String(String::new());
        }
        Value::Bool(b) => {
            *sid_val = Value::String(b.to_string());
        }
        _ => {}
    }
}

/// Normalizes Hysteria2 `pinSHA256` values into the hex SHA-256 format required by mihomo.
/// Accepts `sha256/<base64>`, `sha256/<hex>`, `sha256:<hex>`, colon-separated hex, or raw hex.
fn normalize_sha256_fingerprint(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = match trimmed.get(..7) {
        Some(prefix)
            if prefix.eq_ignore_ascii_case("sha256/")
                || prefix.eq_ignore_ascii_case("sha256:") =>
        {
            trimmed.get(7..).unwrap_or("")
        }
        _ => trimmed,
    }
    .trim();

    let hex_only: String = stripped
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '\t'))
        .collect();
    if !hex_only.is_empty() && hex_only.chars().all(|c| c.is_ascii_hexdigit()) {
        return hex_only.to_ascii_lowercase();
    }

    if let Ok(bytes) = decode_base64_flexible(stripped) {
        if bytes.len() == 32 {
            let mut hex = String::with_capacity(64);
            for b in bytes {
                use std::fmt::Write as _;
                let _ = write!(&mut hex, "{b:02x}");
            }
            return hex;
        }
    }

    stripped.to_string()
}

fn normalize_hysteria2_fingerprint_field(extra: &mut Map<String, Value>) {
    if let Some(Value::String(fp)) = extra.get_mut("fingerprint") {
        let normalized = normalize_sha256_fingerprint(fp);
        if !normalized.is_empty() {
            *fp = normalized;
        }
    }
}

fn parse_awg_bool(raw: &str) -> bool {
    let trimmed = raw.trim().to_ascii_lowercase();
    !matches!(trimmed.as_str(), "" | "0" | "false" | "no" | "off")
}

fn normalize_awg_random_trailers_field(extra: &mut Map<String, Value>) {
    let Some(Value::Object(awg)) = extra.get_mut("amnezia-wg-option") else {
        return;
    };
    let Some(rt_val) = awg.get_mut("random-trailers") else {
        return;
    };
    match rt_val {
        Value::Bool(_) => {}
        Value::Number(n) => {
            *rt_val = Value::Bool(n.as_i64().unwrap_or(1) != 0);
        }
        Value::String(s) => {
            *rt_val = Value::Bool(parse_awg_bool(s));
        }
        Value::Null => {
            *rt_val = Value::Bool(false);
        }
        _ => {}
    }
}

fn is_ipv6_literal(server: &str) -> bool {
    strip_ipv6_brackets(server.trim())
        .parse::<Ipv6Addr>()
        .is_ok()
}

fn resolve_uri_supports_ipv6(params: &[(String, String)], server: &str) -> bool {
    if query_is_falsy(params, &["ipv6"]) {
        false
    } else if query_is_truthy(params, &["ipv6"]) {
        true
    } else {
        is_ipv6_literal(server)
    }
}

fn detect_supports_ipv6(protocol: &str, extra: &Map<String, Value>, server: &str) -> bool {
    let is_wg = protocol.eq_ignore_ascii_case("wireguard");
    match extra.get("ipv6") {
        Some(Value::Bool(b)) => !is_wg && *b,
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty()
                || matches!(
                    trimmed.to_ascii_lowercase().as_str(),
                    "false" | "0" | "no" | "off"
                )
            {
                false
            } else if is_wg {
                parse_wg_addresses(trimmed)
                    .ok()
                    .and_then(|(_, v6)| v6)
                    .is_some()
            } else {
                true
            }
        }
        _ => !is_wg && is_ipv6_literal(server),
    }
}

fn yaml_map_get<'a>(map: &'a YamlMapping, key: &str) -> Option<&'a YamlValue> {
    map.iter()
        .find(|(k, _)| k.as_str() == Some(key))
        .map(|(_, v)| v)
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
                    .ok_or_else(|| {
                        AppError::ProfileParse(format!(
                            "Non-finite floating point number in YAML: {n}"
                        ))
                    })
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

fn parse_scalar_value(raw: &str) -> Value {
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

fn to_kebab_case(input: &str) -> String {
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

fn decode_base64_flexible(input: &str) -> AppResult<Vec<u8>> {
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

fn extract_url_host(url: &Url) -> AppResult<String> {
    let raw = url
        .host_str()
        .ok_or_else(|| AppError::ProfileParse("URI is missing server host".to_string()))?;
    let clean = strip_ipv6_brackets(raw);
    if clean.is_empty() {
        return Err(AppError::ProfileParse(
            "URI server host is empty".to_string(),
        ));
    }
    Ok(clean)
}

fn strip_ipv6_brackets(host: &str) -> String {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .to_string()
}

fn parse_host_port(raw: &str) -> AppResult<(String, u16)> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(|| {
            AppError::ProfileParse(format!("Unclosed IPv6 bracket in endpoint '{trimmed}'"))
        })?;
        let port_str = after.strip_prefix(':').ok_or_else(|| {
            AppError::ProfileParse(format!("Missing port in IPv6 endpoint '{trimmed}'"))
        })?;
        let port: u16 = port_str.parse().map_err(|_| {
            AppError::ProfileParse(format!("Invalid port '{port_str}' in endpoint '{trimmed}'"))
        })?;
        let host_clean = host.trim();
        if host_clean.is_empty()
            || host_clean.chars().any(|c| c.is_whitespace() || c.is_control())
            || port == 0
        {
            return Err(AppError::ProfileParse(format!(
                "Invalid IPv6 endpoint '{trimmed}'"
            )));
        }
        return Ok((host_clean.to_string(), port));
    }

    let (host, port_str) = trimmed.rsplit_once(':').ok_or_else(|| {
        AppError::ProfileParse(format!("Endpoint '{trimmed}' must be in host:port format"))
    })?;
    if host.contains(':') {
        return Err(AppError::ProfileParse(format!(
            "IPv6 endpoint '{trimmed}' must enclose address in brackets: [addr]:port"
        )));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        AppError::ProfileParse(format!("Invalid port '{port_str}' in endpoint '{trimmed}'"))
    })?;
    let host_clean = host.trim();
    if host_clean.is_empty()
        || host_clean.chars().any(|c| c.is_whitespace() || c.is_control())
        || port == 0
    {
        return Err(AppError::ProfileParse(format!(
            "Invalid endpoint '{trimmed}'"
        )));
    }

    Ok((host_clean.to_string(), port))
}

fn extract_userinfo_password(url: &Url) -> String {
    let user = percent_decode(url.username());
    match url.password() {
        Some(pass) => format!("{user}:{}", percent_decode(pass)),
        None => user,
    }
}

fn extract_uri_name(url: &Url, fallback: &str) -> String {
    url.fragment()
        .map(percent_decode)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

fn parse_query_params(url: &Url) -> Vec<(String, String)> {
    match url.query() {
        Some(q) => parse_raw_query_string(q),
        None => Vec::new(),
    }
}

fn parse_raw_query_string(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(pair), String::new()),
        })
        .collect()
}

fn query_get<'a>(params: &'a [(String, String)], keys: &[&str]) -> Option<&'a str> {
    for target in keys {
        if let Some((_, val)) = params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(target))
        {
            return Some(val.as_str());
        }
    }
    None
}

fn query_get_non_empty<'a>(params: &'a [(String, String)], keys: &[&str]) -> Option<&'a str> {
    query_get(params, keys)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn query_is_truthy(params: &[(String, String)], keys: &[&str]) -> bool {
    matches!(
        query_get(params, keys)
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("1" | "true" | "yes")
    )
}

fn query_is_falsy(params: &[(String, String)], keys: &[&str]) -> bool {
    matches!(
        query_get(params, keys)
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("0" | "false" | "no")
    )
}

fn split_csv_values(raw: &str) -> Vec<Value> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| Value::String(s.to_string()))
        .collect()
}

fn percent_decode(input: &str) -> String {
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

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn strip_bom(input: &str) -> &str {
    input.strip_prefix('\u{feff}').unwrap_or(input)
}

fn now_timestamp() -> String {
    Utc::now().to_rfc3339()
}

fn make_profile(
    name: String,
    protocol: &str,
    server: String,
    port: u16,
    supports_ipv6: bool,
    source_format: &str,
    extra_fields: Map<String, Value>,
) -> Profile {
    Profile {
        id: Uuid::new_v4().to_string(),
        name,
        protocol: protocol.to_string(),
        server,
        port,
        supports_ipv6,
        source_format: Some(source_format.to_string()),
        subscription_url: None,
        latency_ms: None,
        extra_fields,
        updated_at: now_timestamp(),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use serde_json::json;

    use super::*;

    const AWG_31_CONF_FIXTURE: &str = r#"
[Interface]
PrivateKey = cHJpdmF0ZV9rZXlfZml4dHVyZV8wMDAwMDAwMDAwMDA=
Address = 10.66.66.2/32, fd42:42:42::2/128
DNS = 1.1.1.1, 8.8.8.8
MTU = 1380
Version = 3
Jc = 4
Jmin = 40
Jmax = 70
S1 = 30
S2 = 40
S3 = 12
S4 = 24
H1 = 100000-200000
H2 = 300000-400000
H3 = 500000-600000
H4 = 700000-800000
I1 = <b 0xc700000001><t><r 10>
I2 = <r 16>
HeaderProtectionKey = SGVhZGVyUHJvdGVjdGlvbktleUZpeHR1cmUxMjM0NTY=
RandomTrailers = 16-48
FutureCustomFlag = experimental

[Peer]
PublicKey = cHVibGljX2tleV9maXh0dXJlXzAwMDAwMDAwMDAwMDA=
PresharedKey = cHNrX2ZpeHR1cmVfMDAwMDAwMDAwMDAwMDAwMDAwMDA=
Endpoint = [2001:db8::42]:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
"#;

    fn encode_amnezia_vpn_uri(payload: &str, padded: bool) -> String {
        let bytes = payload.as_bytes();
        let mut buf = Vec::new();
        buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        let mut encoder = ZlibEncoder::new(buf, Compression::default());
        encoder.write_all(bytes).unwrap();
        let compressed = encoder.finish().unwrap();
        let encoded = if padded {
            URL_SAFE.encode(compressed)
        } else {
            URL_SAFE_NO_PAD.encode(compressed)
        };
        format!("vpn://{encoded}")
    }

    #[test]
    fn parses_awg_31_conf_with_ranges_cps_and_ipv6() {
        let profiles = parse_import_input(AWG_31_CONF_FIXTURE).unwrap();
        assert_eq!(profiles.len(), 1);
        let p = &profiles[0];

        assert_eq!(p.protocol, "wireguard");
        assert_eq!(p.server, "2001:db8::42");
        assert_eq!(p.port, 51820);
        assert!(p.supports_ipv6);
        assert_eq!(p.extra_fields["ip"], json!("10.66.66.2"));
        assert_eq!(p.extra_fields["ipv6"], json!("fd42:42:42::2"));
        assert_eq!(p.extra_fields["mtu"], json!(1380));
        assert_eq!(p.extra_fields["udp"], json!(true));
        assert_eq!(p.extra_fields["remote-dns-resolve"], json!(true));
        assert_eq!(p.extra_fields["persistent-keepalive"], json!(25));
        assert_eq!(p.extra_fields["dns"], json!(["1.1.1.1", "8.8.8.8"]));

        let awg = p.extra_fields["amnezia-wg-option"].as_object().unwrap();
        assert_eq!(awg["version"], json!(3));
        assert_eq!(awg["jc"], json!(4));
        assert_eq!(awg["jmin"], json!(40));
        assert_eq!(awg["jmax"], json!(70));
        assert_eq!(awg["s1"], json!(30));
        assert_eq!(awg["s4"], json!(24));
        assert_eq!(awg["h1"], json!("100000-200000"));
        assert_eq!(awg["h4"], json!("700000-800000"));
        assert_eq!(awg["i1"], json!("<b 0xc700000001><t><r 10>"));
        assert_eq!(awg["i2"], json!("<r 16>"));
        assert_eq!(
            awg["header-protection-key"],
            json!("SGVhZGVyUHJvdGVjdGlvbktleUZpeHR1cmUxMjM0NTY=")
        );
        assert_eq!(awg["random-trailers"], json!(true));
        assert_eq!(awg["future-custom-flag"], json!("experimental"));
    }

    #[test]
    fn parses_wireguard_conf_without_forcing_mtu_1280_and_supports_awg_15_int_h() {
        let conf = r#"
[Interface]
PrivateKey = cHJpdmtleQ==
Address = 10.0.0.2/32
H1 = 111111
H2 = 222222
H3 = 333333
H4 = 444444

[Peer]
PublicKey = cHVia2V5
Endpoint = 198.51.100.10:51820
"#;
        let profiles = parse_import_input(conf).unwrap();
        let p = &profiles[0];
        assert!(!p.supports_ipv6);
        assert!(!p.extra_fields.contains_key("mtu"));
        let awg = p.extra_fields["amnezia-wg-option"].as_object().unwrap();
        assert_eq!(awg["h1"], json!(111111));
        assert_eq!(awg["h4"], json!(444444));
    }

    #[test]
    fn parses_amnezia_vpn_uri_qcompress_nested_json_padded_and_unpadded() {
        let inner_last_config = json!({
            "config": AWG_31_CONF_FIXTURE,
            "hostName": "2001:db8::42",
            "port": 51820
        })
        .to_string();

        let container_json = json!({
            "description": "My AWG 3.1 Node",
            "containers": [
                {
                    "container": "amnezia-awg",
                    "awg": {
                        "last_config": inner_last_config
                    }
                }
            ]
        })
        .to_string();

        for padded in [false, true] {
            let uri = encode_amnezia_vpn_uri(&container_json, padded);
            let profiles = parse_import_input(&uri).unwrap();
            assert_eq!(profiles.len(), 1);
            let p = &profiles[0];
            assert_eq!(p.name, "My AWG 3.1 Node");
            assert_eq!(p.protocol, "wireguard");
            assert_eq!(p.server, "2001:db8::42");
            assert_eq!(p.port, 51820);
            assert_eq!(p.source_format.as_deref(), Some("amnezia-vpn"));
            let awg = p.extra_fields["amnezia-wg-option"].as_object().unwrap();
            assert_eq!(awg["h1"], json!("100000-200000"));
            assert_eq!(awg["i1"], json!("<b 0xc700000001><t><r 10>"));
        }
    }

    #[test]
    fn parses_vless_reality_with_leading_zero_short_id_and_pq_default() {
        let uri = "vless://11111111-2222-3333-4444-555555555555@198.51.100.7:443?security=reality&sni=www.example.com&pbk=PublicKeyValue123&sid=00a1b2&flow=xtls-rprx-vision&type=tcp#Reality-Node";
        let profiles = parse_import_input(uri).unwrap();
        assert_eq!(profiles.len(), 1);
        let p = &profiles[0];

        assert_eq!(p.name, "Reality-Node");
        assert_eq!(p.protocol, "vless");
        assert_eq!(p.server, "198.51.100.7");
        assert_eq!(p.port, 443);
        assert_eq!(p.extra_fields["tls"], json!(true));
        assert_eq!(p.extra_fields["udp"], json!(true));
        assert_eq!(p.extra_fields["servername"], json!("www.example.com"));
        assert_eq!(p.extra_fields["flow"], json!("xtls-rprx-vision"));
        assert_eq!(p.extra_fields["client-fingerprint"], json!("chrome"));

        let reality = p.extra_fields["reality-opts"].as_object().unwrap();
        assert_eq!(reality["public-key"], json!("PublicKeyValue123"));
        assert_eq!(reality["short-id"], json!("00a1b2"));
        assert_eq!(reality["support-x25519mlkem768"], json!(true));

        let snippet = profile_to_yaml_snippet(p).unwrap();
        assert!(
            snippet.contains("short-id: \"00a1b2\""),
            "expected quoted short-id in YAML snippet, got:\n{snippet}"
        );
    }

    #[test]
    fn parses_vless_xhttp_with_url_encoded_json_extra() {
        let uri = "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@cdn.example.net:443?security=tls&sni=cdn.example.net&type=xhttp&path=%2Fedge%2Fsplit&host=cdn.example.net&mode=auto&alpn=h2,http/1.1&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%2C%22noGRPCHeader%22%3Atrue%2C%22xmux%22%3A%7B%22maxConcurrency%22%3A%2216-32%22%7D%7D#CDN-XHTTP";
        let profiles = parse_import_input(uri).unwrap();
        let p = &profiles[0];

        assert_eq!(p.protocol, "vless");
        assert_eq!(p.extra_fields["network"], json!("xhttp"));
        assert_eq!(p.extra_fields["tls"], json!(true));
        assert_eq!(p.extra_fields["alpn"], json!(["h2", "http/1.1"]));

        let xhttp = p.extra_fields["xhttp-opts"].as_object().unwrap();
        assert_eq!(xhttp["path"], json!("/edge/split"));
        assert_eq!(xhttp["host"], json!("cdn.example.net"));
        assert_eq!(xhttp["mode"], json!("auto"));
        assert_eq!(xhttp["x-padding-bytes"], json!("100-1000"));
        assert_eq!(xhttp["no-grpc-header"], json!(true));
        assert_eq!(xhttp["reuse-settings"]["max-concurrency"], json!("16-32"));
    }

    #[test]
    fn parses_flow_yaml_short_id_and_hysteria2_port_hopping_and_zero_bandwidth() {
        let flow_yaml = "proxies:\n  - {name: FlowReality, type: vless, server: 198.51.100.9, port: 443, uuid: 11111111-2222-3333-4444-555555555555, tls: true, reality-opts: {public-key: PubKey123, short-id: 01234567}}\n";
        let profiles = parse_import_input(flow_yaml).unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(
            profiles[0].extra_fields["reality-opts"]["short-id"],
            json!("01234567")
        );

        let hy2_hop = "hy2://pass@hy2.example.org:443,20000-30000?upmbps=0&downmbps=0#HY2-Hop";
        let hy2 = parse_import_input(hy2_hop).unwrap();
        assert_eq!(hy2[0].port, 443);
        assert_eq!(hy2[0].extra_fields["ports"], json!("443,20000-30000"));
        assert!(!hy2[0].extra_fields.contains_key("up"));
        assert!(!hy2[0].extra_fields.contains_key("down"));
    }

    #[test]
    fn parses_hysteria2_with_pin_and_salamander_without_up_down() {
        let pin_hex = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let uri = format!(
            "hysteria2://my-secret-pass@hy2.example.org:8443?sni=hy2.example.org&obfs=salamander&obfs-password=obfs-key&pinSHA256=sha256/{pin_hex}&insecure=1&alpn=h3&mport=20000-30000#HY2-Fast"
        );
        let profiles = parse_import_input(&uri).unwrap();
        let p = &profiles[0];

        assert_eq!(p.name, "HY2-Fast");
        assert_eq!(p.protocol, "hysteria2");
        assert_eq!(p.server, "hy2.example.org");
        assert_eq!(p.port, 8443);
        assert_eq!(p.extra_fields["password"], json!("my-secret-pass"));
        assert_eq!(p.extra_fields["sni"], json!("hy2.example.org"));
        assert_eq!(p.extra_fields["obfs"], json!("salamander"));
        assert_eq!(p.extra_fields["obfs-password"], json!("obfs-key"));
        assert_eq!(p.extra_fields["fingerprint"], json!(pin_hex));
        assert_eq!(p.extra_fields["skip-cert-verify"], json!(true));
        assert_eq!(p.extra_fields["ports"], json!("20000-30000"));
        assert_eq!(p.extra_fields["alpn"], json!(["h3"]));
        assert!(
            !p.extra_fields.contains_key("up"),
            "Hysteria2 must omit 'up' for BBR when absent in URI"
        );
        assert!(
            !p.extra_fields.contains_key("down"),
            "Hysteria2 must omit 'down' for BBR when absent in URI"
        );

        // Also verify RFC 7469 base64 32-byte sha256/ pin converts to 64-char hex.
        let b64_pin = STANDARD.encode([0xABu8; 32]);
        let uri_b64 = format!("hy2://pw@hy2.example.org:443?pinSHA256=sha256/{b64_pin}#HY2-B64");
        let p_b64 = &parse_import_input(&uri_b64).unwrap()[0];
        assert_eq!(
            p_b64.extra_fields["fingerprint"],
            json!("ab".repeat(32))
        );
    }

    #[test]
    fn parses_hysteria2_explicit_bandwidth_when_present() {
        let uri = "hy2://pass@hy2.example.org:443?upmbps=50&downmbps=200#HY2-Brutal";
        let profiles = parse_import_input(uri).unwrap();
        let p = &profiles[0];
        assert_eq!(p.extra_fields["up"], json!("50 Mbps"));
        assert_eq!(p.extra_fields["down"], json!("200 Mbps"));
    }

    #[test]
    fn parses_trojan_tuic_ss_socks5_and_wireguard_uris() {
        let trojan = "trojan://secret123@trojan.example.com:443?sni=trojan.example.com&type=grpc&serviceName=mygrpc#Trojan";
        let p_trojan = &parse_import_input(trojan).unwrap()[0];
        assert_eq!(p_trojan.protocol, "trojan");
        assert_eq!(p_trojan.extra_fields["network"], json!("grpc"));
        assert_eq!(
            p_trojan.extra_fields["grpc-opts"]["grpc-service-name"],
            json!("mygrpc")
        );

        let tuic = "tuic://11111111-1111-1111-1111-111111111111:tuicpass@tuic.example.com:443?congestion_control=bbr&alpn=h3&udp_relay_mode=native&reduce_rtt=1#TUIC";
        let p_tuic = &parse_import_input(tuic).unwrap()[0];
        assert_eq!(p_tuic.protocol, "tuic");
        assert_eq!(p_tuic.extra_fields["congestion-control"], json!("bbr"));
        assert_eq!(p_tuic.extra_fields["udp-relay-mode"], json!("native"));
        assert_eq!(p_tuic.extra_fields["reduce-rtt"], json!(true));

        // SIP002 Shadowsocks
        let sip002_user = STANDARD.encode("aes-256-gcm:my-ss-pass");
        let ss_sip002 = format!("ss://{sip002_user}@198.51.100.2:8388#SS-SIP002");
        let p_ss1 = &parse_import_input(&ss_sip002).unwrap()[0];
        assert_eq!(p_ss1.protocol, "ss");
        assert_eq!(p_ss1.extra_fields["cipher"], json!("aes-256-gcm"));
        assert_eq!(p_ss1.extra_fields["password"], json!("my-ss-pass"));

        // Legacy full-base64 Shadowsocks
        let legacy_body = STANDARD.encode("chacha20-ietf-poly1305:legacy-pass@198.51.100.3:9000");
        let ss_legacy = format!("ss://{legacy_body}#SS-Legacy");
        let p_ss2 = &parse_import_input(&ss_legacy).unwrap()[0];
        assert_eq!(p_ss2.protocol, "ss");
        assert_eq!(p_ss2.server, "198.51.100.3");
        assert_eq!(p_ss2.port, 9000);
        assert_eq!(p_ss2.extra_fields["cipher"], json!("chacha20-ietf-poly1305"));

        // SOCKS5
        let socks = "socks5://alice:bob@127.0.0.1:10820?udp=true#LocalXray";
        let p_socks = &parse_import_input(socks).unwrap()[0];
        assert_eq!(p_socks.protocol, "socks5");
        assert_eq!(p_socks.extra_fields["username"], json!("alice"));
        assert_eq!(p_socks.extra_fields["password"], json!("bob"));

        // WireGuard URI with unencoded slash in base64 private key
        let wg = "wireguard://abc/def+123=@198.51.100.9:51820?publickey=pub+key/456=&address=10.8.0.2/32,fd00::2/128&mtu=1400#WG-URI";
        let p_wg = &parse_import_input(wg).unwrap()[0];
        assert_eq!(p_wg.protocol, "wireguard");
        assert!(p_wg.supports_ipv6);
        assert_eq!(p_wg.extra_fields["private-key"], json!("abc/def+123="));
        assert_eq!(p_wg.extra_fields["public-key"], json!("pub+key/456="));
        assert_eq!(p_wg.extra_fields["ip"], json!("10.8.0.2"));
        assert_eq!(p_wg.extra_fields["ipv6"], json!("fd00::2"));
        assert_eq!(p_wg.extra_fields["mtu"], json!(1400));
    }

    #[test]
    fn parses_base64_subscription_payload_with_multiple_uris() {
        let lines = [
            "vless://11111111-2222-3333-4444-555555555555@198.51.100.1:443?security=reality&pbk=PK1&sid=01234567#Sub-1",
            "hy2://pw@198.51.100.2:443?sni=example.com#Sub-2",
        ]
        .join("\n");
        let encoded = STANDARD.encode(lines);

        let profiles = parse_import_input(&encoded).unwrap();
        assert_eq!(profiles.len(), 2);
        assert_eq!(profiles[0].name, "Sub-1");
        assert_eq!(
            profiles[0].extra_fields["reality-opts"]["short-id"],
            json!("01234567")
        );
        assert_eq!(profiles[1].name, "Sub-2");
        assert_eq!(profiles[1].protocol, "hysteria2");
    }

    #[test]
    fn yaml_round_trip_preserves_unknown_fields_and_metadata_and_quotes_short_id() {
        let raw_yaml = r#"
name: Custom-Node
type: vless
server: 203.0.113.5
port: 443
uuid: 11111111-2222-3333-4444-555555555555
tls: true
ipv6: true
dialer-proxy: upstream-relay
future-mihomo-extension:
  nested-flag: true
  thresholds: [10, 20]
reality-opts:
  public-key: SomePubKey
  short-id: 01234567
  support-x25519mlkem768: true
"#;
        let mut initial = parse_import_input(raw_yaml).unwrap().pop().unwrap();
        initial.subscription_url = Some("https://sub.example.com/list".to_string());
        initial.latency_ms = Some(42);
        assert!(initial.supports_ipv6);
        assert_eq!(
            initial.extra_fields["reality-opts"]["short-id"],
            json!("01234567")
        );

        let snippet = profile_to_yaml_snippet(&initial).unwrap();
        assert!(
            snippet.contains("short-id: \"01234567\""),
            "expected quoted short-id, got:\n{snippet}"
        );

        let edited = snippet.replace("Custom-Node", "Renamed-Node");
        let updated = update_profile_from_yaml(&initial, &edited).unwrap();

        assert_eq!(updated.id, initial.id);
        assert_eq!(updated.subscription_url, initial.subscription_url);
        assert_eq!(updated.latency_ms, Some(42));
        assert_eq!(updated.name, "Renamed-Node");
        assert!(updated.supports_ipv6);
        assert_eq!(updated.extra_fields["dialer-proxy"], json!("upstream-relay"));
        assert_eq!(
            updated.extra_fields["future-mihomo-extension"]["nested-flag"],
            json!(true)
        );
        assert_eq!(
            updated.extra_fields["reality-opts"]["short-id"],
            json!("01234567")
        );
    }

    #[test]
    fn parses_full_clash_config_with_proxies_key() {
        let full_yaml = r#"
mixed-port: 7890
proxies:
  - name: Node-A
    type: socks5
    server: 127.0.0.1
    port: 10820
  - name: Node-B
    type: wireguard
    server: 198.51.100.55
    port: 51820
    ip: 10.0.0.2
    ipv6: fd00::2
    private-key: priv
    public-key: pub
rules:
  - MATCH,DIRECT
"#;
        let profiles = parse_import_input(full_yaml).unwrap();
        assert_eq!(profiles.len(), 2);
        assert_eq!(profiles[0].name, "Node-A");
        assert!(!profiles[0].supports_ipv6);
        assert_eq!(profiles[1].name, "Node-B");
        assert!(profiles[1].supports_ipv6);
    }

    #[test]
    fn quotes_tricky_hex_short_ids_without_numeric_coercion() {
        let yaml = "reality-opts:\n  short-id: 0e1234\n  short-id: 0x12\n  short-id: 01234567\n  short-id: '00a1b2'\n";
        let out = ensure_quoted_short_id_lines(yaml);
        assert!(out.contains("short-id: \"0e1234\""), "got:\n{out}");
        assert!(out.contains("short-id: \"0x12\""), "got:\n{out}");
        assert!(out.contains("short-id: \"01234567\""), "got:\n{out}");
        assert!(out.contains("short-id: \"00a1b2\""), "got:\n{out}");
    }

    #[test]
    fn handles_utf8_fingerprint_and_mixed_subscription_headers() {
        // Multi-byte UTF-8 where byte index 7 is mid-character must never panic.
        let hy2 = "hy2://pass@hy2.example.org:443?pinSHA256=пароль123#UTF8-Pin";
        let p = &parse_import_input(hy2).unwrap()[0];
        assert_eq!(p.extra_fields["fingerprint"], json!("пароль123"));

        // Subscriptions starting with STATUS= / vmess:// must still parse supported URIs.
        let sub = [
            "STATUS=Remaining: 50GB",
            "vmess://eyJ2IjoiMiIsInBzIjoidm1lc3MifQ==",
            "vless://11111111-2222-3333-4444-555555555555@[2001:db8::9]:443?security=tls#IPv6-VLESS",
        ]
        .join("\n");
        let parsed = parse_import_input(&sub).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "IPv6-VLESS");
        assert!(
            parsed[0].supports_ipv6,
            "IPv6 literal server must default supports_ipv6 = true"
        );
    }

    #[test]
    fn wireguard_conf_handles_inline_comments_gui_keys_multi_peer_and_dns_defaults() {
        let conf = r#"
[Interface] # primary client
PrivateKey = cHJpdmtleQ== ; inline comment
Address = 10.66.66.2/32 # client v4
DNS = corp.internal, 9.9.9.9 ; filter out search domain
Name = Work WG
Description = Corporate Tunnel
IncludedApplications = chrome.exe
ExcludedApplications = steam.exe
BlockUntunneledTraffic = true
NetShield = 1
ModerateNAT = true
I1 = <b 0xc700#001><r 16> # comment after CPS tag

[Peer] ; main gateway
PublicKey = Z2F0ZXdheV9wdWJrZXk=
PresharedKey = Z2F0ZXdheV9wc2s=
Endpoint = 198.51.100.10:51820 # endpoint comment

[Peer]
# Partial LAN peer without Endpoint must NOT overwrite gateway PublicKey
PublicKey = bGFuX3BlZXJfcHVia2V5
AllowedIPs = 10.66.66.3/32
"#;
        let p = &parse_import_input(conf).unwrap()[0];
        assert_eq!(p.server, "198.51.100.10");
        assert_eq!(p.port, 51820);
        assert_eq!(p.extra_fields["public-key"], json!("Z2F0ZXdheV9wdWJrZXk="));
        assert_eq!(p.extra_fields["pre-shared-key"], json!("Z2F0ZXdheV9wc2s="));
        assert_eq!(p.extra_fields["dns"], json!(["9.9.9.9"]));
        let awg = p.extra_fields["amnezia-wg-option"].as_object().unwrap();
        assert_eq!(awg.len(), 1, "GUI keys must not leak into amnezia-wg-option: {awg:?}");
        assert_eq!(awg["i1"], json!("<b 0xc700#001><r 16>"));

        // When no DNS IPs are specified and remote-dns-resolve is true, default to 1.1.1.1 / 1.0.0.1.
        let no_dns_conf = "[Interface]\nPrivateKey = cHJpdg==\nAddress = 10.0.0.2/32\nDNS = search.only.local\n[Peer]\nPublicKey = cHVi\nEndpoint = 198.51.100.1:51820\n";
        let p_nodns = &parse_import_input(no_dns_conf).unwrap()[0];
        assert_eq!(p_nodns.extra_fields["dns"], json!(["1.1.1.1", "1.0.0.1"]));

        // Missing Address must be rejected in both .conf and wireguard:// URI.
        let no_addr_conf = "[Interface]\nPrivateKey = cHJpdg==\n[Peer]\nPublicKey = cHVi\nEndpoint = 198.51.100.1:51820\n";
        assert!(parse_import_input(no_addr_conf).is_err());
        assert!(parse_import_input("wireguard://cHJpdg==@198.51.100.1:51820?publickey=cHVi#NoAddr").is_err());
    }

    #[test]
    fn handles_userinfo_slashes_tuic_v4_token_ss_quirks_and_flow_yaml_quotes() {
        // Unencoded '/' in userinfo + Hysteria2 port hopping
        let hy2 = "hy2://ab/cd+ef=@hy2.example.org:443,20000-30000?sni=hy2.example.org#HY2-Slash";
        let p_hy2 = &parse_import_input(hy2).unwrap()[0];
        assert_eq!(p_hy2.extra_fields["password"], json!("ab/cd+ef="));
        assert_eq!(p_hy2.port, 443);
        assert_eq!(p_hy2.extra_fields["ports"], json!("443,20000-30000"));

        let trojan = "trojan://pa/ss@trojan.example.com:443#Trojan-Slash";
        assert_eq!(
            parse_import_input(trojan).unwrap()[0].extra_fields["password"],
            json!("pa/ss")
        );

        let socks = "socks5://us/er:pa/ss@[2001:db8::5]:1080#Socks-Slash";
        let p_socks = &parse_import_input(socks).unwrap()[0];
        assert_eq!(p_socks.extra_fields["username"], json!("us/er"));
        assert_eq!(p_socks.extra_fields["password"], json!("pa/ss"));
        assert!(p_socks.supports_ipv6);

        // TUIC v4 token (no password and non-UUID username) -> stored as "token", not "uuid"
        let tuic_v4 = "tuic://my-tuic/v4-token@tuic.example.com:443#TUIC-v4";
        let p_tuic = &parse_import_input(tuic_v4).unwrap()[0];
        assert_eq!(p_tuic.extra_fields["token"], json!("my-tuic/v4-token"));
        assert!(!p_tuic.extra_fields.contains_key("uuid"));

        // Legacy SS with percent-encoded base64 padding + plugin bools + udp=0 + ipv6=1
        let ss_legacy_b64 = STANDARD
            .encode("aes-256-gcm:sec@198.51.100.8:8388")
            .replace('=', "%3D");
        let ss_uri = format!(
            "ss://{ss_legacy_b64}?udp=0&ipv6=1&plugin=v2ray-plugin%3Btls%3D1%3Bmux%3D0%3Bskip-cert-verify%3Dtrue%3Bv2ray-http-upgrade%3Dfalse#SS-Plugin"
        );
        let p_ss = &parse_import_input(&ss_uri).unwrap()[0];
        assert_eq!(p_ss.extra_fields["udp"], json!(false));
        assert!(p_ss.supports_ipv6);
        let plugin_opts = p_ss.extra_fields["plugin-opts"].as_object().unwrap();
        assert_eq!(plugin_opts["tls"], json!(true));
        assert_eq!(plugin_opts["mux"], json!(false));
        assert_eq!(plugin_opts["skip-cert-verify"], json!(true));
        assert_eq!(plugin_opts["v2ray-http-upgrade"], json!(false));

        // Empty SS password must be rejected
        let empty_pw = STANDARD.encode("aes-256-gcm:@198.51.100.8:8388");
        assert!(parse_import_input(&format!("ss://{empty_pw}#Bad")).is_err());

        // Flow YAML quotes & comments tracking + invalid server whitespace rejection
        let flow_yaml = "proxies:\n  - {name: \"Node, short-id: 0011\", type: vless, server: 198.51.100.9, port: 443, uuid: 11111111-2222-3333-4444-555555555555, reality-opts: {public-key: PK, short-id: 0099}} # short-id: 0123\n";
        let p_flow = &parse_import_input(flow_yaml).unwrap()[0];
        assert_eq!(p_flow.name, "Node, short-id: 0011");
        assert_eq!(p_flow.extra_fields["reality-opts"]["short-id"], json!("0099"));

        let bad_server_yaml = "name: Bad\ntype: socks5\nserver: \"bad host.example\"\nport: 1080\n";
        assert!(parse_import_input(bad_server_yaml).is_err());
    }

    #[test]
    fn handles_wireguard_ipv6_endpoint_without_tunnel_v6_at_in_path_and_tuic_empty_password() {
        // WireGuard with outer IPv6 endpoint but IPv4-only inner client address must NOT claim supports_ipv6.
        let wg_v6_endpoint_v4_tunnel_conf = r#"
[Interface]
PrivateKey = cHJpdg==
Address = 10.66.66.2/32

[Peer]
PublicKey = cHVi
Endpoint = [2001:db8::42]:51820
"#;
        let p_wg_conf = &parse_import_input(wg_v6_endpoint_v4_tunnel_conf).unwrap()[0];
        assert_eq!(p_wg_conf.server, "2001:db8::42");
        assert!(!p_wg_conf.supports_ipv6);

        let wg_v6_endpoint_v4_tunnel_uri =
            "wireguard://cHJpdg==@[2001:db8::42]:51820?publickey=cHVi&address=10.66.66.2/32#WG-V4Tunnel";
        let p_wg_uri = &parse_import_input(wg_v6_endpoint_v4_tunnel_uri).unwrap()[0];
        assert_eq!(p_wg_uri.server, "2001:db8::42");
        assert!(!p_wg_uri.supports_ipv6);

        let wg_yaml_no_v6 = "name: WG-YAML\ntype: wireguard\nserver: 2001:db8::42\nport: 51820\nip: 10.0.0.2\nprivate-key: priv\npublic-key: pub\n";
        let p_wg_yaml = &parse_import_input(wg_yaml_no_v6).unwrap()[0];
        assert!(!p_wg_yaml.supports_ipv6);

        // String falsy values for `ipv6` in YAML must be treated as false even with an IPv6 literal server.
        for falsy in ["false", "FALSE", "0", "no", "No", "off", "OFF"] {
            let y = format!(
                "name: V6Off\ntype: vless\nserver: 2001:db8::9\nport: 443\nuuid: 11111111-2222-3333-4444-555555555555\nipv6: \"{falsy}\"\n"
            );
            let p = &parse_import_input(&y).unwrap()[0];
            assert!(!p.supports_ipv6, "expected ipv6=\"{falsy}\" to be false");
        }

        // `@` inside URL paths must NOT be treated as userinfo delimiter.
        let socks_at_path = "socks5://127.0.0.1:1080/@public#Socks-AtPath";
        let p_socks_path = &parse_import_input(socks_at_path).unwrap()[0];
        assert_eq!(p_socks_path.server, "127.0.0.1");
        assert_eq!(p_socks_path.port, 1080);
        assert!(!p_socks_path.extra_fields.contains_key("username"));
        assert!(!p_socks_path.extra_fields.contains_key("password"));

        let socks_bare_host_at_path = "socks5://proxy.example.com/@public#Socks-BareAtPath";
        let p_socks_bare = &parse_import_input(socks_bare_host_at_path).unwrap()[0];
        assert_eq!(p_socks_bare.server, "proxy.example.com");
        assert_eq!(p_socks_bare.port, 1080);
        assert!(!p_socks_bare.extra_fields.contains_key("username"));

        let hy2_at_path = "hy2://pw@hy2.example.org:443,20000-30000/@v1#HY2-AtPath";
        let p_hy2_path = &parse_import_input(hy2_at_path).unwrap()[0];
        assert_eq!(p_hy2_path.server, "hy2.example.org");
        assert_eq!(p_hy2_path.port, 443);
        assert_eq!(p_hy2_path.extra_fields["password"], json!("pw"));
        assert_eq!(p_hy2_path.extra_fields["ports"], json!("443,20000-30000"));

        let hy2_slash_and_at_path =
            "hy2://ab/cd+ef=@hy2.example.org:443,20000-30000/@v1#HY2-SlashAtPath";
        let p_hy2_both = &parse_import_input(hy2_slash_and_at_path).unwrap()[0];
        assert_eq!(p_hy2_both.server, "hy2.example.org");
        assert_eq!(p_hy2_both.port, 443);
        assert_eq!(p_hy2_both.extra_fields["password"], json!("ab/cd+ef="));
        assert_eq!(p_hy2_both.extra_fields["ports"], json!("443,20000-30000"));

        let socks_slash_and_at_path = "socks5://us/er:pa/ss@[2001:db8::5]:1080/@public#Socks-Both";
        let p_socks_both = &parse_import_input(socks_slash_and_at_path).unwrap()[0];
        assert_eq!(p_socks_both.server, "2001:db8::5");
        assert_eq!(p_socks_both.port, 1080);
        assert_eq!(p_socks_both.extra_fields["username"], json!("us/er"));
        assert_eq!(p_socks_both.extra_fields["password"], json!("pa/ss"));

        // TUIC v4 token with trailing `:` (empty password) must store `"token"`, not `"uuid"`.
        let tuic_empty_pass_token = "tuic://my-token:@tuic.example.com:443#TUIC-TokenColon";
        let p_tuic_tok = &parse_import_input(tuic_empty_pass_token).unwrap()[0];
        assert_eq!(p_tuic_tok.extra_fields["token"], json!("my-token"));
        assert!(!p_tuic_tok.extra_fields.contains_key("uuid"));
        assert!(!p_tuic_tok.extra_fields.contains_key("password"));

        let tuic_empty_pass_uuid =
            "tuic://11111111-1111-1111-1111-111111111111:@tuic.example.com:443#TUIC-UuidColon";
        let p_tuic_uuid = &parse_import_input(tuic_empty_pass_uuid).unwrap()[0];
        assert_eq!(
            p_tuic_uuid.extra_fields["uuid"],
            json!("11111111-1111-1111-1111-111111111111")
        );
        assert!(!p_tuic_uuid.extra_fields.contains_key("token"));
        assert!(!p_tuic_uuid.extra_fields.contains_key("password"));
    }
}
