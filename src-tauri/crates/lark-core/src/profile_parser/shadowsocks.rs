//! Parser for SIP002 and legacy base64-encoded Shadowsocks (`ss://`) profile URIs.

use serde_json::{Map, Value};

use crate::error::{AppError, AppResult};
use crate::models::Profile;

use super::import::{make_profile, ProfileDraft};
use super::uri_authority::parse_host_port;
use super::uri_query::{
    decode_base64_flexible, parse_bool_flag, parse_raw_query_string, parse_scalar_value, percent_decode,
    query_get_non_empty, query_is_falsy, resolve_uri_supports_ipv6,
};

struct ShadowsocksAuthority {
    cipher: String,
    password: String,
    server: String,
    port: u16,
}

pub(super) fn parse_shadowsocks_uri(raw: &str) -> AppResult<Profile> {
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

    let authority = parse_shadowsocks_authority(authority_part)?;
    let ShadowsocksAuthority {
        cipher,
        password,
        server,
        port,
    } = authority;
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
    extra.insert("udp".to_string(), Value::Bool(!query_is_falsy(&params, &["udp"])));
    if let Some(plugin_raw) = query_get_non_empty(&params, &["plugin"]) {
        apply_ss_plugin(plugin_raw, &mut extra);
    }

    let supports_ipv6 = resolve_uri_supports_ipv6(&params, &server);
    Ok(make_profile(ProfileDraft {
        name,
        protocol: "ss",
        server,
        port,
        supports_ipv6,
        source_format: "ss-uri",
        extra_fields: extra,
    }))
}

fn parse_shadowsocks_authority(authority_part: &str) -> AppResult<ShadowsocksAuthority> {
    if let Some((userinfo, hostport)) = authority_part.rsplit_once('@') {
        let (cipher, password) = if let Some((m, p)) = userinfo.split_once(':') {
            (percent_decode(m), percent_decode(p))
        } else {
            let decoded_bytes = decode_base64_flexible(&percent_decode(userinfo))?;
            let decoded = String::from_utf8(decoded_bytes)
                .map_err(|_| AppError::ProfileParse("Invalid UTF-8 in Shadowsocks userinfo".to_string()))?;
            let (m, p) = decoded
                .split_once(':')
                .ok_or_else(|| AppError::ProfileParse("Shadowsocks userinfo must be method:password".to_string()))?;
            (m.to_string(), p.to_string())
        };
        let (server, port) = parse_host_port(hostport.trim_end_matches('/'))?;
        return Ok(ShadowsocksAuthority {
            cipher,
            password,
            server,
            port,
        });
    }

    let encoded = percent_decode(authority_part.trim_end_matches('/'));
    let decoded_bytes = decode_base64_flexible(&encoded)?;
    let decoded = String::from_utf8(decoded_bytes)
        .map_err(|_| AppError::ProfileParse("Invalid UTF-8 in legacy Shadowsocks URI".to_string()))?;
    let (cred, hostport) = decoded.rsplit_once('@').ok_or_else(|| {
        AppError::ProfileParse("Legacy Shadowsocks payload must contain method:password@host:port".to_string())
    })?;
    let (m, p) = cred
        .split_once(':')
        .ok_or_else(|| AppError::ProfileParse("Shadowsocks credentials must be method:password".to_string()))?;
    let (server, port) = parse_host_port(hostport)?;
    Ok(ShadowsocksAuthority {
        cipher: m.to_string(),
        password: p.to_string(),
        server,
        port,
    })
}

fn is_ss_plugin_bool_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "tls" | "mux" | "skip-cert-verify" | "v2ray-http-upgrade"
    )
}

fn parse_ss_plugin_bool(raw: &str) -> Option<bool> {
    if raw.trim().is_empty() {
        Some(true)
    } else {
        parse_bool_flag(raw)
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
    extra.insert("plugin".to_string(), Value::String(plugin_name.to_string()));

    let mut opts = Map::new();
    for item in parts.map(str::trim).filter(|s| !s.is_empty()) {
        let Some((k, v)) = item.split_once('=') else {
            let key = if is_ss_plugin_bool_key(item) {
                item.to_ascii_lowercase()
            } else {
                item.to_string()
            };
            opts.insert(key, Value::Bool(true));
            continue;
        };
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
    }

    if !opts.is_empty() {
        extra.insert("plugin-opts".to_string(), Value::Object(opts));
    }
}
