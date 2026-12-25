//! Parser for `wireguard://` / `wg://` URIs and shared WireGuard/AmneziaWG field normalizers.

use std::net::IpAddr;

use serde_json::{Map, Number as JsonNumber, Value};
use url::Url;

use crate::error::{AppError, AppResult};
use crate::models::Profile;

use super::import::{make_profile, ProfileDraft};
use super::uri_authority::{
    encode_unencoded_userinfo_slashes, extract_uri_name, extract_url_host, extract_url_port, strip_ipv6_brackets,
};
use super::uri_query::{
    parse_bool_flag, parse_query_params, parse_scalar_value, percent_decode, query_get_non_empty, to_kebab_case,
};

pub(super) struct WireGuardAddresses {
    pub(super) ipv4: Option<String>,
    pub(super) ipv6: Option<String>,
}

pub(super) fn parse_wireguard_uri(raw: &str) -> AppResult<Profile> {
    let sanitized = encode_unencoded_userinfo_slashes(raw);
    let url = Url::parse(&sanitized).map_err(|e| AppError::ProfileParse(format!("Invalid WireGuard URI: {e}")))?;

    let private_key = percent_decode(url.username());
    if private_key.is_empty() {
        return Err(AppError::ProfileParse(
            "WireGuard URI is missing private key".to_string(),
        ));
    }

    let server = extract_url_host(&url)?;
    let port = extract_url_port(&url, 51820)?;
    let name = extract_uri_name(&url, &format!("WireGuard {server}"));
    let params = parse_query_params(&url);

    let pub_key = query_get_non_empty(&params, &["publickey", "public-key", "pub"])
        .ok_or_else(|| AppError::ProfileParse("WireGuard URI is missing 'publickey'".to_string()))?;
    let WireGuardAddresses {
        ipv4: ip_v4,
        ipv6: ip_v6,
    } = extract_wg_uri_addresses(&params)?;

    let mut extra = Map::new();
    extra.insert("private-key".to_string(), Value::String(private_key));
    extra.insert("public-key".to_string(), Value::String(pub_key.to_string()));
    extra.insert("udp".to_string(), Value::Bool(true));
    extra.insert("remote-dns-resolve".to_string(), Value::Bool(true));

    if let Some(psk) = query_get_non_empty(&params, &["presharedkey", "pre-shared-key", "psk"]) {
        extra.insert("pre-shared-key".to_string(), Value::String(psk.to_string()));
    }
    if let Some(ip4) = ip_v4 {
        extra.insert("ip".to_string(), Value::String(ip4));
    }
    let supports_ipv6 = if let Some(ip6) = ip_v6 {
        extra.insert("ipv6".to_string(), Value::String(ip6));
        true
    } else {
        false
    };

    if let Some(mtu_raw) = query_get_non_empty(&params, &["mtu"]) {
        let mtu = parse_wg_mtu(mtu_raw)?;
        extra.insert("mtu".to_string(), Value::Number(JsonNumber::from(mtu)));
    }

    let dns_list = query_get_non_empty(&params, &["dns"])
        .map(parse_wg_dns_ip_literals)
        .unwrap_or_default();
    extra.insert("dns".to_string(), Value::Array(default_wg_dns(dns_list)));

    if let Some(reserved_raw) = query_get_non_empty(&params, &["reserved"]) {
        if let Some(arr) = parse_wg_reserved(reserved_raw) {
            extra.insert("reserved".to_string(), Value::Array(arr));
        }
    }

    let mut awg_opts = Map::new();
    for (k, v) in &params {
        if !v.trim().is_empty() && is_known_awg_key(k) {
            insert_awg_option(&mut awg_opts, k, v);
        }
    }
    if !awg_opts.is_empty() {
        extra.insert("amnezia-wg-option".to_string(), Value::Object(awg_opts));
    }

    Ok(make_profile(ProfileDraft {
        name,
        protocol: "wireguard",
        server,
        port,
        supports_ipv6,
        source_format: "wireguard-uri",
        extra_fields: extra,
    }))
}

pub(super) fn parse_wg_mtu(raw: &str) -> AppResult<u16> {
    let mtu: u16 = raw
        .trim()
        .parse()
        .map_err(|_| AppError::ProfileParse(format!("Invalid WireGuard MTU '{raw}'")))?;
    if mtu == 0 {
        return Err(AppError::ProfileParse(
            "WireGuard MTU must be greater than 0".to_string(),
        ));
    }
    Ok(mtu)
}

pub(super) fn default_wg_dns(dns_entries: Vec<Value>) -> Vec<Value> {
    if !dns_entries.is_empty() {
        dns_entries
    } else {
        vec![
            Value::String("1.1.1.1".to_string()),
            Value::String("1.0.0.1".to_string()),
        ]
    }
}

pub(super) fn insert_awg_option(awg_opts: &mut Map<String, Value>, raw_key: &str, raw_val: &str) {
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
            let trimmed = raw_val.trim();
            let val = match trimmed.parse::<i64>() {
                Ok(n) => Value::Number(JsonNumber::from(n)),
                Err(_) => Value::String(trimmed.to_string()),
            };
            awg_opts.insert(lower, val);
        }
        "i1" | "i2" | "i3" | "i4" | "i5" => {
            awg_opts.insert(lower, Value::String(raw_val.to_string()));
        }
        "headerprotectionkey" | "header-protection-key" => {
            awg_opts.insert("header-protection-key".to_string(), Value::String(raw_val.to_string()));
        }
        "randomtrailers" | "random-trailers" => {
            // mihomo >= 1.19.34 expects `amnezia-wg-option.random-trailers` to be a boolean.
            awg_opts.insert("random-trailers".to_string(), Value::Bool(parse_awg_bool(raw_val)));
        }
        _ => {
            awg_opts.insert(to_kebab_case(raw_key), parse_scalar_value(raw_val));
        }
    }
}

pub(super) fn parse_wg_addresses(raw: &str) -> AppResult<WireGuardAddresses> {
    let mut ipv4: Option<String> = None;
    let mut ipv6: Option<String> = None;

    for part in raw.split(',') {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        let ip_part = token.split('/').next().unwrap_or(token).trim();
        let addr: IpAddr = ip_part
            .parse()
            .map_err(|_| AppError::ProfileParse(format!("Invalid WireGuard Address entry '{token}'")))?;
        match addr {
            IpAddr::V4(ip) if ipv4.is_none() => ipv4 = Some(ip.to_string()),
            IpAddr::V6(ip) if ipv6.is_none() => ipv6 = Some(ip.to_string()),
            _ => {}
        }
    }

    Ok(WireGuardAddresses { ipv4, ipv6 })
}

pub(super) fn parse_wg_dns_ip_literals(raw: &str) -> Vec<Value> {
    raw.split(',')
        .filter_map(|part| {
            let trimmed = strip_ipv6_brackets(part.trim());
            trimmed.parse::<IpAddr>().ok().map(|ip| Value::String(ip.to_string()))
        })
        .collect()
}

pub(super) fn parse_wg_reserved(raw: &str) -> Option<Vec<Value>> {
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

pub(super) fn normalize_awg_random_trailers_field(extra: &mut Map<String, Value>) {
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

fn extract_wg_uri_addresses(params: &[(String, String)]) -> AppResult<WireGuardAddresses> {
    let mut addrs = match query_get_non_empty(params, &["address", "ip"]) {
        Some(addr_raw) => parse_wg_addresses(addr_raw)?,
        None => WireGuardAddresses { ipv4: None, ipv6: None },
    };
    if addrs.ipv6.is_none() {
        addrs.ipv6 = extract_explicit_wg_ipv6(params)?;
    }
    if addrs.ipv4.is_none() && addrs.ipv6.is_none() {
        return Err(AppError::ProfileParse(
            "WireGuard URI is missing valid client 'address'".to_string(),
        ));
    }
    Ok(addrs)
}

fn extract_explicit_wg_ipv6(params: &[(String, String)]) -> AppResult<Option<String>> {
    let Some(v6_raw) = query_get_non_empty(params, &["ipv6"]) else {
        return Ok(None);
    };
    if parse_bool_flag(v6_raw).is_some() {
        return Ok(None);
    }
    Ok(parse_wg_addresses(v6_raw)?.ipv6)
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

fn parse_awg_bool(raw: &str) -> bool {
    parse_bool_flag(raw).unwrap_or(!raw.trim().is_empty())
}
