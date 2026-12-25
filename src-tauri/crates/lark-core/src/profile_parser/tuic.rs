//! Parser for `tuic://` proxy URIs supporting both UUID/password and legacy token auth.

use serde_json::{Map, Value};
use url::Url;
use uuid::Uuid;

use crate::error::{AppError, AppResult};
use crate::models::Profile;

use super::import::{make_profile, ProfileDraft};
use super::uri_authority::{encode_unencoded_userinfo_slashes, extract_uri_name, extract_url_host, extract_url_port};
use super::uri_query::{
    parse_query_params, percent_decode, query_get_non_empty, query_is_falsy, query_is_truthy,
    resolve_uri_supports_ipv6, split_csv_values,
};

pub(super) fn parse_tuic_uri(raw: &str) -> AppResult<Profile> {
    let sanitized = encode_unencoded_userinfo_slashes(raw);
    let url = Url::parse(&sanitized).map_err(|e| AppError::ProfileParse(format!("Invalid TUIC URI: {e}")))?;

    let uuid = percent_decode(url.username());
    let raw_password = url.password().map(percent_decode);
    if uuid.is_empty() {
        return Err(AppError::ProfileParse("TUIC URI is missing UUID or token".to_string()));
    }

    let server = extract_url_host(&url)?;
    let port = extract_url_port(&url, 443)?;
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
    extra.insert("udp".to_string(), Value::Bool(!query_is_falsy(&params, &["udp"])));
    apply_tuic_params(&params, &mut extra);

    let supports_ipv6 = resolve_uri_supports_ipv6(&params, &server);
    Ok(make_profile(ProfileDraft {
        name,
        protocol: "tuic",
        server,
        port,
        supports_ipv6,
        source_format: "tuic-uri",
        extra_fields: extra,
    }))
}

fn apply_tuic_params(params: &[(String, String)], extra: &mut Map<String, Value>) {
    if let Some(sni) = query_get_non_empty(params, &["sni"]) {
        extra.insert("sni".to_string(), Value::String(sni.to_string()));
    }
    if let Some(alpn_raw) = query_get_non_empty(params, &["alpn"]) {
        let list = split_csv_values(alpn_raw);
        if !list.is_empty() {
            extra.insert("alpn".to_string(), Value::Array(list));
        }
    }
    if let Some(cc) = query_get_non_empty(params, &["congestion_control", "congestion-control"]) {
        extra.insert("congestion-control".to_string(), Value::String(cc.to_string()));
    }
    if let Some(mode) = query_get_non_empty(params, &["udp_relay_mode", "udp-relay-mode"]) {
        extra.insert("udp-relay-mode".to_string(), Value::String(mode.to_string()));
    }
    if query_is_truthy(params, &["allow_insecure", "allowinsecure", "insecure"]) {
        extra.insert("skip-cert-verify".to_string(), Value::Bool(true));
    }
    if query_is_truthy(params, &["disable_sni", "disable-sni"]) {
        extra.insert("disable-sni".to_string(), Value::Bool(true));
    }
    if query_is_truthy(params, &["reduce_rtt", "reduce-rtt"]) {
        extra.insert("reduce-rtt".to_string(), Value::Bool(true));
    }
    if let Some(token) = query_get_non_empty(params, &["token"]) {
        extra.insert("token".to_string(), Value::String(token.to_string()));
    }
}
