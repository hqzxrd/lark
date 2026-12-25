//! Parser for `socks://` and `socks5://` proxy profile URIs.

use serde_json::{Map, Value};
use url::Url;

use crate::error::{AppError, AppResult};
use crate::models::Profile;

use super::import::{make_profile, ProfileDraft};
use super::uri_authority::{encode_unencoded_userinfo_slashes, extract_uri_name, extract_url_host, extract_url_port};
use super::uri_query::{
    parse_query_params, percent_decode, query_is_falsy, query_is_truthy, resolve_uri_supports_ipv6,
};

pub(super) fn parse_socks_uri(raw: &str) -> AppResult<Profile> {
    let sanitized = encode_unencoded_userinfo_slashes(raw);
    let url = Url::parse(&sanitized).map_err(|e| AppError::ProfileParse(format!("Invalid SOCKS URI: {e}")))?;

    let server = extract_url_host(&url)?;
    let port = extract_url_port(&url, 1080)?;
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

    extra.insert("udp".to_string(), Value::Bool(!query_is_falsy(&params, &["udp"])));
    if query_is_truthy(&params, &["tls"]) {
        extra.insert("tls".to_string(), Value::Bool(true));
    }
    if query_is_truthy(&params, &["skip-cert-verify", "allowinsecure", "insecure"]) {
        extra.insert("skip-cert-verify".to_string(), Value::Bool(true));
    }

    let supports_ipv6 = resolve_uri_supports_ipv6(&params, &server);
    Ok(make_profile(ProfileDraft {
        name,
        protocol: "socks5",
        server,
        port,
        supports_ipv6,
        source_format: "socks5-uri",
        extra_fields: extra,
    }))
}
