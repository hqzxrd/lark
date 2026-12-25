//! Parser for `trojan://` proxy URIs with TLS, SNI, ALPN, WebSocket, and gRPC options.

use serde_json::{Map, Value};
use url::Url;

use crate::error::{AppError, AppResult};
use crate::models::Profile;

use super::import::{make_profile, ProfileDraft};
use super::uri_authority::{
    encode_unencoded_userinfo_slashes, extract_uri_name, extract_url_host, extract_url_port, extract_userinfo_password,
};
use super::uri_query::{
    build_grpc_opts, build_ws_opts, parse_query_params, query_get_non_empty, query_is_falsy, query_is_truthy,
    resolve_uri_supports_ipv6, split_csv_values,
};

pub(super) fn parse_trojan_uri(raw: &str) -> AppResult<Profile> {
    let sanitized = encode_unencoded_userinfo_slashes(raw);
    let url = Url::parse(&sanitized).map_err(|e| AppError::ProfileParse(format!("Invalid Trojan URI: {e}")))?;

    let password = extract_userinfo_password(&url);
    if password.is_empty() {
        return Err(AppError::ProfileParse("Trojan URI is missing password".to_string()));
    }

    let server = extract_url_host(&url)?;
    let port = extract_url_port(&url, 443)?;
    let name = extract_uri_name(&url, &format!("Trojan {server}"));
    let params = parse_query_params(&url);

    let mut extra = Map::new();
    extra.insert("password".to_string(), Value::String(password));
    extra.insert("udp".to_string(), Value::Bool(!query_is_falsy(&params, &["udp"])));

    if let Some(sni) = query_get_non_empty(&params, &["sni", "peer"]) {
        extra.insert("sni".to_string(), Value::String(sni.to_string()));
    }
    if query_is_truthy(&params, &["allowinsecure", "insecure"]) {
        extra.insert("skip-cert-verify".to_string(), Value::Bool(true));
    }
    if let Some(fp) = query_get_non_empty(&params, &["fp", "fingerprint"]) {
        extra.insert("client-fingerprint".to_string(), Value::String(fp.to_string()));
    }
    if let Some(alpn_raw) = query_get_non_empty(&params, &["alpn"]) {
        let list = split_csv_values(alpn_raw);
        if !list.is_empty() {
            extra.insert("alpn".to_string(), Value::Array(list));
        }
    }

    apply_trojan_transport(&params, &mut extra);

    let supports_ipv6 = resolve_uri_supports_ipv6(&params, &server);
    Ok(make_profile(ProfileDraft {
        name,
        protocol: "trojan",
        server,
        port,
        supports_ipv6,
        source_format: "trojan-uri",
        extra_fields: extra,
    }))
}

fn apply_trojan_transport(params: &[(String, String)], extra: &mut Map<String, Value>) {
    let Some(net) = query_get_non_empty(params, &["type", "network"]) else {
        return;
    };
    match net.to_ascii_lowercase().as_str() {
        "ws" => {
            extra.insert("network".to_string(), Value::String("ws".to_string()));
            let ws_opts = build_ws_opts(
                query_get_non_empty(params, &["path"]),
                query_get_non_empty(params, &["host"]),
                false,
            );
            if !ws_opts.is_empty() {
                extra.insert("ws-opts".to_string(), Value::Object(ws_opts));
            }
        }
        "grpc" => {
            extra.insert("network".to_string(), Value::String("grpc".to_string()));
            if let Some(svc) = query_get_non_empty(params, &["servicename", "service-name"]) {
                extra.insert("grpc-opts".to_string(), Value::Object(build_grpc_opts(svc)));
            }
        }
        "tcp" => {}
        other => {
            extra.insert("network".to_string(), Value::String(other.to_string()));
        }
    }
}
