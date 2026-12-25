//! Parser for `vless://` URIs including Reality, TLS, WebSocket, gRPC, and flow options.

use serde_json::{Map, Value};
use url::Url;

use crate::error::{AppError, AppResult};
use crate::models::Profile;

use super::import::{make_profile, ProfileDraft};
use super::uri_authority::{encode_unencoded_userinfo_slashes, extract_uri_name, extract_url_host, extract_url_port};
use super::uri_query::{
    build_grpc_opts, build_ws_opts, parse_query_params, percent_decode, query_get, query_get_non_empty, query_is_falsy,
    query_is_truthy, resolve_uri_supports_ipv6, split_csv_values,
};

pub(super) fn parse_vless_uri(raw: &str) -> AppResult<Profile> {
    let sanitized = encode_unencoded_userinfo_slashes(raw);
    let url = Url::parse(&sanitized).map_err(|e| AppError::ProfileParse(format!("Invalid VLESS URI: {e}")))?;
    let uuid = percent_decode(url.username());
    if uuid.is_empty() {
        return Err(AppError::ProfileParse("VLESS URI is missing UUID".to_string()));
    }

    let server = extract_url_host(&url)?;
    let port = extract_url_port(&url, 443)?;
    let name = extract_uri_name(&url, &format!("VLESS {server}"));
    let params = parse_query_params(&url);

    let mut extra = Map::new();
    extra.insert("uuid".to_string(), Value::String(uuid));
    extra.insert("udp".to_string(), Value::Bool(!query_is_falsy(&params, &["udp"])));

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

    apply_vless_security(&params, &mut extra)?;
    apply_vless_transport(&params, &mut extra)?;

    let supports_ipv6 = resolve_uri_supports_ipv6(&params, &server);
    Ok(make_profile(ProfileDraft {
        name,
        protocol: "vless",
        server,
        port,
        supports_ipv6,
        source_format: "vless-uri",
        extra_fields: extra,
    }))
}

fn apply_vless_security(params: &[(String, String)], extra: &mut Map<String, Value>) -> AppResult<()> {
    let security = query_get_non_empty(params, &["security"])
        .unwrap_or("none")
        .to_ascii_lowercase();
    let fp = query_get_non_empty(params, &["fp", "fingerprint"]);

    match security.as_str() {
        "reality" => {
            extra.insert("tls".to_string(), Value::Bool(true));

            let pbk = query_get_non_empty(params, &["pbk", "publickey", "public-key"])
                .ok_or_else(|| AppError::ProfileParse("VLESS Reality URI is missing 'pbk' (public-key)".to_string()))?;

            let mut reality_opts = Map::new();
            reality_opts.insert("public-key".to_string(), Value::String(pbk.to_string()));

            if let Some(sid) = query_get(params, &["sid", "shortid", "short-id"]) {
                reality_opts.insert("short-id".to_string(), Value::String(sid.to_string()));
            }

            let pq_enabled = !query_is_falsy(params, &["support-x25519mlkem768"]);
            reality_opts.insert("support-x25519mlkem768".to_string(), Value::Bool(pq_enabled));
            extra.insert("reality-opts".to_string(), Value::Object(reality_opts));

            let client_fp = fp.unwrap_or("chrome");
            extra.insert("client-fingerprint".to_string(), Value::String(client_fp.to_string()));
        }
        "tls" => {
            extra.insert("tls".to_string(), Value::Bool(true));
            if let Some(client_fp) = fp {
                extra.insert("client-fingerprint".to_string(), Value::String(client_fp.to_string()));
            }
        }
        _ => {
            if let Some(client_fp) = fp {
                extra.insert("client-fingerprint".to_string(), Value::String(client_fp.to_string()));
            }
        }
    }

    Ok(())
}

fn apply_vless_transport(params: &[(String, String)], extra: &mut Map<String, Value>) -> AppResult<()> {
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
            let xhttp_opts = build_xhttp_opts(params, path, host, mode)?;
            if !xhttp_opts.is_empty() {
                extra.insert("xhttp-opts".to_string(), Value::Object(xhttp_opts));
            }
        }
        "ws" => {
            extra.insert("network".to_string(), Value::String("ws".to_string()));
            let ws_opts = build_ws_opts(path, host, false);
            if !ws_opts.is_empty() {
                extra.insert("ws-opts".to_string(), Value::Object(ws_opts));
            }
        }
        "httpupgrade" => {
            extra.insert("network".to_string(), Value::String("ws".to_string()));
            let ws_opts = build_ws_opts(path, host, true);
            extra.insert("ws-opts".to_string(), Value::Object(ws_opts));
        }
        "grpc" => {
            extra.insert("network".to_string(), Value::String("grpc".to_string()));
            if let Some(svc) = service_name {
                extra.insert("grpc-opts".to_string(), Value::Object(build_grpc_opts(svc)));
            }
        }
        "h2" | "http" => {
            extra.insert("network".to_string(), Value::String("h2".to_string()));
            let mut h2_opts = Map::new();
            if let Some(p) = path {
                h2_opts.insert("path".to_string(), Value::String(p.to_string()));
            }
            if let Some(h) = host {
                h2_opts.insert("host".to_string(), Value::Array(vec![Value::String(h.to_string())]));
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

fn build_xhttp_opts(
    params: &[(String, String)],
    path: Option<&str>,
    host: Option<&str>,
    mode: Option<&str>,
) -> AppResult<Map<String, Value>> {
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
        merge_xhttp_extra_json(&mut xhttp_opts, extra_raw)?;
    }
    Ok(xhttp_opts)
}

fn merge_xhttp_extra_json(xhttp_opts: &mut Map<String, Value>, extra_raw: &str) -> AppResult<()> {
    let parsed_extra: Value = serde_json::from_str(extra_raw)
        .map_err(|e| AppError::ProfileParse(format!("Invalid JSON in VLESS xhttp 'extra' parameter: {e}")))?;
    let Some(obj) = parsed_extra.as_object() else {
        return Ok(());
    };
    // Map Xray camelCase `extra` JSON keys into mihomo's flattened kebab-case `xhttp-opts` fields.
    for (k, v) in obj {
        let mapped_key = map_xhttp_extra_key(k);
        let mapped_val = if mapped_key == "reuse-settings" {
            remap_xhttp_reuse_settings(v)
        } else {
            v.clone()
        };
        xhttp_opts.insert(mapped_key.to_string(), mapped_val);
    }
    Ok(())
}

fn map_xhttp_extra_key(key: &str) -> &str {
    match key {
        "xPaddingBytes" => "x-padding-bytes",
        "noGRPCHeader" => "no-grpc-header",
        "scMaxEachPostBytes" => "sc-max-each-post-bytes",
        "scMinPostsIntervalMs" => "sc-min-posts-interval-ms",
        "scMaxBufferedPosts" => "sc-max-buffered-posts",
        "xmux" => "reuse-settings",
        "downloadSettings" => "download-settings",
        other => other,
    }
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
