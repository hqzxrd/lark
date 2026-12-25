//! Listener and TLS sniffer builders for standard/strict mixed and authenticated per-app ports.
//! Keeps public local ports auth-free while tagging ProxiFyre per-app traffic via `IN-USER`.

use std::collections::HashSet;

use serde_yaml::{Mapping as YamlMapping, Number as YamlNumber, Value as YamlValue};

use crate::models::AppRule;

use super::constants::{
    APP_USER_PREFIX, KEY_ENABLE, KEY_LISTEN, KEY_NAME, KEY_OVERRIDE_DESTINATION, KEY_PORT, KEY_PORTS, KEY_TYPE,
    LISTENER_VPN_APP_STANDARD, LISTENER_VPN_APP_STRICT, LISTENER_VPN_STANDARD, LISTENER_VPN_STRICT, LOOPBACK_IPV4,
    SNIFFER_SKIP_DOMAINS,
};
use super::{insert_str, MihomoConfigInput};

pub(super) fn build_listeners(input: &MihomoConfigInput<'_>) -> YamlValue {
    let standard_users = collect_listener_users(input.app_rules, false, input.session_auth_password);
    let strict_users = collect_listener_users(input.app_rules, true, input.session_auth_password);

    // Public local ports (`10808` / `10809`) remain auth-free mixed proxies so manual apps
    // (curl, Telegram, etc.) work cleanly and browsers never pop up HTTP 407 auth dialogs.
    let standard = build_single_listener(LISTENER_VPN_STANDARD, "mixed", input.settings.standard_port, Vec::new());
    let strict = build_single_listener(LISTENER_VPN_STRICT, "mixed", input.settings.strict_port, Vec::new());

    let mut listeners = vec![YamlValue::Mapping(standard), YamlValue::Mapping(strict)];

    // Dedicated internal SOCKS5 listeners with `users:` auth (and no `skip-auth-prefixes`)
    // are used exclusively by ProxiFyre to tag per-app connections via `IN-USER`.
    if !standard_users.is_empty() {
        if let Some(port) = input.app_standard_port {
            listeners.push(YamlValue::Mapping(build_single_listener(
                LISTENER_VPN_APP_STANDARD,
                "socks",
                port,
                standard_users,
            )));
        }
    }
    if !strict_users.is_empty() {
        if let Some(port) = input.app_strict_port {
            listeners.push(YamlValue::Mapping(build_single_listener(
                LISTENER_VPN_APP_STRICT,
                "socks",
                port,
                strict_users,
            )));
        }
    }

    YamlValue::Sequence(listeners)
}

pub(super) fn is_safe_app_rule_id(id: &str) -> bool {
    !id.is_empty()
        && !id
            .chars()
            .any(|c| matches!(c, ',' | '(' | ')') || c.is_whitespace() || c.is_control())
}

fn collect_listener_users(
    app_rules: &[AppRule],
    kill_switch_only: bool,
    session_auth_password: &str,
) -> Vec<YamlValue> {
    let mut seen_ids = HashSet::new();
    let mut users = Vec::new();

    for rule in app_rules {
        if !rule.enabled || rule.kill_switch != kill_switch_only {
            continue;
        }
        let id = rule.id.as_str().trim();
        if !is_safe_app_rule_id(id) || !seen_ids.insert(id.to_string()) {
            continue;
        }
        let mut entry = YamlMapping::new();
        insert_str(
            &mut entry,
            "username",
            YamlValue::String(format!("{APP_USER_PREFIX}{id}")),
        );
        insert_str(
            &mut entry,
            "password",
            YamlValue::String(session_auth_password.to_string()),
        );
        users.push(YamlValue::Mapping(entry));
    }

    users
}

fn build_single_listener(name: &str, listener_type: &str, port: u16, users: Vec<YamlValue>) -> YamlMapping {
    let mut listener = YamlMapping::new();
    insert_str(&mut listener, KEY_NAME, YamlValue::String(name.to_string()));
    insert_str(&mut listener, KEY_TYPE, YamlValue::String(listener_type.to_string()));
    insert_str(&mut listener, KEY_PORT, YamlValue::Number(YamlNumber::from(port)));
    insert_str(&mut listener, KEY_LISTEN, YamlValue::String(LOOPBACK_IPV4.to_string()));
    insert_str(&mut listener, "udp", YamlValue::Bool(true));

    // Never emit `skip-auth-prefixes` when `users` is present so `IN-USER` metadata is preserved on loopback.
    if !users.is_empty() {
        insert_str(&mut listener, "users", YamlValue::Sequence(users));
    }

    listener
}

pub(super) fn build_sniffer() -> YamlValue {
    let mut http = YamlMapping::new();
    insert_str(
        &mut http,
        KEY_PORTS,
        YamlValue::Sequence(vec![
            YamlValue::Number(YamlNumber::from(80)),
            YamlValue::String("8080-8880".to_string()),
        ]),
    );
    insert_str(&mut http, KEY_OVERRIDE_DESTINATION, YamlValue::Bool(true));

    let mut tls = YamlMapping::new();
    insert_str(
        &mut tls,
        KEY_PORTS,
        YamlValue::Sequence(vec![
            YamlValue::Number(YamlNumber::from(443)),
            YamlValue::Number(YamlNumber::from(8443)),
        ]),
    );

    let mut quic = YamlMapping::new();
    insert_str(
        &mut quic,
        KEY_PORTS,
        YamlValue::Sequence(vec![
            YamlValue::Number(YamlNumber::from(443)),
            YamlValue::Number(YamlNumber::from(8443)),
        ]),
    );

    let mut sniff = YamlMapping::new();
    insert_str(&mut sniff, "HTTP", YamlValue::Mapping(http));
    insert_str(&mut sniff, "TLS", YamlValue::Mapping(tls));
    insert_str(&mut sniff, "QUIC", YamlValue::Mapping(quic));

    let skip_domains = YamlValue::Sequence(
        SNIFFER_SKIP_DOMAINS
            .iter()
            .map(|d| YamlValue::String((*d).to_string()))
            .collect(),
    );

    let mut sniffer = YamlMapping::new();
    insert_str(&mut sniffer, KEY_ENABLE, YamlValue::Bool(true));
    insert_str(&mut sniffer, "force-dns-mapping", YamlValue::Bool(true));
    insert_str(&mut sniffer, "parse-pure-ip", YamlValue::Bool(true));
    insert_str(&mut sniffer, KEY_OVERRIDE_DESTINATION, YamlValue::Bool(true));
    insert_str(&mut sniffer, "sniff", YamlValue::Mapping(sniff));
    insert_str(&mut sniffer, "skip-domain", skip_domains);

    YamlValue::Mapping(sniffer)
}
