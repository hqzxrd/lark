//! Proxy entry and `PROXY` group builders for `mihomo.yaml`, including optional `DIRECT-PHYS`.
//! Deduplicates allocated proxy names deterministically and returns the `Profile::id -> name` map.

use std::collections::{HashMap, HashSet};

use serde_yaml::{Mapping as YamlMapping, Value as YamlValue};

use crate::models::Profile;
use crate::profile_parser::profile_to_yaml_mapping;

use super::constants::{
    DEFAULT_WG_DNS_SERVERS, KEY_DIALER_PROXY, KEY_DNS, KEY_INTERFACE_NAME, KEY_NAME, KEY_PROXIES, KEY_TYPE,
    PROXY_GROUP_NAME, RESERVED_PROXY_NAMES,
};
use super::network_match::is_loopback_server;
use super::{insert_str, MihomoConfigInput, DIRECT_PHYS_PROXY_NAME};

pub(super) struct BuiltProxies {
    pub(super) proxies: Vec<YamlValue>,
    pub(super) active_proxy_name: String,
    pub(super) profile_proxy_names: HashMap<String, String>,
}

pub(super) fn effective_physical_interface<'a>(input: &'a MihomoConfigInput<'_>) -> Option<&'a str> {
    if is_loopback_server(&input.profile.server) {
        return None;
    }
    input
        .module_hooks
        .outbound_interface_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub(super) fn should_emit_direct_physical(input: &MihomoConfigInput<'_>) -> bool {
    effective_physical_interface(input).is_some()
}

pub(super) fn build_proxies(input: &MihomoConfigInput<'_>, emit_direct_physical: bool) -> BuiltProxies {
    let iface_override = input
        .module_hooks
        .outbound_interface_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut used_names = HashSet::new();
    let mut proxies = Vec::with_capacity(2 + input.external_profiles.len());
    let mut name_map = HashMap::with_capacity(1 + input.external_profiles.len());

    let active_name = push_profile_proxy(
        input.profile,
        iface_override,
        &mut used_names,
        &mut proxies,
        &mut name_map,
    );

    for ext in input.external_profiles {
        if ext.id == input.profile.id || !is_external_proxy_runnable(ext) {
            continue;
        }
        push_profile_proxy(ext, iface_override, &mut used_names, &mut proxies, &mut name_map);
    }

    if emit_direct_physical {
        if let Some(physical_interface) = effective_physical_interface(input) {
            let mut direct_physical = YamlMapping::new();
            insert_str(
                &mut direct_physical,
                KEY_NAME,
                YamlValue::String(DIRECT_PHYS_PROXY_NAME.to_string()),
            );
            insert_str(&mut direct_physical, KEY_TYPE, YamlValue::String("direct".to_string()));
            insert_str(
                &mut direct_physical,
                KEY_INTERFACE_NAME,
                YamlValue::String(physical_interface.to_string()),
            );
            proxies.push(YamlValue::Mapping(direct_physical));
        }
    }

    BuiltProxies {
        proxies,
        active_proxy_name: active_name,
        profile_proxy_names: name_map,
    }
}

fn push_profile_proxy(
    profile: &Profile,
    iface_override: Option<&str>,
    used_names: &mut HashSet<String>,
    proxies: &mut Vec<YamlValue>,
    name_map: &mut HashMap<String, String>,
) -> String {
    let allocated_name = allocate_unique_proxy_name(profile, used_names);
    // Proxies specifying `dialer-proxy` dial through their underlay proxy rather than directly
    // from a host NIC; omit `interface-name` on chained proxies so mihomo respects `dialer-proxy`.
    let bound_iface = if is_loopback_server(&profile.server) || has_dialer_proxy(profile) {
        None
    } else {
        iface_override
    };
    let mut map = profile_to_yaml_mapping(profile, Some(&allocated_name), bound_iface);
    apply_runtime_proxy_defaults(profile, &mut map);
    proxies.push(YamlValue::Mapping(map));
    name_map.insert(profile.id.as_str().to_string(), allocated_name.clone());
    allocated_name
}

/// Guards inactive `external_profiles` so an incomplete or malformed unused profile cannot
/// cause `mihomo.exe` to reject the entire configuration on startup.
fn is_external_proxy_runnable(profile: &Profile) -> bool {
    let server = profile.server.trim();
    if server.is_empty()
        || server.chars().any(char::is_whitespace)
        || profile.protocol.trim().is_empty()
        || profile.port == 0
    {
        return false;
    }

    let has_non_empty_str = |key: &str| {
        profile
            .extra_fields
            .get(key)
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
    };
    let has_non_empty_token = |key: &str| {
        profile
            .extra_fields
            .get(key)
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| {
                let t = s.trim();
                !t.is_empty() && !t.chars().any(char::is_whitespace)
            })
    };

    match profile.protocol.trim().to_ascii_lowercase().as_str() {
        "vless" | "vmess" => has_non_empty_token("uuid"),
        "hysteria2" | "trojan" => has_non_empty_str("password"),
        "ss" => has_non_empty_str("cipher") && has_non_empty_str("password"),
        "tuic" => has_non_empty_token("uuid") || has_non_empty_str("token"),
        "wireguard" => {
            has_non_empty_token("private-key")
                && has_non_empty_token("public-key")
                && (has_non_empty_str("ip") || has_non_empty_str("ipv6"))
        }
        _ => true,
    }
}

fn allocate_unique_proxy_name(profile: &Profile, used_lower: &mut HashSet<String>) -> String {
    let trimmed = profile.name.trim();
    let mut base = if trimmed.is_empty() {
        format!("{}-{}", profile.protocol, profile.server)
    } else {
        trimmed.to_string()
    };

    if RESERVED_PROXY_NAMES.contains(&base.to_ascii_lowercase().as_str()) {
        base = format!("{base} (node)");
    }

    let mut candidate = base.clone();
    let mut suffix = 2usize;
    while used_lower.contains(&candidate.to_ascii_lowercase()) {
        candidate = format!("{base} ({suffix})");
        suffix += 1;
    }

    used_lower.insert(candidate.to_ascii_lowercase());
    candidate
}

pub(super) fn build_proxy_groups(active_proxy_name: &str) -> YamlValue {
    let mut group = YamlMapping::new();
    insert_str(&mut group, KEY_NAME, YamlValue::String(PROXY_GROUP_NAME.to_string()));
    insert_str(&mut group, KEY_TYPE, YamlValue::String("select".to_string()));
    insert_str(
        &mut group,
        KEY_PROXIES,
        YamlValue::Sequence(vec![YamlValue::String(active_proxy_name.to_string())]),
    );

    YamlValue::Sequence(vec![YamlValue::Mapping(group)])
}

fn has_dialer_proxy(profile: &Profile) -> bool {
    profile
        .extra_fields
        .get(KEY_DIALER_PROXY)
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

fn apply_runtime_proxy_defaults(profile: &Profile, map: &mut YamlMapping) {
    // WireGuard / AmneziaWG proxies imported via raw YAML may omit `remote-dns-resolve`,
    // which causes mihomo to resolve domain destinations through local DNS instead of inside
    // the WireGuard tunnel. Default to `remote-dns-resolve: true` (preserving explicit false).
    if profile.protocol.eq_ignore_ascii_case("wireguard") {
        let remote_dns_key = YamlValue::String("remote-dns-resolve".to_string());
        if !map.contains_key(&remote_dns_key) {
            map.insert(remote_dns_key.clone(), YamlValue::Bool(true));
        }
        if map.get(&remote_dns_key) == Some(&YamlValue::Bool(true)) {
            let dns_key = YamlValue::String(KEY_DNS.to_string());
            let dns_missing_or_empty = match map.get(&dns_key) {
                None | Some(YamlValue::Null) => true,
                Some(YamlValue::Sequence(seq)) => seq.is_empty(),
                _ => false,
            };
            if dns_missing_or_empty {
                map.insert(
                    dns_key,
                    YamlValue::Sequence(
                        DEFAULT_WG_DNS_SERVERS
                            .iter()
                            .map(|s| YamlValue::String((*s).to_string()))
                            .collect(),
                    ),
                );
            }
        }
    }
}
