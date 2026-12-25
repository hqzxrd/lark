//! DNS section builder for `mihomo.yaml`, including optional `127.0.0.1:53` Protected DNS mode.
//! Preserves split-DNS policy for intranet/module direct domains and GeoDB-aware fallbacks.

use std::collections::HashSet;
use std::net::IpAddr;

use serde_yaml::{Mapping as YamlMapping, Value as YamlValue};

use super::constants::{
    ACTION_DIRECT, DNS_LISTEN_ADDR, DOH_RU_FALLBACK_URL, DOH_RU_YANDEX_URL, DOH_UPSTREAMS, DOT_UPSTREAMS, KEY_ENABLE,
    KEY_IPV6, KEY_LISTEN, RU_POLICY_KEY_SUFFIX_ONLY, RU_POLICY_KEY_WITH_GEOSITE,
};
use super::network_match::normalize_domain_suffix;
use super::{insert_str, GeoDbStatus, MihomoConfigInput, ProtectedDnsMode, DIRECT_PHYS_PROXY_NAME};

pub(super) struct DnsBuildOptions {
    pub(super) effective_ipv6: bool,
    pub(super) geo_db: GeoDbStatus,
    pub(super) use_direct_physical: bool,
    pub(super) protected_dns: ProtectedDnsMode,
}

pub(super) fn collect_valid_top_priority_domains(raw_domains: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw_domain in raw_domains {
        let domain = normalize_domain_suffix(raw_domain);
        if domain.is_empty()
            || domain.contains(',')
            || domain.chars().any(|c| c.is_control() || c.is_whitespace())
            || !seen.insert(domain.to_ascii_lowercase())
        {
            continue;
        }
        out.push(domain);
    }
    out
}

pub(super) fn build_dns(input: &MihomoConfigInput<'_>, options: DnsBuildOptions) -> YamlValue {
    let direct_suffix = if options.use_direct_physical {
        format!("#{DIRECT_PHYS_PROXY_NAME}")
    } else {
        String::new()
    };

    let mut dns = YamlMapping::new();
    insert_str(&mut dns, KEY_ENABLE, YamlValue::Bool(true));
    if options.protected_dns.is_enabled() {
        insert_str(&mut dns, KEY_LISTEN, YamlValue::String(DNS_LISTEN_ADDR.to_string()));
    }
    insert_str(&mut dns, KEY_IPV6, YamlValue::Bool(options.effective_ipv6));
    // Always use `normal` (real IPs), never `fake-ip`: OS-wide Dnscache is shared with
    // unproxied apps that connect directly without entering mihomo.
    insert_str(&mut dns, "enhanced-mode", YamlValue::String("normal".to_string()));
    insert_str(&mut dns, "respect-rules", YamlValue::Bool(true));

    let mut fallback_filter = YamlMapping::new();
    insert_str(&mut fallback_filter, "geoip", YamlValue::Bool(false));
    insert_str(&mut fallback_filter, "geosite", YamlValue::Sequence(Vec::new()));
    insert_str(&mut dns, "fallback-filter", YamlValue::Mapping(fallback_filter));

    let dot_direct: Vec<YamlValue> = DOT_UPSTREAMS
        .iter()
        .map(|url| YamlValue::String(format!("{url}{direct_suffix}")))
        .collect();
    let doh_direct: Vec<YamlValue> = DOH_UPSTREAMS
        .iter()
        .map(|url| YamlValue::String(format!("{url}{direct_suffix}")))
        .collect();
    let doh_proxied: Vec<YamlValue> = DOH_UPSTREAMS
        .iter()
        .map(|url| YamlValue::String((*url).to_string()))
        .collect();
    insert_str(&mut dns, "default-nameserver", YamlValue::Sequence(dot_direct));
    insert_str(
        &mut dns,
        "proxy-server-nameserver",
        YamlValue::Sequence(doh_direct.clone()),
    );
    insert_str(&mut dns, "direct-nameserver", YamlValue::Sequence(doh_direct));
    insert_str(&mut dns, "nameserver", YamlValue::Sequence(doh_proxied));

    let policy = build_nameserver_policy(input, options.geo_db, &direct_suffix);
    if !policy.is_empty() {
        insert_str(&mut dns, "nameserver-policy", YamlValue::Mapping(policy));
    }

    YamlValue::Mapping(dns)
}

fn format_dns_ip_direct(raw: &str) -> Option<String> {
    let ip: IpAddr = raw.trim().parse().ok()?;
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return None;
    }
    match ip {
        IpAddr::V4(v4) => Some(format!("{v4}#{ACTION_DIRECT}")),
        IpAddr::V6(v6) => {
            if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                return None;
            }
            Some(format!("[{v6}]#{ACTION_DIRECT}"))
        }
    }
}

fn build_nameserver_policy(input: &MihomoConfigInput<'_>, geo_db: GeoDbStatus, direct_suffix: &str) -> YamlMapping {
    let mut policy = YamlMapping::new();

    // Preserve split-horizon module top-priority direct domains using dynamically
    // discovered module DNS servers (routed via OS `DIRECT`, never looping into `127.0.0.1:53`).
    // When a module explicitly specifies `top_priority_dns_domains` (e.g. private module domains
    // excluding public auth domains), only those domains are directed to module DNS servers.
    let dns_policy_source = input
        .module_hooks
        .top_priority_dns_domains
        .as_deref()
        .unwrap_or(&input.module_hooks.top_priority_direct_domains);
    let top_domains = collect_valid_top_priority_domains(dns_policy_source);
    let mut top_dns_seen = HashSet::new();
    let top_dns: Vec<YamlValue> = input
        .module_hooks
        .top_priority_direct_dns_servers
        .iter()
        .filter_map(|raw| format_dns_ip_direct(raw))
        .filter(|entry| top_dns_seen.insert(entry.to_ascii_lowercase()))
        .map(YamlValue::String)
        .collect();
    if !top_domains.is_empty() && !top_dns.is_empty() {
        let top_key = top_domains
            .iter()
            .map(|d| format!("+.{d}"))
            .collect::<Vec<_>>()
            .join(",");
        insert_str(&mut policy, &top_key, YamlValue::Sequence(top_dns));
    }

    if input.settings.ru_direct {
        let ru_key = if geo_db.has_geosite {
            RU_POLICY_KEY_WITH_GEOSITE
        } else {
            RU_POLICY_KEY_SUFFIX_ONLY
        };
        insert_str(
            &mut policy,
            ru_key,
            YamlValue::Sequence(vec![
                YamlValue::String(format!("{DOH_RU_YANDEX_URL}{direct_suffix}")),
                YamlValue::String(format!("{DOH_RU_FALLBACK_URL}{direct_suffix}")),
            ]),
        );
    }

    policy
}
