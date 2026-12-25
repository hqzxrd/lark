//! Ordered routing-rule builder for `mihomo.yaml`.
//! Emits module direct domains, strict/per-app guards, user rules, GeoDB rules, and fallbacks.

use serde_yaml::Value as YamlValue;

use crate::models::{Ipv6Policy, NetworkRule, RuleAction, RuleMatchType};

use super::constants::{
    ACTION_DIRECT, ACTION_REJECT, APP_USER_PREFIX, FALLBACK_PRIVATE_V4_CIDRS, FALLBACK_PRIVATE_V6_CIDRS,
    LISTENER_VPN_APP_STRICT, LISTENER_VPN_STRICT, PROXY_GROUP_NAME, RU_DIRECT_SUFFIXES,
};
use super::dns::collect_valid_top_priority_domains;
use super::listeners::is_safe_app_rule_id;
use super::network_match::{
    normalize_domain_suffix, rule_uses_public_direct, validate_and_normalize_ipv4_cidr,
    validate_and_normalize_ipv6_cidr,
};
use super::{GeoDbStatus, MihomoConfigInput, DIRECT_PHYS_PROXY_NAME};

pub(super) struct RuleBuildOptions {
    pub(super) effective_ipv6: bool,
    pub(super) geo_db: GeoDbStatus,
    pub(super) use_direct_physical: bool,
}

pub(super) fn build_rules(input: &MihomoConfigInput<'_>, options: RuleBuildOptions) -> YamlValue {
    let mut rules: Vec<YamlValue> = Vec::new();
    let public_direct_target = if options.use_direct_physical {
        DIRECT_PHYS_PROXY_NAME
    } else {
        ACTION_DIRECT
    };

    // 1. Optional module top-priority direct domains (above strict listener and RU -> Direct).
    // Always use built-in `DIRECT` (OS routing table) so third-party VPN intranet domains route
    // through the virtual adapter rather than `DIRECT-PHYS`.
    for domain in collect_valid_top_priority_domains(&input.module_hooks.top_priority_direct_domains) {
        rules.push(YamlValue::String(format!("DOMAIN-SUFFIX,{domain},{ACTION_DIRECT}")));
    }

    let has_app_strict_listener =
        input.app_strict_port.is_some() && input.app_rules.iter().any(|r| r.enabled && r.kill_switch);

    append_pre_strict_reject_rules(&mut rules, input, options.effective_ipv6, has_app_strict_listener);

    // 3. Strict Kill-Switch listeners always go through PROXY (above user rules & RU -> Direct).
    rules.push(YamlValue::String(format!(
        "IN-NAME,{LISTENER_VPN_STRICT},{PROXY_GROUP_NAME}"
    )));
    if has_app_strict_listener {
        rules.push(YamlValue::String(format!(
            "IN-NAME,{LISTENER_VPN_APP_STRICT},{PROXY_GROUP_NAME}"
        )));
    }

    // 4. User-defined network rules in declared order.
    for rule in input.network_rules {
        if !rule.enabled {
            continue;
        }
        if let Some(rendered) = format_network_rule(rule, options.use_direct_physical) {
            rules.push(YamlValue::String(rendered));
        }
    }

    // 4b. Under `RejectWhenUnsupported` when active profile has no IPv6, fast-reject all
    // remaining unmatched IPv6 traffic before private/RU/MATCH rules.
    if !options.effective_ipv6 && input.settings.ipv6_policy != Ipv6Policy::ForceReject {
        rules.push(YamlValue::String(format!("IP-CIDR6,::/0,{ACTION_REJECT},no-resolve")));
    }

    append_private_lan_rules(&mut rules, options.effective_ipv6, options.geo_db);

    if input.settings.ru_direct {
        append_ru_direct_rules(&mut rules, options.geo_db, public_direct_target);
    }

    // 7. Catch-all route through PROXY.
    rules.push(YamlValue::String(format!("MATCH,{PROXY_GROUP_NAME}")));

    YamlValue::Sequence(rules)
}

fn append_pre_strict_reject_rules(
    rules: &mut Vec<YamlValue>,
    input: &MihomoConfigInput<'_>,
    effective_ipv6: bool,
    has_app_strict_listener: bool,
) {
    // 2. Fast-reject IPv6 when disabled so Happy Eyeballs falls back to IPv4 immediately.
    // - Under `ForceReject`, reject ALL IPv6 globally above user rules.
    // - Under `RejectWhenUnsupported`, reject IPv6 unconditionally for strict Kill-Switch
    //   listeners above user rules (preventing KS bypass via user `IpCidr6` rules), while
    //   placing the global `IP-CIDR6,::/0,REJECT,no-resolve` right after user rules so explicit
    //   user `IpCidr6` rules remain reachable for non-KS traffic.
    if !effective_ipv6 {
        if input.settings.ipv6_policy == Ipv6Policy::ForceReject {
            rules.push(YamlValue::String(format!("IP-CIDR6,::/0,{ACTION_REJECT},no-resolve")));
        } else {
            rules.push(YamlValue::String(format!(
                "AND,((IN-NAME,{LISTENER_VPN_STRICT}),(IP-CIDR6,::/0)),{ACTION_REJECT}"
            )));
            if has_app_strict_listener {
                rules.push(YamlValue::String(format!(
                    "AND,((IN-NAME,{LISTENER_VPN_APP_STRICT}),(IP-CIDR6,::/0)),{ACTION_REJECT}"
                )));
            }
        }
    }

    // 2b. Fast-reject HTTP/3 QUIC (UDP/443) so browsers use crisp TCP HTTP/2 instead of
    // stalling 3-5s on large QUIC packets over MTU 1280 tunnels (Discord voice/games unaffected).
    if input.settings.block_quic {
        rules.push(YamlValue::String(format!(
            "AND,((NETWORK,UDP),(DST-PORT,443)),{ACTION_REJECT}"
        )));
    }

    // 2c. Per-app `tcp_only` rules: ProxiFyre still captures BOTH TCP & UDP so UDP never leaks
    // directly to the ISP; mihomo cleanly rejects UDP packets tagged with `app:<rule.id>`.
    for app_rule in input.app_rules.iter().filter(|r| r.enabled && r.tcp_only) {
        let rule_id = app_rule.id.as_str().trim();
        if !is_safe_app_rule_id(rule_id) {
            continue;
        }
        rules.push(YamlValue::String(format!(
            "AND,((IN-USER,{APP_USER_PREFIX}{rule_id}),(NETWORK,UDP)),{ACTION_REJECT}"
        )));
    }
}

fn append_private_lan_rules(rules: &mut Vec<YamlValue>, effective_ipv6: bool, geo_db: GeoDbStatus) {
    // 5. Private LAN ranges always bypass VPN via OS routing table (`DIRECT`, never `DIRECT-PHYS`)
    // so loopback, LAN, Docker/WSL, and split-tunnel RFC1918 subnets stay reachable.
    if geo_db.has_any_geoip() {
        rules.push(YamlValue::String(format!("GEOIP,private,{ACTION_DIRECT},no-resolve")));
        return;
    }

    for cidr in FALLBACK_PRIVATE_V4_CIDRS {
        rules.push(YamlValue::String(format!("IP-CIDR,{cidr},{ACTION_DIRECT},no-resolve")));
    }
    if effective_ipv6 {
        for cidr6 in FALLBACK_PRIVATE_V6_CIDRS {
            rules.push(YamlValue::String(format!(
                "IP-CIDR6,{cidr6},{ACTION_DIRECT},no-resolve"
            )));
        }
    }
}

fn append_ru_direct_rules(rules: &mut Vec<YamlValue>, geo_db: GeoDbStatus, public_direct_target: &str) {
    // 6. Independent RU -> Direct bypass rules (bound to `DIRECT-PHYS` when physical adapter
    // binding is active so third-party VPNs cannot hijack Russian direct traffic).
    for suffix in RU_DIRECT_SUFFIXES {
        rules.push(YamlValue::String(format!(
            "DOMAIN-SUFFIX,{suffix},{public_direct_target}"
        )));
    }
    if geo_db.has_geosite {
        rules.push(YamlValue::String(format!("GEOSITE,category-ru,{public_direct_target}")));
    }
    if geo_db.has_any_geoip() {
        rules.push(YamlValue::String(format!("GEOIP,RU,{public_direct_target},no-resolve")));
    }
}

fn format_network_rule(rule: &NetworkRule, use_direct_physical: bool) -> Option<String> {
    let raw_val = rule.value.trim();
    if raw_val.is_empty() || raw_val.contains(',') || raw_val.chars().any(|c| c.is_control()) {
        return None;
    }

    let action = match rule.action {
        RuleAction::Direct => {
            if use_direct_physical && rule_uses_public_direct(rule) {
                DIRECT_PHYS_PROXY_NAME
            } else {
                ACTION_DIRECT
            }
        }
        RuleAction::Proxy => PROXY_GROUP_NAME,
        RuleAction::Block => ACTION_REJECT,
    };

    let line = match rule.match_type {
        RuleMatchType::Domain => format!("DOMAIN,{raw_val},{action}"),
        RuleMatchType::DomainSuffix => {
            let suffix = normalize_domain_suffix(raw_val);
            if suffix.is_empty() {
                return None;
            }
            format!("DOMAIN-SUFFIX,{suffix},{action}")
        }
        RuleMatchType::DomainKeyword => format!("DOMAIN-KEYWORD,{raw_val},{action}"),
        RuleMatchType::IpCidr => {
            let cidr = validate_and_normalize_ipv4_cidr(raw_val)?;
            format!("IP-CIDR,{cidr},{action},no-resolve")
        }
        RuleMatchType::IpCidr6 => {
            let cidr = validate_and_normalize_ipv6_cidr(raw_val)?;
            format!("IP-CIDR6,{cidr},{action},no-resolve")
        }
    };

    Some(line)
}
