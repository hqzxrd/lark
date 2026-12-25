//! Pure domain, CIDR, loopback, and network-rule matching helpers shared across config generation.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::models::{NetworkRule, RuleAction, RuleMatchType};

use super::constants::{KEYWORD_LOCAL_SUFFIXES, LOCAL_OR_INTRANET_DOMAIN_SUFFIXES, NON_PUBLIC_V4, NON_PUBLIC_V6};

pub fn is_loopback_server(server: &str) -> bool {
    let trimmed = server.trim().trim_matches(['[', ']']);
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

pub fn normalize_domain_suffix(raw: &str) -> String {
    let mut s = raw.trim();
    while let Some(stripped) = s
        .strip_prefix("*.")
        .or_else(|| s.strip_prefix("+."))
        .or_else(|| s.strip_prefix('.'))
    {
        s = stripped;
    }
    let trimmed = s.trim();
    if matches!(trimmed, "*" | "+") {
        String::new()
    } else {
        trimmed.to_string()
    }
}

pub fn validate_and_normalize_ipv4_cidr(raw: &str) -> Option<String> {
    if let Some((ip_str, prefix_str)) = raw.split_once('/') {
        let ip = ip_str.trim().parse::<Ipv4Addr>().ok()?;
        let prefix = prefix_str.trim().parse::<u8>().ok()?;
        (prefix <= 32).then(|| format!("{ip}/{prefix}"))
    } else {
        let ip = raw.trim().parse::<Ipv4Addr>().ok()?;
        Some(format!("{ip}/32"))
    }
}

pub fn validate_and_normalize_ipv6_cidr(raw: &str) -> Option<String> {
    if let Some((ip_str, prefix_str)) = raw.split_once('/') {
        let ip = ip_str.trim().parse::<Ipv6Addr>().ok()?;
        let prefix = prefix_str.trim().parse::<u8>().ok()?;
        (prefix <= 128).then(|| format!("{ip}/{prefix}"))
    } else {
        let ip = raw.trim().parse::<Ipv6Addr>().ok()?;
        Some(format!("{ip}/128"))
    }
}

pub(super) fn rule_uses_public_direct(rule: &NetworkRule) -> bool {
    if !rule.enabled || !matches!(rule.action, RuleAction::Direct) {
        return false;
    }
    let raw_val = rule.value.trim();
    if raw_val.is_empty() || raw_val.contains(',') || raw_val.chars().any(|c| c.is_control()) {
        return false;
    }
    match rule.match_type {
        RuleMatchType::Domain => !is_local_or_intranet_domain(raw_val),
        RuleMatchType::DomainKeyword => !is_local_or_intranet_keyword(raw_val),
        RuleMatchType::DomainSuffix => {
            let norm = normalize_domain_suffix(raw_val);
            !norm.is_empty() && !is_local_or_intranet_domain(&norm)
        }
        RuleMatchType::IpCidr => {
            parse_normalized_ipv4_cidr(raw_val).is_some_and(|(ip, prefix)| !ipv4_cidr_overlaps_non_public(ip, prefix))
        }
        RuleMatchType::IpCidr6 => {
            parse_normalized_ipv6_cidr(raw_val).is_some_and(|(ip, prefix)| !ipv6_cidr_overlaps_non_public(ip, prefix))
        }
    }
}

fn parse_normalized_ipv4_cidr(raw: &str) -> Option<(Ipv4Addr, u8)> {
    let cidr = validate_and_normalize_ipv4_cidr(raw)?;
    let (ip_s, pfx_s) = cidr.split_once('/')?;
    Some((ip_s.parse::<Ipv4Addr>().ok()?, pfx_s.parse::<u8>().ok()?))
}

fn parse_normalized_ipv6_cidr(raw: &str) -> Option<(Ipv6Addr, u8)> {
    let cidr = validate_and_normalize_ipv6_cidr(raw)?;
    let (ip_s, pfx_s) = cidr.split_once('/')?;
    Some((ip_s.parse::<Ipv6Addr>().ok()?, pfx_s.parse::<u8>().ok()?))
}

fn is_local_or_intranet_domain(raw: &str) -> bool {
    let norm = normalize_domain_suffix(raw);
    let lower = norm.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() || !lower.contains('.') {
        return true;
    }
    LOCAL_OR_INTRANET_DOMAIN_SUFFIXES
        .iter()
        .any(|&sfx| lower == sfx || lower.ends_with(&format!(".{sfx}")))
}

fn is_local_or_intranet_keyword(raw: &str) -> bool {
    let lower = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() || lower == "localhost" {
        return true;
    }
    KEYWORD_LOCAL_SUFFIXES.iter().any(|sfx| lower.ends_with(sfx))
}

fn ipv4_cidrs_overlap(a_ip: Ipv4Addr, a_prefix: u8, b_ip: Ipv4Addr, b_prefix: u8) -> bool {
    let min_prefix = a_prefix.min(b_prefix);
    if min_prefix == 0 {
        return true;
    }
    let mask = !0u32 << (32 - u32::from(min_prefix));
    (u32::from(a_ip) & mask) == (u32::from(b_ip) & mask)
}

fn ipv4_cidr_overlaps_non_public(ip: Ipv4Addr, prefix: u8) -> bool {
    NON_PUBLIC_V4
        .iter()
        .any(|&(net, pfx)| ipv4_cidrs_overlap(ip, prefix, net, pfx))
}

fn ipv6_cidrs_overlap(a_ip: Ipv6Addr, a_prefix: u8, b_ip: Ipv6Addr, b_prefix: u8) -> bool {
    let min_prefix = a_prefix.min(b_prefix);
    if min_prefix == 0 {
        return true;
    }
    let mask = !0u128 << (128 - u32::from(min_prefix));
    (u128::from(a_ip) & mask) == (u128::from(b_ip) & mask)
}

fn ipv6_cidr_overlaps_non_public(ip: Ipv6Addr, prefix: u8) -> bool {
    NON_PUBLIC_V6
        .iter()
        .any(|&(net, pfx)| ipv6_cidrs_overlap(ip, prefix, net, pfx))
}
