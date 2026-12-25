//! Top-level orchestrator assembling `mihomo.yaml` sections and returning allocated proxy names.
//! Adapts GeoDB rules and optional Protected DNS settings without mutating input state.

use std::collections::HashSet;

use serde_yaml::{Mapping as YamlMapping, Number as YamlNumber, Value as YamlValue};

use crate::error::{AppError, AppResult};
use crate::models::{Ipv6Policy, Profile};
use crate::profile_parser::ensure_quoted_short_id_lines;

use super::constants::{
    KEY_DNS, KEY_IPV6, KEY_LISTENERS, KEY_PROXIES, KEY_PROXY_GROUPS, KEY_RULES, KEY_SNIFFER, LOOPBACK_IPV4,
};
use super::dns::{build_dns, DnsBuildOptions};
use super::insert_str;
use super::listeners::{build_listeners, build_sniffer};
use super::proxies::{build_proxies, build_proxy_groups, should_emit_direct_physical};
use super::rules::{build_rules, RuleBuildOptions};
use super::types::{GeneratedMihomoConfig, GeoDbStatus, MihomoConfigInput, ProtectedDnsMode};

/// Generates the complete runtime `mihomo.yaml` configuration along with the mapping from
/// `Profile::id` to the exact allocated proxy `name` inside mihomo.
pub fn generate_mihomo_config(input: &MihomoConfigInput<'_>) -> AppResult<GeneratedMihomoConfig> {
    generate_mihomo_config_with_geodb(input, GeoDbStatus::all_present())
}

/// Generates the complete runtime `mihomo.yaml` configuration while adapting GeoIP / GeoSite
/// rules and `geodata-mode` to the actual Geo database files available on disk.
pub fn generate_mihomo_config_with_geodb(
    input: &MihomoConfigInput<'_>,
    geo_db: GeoDbStatus,
) -> AppResult<GeneratedMihomoConfig> {
    generate_mihomo_config_with_options(input, geo_db, ProtectedDnsMode::Disabled)
}

/// Generates the complete runtime `mihomo.yaml` configuration with optional Protected DNS
/// (`127.0.0.1:53` encrypted DoH resolver with `enhanced-mode: normal` and `respect-rules: true`).
pub fn generate_mihomo_config_with_options(
    input: &MihomoConfigInput<'_>,
    geo_db: GeoDbStatus,
    protected_dns: ProtectedDnsMode,
) -> AppResult<GeneratedMihomoConfig> {
    validate_config_input(input)?;

    let effective_ipv6 = compute_effective_ipv6(input.settings.ipv6_policy, input.profile);
    let log_level = normalize_log_level(&input.settings.log_level);
    let use_direct_physical = should_emit_direct_physical(input);

    let mut root = build_root_settings(input, effective_ipv6, log_level, geo_db);
    // Always enable mihomo's internal encrypted DoH resolver so sniffed `DIRECT` / `DIRECT-PHYS`
    // domains and domain-based VPN server hostnames never leak over plaintext OS UDP:53.
    insert_str(
        &mut root,
        KEY_DNS,
        build_dns(
            input,
            DnsBuildOptions {
                effective_ipv6,
                geo_db,
                use_direct_physical,
                protected_dns,
            },
        ),
    );
    insert_str(&mut root, KEY_LISTENERS, build_listeners(input));
    insert_str(&mut root, KEY_SNIFFER, build_sniffer());

    let built_proxies = build_proxies(input, use_direct_physical);
    insert_str(&mut root, KEY_PROXIES, YamlValue::Sequence(built_proxies.proxies));
    insert_str(
        &mut root,
        KEY_PROXY_GROUPS,
        build_proxy_groups(&built_proxies.active_proxy_name),
    );
    insert_str(
        &mut root,
        KEY_RULES,
        build_rules(
            input,
            RuleBuildOptions {
                effective_ipv6,
                geo_db,
                use_direct_physical,
            },
        ),
    );

    let raw_yaml = serde_yaml::to_string(&YamlValue::Mapping(root))
        .map_err(|e| AppError::ConfigGeneration(format!("Failed to serialize mihomo YAML: {e}")))?;

    Ok(GeneratedMihomoConfig {
        yaml: ensure_quoted_short_id_lines(&raw_yaml),
        active_proxy_name: built_proxies.active_proxy_name,
        profile_proxy_names: built_proxies.profile_proxy_names,
    })
}

fn build_root_settings(
    input: &MihomoConfigInput<'_>,
    effective_ipv6: bool,
    log_level: &str,
    geo_db: GeoDbStatus,
) -> YamlMapping {
    let mut root = YamlMapping::new();
    set_u16(&mut root, "mixed-port", 0);
    set_bool(&mut root, "allow-lan", false);
    set_str(&mut root, "bind-address", LOOPBACK_IPV4);
    set_str(&mut root, "mode", "rule");
    set_str(&mut root, "log-level", log_level);
    set_bool(&mut root, KEY_IPV6, effective_ipv6);
    set_bool(&mut root, "unified-delay", true);
    set_bool(&mut root, "geo-auto-update", false);
    if !geo_db.has_mmdb && geo_db.has_geoip_dat {
        set_bool(&mut root, "geodata-mode", true);
    }
    let mut profile_section = YamlMapping::new();
    set_bool(&mut profile_section, "store-selected", false);
    insert_str(&mut root, "profile", YamlValue::Mapping(profile_section));
    set_str(&mut root, "find-process-mode", "strict");
    set_str(
        &mut root,
        "external-controller",
        format!("{LOOPBACK_IPV4}:{}", input.api_port),
    );
    set_str(&mut root, "secret", input.api_secret);
    root
}

fn set_str(map: &mut YamlMapping, key: &str, value: impl Into<String>) {
    insert_str(map, key, YamlValue::String(value.into()));
}

fn set_bool(map: &mut YamlMapping, key: &str, value: bool) {
    insert_str(map, key, YamlValue::Bool(value));
}

fn set_u16(map: &mut YamlMapping, key: &str, value: u16) {
    insert_str(map, key, YamlValue::Number(YamlNumber::from(value)));
}

fn validate_config_input(input: &MihomoConfigInput<'_>) -> AppResult<()> {
    if input.profile.protocol.trim().is_empty() {
        return Err(AppError::ConfigGeneration(
            "Active profile protocol cannot be empty".to_string(),
        ));
    }
    if input.profile.server.trim().is_empty() {
        return Err(AppError::ConfigGeneration(
            "Active profile server cannot be empty".to_string(),
        ));
    }
    if input.profile.port == 0 {
        return Err(AppError::ConfigGeneration(
            "Active profile port must be non-zero".to_string(),
        ));
    }
    if input.settings.standard_port == 0 || input.settings.strict_port == 0 {
        return Err(AppError::ConfigGeneration(
            "Listener ports must be non-zero".to_string(),
        ));
    }
    if input.settings.standard_port == input.settings.strict_port {
        return Err(AppError::ConfigGeneration(
            "standard_port and strict_port must be distinct".to_string(),
        ));
    }
    if input.api_port == 0 {
        return Err(AppError::ConfigGeneration(
            "Controller api_port must be non-zero".to_string(),
        ));
    }
    let mut used_ports = HashSet::new();
    for port in [
        Some(input.settings.standard_port),
        Some(input.settings.strict_port),
        Some(input.api_port),
        input.app_standard_port,
        input.app_strict_port,
    ]
    .into_iter()
    .flatten()
    {
        if port == 0 {
            return Err(AppError::ConfigGeneration(
                "Internal listener port must be non-zero".to_string(),
            ));
        }
        if !used_ports.insert(port) {
            return Err(AppError::ConfigGeneration(format!(
                "Duplicate listener/controller port {port}"
            )));
        }
    }
    Ok(())
}

fn compute_effective_ipv6(policy: Ipv6Policy, profile: &Profile) -> bool {
    match policy {
        Ipv6Policy::Enable => true,
        Ipv6Policy::ForceReject => false,
        Ipv6Policy::RejectWhenUnsupported => profile.supports_ipv6,
    }
}

fn normalize_log_level(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "silent" => "silent",
        "error" => "error",
        "warn" | "warning" => "warning",
        "debug" => "debug",
        _ => "info",
    }
}
