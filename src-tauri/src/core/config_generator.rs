use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use serde_yaml::{Mapping as YamlMapping, Number as YamlNumber, Value as YamlValue};

use crate::core::error::{AppError, AppResult};
use crate::core::models::{
    AppRule, AppSettings, Ipv6Policy, NetworkRule, Profile, RuleAction, RuleMatchType,
};
use crate::core::profile_parser::{ensure_quoted_short_id_lines, profile_to_yaml_mapping};
use crate::modules::ModuleHooksSnapshot;

pub const DIRECT_PHYS_PROXY_NAME: &str = "DIRECT-PHYS";

const RESERVED_PROXY_NAMES: &[&str] = &[
    "direct",
    "direct-phys",
    "reject",
    "reject-drop",
    "pass",
    "compatible",
    "proxy",
    ".",
    "..",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GeoDbStatus {
    pub has_geosite: bool,
    pub has_mmdb: bool,
    pub has_geoip_dat: bool,
}

impl GeoDbStatus {
    pub const fn all_present() -> Self {
        Self {
            has_geosite: true,
            has_mmdb: true,
            has_geoip_dat: true,
        }
    }

    pub const fn has_any_geoip(self) -> bool {
        self.has_mmdb || self.has_geoip_dat
    }
}

impl Default for GeoDbStatus {
    fn default() -> Self {
        Self::all_present()
    }
}

#[derive(Debug, Clone)]
pub struct MihomoConfigInput<'a> {
    pub profile: &'a Profile,
    pub settings: &'a AppSettings,
    pub app_rules: &'a [AppRule],
    pub network_rules: &'a [NetworkRule],
    pub module_hooks: &'a ModuleHooksSnapshot,
    pub api_port: u16,
    /// Dedicated internal loopback SOCKS5 port for authenticated ProxiFyre standard rules
    /// (`IN-USER` tagging), keeping user-facing `10808` completely auth-free.
    pub app_standard_port: Option<u16>,
    /// Dedicated internal loopback SOCKS5 port for authenticated ProxiFyre strict (Kill-Switch)
    /// rules, keeping user-facing `10809` completely auth-free.
    pub app_strict_port: Option<u16>,
    pub api_secret: &'a str,
    pub session_auth_password: &'a str,
    pub external_profiles: &'a [Profile],
}

#[derive(Debug, Clone)]
pub struct GeneratedMihomoConfig {
    pub yaml: String,
    pub active_proxy_name: String,
    /// Maps each included `Profile::id` to its deduplicated proxy `name` emitted in `mihomo.yaml`.
    pub profile_proxy_names: HashMap<String, String>,
}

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
    generate_mihomo_config_with_options(input, geo_db, false)
}

/// Generates the complete runtime `mihomo.yaml` configuration with optional Protected DNS
/// (`127.0.0.1:53` encrypted DoH resolver with `enhanced-mode: normal` and `respect-rules: true`).
pub fn generate_mihomo_config_with_options(
    input: &MihomoConfigInput<'_>,
    geo_db: GeoDbStatus,
    enable_protected_dns: bool,
) -> AppResult<GeneratedMihomoConfig> {
    validate_config_input(input)?;

    let effective_ipv6 = compute_effective_ipv6(input.settings.ipv6_policy, input.profile);
    let log_level = normalize_log_level(&input.settings.log_level);

    let mut root = YamlMapping::new();
    insert_str(&mut root, "mixed-port", YamlValue::Number(YamlNumber::from(0)));
    insert_str(&mut root, "allow-lan", YamlValue::Bool(false));
    insert_str(
        &mut root,
        "bind-address",
        YamlValue::String("127.0.0.1".to_string()),
    );
    insert_str(&mut root, "mode", YamlValue::String("rule".to_string()));
    insert_str(
        &mut root,
        "log-level",
        YamlValue::String(log_level.to_string()),
    );
    insert_str(&mut root, "ipv6", YamlValue::Bool(effective_ipv6));
    insert_str(&mut root, "unified-delay", YamlValue::Bool(true));
    insert_str(&mut root, "geo-auto-update", YamlValue::Bool(false));
    if !geo_db.has_mmdb && geo_db.has_geoip_dat {
        insert_str(&mut root, "geodata-mode", YamlValue::Bool(true));
    }
    let mut profile_section = YamlMapping::new();
    insert_str(&mut profile_section, "store-selected", YamlValue::Bool(false));
    insert_str(&mut root, "profile", YamlValue::Mapping(profile_section));
    insert_str(
        &mut root,
        "find-process-mode",
        YamlValue::String("strict".to_string()),
    );
    insert_str(
        &mut root,
        "external-controller",
        YamlValue::String(format!("127.0.0.1:{}", input.api_port)),
    );
    insert_str(
        &mut root,
        "secret",
        YamlValue::String(input.api_secret.to_string()),
    );

    let use_direct_phys = should_emit_direct_phys(input);

    // Always enable mihomo's internal encrypted DoH resolver so sniffed `DIRECT` / `DIRECT-PHYS`
    // domains and domain-based VPN server hostnames never leak over plaintext OS UDP:53.
    // Bind `127.0.0.1:53` only when OS-wide Protected DNS (NRPT) is active.
    insert_str(
        &mut root,
        "dns",
        build_dns(
            input,
            effective_ipv6,
            geo_db,
            use_direct_phys,
            enable_protected_dns,
        ),
    );

    insert_str(&mut root, "listeners", build_listeners(input));
    insert_str(&mut root, "sniffer", build_sniffer());

    let (proxies_seq, active_proxy_name, profile_proxy_names) =
        build_proxies(input, use_direct_phys);
    insert_str(&mut root, "proxies", YamlValue::Sequence(proxies_seq));
    insert_str(&mut root, "proxy-groups", build_proxy_groups(&active_proxy_name));
    insert_str(
        &mut root,
        "rules",
        build_rules(input, effective_ipv6, geo_db, use_direct_phys),
    );

    let raw_yaml = serde_yaml::to_string(&YamlValue::Mapping(root))
        .map_err(|e| AppError::ConfigGeneration(format!("Failed to serialize mihomo YAML: {e}")))?;

    Ok(GeneratedMihomoConfig {
        yaml: ensure_quoted_short_id_lines(&raw_yaml),
        active_proxy_name,
        profile_proxy_names,
    })
}

/// Generates the complete runtime `mihomo.yaml` configuration from Lark's domain models
/// and active optional module hooks.
pub fn generate_mihomo_yaml(input: &MihomoConfigInput<'_>) -> AppResult<String> {
    generate_mihomo_config(input).map(|cfg| cfg.yaml)
}

pub fn generate_mihomo_yaml_with_geodb(
    input: &MihomoConfigInput<'_>,
    geo_db: GeoDbStatus,
) -> AppResult<String> {
    generate_mihomo_config_with_geodb(input, geo_db).map(|cfg| cfg.yaml)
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

fn build_listeners(input: &MihomoConfigInput<'_>) -> YamlValue {
    let standard_users = collect_listener_users(input.app_rules, false, input.session_auth_password);
    let strict_users = collect_listener_users(input.app_rules, true, input.session_auth_password);

    // Public local ports (`10808` / `10809`) remain auth-free mixed proxies so manual apps
    // (curl, Telegram, etc.) work cleanly and browsers never pop up HTTP 407 auth dialogs.
    let standard = build_single_listener(
        "vpn-standard",
        "mixed",
        input.settings.standard_port,
        Vec::new(),
    );
    let strict = build_single_listener(
        "vpn-strict",
        "mixed",
        input.settings.strict_port,
        Vec::new(),
    );

    let mut listeners = vec![YamlValue::Mapping(standard), YamlValue::Mapping(strict)];

    // Dedicated internal SOCKS5 listeners with `users:` auth (and no `skip-auth-prefixes`)
    // are used exclusively by ProxiFyre to tag per-app connections via `IN-USER`.
    if !standard_users.is_empty() {
        if let Some(port) = input.app_standard_port {
            listeners.push(YamlValue::Mapping(build_single_listener(
                "vpn-app-standard",
                "socks",
                port,
                standard_users,
            )));
        }
    }
    if !strict_users.is_empty() {
        if let Some(port) = input.app_strict_port {
            listeners.push(YamlValue::Mapping(build_single_listener(
                "vpn-app-strict",
                "socks",
                port,
                strict_users,
            )));
        }
    }

    YamlValue::Sequence(listeners)
}

fn is_safe_app_rule_id(id: &str) -> bool {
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
        let id = rule.id.trim();
        if !is_safe_app_rule_id(id) || !seen_ids.insert(id.to_string()) {
            continue;
        }
        let mut entry = YamlMapping::new();
        insert_str(
            &mut entry,
            "username",
            YamlValue::String(format!("app:{id}")),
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

fn build_single_listener(
    name: &str,
    listener_type: &str,
    port: u16,
    users: Vec<YamlValue>,
) -> YamlMapping {
    let mut listener = YamlMapping::new();
    insert_str(&mut listener, "name", YamlValue::String(name.to_string()));
    insert_str(
        &mut listener,
        "type",
        YamlValue::String(listener_type.to_string()),
    );
    insert_str(
        &mut listener,
        "port",
        YamlValue::Number(YamlNumber::from(port)),
    );
    insert_str(
        &mut listener,
        "listen",
        YamlValue::String("127.0.0.1".to_string()),
    );
    insert_str(&mut listener, "udp", YamlValue::Bool(true));

    // Never emit `skip-auth-prefixes` when `users` is present so `IN-USER` metadata is preserved on loopback.
    if !users.is_empty() {
        insert_str(&mut listener, "users", YamlValue::Sequence(users));
    }

    listener
}

fn build_sniffer() -> YamlValue {
    let mut http = YamlMapping::new();
    insert_str(
        &mut http,
        "ports",
        YamlValue::Sequence(vec![
            YamlValue::Number(YamlNumber::from(80)),
            YamlValue::String("8080-8880".to_string()),
        ]),
    );
    insert_str(&mut http, "override-destination", YamlValue::Bool(true));

    let mut tls = YamlMapping::new();
    insert_str(
        &mut tls,
        "ports",
        YamlValue::Sequence(vec![
            YamlValue::Number(YamlNumber::from(443)),
            YamlValue::Number(YamlNumber::from(8443)),
        ]),
    );

    let mut quic = YamlMapping::new();
    insert_str(
        &mut quic,
        "ports",
        YamlValue::Sequence(vec![
            YamlValue::Number(YamlNumber::from(443)),
            YamlValue::Number(YamlNumber::from(8443)),
        ]),
    );

    let mut sniff = YamlMapping::new();
    insert_str(&mut sniff, "HTTP", YamlValue::Mapping(http));
    insert_str(&mut sniff, "TLS", YamlValue::Mapping(tls));
    insert_str(&mut sniff, "QUIC", YamlValue::Mapping(quic));

    let skip_domains = YamlValue::Sequence(vec![
        YamlValue::String("Mijia Cloud".to_string()),
        YamlValue::String("+.push.apple.com".to_string()),
    ]);

    let mut sniffer = YamlMapping::new();
    insert_str(&mut sniffer, "enable", YamlValue::Bool(true));
    insert_str(&mut sniffer, "force-dns-mapping", YamlValue::Bool(true));
    insert_str(&mut sniffer, "parse-pure-ip", YamlValue::Bool(true));
    insert_str(&mut sniffer, "override-destination", YamlValue::Bool(true));
    insert_str(&mut sniffer, "sniff", YamlValue::Mapping(sniff));
    insert_str(&mut sniffer, "skip-domain", skip_domains);

    YamlValue::Mapping(sniffer)
}

fn collect_valid_top_priority_domains(raw_domains: &[String]) -> Vec<String> {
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

fn format_dns_ip_direct(raw: &str) -> Option<String> {
    let ip: std::net::IpAddr = raw.trim().parse().ok()?;
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return None;
    }
    match ip {
        std::net::IpAddr::V4(v4) => Some(format!("{v4}#DIRECT")),
        std::net::IpAddr::V6(v6) => {
            if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                return None;
            }
            Some(format!("[{v6}]#DIRECT"))
        }
    }
}

fn build_dns(
    input: &MihomoConfigInput<'_>,
    effective_ipv6: bool,
    geo_db: GeoDbStatus,
    use_direct_phys: bool,
    listen_on_port_53: bool,
) -> YamlValue {
    let direct_suffix = if use_direct_phys {
        format!("#{DIRECT_PHYS_PROXY_NAME}")
    } else {
        String::new()
    };

    let mut dns = YamlMapping::new();
    insert_str(&mut dns, "enable", YamlValue::Bool(true));
    if listen_on_port_53 {
        insert_str(
            &mut dns,
            "listen",
            YamlValue::String("127.0.0.1:53".to_string()),
        );
    }
    insert_str(&mut dns, "ipv6", YamlValue::Bool(effective_ipv6));
    // Always use `normal` (real IPs), never `fake-ip`: OS-wide Dnscache is shared with
    // unproxied apps that connect directly without entering mihomo.
    insert_str(
        &mut dns,
        "enhanced-mode",
        YamlValue::String("normal".to_string()),
    );
    insert_str(&mut dns, "respect-rules", YamlValue::Bool(true));

    let mut fallback_filter = YamlMapping::new();
    insert_str(&mut fallback_filter, "geoip", YamlValue::Bool(false));
    insert_str(
        &mut fallback_filter,
        "geosite",
        YamlValue::Sequence(Vec::new()),
    );
    insert_str(
        &mut dns,
        "fallback-filter",
        YamlValue::Mapping(fallback_filter),
    );

    // Use encrypted DoT by IP bound to `DIRECT-PHYS` (when physical binding is active) so even
    // hostname DoH bootstrap (e.g. Yandex DoH) never leaks UDP:53 or enters a third-party VPN.
    insert_str(
        &mut dns,
        "default-nameserver",
        YamlValue::Sequence(vec![
            YamlValue::String(format!("tls://1.1.1.1{direct_suffix}")),
            YamlValue::String(format!("tls://8.8.8.8{direct_suffix}")),
        ]),
    );
    // Resolve VPN server hostnames and direct domains over encrypted IP-based DoH bound to
    // `DIRECT-PHYS` (when physical binding is active) so queries never leak over plaintext DNS
    // or enter a corporate VPN tunnel.
    insert_str(
        &mut dns,
        "proxy-server-nameserver",
        YamlValue::Sequence(vec![
            YamlValue::String(format!("https://1.1.1.1/dns-query{direct_suffix}")),
            YamlValue::String(format!("https://8.8.8.8/dns-query{direct_suffix}")),
        ]),
    );
    insert_str(
        &mut dns,
        "direct-nameserver",
        YamlValue::Sequence(vec![
            YamlValue::String(format!("https://1.1.1.1/dns-query{direct_suffix}")),
            YamlValue::String(format!("https://8.8.8.8/dns-query{direct_suffix}")),
        ]),
    );
    insert_str(
        &mut dns,
        "nameserver",
        YamlValue::Sequence(vec![
            YamlValue::String("https://1.1.1.1/dns-query".to_string()),
            YamlValue::String("https://8.8.8.8/dns-query".to_string()),
        ]),
    );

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
        let corp_key = top_domains
            .iter()
            .map(|d| format!("+.{d}"))
            .collect::<Vec<_>>()
            .join(",");
        insert_str(&mut policy, &corp_key, YamlValue::Sequence(top_dns));
    }

    if input.settings.ru_direct {
        let ru_key = if geo_db.has_geosite {
            "+.ru,+.xn--p1ai,+.su,geosite:category-ru"
        } else {
            "+.ru,+.xn--p1ai,+.su"
        };
        insert_str(
            &mut policy,
            ru_key,
            YamlValue::Sequence(vec![
                YamlValue::String(format!(
                    "https://common.dot.dns.yandex.net/dns-query{direct_suffix}"
                )),
                YamlValue::String(format!("https://1.1.1.1/dns-query{direct_suffix}")),
            ]),
        );
    }

    if !policy.is_empty() {
        insert_str(&mut dns, "nameserver-policy", YamlValue::Mapping(policy));
    }

    YamlValue::Mapping(dns)
}

pub(crate) fn is_loopback_server(server: &str) -> bool {
    let trimmed = server.trim().trim_matches(['[', ']']);
    if trimmed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    trimmed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn effective_physical_interface<'a>(input: &'a MihomoConfigInput<'_>) -> Option<&'a str> {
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

fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    let is_cgnat = octets[0] == 100 && (64..=127).contains(&octets[1]);
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast()
        || is_cgnat
}

fn is_non_public_ipv6(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || is_ula || is_link_local
}

const LOCAL_OR_INTRANET_DOMAIN_SUFFIXES: &[&str] = &[
    "localhost",
    "local",
    "lan",
    "home",
    "home.arpa",
    "internal",
    "intranet",
    "corp",
    "localdomain",
    "arpa",
    "ts.net",
    "priv",
    "private",
];

fn is_local_or_intranet_domain(raw: &str) -> bool {
    let norm = normalize_domain_suffix(raw);
    let lower = norm.trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() {
        return true;
    }
    // Single-label hostnames (e.g. `localhost`, `nas`, `router`) are local/intranet.
    if !lower.contains('.') {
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
    const KEYWORD_LOCAL_SUFFIXES: &[&str] = &[
        ".local",
        ".lan",
        ".home.arpa",
        ".internal",
        ".intranet",
        ".localdomain",
        ".ts.net",
    ];
    KEYWORD_LOCAL_SUFFIXES
        .iter()
        .any(|sfx| lower.ends_with(sfx))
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
    if is_non_public_ipv4(ip) {
        return true;
    }
    const NON_PUBLIC_V4: &[(Ipv4Addr, u8)] = &[
        (Ipv4Addr::new(0, 0, 0, 0), 8),
        (Ipv4Addr::new(10, 0, 0, 0), 8),
        (Ipv4Addr::new(100, 64, 0, 0), 10),
        (Ipv4Addr::new(127, 0, 0, 0), 8),
        (Ipv4Addr::new(169, 254, 0, 0), 16),
        (Ipv4Addr::new(172, 16, 0, 0), 12),
        (Ipv4Addr::new(192, 168, 0, 0), 16),
        (Ipv4Addr::new(224, 0, 0, 0), 4),
        (Ipv4Addr::new(240, 0, 0, 0), 4),
    ];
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
    if is_non_public_ipv6(ip) {
        return true;
    }
    const NON_PUBLIC_V6: &[(Ipv6Addr, u8)] = &[
        (Ipv6Addr::UNSPECIFIED, 128),
        (Ipv6Addr::LOCALHOST, 128),
        (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
        (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
    ];
    NON_PUBLIC_V6
        .iter()
        .any(|&(net, pfx)| ipv6_cidrs_overlap(ip, prefix, net, pfx))
}

fn rule_uses_public_direct(rule: &NetworkRule) -> bool {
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
        RuleMatchType::IpCidr => validate_and_normalize_ipv4_cidr(raw_val)
            .and_then(|cidr| {
                let (ip_s, pfx_s) = cidr.split_once('/')?;
                Some((ip_s.parse::<Ipv4Addr>().ok()?, pfx_s.parse::<u8>().ok()?))
            })
            .is_some_and(|(ip, prefix)| !ipv4_cidr_overlaps_non_public(ip, prefix)),
        RuleMatchType::IpCidr6 => validate_and_normalize_ipv6_cidr(raw_val)
            .and_then(|cidr| {
                let (ip_s, pfx_s) = cidr.split_once('/')?;
                Some((ip_s.parse::<Ipv6Addr>().ok()?, pfx_s.parse::<u8>().ok()?))
            })
            .is_some_and(|(ip, prefix)| !ipv6_cidr_overlaps_non_public(ip, prefix)),
    }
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
            let dns_key = YamlValue::String("dns".to_string());
            let dns_missing_or_empty = match map.get(&dns_key) {
                None | Some(YamlValue::Null) => true,
                Some(YamlValue::Sequence(seq)) => seq.is_empty(),
                _ => false,
            };
            if dns_missing_or_empty {
                map.insert(
                    dns_key,
                    YamlValue::Sequence(vec![
                        YamlValue::String("1.1.1.1".to_string()),
                        YamlValue::String("1.0.0.1".to_string()),
                    ]),
                );
            }
        }
    }
}

fn should_emit_direct_phys(input: &MihomoConfigInput<'_>) -> bool {
    effective_physical_interface(input).is_some()
}

fn has_dialer_proxy(profile: &Profile) -> bool {
    profile
        .extra_fields
        .get("dialer-proxy")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
}

fn build_proxies(
    input: &MihomoConfigInput<'_>,
    emit_direct_phys: bool,
) -> (Vec<YamlValue>, String, HashMap<String, String>) {
    let iface_override = input
        .module_hooks
        .outbound_interface_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut used_names = HashSet::new();
    let mut proxies = Vec::with_capacity(2 + input.external_profiles.len());
    let mut name_map = HashMap::with_capacity(1 + input.external_profiles.len());

    let active_name = allocate_unique_proxy_name(input.profile, &mut used_names);
    // Proxies specifying `dialer-proxy` dial through their underlay proxy rather than directly
    // from a host NIC; omit `interface-name` on chained proxies so mihomo respects `dialer-proxy`.
    let active_iface = if is_loopback_server(&input.profile.server) || has_dialer_proxy(input.profile)
    {
        None
    } else {
        iface_override
    };
    let mut active_map = profile_to_yaml_mapping(input.profile, Some(&active_name), active_iface);
    apply_runtime_proxy_defaults(input.profile, &mut active_map);
    proxies.push(YamlValue::Mapping(active_map));
    name_map.insert(input.profile.id.clone(), active_name.clone());

    for ext in input.external_profiles {
        if ext.id == input.profile.id {
            continue;
        }
        if !is_external_proxy_runnable(ext) {
            continue;
        }
        let ext_name = allocate_unique_proxy_name(ext, &mut used_names);
        let ext_iface = if is_loopback_server(&ext.server) || has_dialer_proxy(ext) {
            None
        } else {
            iface_override
        };
        let mut ext_map = profile_to_yaml_mapping(ext, Some(&ext_name), ext_iface);
        apply_runtime_proxy_defaults(ext, &mut ext_map);
        proxies.push(YamlValue::Mapping(ext_map));
        name_map.insert(ext.id.clone(), ext_name);
    }

    if emit_direct_phys {
        if let Some(phys_iface) = effective_physical_interface(input) {
            let mut direct_phys = YamlMapping::new();
            insert_str(
                &mut direct_phys,
                "name",
                YamlValue::String(DIRECT_PHYS_PROXY_NAME.to_string()),
            );
            insert_str(
                &mut direct_phys,
                "type",
                YamlValue::String("direct".to_string()),
            );
            insert_str(
                &mut direct_phys,
                "interface-name",
                YamlValue::String(phys_iface.to_string()),
            );
            proxies.push(YamlValue::Mapping(direct_phys));
        }
    }

    (proxies, active_name, name_map)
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

fn build_proxy_groups(active_proxy_name: &str) -> YamlValue {
    let mut group = YamlMapping::new();
    insert_str(&mut group, "name", YamlValue::String("PROXY".to_string()));
    insert_str(&mut group, "type", YamlValue::String("select".to_string()));
    insert_str(
        &mut group,
        "proxies",
        YamlValue::Sequence(vec![YamlValue::String(active_proxy_name.to_string())]),
    );

    YamlValue::Sequence(vec![YamlValue::Mapping(group)])
}

fn build_rules(
    input: &MihomoConfigInput<'_>,
    effective_ipv6: bool,
    geo_db: GeoDbStatus,
    use_direct_phys: bool,
) -> YamlValue {
    let mut rules: Vec<YamlValue> = Vec::new();
    let public_direct_target = if use_direct_phys {
        DIRECT_PHYS_PROXY_NAME
    } else {
        "DIRECT"
    };

    // 1. Optional module top-priority direct domains (above strict listener and RU -> Direct).
    // Always use built-in `DIRECT` (OS routing table) so corporate intranet domains route
    // through the corporate VPN virtual adapter rather than `DIRECT-PHYS`.
    for domain in collect_valid_top_priority_domains(&input.module_hooks.top_priority_direct_domains)
    {
        rules.push(YamlValue::String(format!("DOMAIN-SUFFIX,{domain},DIRECT")));
    }

    let has_app_strict_listener = input.app_strict_port.is_some()
        && input.app_rules.iter().any(|r| r.enabled && r.kill_switch);

    // 2. Fast-reject IPv6 when disabled so Happy Eyeballs falls back to IPv4 immediately.
    // - Under `ForceReject`, reject ALL IPv6 globally above user rules.
    // - Under `RejectWhenUnsupported`, reject IPv6 unconditionally for strict Kill-Switch
    //   listeners above user rules (preventing KS bypass via user `IpCidr6` rules), while
    //   placing the global `IP-CIDR6,::/0,REJECT,no-resolve` right after user rules so explicit
    //   user `IpCidr6` rules remain reachable for non-KS traffic.
    if !effective_ipv6 {
        if input.settings.ipv6_policy == Ipv6Policy::ForceReject {
            rules.push(YamlValue::String(
                "IP-CIDR6,::/0,REJECT,no-resolve".to_string(),
            ));
        } else {
            rules.push(YamlValue::String(
                "AND,((IN-NAME,vpn-strict),(IP-CIDR6,::/0)),REJECT".to_string(),
            ));
            if has_app_strict_listener {
                rules.push(YamlValue::String(
                    "AND,((IN-NAME,vpn-app-strict),(IP-CIDR6,::/0)),REJECT".to_string(),
                ));
            }
        }
    }

    // 2b. Fast-reject HTTP/3 QUIC (UDP/443) so browsers use crisp TCP HTTP/2 instead of
    // stalling 3-5s on large QUIC packets over MTU 1280 tunnels (Discord voice/games unaffected).
    if input.settings.block_quic {
        rules.push(YamlValue::String(
            "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT".to_string(),
        ));
    }

    // 2c. Per-app `tcp_only` rules: ProxiFyre still captures BOTH TCP & UDP so UDP never leaks
    // directly to the ISP; mihomo cleanly rejects UDP packets tagged with `app:<rule.id>`.
    for app_rule in input.app_rules.iter().filter(|r| r.enabled && r.tcp_only) {
        let rule_id = app_rule.id.trim();
        if !is_safe_app_rule_id(rule_id) {
            continue;
        }
        rules.push(YamlValue::String(format!(
            "AND,((IN-USER,app:{rule_id}),(NETWORK,UDP)),REJECT"
        )));
    }

    // 3. Strict Kill-Switch listeners always go through PROXY (above user rules & RU -> Direct).
    rules.push(YamlValue::String("IN-NAME,vpn-strict,PROXY".to_string()));
    if has_app_strict_listener {
        rules.push(YamlValue::String("IN-NAME,vpn-app-strict,PROXY".to_string()));
    }

    // 4. User-defined network rules in declared order.
    for rule in input.network_rules {
        if !rule.enabled {
            continue;
        }
        if let Some(rendered) = format_network_rule(rule, use_direct_phys) {
            rules.push(YamlValue::String(rendered));
        }
    }

    // 4b. Under `RejectWhenUnsupported` when active profile has no IPv6, fast-reject all
    // remaining unmatched IPv6 traffic before private/RU/MATCH rules.
    if !effective_ipv6 && input.settings.ipv6_policy != Ipv6Policy::ForceReject {
        rules.push(YamlValue::String(
            "IP-CIDR6,::/0,REJECT,no-resolve".to_string(),
        ));
    }

    // 5. Private LAN ranges always bypass VPN via OS routing table (`DIRECT`, never `DIRECT-PHYS`)
    // so loopback, LAN, Docker/WSL, and corporate split-tunnel RFC1918 subnets stay reachable.
    if geo_db.has_any_geoip() {
        rules.push(YamlValue::String("GEOIP,private,DIRECT,no-resolve".to_string()));
    } else {
        for cidr in [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "169.254.0.0/16",
        ] {
            rules.push(YamlValue::String(format!("IP-CIDR,{cidr},DIRECT,no-resolve")));
        }
        if effective_ipv6 {
            for cidr6 in ["::1/128", "fc00::/7", "fe80::/10"] {
                rules.push(YamlValue::String(format!(
                    "IP-CIDR6,{cidr6},DIRECT,no-resolve"
                )));
            }
        }
    }

    // 6. Independent RU -> Direct bypass rules (bound to `DIRECT-PHYS` when physical adapter
    // binding is active so third-party/corporate VPNs cannot hijack Russian direct traffic).
    if input.settings.ru_direct {
        for suffix in ["ru", "xn--p1ai", "su"] {
            rules.push(YamlValue::String(format!(
                "DOMAIN-SUFFIX,{suffix},{public_direct_target}"
            )));
        }
        if geo_db.has_geosite {
            rules.push(YamlValue::String(format!(
                "GEOSITE,category-ru,{public_direct_target}"
            )));
        }
        if geo_db.has_any_geoip() {
            rules.push(YamlValue::String(format!(
                "GEOIP,RU,{public_direct_target},no-resolve"
            )));
        }
    }

    // 7. Catch-all route through PROXY.
    rules.push(YamlValue::String("MATCH,PROXY".to_string()));

    YamlValue::Sequence(rules)
}

fn format_network_rule(rule: &NetworkRule, use_direct_phys: bool) -> Option<String> {
    let raw_val = rule.value.trim();
    if raw_val.is_empty() || raw_val.contains(',') || raw_val.chars().any(|c| c.is_control()) {
        return None;
    }

    let action = match rule.action {
        RuleAction::Direct => {
            if use_direct_phys && rule_uses_public_direct(rule) {
                DIRECT_PHYS_PROXY_NAME
            } else {
                "DIRECT"
            }
        }
        RuleAction::Proxy => "PROXY",
        RuleAction::Block => "REJECT",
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

pub(crate) fn normalize_domain_suffix(raw: &str) -> String {
    let mut s = raw.trim();
    loop {
        if let Some(stripped) = s.strip_prefix("*.") {
            s = stripped;
        } else if let Some(stripped) = s.strip_prefix("+.") {
            s = stripped;
        } else if let Some(stripped) = s.strip_prefix('.') {
            s = stripped;
        } else {
            break;
        }
    }
    let trimmed = s.trim();
    if matches!(trimmed, "*" | "+") {
        String::new()
    } else {
        trimmed.to_string()
    }
}

pub(crate) fn validate_and_normalize_ipv4_cidr(raw: &str) -> Option<String> {
    if let Some((ip_str, prefix_str)) = raw.split_once('/') {
        let ip = ip_str.trim().parse::<Ipv4Addr>().ok()?;
        let prefix = prefix_str.trim().parse::<u8>().ok()?;
        if prefix > 32 {
            return None;
        }
        Some(format!("{ip}/{prefix}"))
    } else {
        let ip = raw.trim().parse::<Ipv4Addr>().ok()?;
        Some(format!("{ip}/32"))
    }
}

pub(crate) fn validate_and_normalize_ipv6_cidr(raw: &str) -> Option<String> {
    if let Some((ip_str, prefix_str)) = raw.split_once('/') {
        let ip = ip_str.trim().parse::<Ipv6Addr>().ok()?;
        let prefix = prefix_str.trim().parse::<u8>().ok()?;
        if prefix > 128 {
            return None;
        }
        Some(format!("{ip}/{prefix}"))
    } else {
        let ip = raw.trim().parse::<Ipv6Addr>().ok()?;
        Some(format!("{ip}/128"))
    }
}

fn insert_str(map: &mut YamlMapping, key: &str, value: YamlValue) {
    map.insert(YamlValue::String(key.to_string()), value);
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Map};

    use super::*;
    use crate::core::models::AppTarget;
    use crate::core::profile_parser::parse_import_input;

    fn sample_reality_profile(name: &str, sid: &str) -> Profile {
        let uri = format!(
            "vless://11111111-2222-3333-4444-555555555555@198.51.100.7:443?security=reality&sni=www.example.com&pbk=RealityPubKey&sid={sid}&flow=xtls-rprx-vision&type=tcp#{name}"
        );
        parse_import_input(&uri).unwrap().pop().unwrap()
    }

    fn sample_app_rule(id: &str, enabled: bool, kill_switch: bool) -> AppRule {
        AppRule {
            id: id.to_string(),
            display_name: id.to_string(),
            target: AppTarget::ExactPath {
                path: format!("C:\\Apps\\{id}.exe"),
            },
            enabled,
            kill_switch,
            kill_switch_persistent: false,
            tcp_only: false,
            pinned: true,
            icon_data_url: None,
        }
    }

    #[test]
    fn generates_complete_config_with_quoted_short_ids_and_sniffer() {
        let active = sample_reality_profile("Active-Node", "00a1b2");
        let ext_zero = sample_reality_profile("Leading-Zero", "01234567");
        let ext_digits = sample_reality_profile("All-Digits", "78901234");

        let settings = AppSettings::default();
        let app_rules = vec![
            sample_app_rule("browser", true, false),
            sample_app_rule("disabled-app", false, false),
            sample_app_rule("assistant", true, true),
        ];
        let hooks = ModuleHooksSnapshot::default();
        let externals = vec![ext_zero, ext_digits];

        let input = MihomoConfigInput {
            profile: &active,
            settings: &settings,
            app_rules: &app_rules,
            network_rules: &[],
            module_hooks: &hooks,
            api_port: 19090,
            app_standard_port: Some(19108),
            app_strict_port: Some(19109),
            api_secret: "api-secret-token",
            session_auth_password: "sess-password",
            external_profiles: &externals,
        };

        let yaml = generate_mihomo_yaml(&input).unwrap();

        // Critical: every short-id must be double-quoted in the YAML output!
        assert!(yaml.contains("short-id: \"00a1b2\""), "YAML:\n{yaml}");
        assert!(yaml.contains("short-id: \"01234567\""), "YAML:\n{yaml}");
        assert!(yaml.contains("short-id: \"78901234\""), "YAML:\n{yaml}");
        assert!(!yaml.contains("skip-auth-prefixes"), "YAML:\n{yaml}");

        // Parse back with serde_yaml to verify structural integrity.
        let parsed: YamlValue = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(parsed["mixed-port"].as_u64(), Some(0));
        assert_eq!(parsed["allow-lan"].as_bool(), Some(false));
        assert_eq!(parsed["bind-address"].as_str(), Some("127.0.0.1"));
        assert_eq!(parsed["mode"].as_str(), Some("rule"));
        assert_eq!(parsed["log-level"].as_str(), Some("info"));
        assert_eq!(parsed["ipv6"].as_bool(), Some(false));
        assert_eq!(parsed["find-process-mode"].as_str(), Some("strict"));
        assert_eq!(
            parsed["external-controller"].as_str(),
            Some("127.0.0.1:19090")
        );
        assert_eq!(parsed["secret"].as_str(), Some("api-secret-token"));

        // Verify listeners: public 10808/10809 stay auth-free; internal ProxiFyre ports carry IN-USER auth.
        let listeners = parsed["listeners"].as_sequence().unwrap();
        assert_eq!(listeners.len(), 4);
        assert_eq!(listeners[0]["name"].as_str(), Some("vpn-standard"));
        assert_eq!(listeners[0]["type"].as_str(), Some("mixed"));
        assert_eq!(listeners[0]["port"].as_u64(), Some(10808));
        assert_eq!(listeners[0]["udp"].as_bool(), Some(true));
        assert!(listeners[0].get("users").is_none());

        assert_eq!(listeners[1]["name"].as_str(), Some("vpn-strict"));
        assert_eq!(listeners[1]["type"].as_str(), Some("mixed"));
        assert_eq!(listeners[1]["port"].as_u64(), Some(10809));
        assert!(listeners[1].get("users").is_none());

        assert_eq!(listeners[2]["name"].as_str(), Some("vpn-app-standard"));
        assert_eq!(listeners[2]["type"].as_str(), Some("socks"));
        assert_eq!(listeners[2]["port"].as_u64(), Some(19108));
        let std_users = listeners[2]["users"].as_sequence().unwrap();
        assert_eq!(std_users.len(), 1);
        assert_eq!(std_users[0]["username"].as_str(), Some("app:browser"));
        assert_eq!(std_users[0]["password"].as_str(), Some("sess-password"));

        assert_eq!(listeners[3]["name"].as_str(), Some("vpn-app-strict"));
        assert_eq!(listeners[3]["type"].as_str(), Some("socks"));
        assert_eq!(listeners[3]["port"].as_u64(), Some(19109));
        let strict_users = listeners[3]["users"].as_sequence().unwrap();
        assert_eq!(strict_users.len(), 1);
        assert_eq!(strict_users[0]["username"].as_str(), Some("app:assistant"));
        assert!(yaml.contains("IN-NAME,vpn-app-strict,PROXY"));

        // Verify mandatory sniffer block.
        assert_eq!(parsed["sniffer"]["enable"].as_bool(), Some(true));
        assert_eq!(parsed["sniffer"]["force-dns-mapping"].as_bool(), Some(true));
        assert_eq!(parsed["sniffer"]["parse-pure-ip"].as_bool(), Some(true));
        assert_eq!(
            parsed["sniffer"]["override-destination"].as_bool(),
            Some(true)
        );
        assert_eq!(
            parsed["sniffer"]["sniff"]["HTTP"]["override-destination"].as_bool(),
            Some(true)
        );

        // Verify proxies count (1 active + 2 external) and PROXY select group.
        let proxies = parsed["proxies"].as_sequence().unwrap();
        assert_eq!(proxies.len(), 3);
        assert_eq!(
            proxies[0]["reality-opts"]["short-id"].as_str(),
            Some("00a1b2")
        );
        assert_eq!(
            proxies[1]["reality-opts"]["short-id"].as_str(),
            Some("01234567")
        );
        assert_eq!(
            proxies[2]["reality-opts"]["short-id"].as_str(),
            Some("78901234")
        );

        let groups = parsed["proxy-groups"].as_sequence().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0]["name"].as_str(), Some("PROXY"));
        assert_eq!(groups[0]["type"].as_str(), Some("select"));
        let group_proxies = groups[0]["proxies"].as_sequence().unwrap();
        assert_eq!(group_proxies.len(), 1);
        assert_eq!(group_proxies[0].as_str(), Some("Active-Node"));
    }

    #[test]
    fn omits_listener_users_when_no_apps_assigned() {
        let active = sample_reality_profile("Node", "00a1b2");
        let settings = AppSettings::default();
        let hooks = ModuleHooksSnapshot::default();
        let input = MihomoConfigInput {
            profile: &active,
            settings: &settings,
            app_rules: &[],
            network_rules: &[],
            module_hooks: &hooks,
            api_port: 19090,
            app_standard_port: Some(19108),
            app_strict_port: Some(19109),
            api_secret: "secret",
            session_auth_password: "pw",
            external_profiles: &[],
        };

        let yaml = generate_mihomo_yaml(&input).unwrap();
        let parsed: YamlValue = serde_yaml::from_str(&yaml).unwrap();
        let listeners = parsed["listeners"].as_sequence().unwrap();
        assert_eq!(listeners.len(), 2);
        assert!(listeners[0].get("users").is_none());
        assert!(listeners[1].get("users").is_none());
    }

    #[test]
    fn enforces_deterministic_rule_priority_order() {
        let active = sample_reality_profile("Main", "00a1b2");
        let settings = AppSettings {
            ru_direct: true,
            ipv6_policy: Ipv6Policy::RejectWhenUnsupported,
            ..AppSettings::default()
        };
        let hooks = ModuleHooksSnapshot {
            top_priority_direct_domains: vec!["*.corp.internal".to_string(), "intranet.local".to_string()],
            ..ModuleHooksSnapshot::default()
        };
        let network_rules = vec![
            NetworkRule {
                id: "r1".to_string(),
                match_type: RuleMatchType::Domain,
                value: "api.example.com".to_string(),
                action: RuleAction::Proxy,
                enabled: true,
                comment: None,
            },
            NetworkRule {
                id: "r2".to_string(),
                match_type: RuleMatchType::DomainSuffix,
                value: "*.ads.example.net".to_string(),
                action: RuleAction::Block,
                enabled: true,
                comment: None,
            },
            NetworkRule {
                id: "r3".to_string(),
                match_type: RuleMatchType::DomainKeyword,
                value: "tracker".to_string(),
                action: RuleAction::Block,
                enabled: false, // disabled -> must be omitted
                comment: None,
            },
            NetworkRule {
                id: "r4".to_string(),
                match_type: RuleMatchType::IpCidr,
                value: "10.20.30.40".to_string(),
                action: RuleAction::Direct,
                enabled: true,
                comment: None,
            },
            NetworkRule {
                id: "r5".to_string(),
                match_type: RuleMatchType::IpCidr6,
                value: "2001:db8::/32".to_string(),
                action: RuleAction::Direct,
                enabled: true,
                comment: None,
            },
            NetworkRule {
                id: "r6".to_string(),
                match_type: RuleMatchType::DomainKeyword,
                value: "mykeyword".to_string(),
                action: RuleAction::Proxy,
                enabled: true,
                comment: None,
            },
        ];

        let input = MihomoConfigInput {
            profile: &active,
            settings: &settings,
            app_rules: &[],
            network_rules: &network_rules,
            module_hooks: &hooks,
            api_port: 19090,
            app_standard_port: None,
            app_strict_port: None,
            api_secret: "secret",
            session_auth_password: "pw",
            external_profiles: &[],
        };

        let yaml = generate_mihomo_yaml(&input).unwrap();
        let parsed: YamlValue = serde_yaml::from_str(&yaml).unwrap();
        let rules: Vec<&str> = parsed["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();

        assert_eq!(
            rules,
            vec![
                "DOMAIN-SUFFIX,corp.internal,DIRECT",
                "DOMAIN-SUFFIX,intranet.local,DIRECT",
                "AND,((IN-NAME,vpn-strict),(IP-CIDR6,::/0)),REJECT",
                "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
                "IN-NAME,vpn-strict,PROXY",
                "DOMAIN,api.example.com,PROXY",
                "DOMAIN-SUFFIX,ads.example.net,REJECT",
                "IP-CIDR,10.20.30.40/32,DIRECT,no-resolve",
                "IP-CIDR6,2001:db8::/32,DIRECT,no-resolve",
                "DOMAIN-KEYWORD,mykeyword,PROXY",
                "IP-CIDR6,::/0,REJECT,no-resolve",
                "GEOIP,private,DIRECT,no-resolve",
                "DOMAIN-SUFFIX,ru,DIRECT",
                "DOMAIN-SUFFIX,xn--p1ai,DIRECT",
                "DOMAIN-SUFFIX,su,DIRECT",
                "GEOSITE,category-ru,DIRECT",
                "GEOIP,RU,DIRECT,no-resolve",
                "MATCH,PROXY",
            ]
        );

        // ForceReject places `IP-CIDR6,::/0,REJECT,no-resolve` strictly above user rules.
        let force_settings = AppSettings {
            ipv6_policy: Ipv6Policy::ForceReject,
            ..settings.clone()
        };
        let force_yaml = generate_mihomo_yaml(&MihomoConfigInput {
            settings: &force_settings,
            ..input
        })
        .unwrap();
        let force_parsed: YamlValue = serde_yaml::from_str(&force_yaml).unwrap();
        let force_rules: Vec<&str> = force_parsed["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let reject_idx = force_rules
            .iter()
            .position(|r| *r == "IP-CIDR6,::/0,REJECT,no-resolve")
            .unwrap();
        let user_v6_idx = force_rules
            .iter()
            .position(|r| *r == "IP-CIDR6,2001:db8::/32,DIRECT,no-resolve")
            .unwrap();
        assert!(reject_idx < user_v6_idx);
    }

    #[test]
    fn injects_outbound_interface_override_onto_every_proxy() {
        let active = sample_reality_profile("Main", "00a1b2");
        let ext = parse_import_input(
            "hysteria2://pw@hy2.example.org:443?obfs=salamander&obfs-password=k&pinSHA256=sha256/AA#HY2",
        )
        .unwrap()
        .pop()
        .unwrap();

        let settings = AppSettings {
            ru_direct: false,
            ipv6_policy: Ipv6Policy::Enable,
            ..AppSettings::default()
        };
        let hooks = ModuleHooksSnapshot {
            outbound_interface_override: Some("Wi-Fi".to_string()),
            ..ModuleHooksSnapshot::default()
        };
        let externals = vec![ext];

        let input = MihomoConfigInput {
            profile: &active,
            settings: &settings,
            app_rules: &[],
            network_rules: &[],
            module_hooks: &hooks,
            api_port: 19090,
            app_standard_port: None,
            app_strict_port: None,
            api_secret: "secret",
            session_auth_password: "pw",
            external_profiles: &externals,
        };

        let yaml = generate_mihomo_yaml(&input).unwrap();
        let parsed: YamlValue = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(parsed["ipv6"].as_bool(), Some(true));

        let rules: Vec<&str> = parsed["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            rules,
            vec![
                "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
                "IN-NAME,vpn-strict,PROXY",
                "GEOIP,private,DIRECT,no-resolve",
                "MATCH,PROXY"
            ]
        );

        let proxies = parsed["proxies"].as_sequence().unwrap();
        assert_eq!(proxies.len(), 3);
        assert_eq!(proxies[0]["interface-name"].as_str(), Some("Wi-Fi"));
        assert_eq!(proxies[1]["interface-name"].as_str(), Some("Wi-Fi"));
        assert!(proxies[1].get("up").is_none());
        assert!(proxies[1].get("down").is_none());
        assert_eq!(proxies[2]["name"].as_str(), Some("DIRECT-PHYS"));
        assert_eq!(proxies[2]["interface-name"].as_str(), Some("Wi-Fi"));

        // Internal encrypted DNS is always emitted even without Protected DNS listen:53.
        assert_eq!(parsed["dns"]["enable"].as_bool(), Some(true));
        assert!(parsed["dns"].get("listen").is_none());
        assert_eq!(
            parsed["dns"]["direct-nameserver"][0].as_str(),
            Some("https://1.1.1.1/dns-query#DIRECT-PHYS")
        );
        assert_eq!(
            parsed["dns"]["proxy-server-nameserver"][0].as_str(),
            Some("https://1.1.1.1/dns-query#DIRECT-PHYS")
        );
    }

    #[test]
    fn deduplicates_proxy_names_and_handles_reserved_names_and_ipv6_policy() {
        let mut extra = Map::new();
        extra.insert("private-key".to_string(), json!("priv"));
        extra.insert("public-key".to_string(), json!("pub"));
        extra.insert("ipv6".to_string(), json!("fd00::2"));
        extra.insert("custom-keep".to_string(), json!("preserved"));

        let active = Profile {
            id: "id-1".to_string(),
            name: "PROXY".to_string(),
            protocol: "wireguard".to_string(),
            server: "198.51.100.1".to_string(),
            port: 51820,
            supports_ipv6: true,
            source_format: Some("wg-conf".to_string()),
            subscription_url: None,
            latency_ms: None,
            extra_fields: extra.clone(),
            updated_at: String::new(),
        };
        let ext_same_name = Profile {
            id: "id-2".to_string(),
            name: "PROXY".to_string(),
            ..active.clone()
        };

        let settings = AppSettings {
            ipv6_policy: Ipv6Policy::RejectWhenUnsupported,
            ru_direct: false,
            ..AppSettings::default()
        };
        let hooks = ModuleHooksSnapshot::default();
        let externals = vec![active.clone(), ext_same_name];

        let input = MihomoConfigInput {
            profile: &active,
            settings: &settings,
            app_rules: &[],
            network_rules: &[],
            module_hooks: &hooks,
            api_port: 19090,
            app_standard_port: None,
            app_strict_port: None,
            api_secret: "s",
            session_auth_password: "p",
            external_profiles: &externals,
        };

        let yaml = generate_mihomo_yaml(&input).unwrap();
        let parsed: YamlValue = serde_yaml::from_str(&yaml).unwrap();

        // Active profile supports IPv6 -> effective_ipv6 = true -> no IP-CIDR6 reject rule.
        assert_eq!(parsed["ipv6"].as_bool(), Some(true));
        assert!(!yaml.contains("IP-CIDR6,::/0,REJECT,no-resolve"));

        let proxies = parsed["proxies"].as_sequence().unwrap();
        // Duplicate active id was skipped, leaving 2 distinct proxies.
        assert_eq!(proxies.len(), 2);
        assert_eq!(proxies[0]["name"].as_str(), Some("PROXY (node)"));
        assert_eq!(proxies[0]["custom-keep"].as_str(), Some("preserved"));
        assert_eq!(proxies[1]["name"].as_str(), Some("PROXY (node) (2)"));
        assert_eq!(
            parsed["proxy-groups"][0]["proxies"][0].as_str(),
            Some("PROXY (node)")
        );

        // ForceReject overrides supports_ipv6 = true.
        let force_reject_settings = AppSettings {
            ipv6_policy: Ipv6Policy::ForceReject,
            ru_direct: false,
            ..AppSettings::default()
        };
        let input_reject = MihomoConfigInput {
            settings: &force_reject_settings,
            ..input
        };
        let yaml_reject = generate_mihomo_yaml(&input_reject).unwrap();
        assert!(yaml_reject.contains("IP-CIDR6,::/0,REJECT,no-resolve"));
    }

    #[test]
    fn rejects_invalid_ports() {
        let active = sample_reality_profile("Main", "00a1b2");
        let settings = AppSettings {
            standard_port: 10808,
            strict_port: 10808,
            ..AppSettings::default()
        };
        let hooks = ModuleHooksSnapshot::default();
        let input = MihomoConfigInput {
            profile: &active,
            settings: &settings,
            app_rules: &[],
            network_rules: &[],
            module_hooks: &hooks,
            api_port: 19090,
            app_standard_port: None,
            app_strict_port: None,
            api_secret: "s",
            session_auth_password: "p",
            external_profiles: &[],
        };
        assert!(generate_mihomo_yaml(&input).is_err());
    }

    #[test]
    fn preserves_awg_31_and_xhttp_extra_in_generated_yaml() {
        let awg_conf = r#"
[Interface]
PrivateKey = cHJpdmF0ZQ==
Address = 10.66.66.2/32
Jc = 4
H1 = 100000-200000
I1 = <b 0xc700000001><t><r 10>
HeaderProtectionKey = SGVhZGVyS2V5
RandomTrailers = 16-48

[Peer]
PublicKey = cHVibGlj
Endpoint = 198.51.100.10:51820
"#;
        let awg_profile = parse_import_input(awg_conf).unwrap().pop().unwrap();
        let xhttp_profile = parse_import_input(
            "vless://11111111-2222-3333-4444-555555555555@cdn.example.net:443?security=tls&type=xhttp&path=%2Fsplit&host=cdn.example.net&mode=auto&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D#XHTTP-Node",
        )
        .unwrap()
        .pop()
        .unwrap();

        let settings = AppSettings::default();
        let hooks = ModuleHooksSnapshot::default();
        let externals = vec![xhttp_profile];
        let input = MihomoConfigInput {
            profile: &awg_profile,
            settings: &settings,
            app_rules: &[],
            network_rules: &[],
            module_hooks: &hooks,
            api_port: 19090,
            app_standard_port: None,
            app_strict_port: None,
            api_secret: "sec",
            session_auth_password: "pw",
            external_profiles: &externals,
        };

        let yaml = generate_mihomo_yaml(&input).unwrap();
        let parsed: YamlValue = serde_yaml::from_str(&yaml).unwrap();
        let proxies = parsed["proxies"].as_sequence().unwrap();
        assert_eq!(proxies.len(), 2);

        let awg_opts = &proxies[0]["amnezia-wg-option"];
        assert_eq!(awg_opts["h1"].as_str(), Some("100000-200000"));
        assert_eq!(awg_opts["i1"].as_str(), Some("<b 0xc700000001><t><r 10>"));
        assert_eq!(
            awg_opts["header-protection-key"].as_str(),
            Some("SGVhZGVyS2V5")
        );
        assert_eq!(awg_opts["random-trailers"].as_bool(), Some(true));
        assert!(proxies[0].get("mtu").is_none());

        assert_eq!(proxies[1]["network"].as_str(), Some("xhttp"));
        assert_eq!(
            proxies[1]["xhttp-opts"]["x-padding-bytes"].as_str(),
            Some("100-1000")
        );
    }

    #[test]
    fn skips_incomplete_external_profiles_and_validates_against_real_mihomo_binary() {
        let reality = parse_import_input(
            "vless://11111111-2222-3333-4444-555555555555@198.51.100.7:443?security=reality&sni=www.example.com&pbk=5V5J4p5k-9r4j9K5p5J4p5k-9r4j9K5p5J4p5k-9r4g&sid=00a1b2&flow=xtls-rprx-vision&type=tcp#Reality-PQ",
        )
        .unwrap()
        .pop()
        .unwrap();

        let awg_conf = r#"
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.66.66.2/32, fd42:42:42::2/128
DNS = 1.1.1.1, 8.8.8.8
MTU = 1380
Version = 3
Jc = 4
Jmin = 40
Jmax = 70
S1 = 30
S2 = 40
S3 = 12
S4 = 24
H1 = 100000-200000
H2 = 300000-400000
H3 = 500000-600000
H4 = 700000-800000
I1 = <b 0xc700000001><t><r 10>
I2 = <r 16>
HeaderProtectionKey = SGVhZGVyUHJvdGVjdGlvbktleUZpeHR1cmUxMjM0NTY=
RandomTrailers = 16-48

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
Endpoint = 198.51.100.10:51820
PersistentKeepalive = 25
"#;
        let awg = parse_import_input(awg_conf).unwrap().pop().unwrap();

        let hy2 = parse_import_input(
            "hysteria2://secret-pw@hy2.example.org:8443?sni=hy2.example.org&obfs=salamander&obfs-password=obfs-key&pinSHA256=sha256/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789&insecure=1&alpn=h3&mport=20000-30000#HY2-BBR",
        )
        .unwrap()
        .pop()
        .unwrap();

        // Incomplete external WireGuard profile (missing ip/ipv6) must be skipped so it cannot break startup.
        let broken_wg = Profile {
            id: "broken-wg".to_string(),
            name: "Broken-WG".to_string(),
            protocol: "wireguard".to_string(),
            server: "198.51.100.99".to_string(),
            port: 51820,
            supports_ipv6: false,
            source_format: Some("wg-conf".to_string()),
            subscription_url: None,
            latency_ms: None,
            extra_fields: Map::new(),
            updated_at: String::new(),
        };

        let settings = AppSettings {
            ru_direct: true,
            ipv6_policy: Ipv6Policy::RejectWhenUnsupported,
            ..AppSettings::default()
        };
        let app_rules = vec![
            sample_app_rule("browser", true, false),
            sample_app_rule("assistant", true, true),
        ];
        let hooks = ModuleHooksSnapshot::default();
        let externals = vec![awg.clone(), hy2.clone(), broken_wg];

        let generated = generate_mihomo_config(&MihomoConfigInput {
            profile: &reality,
            settings: &settings,
            app_rules: &app_rules,
            network_rules: &[],
            module_hooks: &hooks,
            api_port: 19090,
            app_standard_port: Some(19108),
            app_strict_port: Some(19109),
            api_secret: "secret",
            session_auth_password: "sess-password",
            external_profiles: &externals,
        })
        .unwrap();

        assert!(
            generated.yaml.contains("unified-delay: true"),
            "expected unified-delay: true in generated mihomo YAML"
        );
        assert_eq!(
            generated.profile_proxy_names.get(&reality.id).map(String::as_str),
            Some("Reality-PQ")
        );
        assert!(generated.profile_proxy_names.contains_key(&awg.id));
        assert!(generated.profile_proxy_names.contains_key(&hy2.id));
        assert!(!generated.profile_proxy_names.contains_key("broken-wg"));

        // If the real workspace bin/mihomo.exe exists, validate generated YAML with `mihomo -t`!
        let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        if let Some(workspace_root) = manifest_dir.parent() {
            let bin_dir = workspace_root.join("bin");
            let mihomo_exe = bin_dir.join("mihomo.exe");
            if mihomo_exe.is_file() {
                let tmp_path = std::env::temp_dir().join("lark_config_generator_test.yaml");
                std::fs::write(&tmp_path, &generated.yaml).unwrap();
                let output = std::process::Command::new(&mihomo_exe)
                    .arg("-t")
                    .arg("-d")
                    .arg(&bin_dir)
                    .arg("-f")
                    .arg(&tmp_path)
                    .output()
                    .unwrap();
                let _ = std::fs::remove_file(&tmp_path);
                assert!(
                    output.status.success(),
                    "mihomo -t failed!\nstdout:\n{}\nstderr:\n{}\nYAML:\n{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr),
                    generated.yaml
                );
            }
        }
    }

    #[test]
    fn tcp_only_app_emits_mihomo_udp_reject_and_loopback_proxy_skips_interface_name() {
        let loopback_profile = Profile {
            id: "local-relay".to_string(),
            name: "Local-Relay".to_string(),
            protocol: "socks5".to_string(),
            server: "127.0.0.1".to_string(),
            port: 1080,
            supports_ipv6: false,
            source_format: Some("socks5-uri".to_string()),
            subscription_url: None,
            latency_ms: None,
            extra_fields: serde_json::Map::new(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
        };

        let mut settings = AppSettings::default();
        settings.standard_port = 18080;
        settings.strict_port = 18081;

        let app_rules = vec![AppRule {
            id: "browser-tcp".to_string(),
            display_name: "Browser".to_string(),
            target: AppTarget::ExactPath {
                path: r"C:\Apps\browser.exe".to_string(),
            },
            enabled: true,
            kill_switch: true,
            kill_switch_persistent: false,
            tcp_only: true,
            pinned: true,
            icon_data_url: None,
        }];

        let mut hooks = ModuleHooksSnapshot::default();
        hooks.outbound_interface_override = Some("Wi-Fi".to_string());

        let generated = generate_mihomo_config(&MihomoConfigInput {
            profile: &loopback_profile,
            settings: &settings,
            app_rules: &app_rules,
            network_rules: &[],
            module_hooks: &hooks,
            api_port: 19099,
            app_standard_port: Some(19108),
            app_strict_port: Some(19109),
            api_secret: "secret",
            session_auth_password: "pw",
            external_profiles: &[],
        })
        .unwrap();

        assert!(
            generated
                .yaml
                .contains("AND,((IN-USER,app:browser-tcp),(NETWORK,UDP)),REJECT"),
            "expected per-app UDP reject rule for tcp_only app, got:\n{}",
            generated.yaml
        );
        assert!(
            !generated.yaml.contains("interface-name: Wi-Fi"),
            "loopback proxy must not bind physical interface-name:\n{}",
            generated.yaml
        );
    }

    #[test]
    fn adapts_rules_and_geodata_mode_when_geodb_files_are_missing() {
        let active = sample_reality_profile("Main", "00a1b2");
        let settings = AppSettings {
            ru_direct: true,
            ipv6_policy: Ipv6Policy::Enable,
            ..AppSettings::default()
        };
        let hooks = ModuleHooksSnapshot::default();
        let input = MihomoConfigInput {
            profile: &active,
            settings: &settings,
            app_rules: &[],
            network_rules: &[],
            module_hooks: &hooks,
            api_port: 19090,
            app_standard_port: None,
            app_strict_port: None,
            api_secret: "secret",
            session_auth_password: "pw",
            external_profiles: &[],
        };

        // Case 1: Only geoip.dat present (no mmdb, no geosite.dat) -> geodata-mode: true, no GEOSITE.
        let yaml_dat = generate_mihomo_yaml_with_geodb(
            &input,
            GeoDbStatus {
                has_geosite: false,
                has_mmdb: false,
                has_geoip_dat: true,
            },
        )
        .unwrap();
        let parsed_dat: YamlValue = serde_yaml::from_str(&yaml_dat).unwrap();
        assert_eq!(parsed_dat["geodata-mode"].as_bool(), Some(true));
        let rules_dat: Vec<&str> = parsed_dat["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(rules_dat.contains(&"GEOIP,private,DIRECT,no-resolve"));
        assert!(rules_dat.contains(&"GEOIP,RU,DIRECT,no-resolve"));
        assert!(rules_dat.contains(&"DOMAIN-SUFFIX,ru,DIRECT"));
        assert!(!rules_dat.contains(&"GEOSITE,category-ru,DIRECT"));

        // Case 2: Neither mmdb nor geoip.dat nor geosite.dat present -> RFC1918/loopback CIDRs, no GEOIP/GEOSITE.
        let yaml_none = generate_mihomo_yaml_with_geodb(
            &input,
            GeoDbStatus {
                has_geosite: false,
                has_mmdb: false,
                has_geoip_dat: false,
            },
        )
        .unwrap();
        let parsed_none: YamlValue = serde_yaml::from_str(&yaml_none).unwrap();
        assert!(parsed_none.get("geodata-mode").is_none());
        let rules_none: Vec<&str> = parsed_none["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(!rules_none.contains(&"GEOIP,private,DIRECT,no-resolve"));
        assert!(!rules_none.contains(&"GEOIP,RU,DIRECT,no-resolve"));
        assert!(!rules_none.contains(&"GEOSITE,category-ru,DIRECT"));
        for expected in [
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
            "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
            "IP-CIDR6,::1/128,DIRECT,no-resolve",
            "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
            "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
            "DOMAIN-SUFFIX,ru,DIRECT",
            "DOMAIN-SUFFIX,xn--p1ai,DIRECT",
            "DOMAIN-SUFFIX,su,DIRECT",
        ] {
            assert!(rules_none.contains(&expected), "missing rule {expected}");
        }
    }

    #[test]
    fn sanitizes_plus_dot_suffixes_top_priority_domains_and_tcp_only_rule_ids() {
        let active = sample_reality_profile("Main", "00a1b2");
        let settings = AppSettings::default();
        let hooks = ModuleHooksSnapshot {
            top_priority_direct_domains: vec![
                "+.auth.example.org".to_string(),
                "bad,injected,REJECT".to_string(),
                "bad\nline.example".to_string(),
            ],
            ..ModuleHooksSnapshot::default()
        };
        let mut bad_paren_rule = sample_app_rule("bad(id)", true, false);
        bad_paren_rule.tcp_only = true;
        let mut bad_space_rule = sample_app_rule("bad id", true, false);
        bad_space_rule.tcp_only = true;
        let mut good_rule = sample_app_rule("good-app_1.0", true, false);
        good_rule.tcp_only = true;

        let network_rules = vec![NetworkRule {
            id: "r-plus".to_string(),
            match_type: RuleMatchType::DomainSuffix,
            value: "+.cdn.example.org".to_string(),
            action: RuleAction::Direct,
            enabled: true,
            comment: None,
        }];

        let app_rules = vec![bad_paren_rule, bad_space_rule, good_rule];
        let yaml = generate_mihomo_yaml(&MihomoConfigInput {
            profile: &active,
            settings: &settings,
            app_rules: &app_rules,
            network_rules: &network_rules,
            module_hooks: &hooks,
            api_port: 19090,
            app_standard_port: Some(19108),
            app_strict_port: None,
            api_secret: "secret",
            session_auth_password: "pw",
            external_profiles: &[],
        })
        .unwrap();

        assert!(yaml.contains("DOMAIN-SUFFIX,auth.example.org,DIRECT"), "YAML:\n{yaml}");
        assert!(!yaml.contains("bad,injected"), "YAML:\n{yaml}");
        assert!(yaml.contains("DOMAIN-SUFFIX,cdn.example.org,DIRECT"), "YAML:\n{yaml}");
        assert!(
            yaml.contains("AND,((IN-USER,app:good-app_1.0),(NETWORK,UDP)),REJECT"),
            "YAML:\n{yaml}"
        );
        assert!(!yaml.contains("bad(id)"), "YAML:\n{yaml}");
        assert!(!yaml.contains("bad id"), "YAML:\n{yaml}");
    }

    #[test]
    fn emits_direct_phys_and_protected_dns_and_validates_with_mihomo() {
        let active = parse_import_input(
            "vless://11111111-2222-3333-4444-555555555555@198.51.100.7:443?security=reality&sni=www.example.com&pbk=5V5J4p5k-9r4j9K5p5J4p5k-9r4j9K5p5J4p5k-9r4g&sid=00a1b2&flow=xtls-rprx-vision&type=tcp#DIRECT-PHYS",
        )
        .unwrap()
        .pop()
        .unwrap();
        let settings = AppSettings {
            ru_direct: true,
            protected_dns: true,
            bind_physical_interface: true,
            ..AppSettings::default()
        };
        let hooks = ModuleHooksSnapshot {
            top_priority_direct_domains: vec!["*.corp.internal".to_string()],
            top_priority_direct_dns_servers: vec!["10.10.0.53".to_string()],
            outbound_interface_override: Some("Wi-Fi".to_string()),
            ..ModuleHooksSnapshot::default()
        };
        let network_rules = vec![
            NetworkRule {
                id: "priv-direct".to_string(),
                match_type: RuleMatchType::IpCidr,
                value: "10.50.0.0/16".to_string(),
                action: RuleAction::Direct,
                enabled: true,
                comment: None,
            },
            NetworkRule {
                id: "pub-ip-direct".to_string(),
                match_type: RuleMatchType::IpCidr,
                value: "77.88.8.8/32".to_string(),
                action: RuleAction::Direct,
                enabled: true,
                comment: None,
            },
            NetworkRule {
                id: "pub-dom-direct".to_string(),
                match_type: RuleMatchType::DomainSuffix,
                value: "gosuslugi.ru".to_string(),
                action: RuleAction::Direct,
                enabled: true,
                comment: None,
            },
        ];

        let input = MihomoConfigInput {
            profile: &active,
            settings: &settings,
            app_rules: &[],
            network_rules: &network_rules,
            module_hooks: &hooks,
            api_port: 19090,
            app_standard_port: None,
            app_strict_port: None,
            api_secret: "secret",
            session_auth_password: "pw",
            external_profiles: &[],
        };

        for geo_db in [
            GeoDbStatus::all_present(),
            GeoDbStatus {
                has_geosite: false,
                has_mmdb: false,
                has_geoip_dat: false,
            },
        ] {
            let generated =
                generate_mihomo_config_with_options(&input, geo_db, true).expect("config built");
            // Profile named "DIRECT-PHYS" must be disambiguated as reserved!
            assert_eq!(generated.active_proxy_name, "DIRECT-PHYS (node)");

            let parsed: YamlValue = serde_yaml::from_str(&generated.yaml).unwrap();
            assert_eq!(parsed["dns"]["enable"].as_bool(), Some(true));
            assert_eq!(parsed["dns"]["listen"].as_str(), Some("127.0.0.1:53"));
            assert_eq!(parsed["dns"]["enhanced-mode"].as_str(), Some("normal"));
            assert_eq!(parsed["dns"]["respect-rules"].as_bool(), Some(true));
            assert_eq!(
                parsed["dns"]["fallback-filter"]["geoip"].as_bool(),
                Some(false)
            );
            assert_eq!(
                parsed["dns"]["default-nameserver"][0].as_str(),
                Some("tls://1.1.1.1#DIRECT-PHYS")
            );
            assert_eq!(
                parsed["dns"]["nameserver-policy"]["+.corp.internal"][0].as_str(),
                Some("10.10.0.53#DIRECT")
            );
            assert!(
                !generated.yaml.contains("- 77.88.8.8"),
                "must not emit plaintext UDP:53 fallback in dns section:\n{}",
                generated.yaml
            );

            let proxies = parsed["proxies"].as_sequence().unwrap();
            assert_eq!(proxies.len(), 2);
            assert_eq!(proxies[1]["name"].as_str(), Some("DIRECT-PHYS"));
            assert_eq!(proxies[1]["type"].as_str(), Some("direct"));
            assert_eq!(proxies[1]["interface-name"].as_str(), Some("Wi-Fi"));

            let rules: Vec<&str> = parsed["rules"]
                .as_sequence()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            // Corporate top-priority domain and private RFC1918 CIDR stay on OS `DIRECT`,
            // while public user Direct rules and RU -> Direct use `DIRECT-PHYS`.
            assert!(rules.contains(&"DOMAIN-SUFFIX,corp.internal,DIRECT"));
            assert!(rules.contains(&"IP-CIDR,10.50.0.0/16,DIRECT,no-resolve"));
            assert!(rules.contains(&"IP-CIDR,77.88.8.8/32,DIRECT-PHYS,no-resolve"));
            assert!(rules.contains(&"DOMAIN-SUFFIX,gosuslugi.ru,DIRECT-PHYS"));
            assert!(rules.contains(&"DOMAIN-SUFFIX,ru,DIRECT-PHYS"));

            let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            if let Some(workspace_root) = manifest_dir.parent() {
                let bin_dir = workspace_root.join("bin");
                let mihomo_exe = bin_dir.join("mihomo.exe");
                if mihomo_exe.is_file() {
                    let tmp_dir = std::env::temp_dir().join(format!(
                        "lark_dns_phys_test_{}_{}",
                        std::process::id(),
                        u8::from(geo_db.has_geosite)
                    ));
                    let _ = std::fs::remove_dir_all(&tmp_dir);
                    std::fs::create_dir_all(&tmp_dir).unwrap();
                    if geo_db.has_geosite {
                        for f in ["geosite.dat", "geoip.metadb", "Country.mmdb", "geoip.dat"] {
                            let src = bin_dir.join(f);
                            if src.is_file() {
                                let _ = std::fs::copy(&src, tmp_dir.join(f));
                            }
                        }
                    }
                    let cfg_path = tmp_dir.join("mihomo.yaml");
                    std::fs::write(&cfg_path, &generated.yaml).unwrap();
                    let output = std::process::Command::new(&mihomo_exe)
                        .arg("-t")
                        .arg("-d")
                        .arg(&tmp_dir)
                        .arg("-f")
                        .arg(&cfg_path)
                        .output()
                        .unwrap();
                    let _ = std::fs::remove_dir_all(&tmp_dir);
                    assert!(
                        output.status.success(),
                        "mihomo -t failed (has_geosite={})!\nstdout:\n{}\nstderr:\n{}\nYAML:\n{}",
                        geo_db.has_geosite,
                        String::from_utf8_lossy(&output.stdout),
                        String::from_utf8_lossy(&output.stderr),
                        generated.yaml
                    );
                }
            }
        }
    }

    #[test]
    fn keeps_sso_domains_off_corp_dns_and_local_rules_off_direct_phys_and_defaults_wg_remote_dns() {
        let mut wg_extra = Map::new();
        wg_extra.insert("private-key".to_string(), json!("priv"));
        wg_extra.insert("public-key".to_string(), json!("pub"));
        wg_extra.insert("ip".to_string(), json!("10.66.0.2"));
        let wg_yaml_profile = Profile {
            id: "wg-yaml".to_string(),
            name: "WG-YAML".to_string(),
            protocol: "wireguard".to_string(),
            server: "198.51.100.12".to_string(),
            port: 51820,
            supports_ipv6: false,
            source_format: Some("yaml".to_string()),
            subscription_url: None,
            latency_ms: None,
            extra_fields: wg_extra.clone(),
            updated_at: String::new(),
        };

        let mut wg_explicit_false_extra = wg_extra;
        wg_explicit_false_extra.insert("remote-dns-resolve".to_string(), json!(false));
        let wg_explicit_false = Profile {
            id: "wg-false".to_string(),
            name: "WG-False".to_string(),
            extra_fields: wg_explicit_false_extra,
            ..wg_yaml_profile.clone()
        };

        let settings = AppSettings {
            ru_direct: true,
            bind_physical_interface: true,
            ..AppSettings::default()
        };
        let hooks = ModuleHooksSnapshot {
            top_priority_direct_domains: vec![
                "private.example".to_string(),
                "auth.example.com".to_string(),
            ],
            top_priority_dns_domains: Some(vec!["private.example".to_string()]),
            top_priority_direct_dns_servers: vec!["10.10.0.53".to_string()],
            outbound_interface_override: Some("Wi-Fi".to_string()),
            ..ModuleHooksSnapshot::default()
        };
        let network_rules = vec![
            NetworkRule {
                id: "local-dom".to_string(),
                match_type: RuleMatchType::DomainSuffix,
                value: "printer.local".to_string(),
                action: RuleAction::Direct,
                enabled: true,
                comment: None,
            },
            NetworkRule {
                id: "single-label".to_string(),
                match_type: RuleMatchType::Domain,
                value: "intranet".to_string(),
                action: RuleAction::Direct,
                enabled: true,
                comment: None,
            },
            NetworkRule {
                id: "supernet-v4".to_string(),
                match_type: RuleMatchType::IpCidr,
                value: "172.0.0.0/8".to_string(),
                action: RuleAction::Direct,
                enabled: true,
                comment: None,
            },
            NetworkRule {
                id: "public-dom".to_string(),
                match_type: RuleMatchType::DomainSuffix,
                value: "example.org".to_string(),
                action: RuleAction::Direct,
                enabled: true,
                comment: None,
            },
        ];

        let externals = vec![wg_explicit_false];
        let generated = generate_mihomo_config(&MihomoConfigInput {
            profile: &wg_yaml_profile,
            settings: &settings,
            app_rules: &[],
            network_rules: &network_rules,
            module_hooks: &hooks,
            api_port: 19090,
            app_standard_port: None,
            app_strict_port: None,
            api_secret: "secret",
            session_auth_password: "pw",
            external_profiles: &externals,
        })
        .unwrap();

        let parsed: YamlValue = serde_yaml::from_str(&generated.yaml).unwrap();

        // 7d: Public auth domain stays in DIRECT rules, but NOT in private module DNS nameserver-policy.
        let policy = parsed["dns"]["nameserver-policy"].as_mapping().unwrap();
        assert!(policy.contains_key(&YamlValue::String("+.private.example".to_string())));
        for (k, _) in policy {
            assert!(
                !k.as_str().unwrap_or("").contains("auth.example.com"),
                "Public auth domain must not be sent to private module DNS: {k:?}"
            );
        }

        let rules: Vec<&str> = parsed["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(rules.contains(&"DOMAIN-SUFFIX,auth.example.com,DIRECT"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,printer.local,DIRECT"));
        assert!(rules.contains(&"DOMAIN,intranet,DIRECT"));
        assert!(rules.contains(&"IP-CIDR,172.0.0.0/8,DIRECT,no-resolve"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,example.org,DIRECT-PHYS"));

        // 7f: YAML WireGuard defaults `remote-dns-resolve: true` + `dns`, while explicit `false` is kept.
        let proxies = parsed["proxies"].as_sequence().unwrap();
        assert_eq!(proxies[0]["remote-dns-resolve"].as_bool(), Some(true));
        assert_eq!(proxies[0]["dns"][0].as_str(), Some("1.1.1.1"));
        assert_eq!(proxies[1]["remote-dns-resolve"].as_bool(), Some(false));
        assert!(proxies[1].get("dns").is_none());

        // 9c: Proxies with explicit `dialer-proxy` must NOT have `interface-name` injected.
        let mut chained = sample_reality_profile("Chained-Exit", "00a1b2");
        chained
            .extra_fields
            .insert("dialer-proxy".to_string(), json!("WG-YAML"));
        let chained_externals = vec![wg_yaml_profile];
        let chained_gen = generate_mihomo_config(&MihomoConfigInput {
            profile: &chained,
            settings: &settings,
            app_rules: &[],
            network_rules: &[],
            module_hooks: &hooks,
            api_port: 19090,
            app_standard_port: None,
            app_strict_port: None,
            api_secret: "secret",
            session_auth_password: "pw",
            external_profiles: &chained_externals,
        })
        .unwrap();
        let chained_parsed: YamlValue = serde_yaml::from_str(&chained_gen.yaml).unwrap();
        let chained_proxies = chained_parsed["proxies"].as_sequence().unwrap();
        assert_eq!(chained_proxies[0]["dialer-proxy"].as_str(), Some("WG-YAML"));
        assert!(chained_proxies[0].get("interface-name").is_none());
        assert_eq!(chained_proxies[1]["interface-name"].as_str(), Some("Wi-Fi"));
    }
}
