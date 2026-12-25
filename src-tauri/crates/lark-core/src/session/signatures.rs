//! Deterministic fingerprints of active session configuration slices.
//!
//! Used by the transition planner to distinguish `NoOp`, targeted hot-reload actions,
//! and interceptor/watchdog restarts without comparing serialized JSON strings.

use serde_json::{Map, Value};

use crate::hooks::ModuleHooksSnapshot;
use crate::models::ids::{AppRuleId, ProfileId};
use crate::models::{AppRule, AppSettings, AppTarget, Ipv6Policy, NetworkRule, Profile, RuleAction, RuleMatchType};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxifyreAppSignature {
    pub id: AppRuleId,
    pub target: AppTarget,
    pub kill_switch: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxifyreSignature {
    pub proxifyre_dir: Option<String>,
    pub mihomo_path: Option<String>,
    pub log_level: String,
    pub enabled_apps: Vec<ProxifyreAppSignature>,
    pub excludes: Vec<String>,
    pub block_inbound: Vec<String>,
    pub virtual_interface_aliases: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProfileSignature {
    pub id: ProfileId,
    pub protocol: String,
    pub server: String,
    pub port: u16,
    pub supports_ipv6: bool,
    pub extra_fields: Map<String, Value>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KillSwitchRuleSignature {
    pub id: AppRuleId,
    pub target: AppTarget,
    pub enabled: bool,
    pub kill_switch: bool,
    pub kill_switch_persistent: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KillSwitchSignature {
    pub rules: Vec<KillSwitchRuleSignature>,
    pub block_inbound: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkRuleSignature {
    pub match_type: RuleMatchType,
    pub value: String,
    pub action: RuleAction,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutingSignature {
    pub ru_direct: bool,
    pub block_quic: bool,
    pub ipv6_policy: Ipv6Policy,
    pub bound_physical_interface: Option<String>,
    pub tcp_only_ids: Vec<AppRuleId>,
    pub enabled_network_rules: Vec<NetworkRuleSignature>,
    pub direct_domains: Vec<String>,
    pub dns_domains: Option<Vec<String>>,
    pub direct_dns_servers: Vec<String>,
}

/// Borrowed inputs required to compute deterministic [`SessionSignatures`].
#[derive(Debug, Clone, Copy)]
pub struct SignatureInput<'a> {
    pub settings: &'a AppSettings,
    pub profile: &'a Profile,
    pub app_rules: &'a [AppRule],
    pub network_rules: &'a [NetworkRule],
    pub module_hooks: &'a ModuleHooksSnapshot,
    pub bound_physical_interface: Option<&'a str>,
    pub virtual_interface_aliases: &'a [String],
}

/// Fingerprints of all hot-reloadable configuration slices for a running session.
#[derive(Clone, Debug, PartialEq)]
pub struct SessionSignatures {
    pub proxifyre: ProxifyreSignature,
    pub profile: ProfileSignature,
    pub kill_switch: KillSwitchSignature,
    pub routing: RoutingSignature,
}

impl SessionSignatures {
    pub fn compute(input: &SignatureInput<'_>) -> Self {
        Self {
            proxifyre: compute_proxifyre_signature(
                input.settings,
                input.app_rules,
                input.module_hooks,
                input.virtual_interface_aliases,
            ),
            profile: compute_profile_signature(input.profile),
            kill_switch: compute_kill_switch_signature(input.app_rules, input.module_hooks),
            routing: compute_routing_signature(
                input.settings,
                input.app_rules,
                input.network_rules,
                input.module_hooks,
                input.bound_physical_interface,
            ),
        }
    }
}

fn compute_proxifyre_signature(
    settings: &AppSettings,
    app_rules: &[AppRule],
    module_hooks: &ModuleHooksSnapshot,
    virtual_interface_aliases: &[String],
) -> ProxifyreSignature {
    let enabled_apps = app_rules
        .iter()
        .filter(|rule| rule.enabled)
        .map(|rule| ProxifyreAppSignature {
            id: rule.id.clone(),
            target: rule.target.clone(),
            kill_switch: rule.kill_switch,
        })
        .collect();
    ProxifyreSignature {
        proxifyre_dir: settings.proxifyre_dir.clone(),
        mihomo_path: settings.mihomo_path.clone(),
        log_level: settings.log_level.clone(),
        enabled_apps,
        excludes: sorted_clone(&module_hooks.interceptor_excludes),
        block_inbound: sorted_clone(&module_hooks.block_inbound_interfaces),
        virtual_interface_aliases: sorted_clone(virtual_interface_aliases),
    }
}

fn compute_profile_signature(profile: &Profile) -> ProfileSignature {
    ProfileSignature {
        id: profile.id.clone(),
        protocol: profile.protocol.clone(),
        server: profile.server.clone(),
        port: profile.port,
        supports_ipv6: profile.supports_ipv6,
        extra_fields: profile.extra_fields.clone(),
    }
}

fn compute_kill_switch_signature(app_rules: &[AppRule], module_hooks: &ModuleHooksSnapshot) -> KillSwitchSignature {
    let rules = app_rules
        .iter()
        .filter(|rule| rule.kill_switch || rule.kill_switch_persistent)
        .map(|rule| KillSwitchRuleSignature {
            id: rule.id.clone(),
            target: rule.target.clone(),
            enabled: rule.enabled,
            kill_switch: rule.kill_switch,
            kill_switch_persistent: rule.kill_switch_persistent,
        })
        .collect();
    KillSwitchSignature {
        rules,
        block_inbound: sorted_clone(&module_hooks.block_inbound_interfaces),
    }
}

fn compute_routing_signature(
    settings: &AppSettings,
    app_rules: &[AppRule],
    network_rules: &[NetworkRule],
    module_hooks: &ModuleHooksSnapshot,
    bound_physical_interface: Option<&str>,
) -> RoutingSignature {
    let tcp_only_ids = app_rules
        .iter()
        .filter(|rule| rule.enabled && rule.tcp_only)
        .map(|rule| rule.id.clone())
        .collect();
    // Preserve input order for enabled network rules because rule precedence is order-sensitive
    // in generated `mihomo.yaml`.
    let enabled_network_rules = network_rules
        .iter()
        .filter(|rule| rule.enabled)
        .map(|rule| NetworkRuleSignature {
            match_type: rule.match_type,
            value: rule.value.clone(),
            action: rule.action,
        })
        .collect();
    // Canonicalize module hook slices strictly for deterministic signature comparison
    // without altering rule emission order in generated `mihomo.yaml`.
    RoutingSignature {
        ru_direct: settings.ru_direct,
        block_quic: settings.block_quic,
        ipv6_policy: settings.ipv6_policy,
        bound_physical_interface: bound_physical_interface.map(str::to_string),
        tcp_only_ids,
        enabled_network_rules,
        direct_domains: sorted_clone(&module_hooks.top_priority_direct_domains),
        dns_domains: module_hooks.top_priority_dns_domains.as_deref().map(sorted_clone),
        direct_dns_servers: sorted_clone(&module_hooks.top_priority_direct_dns_servers),
    }
}

fn sorted_clone(items: &[String]) -> Vec<String> {
    let mut cloned = items.to_vec();
    cloned.sort_unstable();
    cloned
}
