use std::path::PathBuf;

use crate::diagnostics::{AppErrorPayload, ErrorCategory};
use crate::hooks::ModuleHooksSnapshot;
use crate::models::{AppRule, AppSettings, AppTarget, Ipv6Policy, NetworkRule, Profile, RuleAction, RuleMatchType};
use crate::session::planner::{
    evaluate_adapter_drift, plan_transition, AdapterDrift, AdapterDriftInput, ColdRestartPlan, DesiredSession,
    HotReloadPlan, TransitionPlan, TransitionTrigger,
};
use crate::session::signatures::{SessionSignatures, SignatureInput};
use crate::session::state::{
    ActiveSession, DegradedReason, KillSwitchStatus, ProtectedDnsState, SessionHealth, TunnelPhase,
};

fn base_profile(id: &str) -> Profile {
    Profile {
        id: id.into(),
        name: "Example Profile".to_string(),
        protocol: "vless".to_string(),
        server: "198.51.100.1".to_string(),
        port: 443,
        supports_ipv6: false,
        source_format: None,
        subscription_url: None,
        latency_ms: None,
        extra_fields: serde_json::Map::new(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
    }
}

fn base_app_rule(id: &str, enabled: bool, kill_switch: bool) -> AppRule {
    AppRule {
        id: id.into(),
        display_name: "ExampleApp".to_string(),
        target: AppTarget::ExactPath {
            path: "C:\\Apps\\ExampleApp.exe".to_string(),
        },
        enabled,
        kill_switch,
        kill_switch_persistent: false,
        tcp_only: false,
        pinned: true,
        icon_data_url: None,
    }
}

fn base_network_rule(id: &str, value: &str, action: RuleAction) -> NetworkRule {
    NetworkRule {
        id: id.into(),
        match_type: RuleMatchType::DomainSuffix,
        value: value.to_string(),
        action,
        enabled: true,
        comment: None,
    }
}

fn build_desired(
    settings: &AppSettings,
    profile: &Profile,
    app_rules: &[AppRule],
    network_rules: &[NetworkRule],
    module_hooks: &ModuleHooksSnapshot,
    bound_physical_interface: Option<&str>,
    virtual_interface_aliases: &[String],
) -> DesiredSession {
    let signatures = SessionSignatures::compute(&SignatureInput {
        settings,
        profile,
        app_rules,
        network_rules,
        module_hooks,
        bound_physical_interface,
        virtual_interface_aliases,
    });
    DesiredSession {
        profile_id: profile.id.clone(),
        mihomo_binary_path: PathBuf::from("C:\\Tools\\mihomo.exe"),
        standard_port: settings.standard_port,
        strict_port: settings.strict_port,
        protected_dns: settings.protected_dns,
        has_enabled_apps: app_rules.iter().any(|rule| rule.enabled),
        has_kill_switch_rules: app_rules.iter().any(|rule| rule.enabled && rule.kill_switch),
        signatures,
    }
}

fn active_phase_from(desired: &DesiredSession, health: SessionHealth) -> TunnelPhase<()> {
    TunnelPhase::Active(Box::new(ActiveSession {
        profile_id: desired.profile_id.clone(),
        mihomo_binary_path: desired.mihomo_binary_path.clone(),
        configured_standard_port: desired.standard_port,
        configured_strict_port: desired.strict_port,
        protected_dns: if desired.protected_dns {
            ProtectedDnsState::Active { upstream_down: false }
        } else {
            ProtectedDnsState::Disabled
        },
        bound_physical_interface: desired.signatures.routing.bound_physical_interface.clone(),
        physical_binding_warning: None,
        bound_virtual_interfaces: desired.signatures.proxifyre.virtual_interface_aliases.clone(),
        signatures: desired.signatures.clone(),
        health,
        kill_switch_warning: None,
        kill_switch_target_warnings: Vec::new(),
        last_error: None,
        handles: (),
    }))
}

#[test]
fn cold_restart_from_non_active_degraded_or_dead_mihomo() {
    let settings = AppSettings::default();
    let profile = base_profile("p1");
    let rules = vec![base_app_rule("app1", true, true)];
    let hooks = ModuleHooksSnapshot::default();
    let desired = build_desired(&settings, &profile, &rules, &[], &hooks, Some("Ethernet"), &[]);

    let cold_not_running = TransitionPlan::ColdRestart(ColdRestartPlan {
        engage_kill_switch_block: true,
        engage_reload_shield: false,
    });
    let cold_was_running = TransitionPlan::ColdRestart(ColdRestartPlan {
        engage_kill_switch_block: true,
        engage_reload_shield: true,
    });

    assert_eq!(
        plan_transition(
            &TunnelPhase::<()>::default(),
            false,
            &desired,
            TransitionTrigger::ConfigChanged
        ),
        cold_not_running
    );
    let err_phase: TunnelPhase<()> = TunnelPhase::Error {
        kill_switch: KillSwitchStatus::default(),
        kill_switch_target_warnings: Vec::new(),
        last_error: AppErrorPayload::Technical {
            category: ErrorCategory::Mihomo,
            detail: "crashed".to_string(),
        },
    };
    assert_eq!(
        plan_transition(&err_phase, false, &desired, TransitionTrigger::ConfigChanged),
        cold_not_running
    );

    let degraded = active_phase_from(
        &desired,
        SessionHealth::Degraded {
            reason: DegradedReason::InterceptorDown { driver_running: false },
            kill_switch_blocked: true,
        },
    );
    assert_eq!(
        plan_transition(&degraded, true, &desired, TransitionTrigger::ConfigChanged),
        cold_was_running
    );

    let healthy = active_phase_from(&desired, SessionHealth::Healthy);
    assert_eq!(
        plan_transition(&healthy, false, &desired, TransitionTrigger::ConfigChanged),
        cold_was_running
    );
}

#[test]
fn cold_restart_on_runtime_binding_changes_and_connect_trigger() {
    let settings = AppSettings::default();
    let profile = base_profile("p1");
    let rules = vec![base_app_rule("app1", true, false)];
    let hooks = ModuleHooksSnapshot::default();
    let base_desired = build_desired(&settings, &profile, &rules, &[], &hooks, Some("Ethernet"), &[]);
    let healthy = active_phase_from(&base_desired, SessionHealth::Healthy);

    let expected_active_cold = TransitionPlan::ColdRestart(ColdRestartPlan {
        engage_kill_switch_block: false,
        engage_reload_shield: true,
    });

    // Explicit Connect forces cold restart with reload shield when active.
    assert_eq!(
        plan_transition(&healthy, true, &base_desired, TransitionTrigger::Connect),
        expected_active_cold
    );
    assert_eq!(
        plan_transition(
            &TunnelPhase::<()>::default(),
            false,
            &base_desired,
            TransitionTrigger::Connect
        ),
        TransitionPlan::ColdRestart(ColdRestartPlan {
            engage_kill_switch_block: false,
            engage_reload_shield: false,
        })
    );

    let mut std_port_changed = base_desired.clone();
    std_port_changed.standard_port = 10818;
    assert_eq!(
        plan_transition(&healthy, true, &std_port_changed, TransitionTrigger::ConfigChanged),
        expected_active_cold
    );

    let mut strict_port_changed = base_desired.clone();
    strict_port_changed.strict_port = 10819;
    assert_eq!(
        plan_transition(&healthy, true, &strict_port_changed, TransitionTrigger::ConfigChanged),
        expected_active_cold
    );

    let mut dns_changed = base_desired.clone();
    dns_changed.protected_dns = true;
    assert_eq!(
        plan_transition(&healthy, true, &dns_changed, TransitionTrigger::ConfigChanged),
        expected_active_cold
    );

    let mut binary_changed = base_desired;
    binary_changed.mihomo_binary_path = PathBuf::from("C:\\Tools\\mihomo-new.exe");
    assert_eq!(
        plan_transition(&healthy, true, &binary_changed, TransitionTrigger::ConfigChanged),
        expected_active_cold
    );
}

#[test]
fn noop_vs_geodb_updated_never_collapses() {
    let settings = AppSettings::default();
    let profile = base_profile("p1");
    let rules = vec![base_app_rule("app1", true, false)];
    let hooks = ModuleHooksSnapshot::default();
    let desired = build_desired(&settings, &profile, &rules, &[], &hooks, Some("Ethernet"), &[]);
    let healthy = active_phase_from(&desired, SessionHealth::Healthy);

    assert_eq!(
        plan_transition(&healthy, true, &desired, TransitionTrigger::ConfigChanged),
        TransitionPlan::NoOp
    );
    assert_eq!(
        plan_transition(&healthy, true, &desired, TransitionTrigger::GeoDbUpdated),
        TransitionPlan::HotReload(HotReloadPlan {
            reload_mihomo: true,
            close_connections: false,
            restart_interceptor: false,
            engage_reload_shield: false,
            sync_kill_switch_in_place: false,
            kill_switch_changed: false,
            restart_watchdog: false,
            restart_latency_poller: false,
        })
    );
}

#[test]
fn hot_reload_matrix_covers_profile_routing_proxifyre_and_kill_switch() {
    let settings = AppSettings::default();
    let profile = base_profile("p1");
    let rules = vec![base_app_rule("app1", true, true)];
    let hooks = ModuleHooksSnapshot::default();
    let base_desired = build_desired(&settings, &profile, &rules, &[], &hooks, Some("Ethernet"), &[]);
    let healthy = active_phase_from(&base_desired, SessionHealth::Healthy);

    // 1. Profile switch trigger (even with identical signature) closes connections & restarts poller.
    assert_eq!(
        plan_transition(&healthy, true, &base_desired, TransitionTrigger::ProfileSwitched),
        TransitionPlan::HotReload(HotReloadPlan {
            reload_mihomo: true,
            close_connections: true,
            restart_interceptor: false,
            engage_reload_shield: false,
            sync_kill_switch_in_place: false,
            kill_switch_changed: false,
            restart_watchdog: false,
            restart_latency_poller: true,
        })
    );

    // 2. Routing change (e.g. IPv6 policy or physical adapter) closes connections only.
    let mut routing_settings = settings.clone();
    routing_settings.ipv6_policy = Ipv6Policy::ForceReject;
    let routing_desired = build_desired(&routing_settings, &profile, &rules, &[], &hooks, Some("Wi-Fi"), &[]);
    assert_eq!(
        plan_transition(&healthy, true, &routing_desired, TransitionTrigger::NetworkChanged),
        TransitionPlan::HotReload(HotReloadPlan {
            reload_mihomo: true,
            close_connections: true,
            restart_interceptor: false,
            engage_reload_shield: false,
            sync_kill_switch_in_place: false,
            kill_switch_changed: false,
            restart_watchdog: false,
            restart_latency_poller: false,
        })
    );

    // 3. Kill-Switch-only metadata change syncs in-place without reloading mihomo or restarting interceptor.
    let mut persistent_rules = rules.clone();
    persistent_rules[0].kill_switch_persistent = true;
    let kill_switch_desired = build_desired(
        &settings,
        &profile,
        &persistent_rules,
        &[],
        &hooks,
        Some("Ethernet"),
        &[],
    );
    assert_eq!(
        plan_transition(&healthy, true, &kill_switch_desired, TransitionTrigger::ConfigChanged),
        TransitionPlan::HotReload(HotReloadPlan {
            reload_mihomo: false,
            close_connections: false,
            restart_interceptor: false,
            engage_reload_shield: false,
            sync_kill_switch_in_place: true,
            kill_switch_changed: true,
            restart_watchdog: false,
            restart_latency_poller: false,
        })
    );

    // 4. ProxiFyre change (e.g. adding enabled app) engages reload shield, restarts interceptor & watchdog.
    let mut app_rules_added = rules;
    app_rules_added.push(base_app_rule("app2", true, false));
    let proxifyre_desired = build_desired(
        &settings,
        &profile,
        &app_rules_added,
        &[],
        &hooks,
        Some("Ethernet"),
        &[],
    );
    assert_eq!(
        plan_transition(&healthy, true, &proxifyre_desired, TransitionTrigger::ConfigChanged),
        TransitionPlan::HotReload(HotReloadPlan {
            reload_mihomo: true,
            close_connections: false,
            restart_interceptor: true,
            engage_reload_shield: true,
            sync_kill_switch_in_place: false,
            kill_switch_changed: false,
            restart_watchdog: true,
            restart_latency_poller: false,
        })
    );

    // 5. ProxiFyre + Kill-Switch change together skips in-place sync but preserves kill_switch_changed.
    let mut both_rules = app_rules_added;
    both_rules[0].kill_switch_persistent = true;
    let both_desired = build_desired(&settings, &profile, &both_rules, &[], &hooks, Some("Ethernet"), &[]);
    assert_eq!(
        plan_transition(&healthy, true, &both_desired, TransitionTrigger::ConfigChanged),
        TransitionPlan::HotReload(HotReloadPlan {
            reload_mihomo: true,
            close_connections: false,
            restart_interceptor: true,
            engage_reload_shield: true,
            sync_kill_switch_in_place: false,
            kill_switch_changed: true,
            restart_watchdog: true,
            restart_latency_poller: false,
        })
    );

    // 6. Disabling the last Kill-Switch app skips reload shield but keeps kill_switch_changed
    //    so stale persistent firewall rules and leak guards are released.
    let disabled_desired = build_desired(&settings, &profile, &[], &[], &hooks, Some("Ethernet"), &[]);
    assert_eq!(
        plan_transition(&healthy, true, &disabled_desired, TransitionTrigger::ConfigChanged),
        TransitionPlan::HotReload(HotReloadPlan {
            reload_mihomo: true,
            close_connections: false,
            restart_interceptor: true,
            engage_reload_shield: false,
            sync_kill_switch_in_place: false,
            kill_switch_changed: true,
            restart_watchdog: true,
            restart_latency_poller: false,
        })
    );
}

#[test]
fn wireguard_profiles_cold_restart_on_mihomo_reload_but_sync_kill_switch_in_place() {
    let settings = AppSettings::default();
    let mut wg_profile = base_profile("wg1");
    wg_profile.protocol = "wireguard".to_string();
    let vless_profile = base_profile("vless1");
    let rules = vec![base_app_rule("app1", true, true)];
    let hooks = ModuleHooksSnapshot::default();
    let wg_desired = build_desired(&settings, &wg_profile, &rules, &[], &hooks, Some("Ethernet"), &[]);
    let wg_healthy = active_phase_from(&wg_desired, SessionHealth::Healthy);

    // Pure Kill-Switch persistence toggle does not reload mihomo, so WireGuard stays in-place.
    let mut persistent_rules = rules.clone();
    persistent_rules[0].kill_switch_persistent = true;
    let ks_only = build_desired(
        &settings,
        &wg_profile,
        &persistent_rules,
        &[],
        &hooks,
        Some("Ethernet"),
        &[],
    );
    assert_eq!(
        plan_transition(&wg_healthy, true, &ks_only, TransitionTrigger::ConfigChanged),
        TransitionPlan::HotReload(HotReloadPlan {
            reload_mihomo: false,
            close_connections: false,
            restart_interceptor: false,
            engage_reload_shield: false,
            sync_kill_switch_in_place: true,
            kill_switch_changed: true,
            restart_watchdog: false,
            restart_latency_poller: false,
        })
    );

    // Adding an app or changing routing on WireGuard uses a clean fail-closed cold restart.
    let mut rules_added = rules.clone();
    rules_added.push(base_app_rule("app2", true, false));
    let app_added = build_desired(&settings, &wg_profile, &rules_added, &[], &hooks, Some("Ethernet"), &[]);
    assert_eq!(
        plan_transition(&wg_healthy, true, &app_added, TransitionTrigger::ConfigChanged),
        TransitionPlan::ColdRestart(ColdRestartPlan {
            engage_kill_switch_block: true,
            engage_reload_shield: true,
        })
    );

    // Switching from VLESS to WireGuard also cold-restarts cleanly.
    let vless_desired = build_desired(&settings, &vless_profile, &rules, &[], &hooks, Some("Ethernet"), &[]);
    let vless_healthy = active_phase_from(&vless_desired, SessionHealth::Healthy);
    assert_eq!(
        plan_transition(&vless_healthy, true, &wg_desired, TransitionTrigger::ProfileSwitched),
        TransitionPlan::ColdRestart(ColdRestartPlan {
            engage_kill_switch_block: true,
            engage_reload_shield: true,
        })
    );
}

#[test]
fn session_signatures_sort_module_slices_deterministically_and_preserve_network_rule_order() {
    let settings = AppSettings::default();
    let mut profile_a = base_profile("p1");
    profile_a.extra_fields.insert("alpha".to_string(), serde_json::json!(1));
    profile_a
        .extra_fields
        .insert("beta".to_string(), serde_json::json!("x"));
    let mut profile_b = base_profile("p1");
    profile_b
        .extra_fields
        .insert("beta".to_string(), serde_json::json!("x"));
    profile_b.extra_fields.insert("alpha".to_string(), serde_json::json!(1));

    let hooks_a = ModuleHooksSnapshot {
        top_priority_direct_domains: vec!["b.example".to_string(), "a.example".to_string()],
        top_priority_dns_domains: Some(vec!["z.corp.internal".to_string(), "a.corp.internal".to_string()]),
        top_priority_direct_dns_servers: vec!["10.10.0.53".to_string(), "10.0.0.1".to_string()],
        interceptor_excludes: vec!["C:\\Z".to_string(), "C:\\A".to_string()],
        outbound_interface_override: None,
        block_inbound_interfaces: vec!["tun-b".to_string(), "tun-a".to_string()],
        virtual_adapter_keywords: Vec::new(),
    };
    let hooks_b = ModuleHooksSnapshot {
        top_priority_direct_domains: vec!["a.example".to_string(), "b.example".to_string()],
        top_priority_dns_domains: Some(vec!["a.corp.internal".to_string(), "z.corp.internal".to_string()]),
        top_priority_direct_dns_servers: vec!["10.0.0.1".to_string(), "10.10.0.53".to_string()],
        interceptor_excludes: vec!["C:\\A".to_string(), "C:\\Z".to_string()],
        outbound_interface_override: None,
        block_inbound_interfaces: vec!["tun-a".to_string(), "tun-b".to_string()],
        virtual_adapter_keywords: Vec::new(),
    };
    let virt_a = vec!["tun-2".to_string(), "tun-1".to_string()];
    let virt_b = vec!["tun-1".to_string(), "tun-2".to_string()];
    let net_rules = vec![
        base_network_rule("r1", "example.com", RuleAction::Direct),
        base_network_rule("r2", "example.org", RuleAction::Proxy),
    ];

    let sig_a = SessionSignatures::compute(&SignatureInput {
        settings: &settings,
        profile: &profile_a,
        app_rules: &[],
        network_rules: &net_rules,
        module_hooks: &hooks_a,
        bound_physical_interface: Some("Ethernet"),
        virtual_interface_aliases: &virt_a,
    });
    let sig_b = SessionSignatures::compute(&SignatureInput {
        settings: &settings,
        profile: &profile_b,
        app_rules: &[],
        network_rules: &net_rules,
        module_hooks: &hooks_b,
        bound_physical_interface: Some("Ethernet"),
        virtual_interface_aliases: &virt_b,
    });
    assert_eq!(sig_a, sig_b);

    // Network rule order is significant for routing precedence.
    let net_rules_reordered = vec![net_rules[1].clone(), net_rules[0].clone()];
    let sig_reordered = SessionSignatures::compute(&SignatureInput {
        settings: &settings,
        profile: &profile_a,
        app_rules: &[],
        network_rules: &net_rules_reordered,
        module_hooks: &hooks_a,
        bound_physical_interface: Some("Ethernet"),
        virtual_interface_aliases: &virt_a,
    });
    assert_ne!(sig_a.routing, sig_reordered.routing);
}

#[test]
fn evaluate_adapter_drift_handles_rebind_transient_drop_overrides_and_virtual_adapters() {
    let empty: Vec<String> = Vec::new();
    let tun_a = vec!["tun-a".to_string()];
    let tun_b = vec!["tun-b".to_string()];

    // Wi-Fi <-> Ethernet triggers physical rebind.
    let rebind = evaluate_adapter_drift(&AdapterDriftInput {
        module_owns_interface: false,
        server_is_loopback: false,
        bind_physical_interface: true,
        has_enabled_apps: false,
        current_physical_interface: Some("Wi-Fi"),
        desired_physical_interface: Some("Ethernet"),
        current_virtual_interfaces: &empty,
        desired_virtual_interfaces: &empty,
    });
    assert_eq!(
        rebind,
        AdapterDrift {
            physical_drifted: true,
            virtual_drifted: false,
        }
    );
    assert!(rebind.should_reload());

    // Transient Wi-Fi drop to None MUST NOT unbind or trigger reload.
    let transient_drop = evaluate_adapter_drift(&AdapterDriftInput {
        module_owns_interface: false,
        server_is_loopback: false,
        bind_physical_interface: true,
        has_enabled_apps: true,
        current_physical_interface: Some("Wi-Fi"),
        desired_physical_interface: None,
        current_virtual_interfaces: &tun_a,
        desired_virtual_interfaces: &tun_a,
    });
    assert!(!transient_drop.should_reload());

    // Module override suppresses physical drift.
    let module_owned = evaluate_adapter_drift(&AdapterDriftInput {
        module_owns_interface: true,
        server_is_loopback: false,
        bind_physical_interface: true,
        has_enabled_apps: false,
        current_physical_interface: Some("Wi-Fi"),
        desired_physical_interface: Some("Ethernet"),
        current_virtual_interfaces: &empty,
        desired_virtual_interfaces: &empty,
    });
    assert!(!module_owned.should_reload());

    // Loopback server suppresses physical drift.
    let loopback = evaluate_adapter_drift(&AdapterDriftInput {
        module_owns_interface: false,
        server_is_loopback: true,
        bind_physical_interface: true,
        has_enabled_apps: false,
        current_physical_interface: Some("Wi-Fi"),
        desired_physical_interface: Some("Ethernet"),
        current_virtual_interfaces: &empty,
        desired_virtual_interfaces: &empty,
    });
    assert!(!loopback.should_reload());

    // Disabled bind_physical_interface suppresses physical drift.
    let bind_disabled = evaluate_adapter_drift(&AdapterDriftInput {
        module_owns_interface: false,
        server_is_loopback: false,
        bind_physical_interface: false,
        has_enabled_apps: false,
        current_physical_interface: Some("Wi-Fi"),
        desired_physical_interface: Some("Ethernet"),
        current_virtual_interfaces: &empty,
        desired_virtual_interfaces: &empty,
    });
    assert!(!bind_disabled.should_reload());

    // Virtual adapter drift triggers reload only when per-app interception is enabled.
    let virt_enabled = evaluate_adapter_drift(&AdapterDriftInput {
        module_owns_interface: false,
        server_is_loopback: false,
        bind_physical_interface: true,
        has_enabled_apps: true,
        current_physical_interface: Some("Ethernet"),
        desired_physical_interface: Some("Ethernet"),
        current_virtual_interfaces: &tun_a,
        desired_virtual_interfaces: &tun_b,
    });
    assert_eq!(
        virt_enabled,
        AdapterDrift {
            physical_drifted: false,
            virtual_drifted: true,
        }
    );
    assert!(virt_enabled.should_reload());

    let virt_no_apps = evaluate_adapter_drift(&AdapterDriftInput {
        module_owns_interface: false,
        server_is_loopback: false,
        bind_physical_interface: true,
        has_enabled_apps: false,
        current_physical_interface: Some("Ethernet"),
        desired_physical_interface: Some("Ethernet"),
        current_virtual_interfaces: &tun_a,
        desired_virtual_interfaces: &tun_b,
    });
    assert!(!virt_no_apps.should_reload());
}
