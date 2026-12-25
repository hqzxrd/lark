use crate::config_generator::GeoDbStatus;
use crate::diagnostics::Warning;
use crate::models::{HealthSeverity, ServiceStatus};
use crate::session::warnings::{
    evaluate_warnings, physical_binding_warning, proxifyre_supports_recursive_globs, SystemProbeSnapshot,
    WarningEvalInput, PROXIFYRE_START_TYPE_AUTOMATIC,
};

fn healthy_service_status() -> ServiceStatus {
    ServiceStatus {
        installed: true,
        running: true,
        pipe_connected: true,
        proxifyre_installed: true,
        proxifyre_running: true,
        proxifyre_version: Some("2.9.0".to_string()),
        proxifyre_start_type: Some("Manual".to_string()),
        ndisrd_running: true,
        wfp_dynamic_active: false,
        active_nrpt_count: 0,
        firewall_profile_disabled: false,
    }
}

fn healthy_input<'a>() -> WarningEvalInput<'a> {
    WarningEvalInput {
        startup_warnings: &[],
        runtime_warnings: &[],
        module_warnings: &[],
        portable_writable: true,
        portable_warning_detail: None,
        ru_direct: false,
        mihomo_version: Some("1.19.0"),
        mihomo_meets_min_version: true,
        has_enabled_apps: false,
        has_kill_switch_rules: false,
        has_persistent_kill_switch_rules: false,
        protected_dns_enabled: false,
    }
}

fn healthy_probes<'a>(service_status: &'a ServiceStatus) -> SystemProbeSnapshot<'a> {
    SystemProbeSnapshot {
        service_status,
        proxifyre_version: Some("2.9.0"),
        active_system_proxy: None,
        udp_offload_enabled: false,
        geodb_status: GeoDbStatus::all_present(),
    }
}

fn sample_module_warning(code: &str) -> Warning {
    Warning::Module {
        module_code: code.to_string(),
        severity: HealthSeverity::Warn,
        title: "Module notice".to_string(),
        detail: "Synthetic detail".to_string(),
    }
}

#[test]
fn fast_mode_emits_only_startup_runtime_and_module_warnings() {
    let startup = [Warning::ConfigParseError {
        file_name: "settings.json".to_string(),
        detail: "unexpected EOF".to_string(),
        backup_name: None,
    }];
    let runtime = [Warning::InterceptorDegraded];
    let module = [sample_module_warning("MOD_ONE")];
    let input = WarningEvalInput {
        startup_warnings: &startup,
        runtime_warnings: &runtime,
        module_warnings: &module,
        portable_writable: false,
        portable_warning_detail: Some("read-only"),
        ru_direct: true,
        mihomo_version: Some("1.17.0"),
        mihomo_meets_min_version: false,
        has_enabled_apps: true,
        has_kill_switch_rules: true,
        has_persistent_kill_switch_rules: true,
        protected_dns_enabled: false,
    };

    let result = evaluate_warnings(&input, None);
    assert_eq!(result, vec![startup[0].clone(), runtime[0].clone(), module[0].clone()]);
}

#[test]
fn full_mode_healthy_baseline_returns_empty() {
    let service_status = healthy_service_status();
    let input = WarningEvalInput {
        has_enabled_apps: true,
        ru_direct: true,
        ..healthy_input()
    };
    let probes = healthy_probes(&service_status);

    assert!(evaluate_warnings(&input, Some(&probes)).is_empty());
}

#[test]
fn portable_not_writable_preserves_optional_detail() {
    let service_status = healthy_service_status();
    let probes = healthy_probes(&service_status);

    let with_detail = WarningEvalInput {
        portable_writable: false,
        portable_warning_detail: Some("Access denied"),
        ..healthy_input()
    };
    assert_eq!(
        evaluate_warnings(&with_detail, Some(&probes)),
        vec![Warning::PortableNotWritable {
            detail: Some("Access denied".to_string()),
        }]
    );

    let without_detail = WarningEvalInput {
        portable_writable: false,
        portable_warning_detail: None,
        ..healthy_input()
    };
    assert_eq!(
        evaluate_warnings(&without_detail, Some(&probes)),
        vec![Warning::PortableNotWritable { detail: None }]
    );
}

#[test]
fn geodb_missing_respects_ru_direct_and_geoip_variants() {
    let service_status = healthy_service_status();

    let missing_both = SystemProbeSnapshot {
        geodb_status: GeoDbStatus {
            has_geosite: false,
            has_mmdb: false,
            has_geoip_dat: false,
        },
        ..healthy_probes(&service_status)
    };
    let ru_direct_off = healthy_input();
    assert!(evaluate_warnings(&ru_direct_off, Some(&missing_both)).is_empty());

    let ru_direct_on = WarningEvalInput {
        ru_direct: true,
        ..healthy_input()
    };
    assert_eq!(
        evaluate_warnings(&ru_direct_on, Some(&missing_both)),
        vec![Warning::GeodbMissing]
    );

    let missing_geosite_only = SystemProbeSnapshot {
        geodb_status: GeoDbStatus {
            has_geosite: false,
            has_mmdb: true,
            has_geoip_dat: false,
        },
        ..healthy_probes(&service_status)
    };
    assert_eq!(
        evaluate_warnings(&ru_direct_on, Some(&missing_geosite_only)),
        vec![Warning::GeodbMissing]
    );

    let missing_geoip_only = SystemProbeSnapshot {
        geodb_status: GeoDbStatus {
            has_geosite: true,
            has_mmdb: false,
            has_geoip_dat: false,
        },
        ..healthy_probes(&service_status)
    };
    assert_eq!(
        evaluate_warnings(&ru_direct_on, Some(&missing_geoip_only)),
        vec![Warning::GeodbMissing]
    );

    let geoip_dat_only = SystemProbeSnapshot {
        geodb_status: GeoDbStatus {
            has_geosite: true,
            has_mmdb: false,
            has_geoip_dat: true,
        },
        ..healthy_probes(&service_status)
    };
    assert!(evaluate_warnings(&ru_direct_on, Some(&geoip_dat_only)).is_empty());

    let mmdb_only = SystemProbeSnapshot {
        geodb_status: GeoDbStatus {
            has_geosite: true,
            has_mmdb: true,
            has_geoip_dat: false,
        },
        ..healthy_probes(&service_status)
    };
    assert!(evaluate_warnings(&ru_direct_on, Some(&mmdb_only)).is_empty());
}

#[test]
fn mihomo_old_version_requires_known_version_below_minimum() {
    let service_status = healthy_service_status();
    let probes = healthy_probes(&service_status);

    let unknown_version = WarningEvalInput {
        mihomo_version: None,
        mihomo_meets_min_version: false,
        ..healthy_input()
    };
    assert!(evaluate_warnings(&unknown_version, Some(&probes)).is_empty());

    let old_version = WarningEvalInput {
        mihomo_version: Some("1.18.1"),
        mihomo_meets_min_version: false,
        ..healthy_input()
    };
    assert_eq!(
        evaluate_warnings(&old_version, Some(&probes)),
        vec![Warning::MihomoOldVersion {
            version: "1.18.1".to_string(),
        }]
    );

    let current_version = WarningEvalInput {
        mihomo_version: Some("1.19.2"),
        mihomo_meets_min_version: true,
        ..healthy_input()
    };
    assert!(evaluate_warnings(&current_version, Some(&probes)).is_empty());
}

#[test]
fn proxifyre_recursive_glob_version_check_matches_semver_rules() {
    assert!(!proxifyre_supports_recursive_globs(None));
    assert!(!proxifyre_supports_recursive_globs(Some("")));
    assert!(!proxifyre_supports_recursive_globs(Some("invalid")));
    assert!(!proxifyre_supports_recursive_globs(Some("2.8.9")));
    assert!(!proxifyre_supports_recursive_globs(Some("2.8.99.1")));
    assert!(!proxifyre_supports_recursive_globs(Some("1.9.9")));
    assert!(!proxifyre_supports_recursive_globs(Some("2")));
    assert!(proxifyre_supports_recursive_globs(Some("2.9")));
    assert!(proxifyre_supports_recursive_globs(Some("2.9.0")));
    assert!(proxifyre_supports_recursive_globs(Some(" 2.9.0.1 ")));
    assert!(proxifyre_supports_recursive_globs(Some("2.9.1-rc1")));
    assert!(proxifyre_supports_recursive_globs(Some("2.10.0")));
    assert!(proxifyre_supports_recursive_globs(Some("3.0.0")));
}

#[test]
fn proxifyre_warnings_suppressed_without_enabled_apps_and_emitted_with_enabled_apps() {
    let broken_service = ServiceStatus {
        installed: true,
        running: true,
        pipe_connected: true,
        proxifyre_installed: false,
        proxifyre_running: false,
        proxifyre_version: Some("2.8.9".to_string()),
        proxifyre_start_type: Some("automatic".to_string()),
        ndisrd_running: false,
        wfp_dynamic_active: false,
        active_nrpt_count: 0,
        firewall_profile_disabled: false,
    };
    let probes = SystemProbeSnapshot {
        proxifyre_version: Some("2.8.9"),
        ..healthy_probes(&broken_service)
    };

    assert!(evaluate_warnings(&healthy_input(), Some(&probes)).is_empty());

    let with_apps = WarningEvalInput {
        has_enabled_apps: true,
        ..healthy_input()
    };
    assert_eq!(
        evaluate_warnings(&with_apps, Some(&probes)),
        vec![
            Warning::ProxifyreNotInstalled,
            Warning::NdisrdNotRunning,
            Warning::ProxifyreOldVersion {
                version: "2.8.9".to_string(),
            },
            Warning::ProxifyreAutoStart,
        ]
    );

    let probes_2_9 = SystemProbeSnapshot {
        proxifyre_version: Some("2.9.0"),
        ..healthy_probes(&broken_service)
    };
    assert!(!evaluate_warnings(&with_apps, Some(&probes_2_9))
        .iter()
        .any(|warning| matches!(warning, Warning::ProxifyreOldVersion { .. })));

    let probes_2_10 = SystemProbeSnapshot {
        proxifyre_version: Some("2.10.0"),
        ..healthy_probes(&broken_service)
    };
    assert!(!evaluate_warnings(&with_apps, Some(&probes_2_10))
        .iter()
        .any(|warning| matches!(warning, Warning::ProxifyreOldVersion { .. })));

    let probes_unknown_ver = SystemProbeSnapshot {
        proxifyre_version: None,
        ..healthy_probes(&broken_service)
    };
    assert!(!evaluate_warnings(&with_apps, Some(&probes_unknown_ver))
        .iter()
        .any(|warning| matches!(warning, Warning::ProxifyreOldVersion { .. })));

    assert_eq!(PROXIFYRE_START_TYPE_AUTOMATIC, "Automatic");
}

#[test]
fn service_disconnected_warnings_cover_all_causes_and_respect_enabled_apps() {
    let with_apps = WarningEvalInput {
        has_enabled_apps: true,
        ..healthy_input()
    };

    let not_installed = ServiceStatus {
        installed: false,
        running: false,
        pipe_connected: false,
        ..healthy_service_status()
    };
    assert_eq!(
        evaluate_warnings(&with_apps, Some(&healthy_probes(&not_installed))),
        vec![Warning::ServiceNotInstalled]
    );
    assert!(evaluate_warnings(&healthy_input(), Some(&healthy_probes(&not_installed))).is_empty());

    let stopped = ServiceStatus {
        installed: true,
        running: false,
        pipe_connected: false,
        ..healthy_service_status()
    };
    assert_eq!(
        evaluate_warnings(&with_apps, Some(&healthy_probes(&stopped))),
        vec![Warning::ServiceStopped]
    );

    let mismatch = ServiceStatus {
        installed: true,
        running: true,
        pipe_connected: false,
        ..healthy_service_status()
    };
    assert_eq!(
        evaluate_warnings(&with_apps, Some(&healthy_probes(&mismatch))),
        vec![Warning::ServiceCallerMismatch]
    );

    let connected = healthy_service_status();
    assert!(evaluate_warnings(&with_apps, Some(&healthy_probes(&connected))).is_empty());
}

#[test]
fn os_and_kill_switch_warnings_follow_exact_guards() {
    let firewall_disabled_connected = ServiceStatus {
        pipe_connected: true,
        firewall_profile_disabled: true,
        ..healthy_service_status()
    };
    let probes = SystemProbeSnapshot {
        active_system_proxy: Some("127.0.0.1:8080"),
        udp_offload_enabled: true,
        ..healthy_probes(&firewall_disabled_connected)
    };
    let input = WarningEvalInput {
        has_kill_switch_rules: true,
        has_persistent_kill_switch_rules: true,
        protected_dns_enabled: false,
        ..healthy_input()
    };
    assert_eq!(
        evaluate_warnings(&input, Some(&probes)),
        vec![
            Warning::WindowsSystemProxyActive {
                proxy_server: "127.0.0.1:8080".to_string(),
            },
            Warning::WindowsUdpOffloadEnabled,
            Warning::KillSwitchDnsUnprotected,
            Warning::FirewallProfileDisabled,
        ]
    );

    // Protected DNS suppresses KillSwitchDnsUnprotected; no persistent rules suppresses FirewallProfileDisabled.
    let protected = WarningEvalInput {
        has_kill_switch_rules: true,
        has_persistent_kill_switch_rules: false,
        protected_dns_enabled: true,
        ..healthy_input()
    };
    let clean_os_probes = healthy_probes(&firewall_disabled_connected);
    assert!(evaluate_warnings(&protected, Some(&clean_os_probes)).is_empty());

    // Disconnected pipe suppresses FirewallProfileDisabled even with persistent rules.
    let firewall_disabled_disconnected = ServiceStatus {
        pipe_connected: false,
        firewall_profile_disabled: true,
        ..healthy_service_status()
    };
    let persistent_only = WarningEvalInput {
        has_kill_switch_rules: false,
        has_persistent_kill_switch_rules: true,
        protected_dns_enabled: true,
        ..healthy_input()
    };
    assert!(evaluate_warnings(&persistent_only, Some(&healthy_probes(&firewall_disabled_disconnected))).is_empty());
}

#[test]
fn physical_binding_warning_skips_disabled_loopback_and_bound_adapters() {
    assert_eq!(physical_binding_warning(false, "198.51.100.10", None), None);
    assert_eq!(physical_binding_warning(true, "127.0.0.1", None), None);
    assert_eq!(physical_binding_warning(true, "localhost", None), None);
    assert_eq!(physical_binding_warning(true, "::1", None), None);
    assert_eq!(physical_binding_warning(true, "[::1]", None), None);
    assert_eq!(
        physical_binding_warning(true, "vpn.example.com", Some("Ethernet")),
        None
    );
    assert_eq!(
        physical_binding_warning(true, "vpn.example.com", None),
        Some(Warning::PhysicalAdapterNotFound)
    );
    assert_eq!(
        physical_binding_warning(true, "198.51.100.10", None),
        Some(Warning::PhysicalAdapterNotFound)
    );
}

#[test]
fn full_mode_preserves_exact_deterministic_warning_order() {
    let service_status = ServiceStatus {
        installed: true,
        running: false,
        pipe_connected: false,
        proxifyre_installed: false,
        proxifyre_running: false,
        proxifyre_version: Some("2.8.0".to_string()),
        proxifyre_start_type: Some(PROXIFYRE_START_TYPE_AUTOMATIC.to_string()),
        ndisrd_running: false,
        wfp_dynamic_active: false,
        active_nrpt_count: 0,
        firewall_profile_disabled: true,
    };
    let startup = [Warning::ConfigParseError {
        file_name: "profiles.json".to_string(),
        detail: "corrupt".to_string(),
        backup_name: Some("profiles.json.bak".to_string()),
    }];
    let runtime = [Warning::PhysicalAdapterNotFound, Warning::InterceptorDegraded];
    let module = [sample_module_warning("MOD_LAST")];
    let input = WarningEvalInput {
        startup_warnings: &startup,
        runtime_warnings: &runtime,
        module_warnings: &module,
        portable_writable: false,
        portable_warning_detail: Some("read-only"),
        ru_direct: true,
        mihomo_version: Some("1.18.0"),
        mihomo_meets_min_version: false,
        has_enabled_apps: true,
        has_kill_switch_rules: true,
        has_persistent_kill_switch_rules: true,
        protected_dns_enabled: false,
    };
    let probes = SystemProbeSnapshot {
        service_status: &service_status,
        proxifyre_version: Some("2.8.0"),
        active_system_proxy: Some("127.0.0.1:8888"),
        udp_offload_enabled: true,
        geodb_status: GeoDbStatus {
            has_geosite: false,
            has_mmdb: false,
            has_geoip_dat: false,
        },
    };

    let result = evaluate_warnings(&input, Some(&probes));
    assert_eq!(
        result,
        vec![
            // 1. startup
            startup[0].clone(),
            // 2. core environment
            Warning::PortableNotWritable {
                detail: Some("read-only".to_string()),
            },
            Warning::GeodbMissing,
            Warning::MihomoOldVersion {
                version: "1.18.0".to_string(),
            },
            // 3. proxifyre
            Warning::ProxifyreNotInstalled,
            Warning::NdisrdNotRunning,
            Warning::ProxifyreOldVersion {
                version: "2.8.0".to_string(),
            },
            Warning::ProxifyreAutoStart,
            // 4. runtime
            Warning::PhysicalAdapterNotFound,
            Warning::InterceptorDegraded,
            // 5. service disconnected
            Warning::ServiceStopped,
            // 6. os & kill-switch (FirewallProfileDisabled omitted while pipe is disconnected)
            Warning::WindowsSystemProxyActive {
                proxy_server: "127.0.0.1:8888".to_string(),
            },
            Warning::WindowsUdpOffloadEnabled,
            Warning::KillSwitchDnsUnprotected,
            // 7. module
            sample_module_warning("MOD_LAST"),
        ]
    );
}
