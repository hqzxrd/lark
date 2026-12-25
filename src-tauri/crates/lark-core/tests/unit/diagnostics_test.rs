use ts_rs::TS;

use crate::diagnostics::{AppErrorPayload, ErrorCategory, NetworkRuleInvalidReason, PortOwner, PortRole, Warning};
use crate::error::AppError;
use crate::models::updater::ManagedComponentId;
use crate::models::HealthSeverity;

fn all_warnings() -> Vec<(&'static str, HealthSeverity, Warning)> {
    vec![
        (
            "PORTABLE_NOT_WRITABLE",
            HealthSeverity::Error,
            Warning::PortableNotWritable {
                detail: Some("read-only".to_string()),
            },
        ),
        ("GEODB_MISSING", HealthSeverity::Warn, Warning::GeodbMissing),
        (
            "MIHOMO_OLD_VERSION",
            HealthSeverity::Warn,
            Warning::MihomoOldVersion {
                version: "1.18.0".to_string(),
            },
        ),
        (
            "WINDOWS_SYSTEM_PROXY_ACTIVE",
            HealthSeverity::Warn,
            Warning::WindowsSystemProxyActive {
                proxy_server: "127.0.0.1:8080".to_string(),
            },
        ),
        (
            "WINDOWS_UDP_OFFLOAD_ENABLED",
            HealthSeverity::Warn,
            Warning::WindowsUdpOffloadEnabled,
        ),
        (
            "KS_DNS_UNPROTECTED",
            HealthSeverity::Warn,
            Warning::KillSwitchDnsUnprotected,
        ),
        (
            "FIREWALL_PROFILE_DISABLED",
            HealthSeverity::Warn,
            Warning::FirewallProfileDisabled,
        ),
        (
            "PROXIFYRE_NOT_INSTALLED",
            HealthSeverity::Error,
            Warning::ProxifyreNotInstalled,
        ),
        ("NDISRD_NOT_RUNNING", HealthSeverity::Error, Warning::NdisrdNotRunning),
        (
            "PROXIFYRE_OLD_VERSION",
            HealthSeverity::Warn,
            Warning::ProxifyreOldVersion {
                version: "2.8.0".to_string(),
            },
        ),
        (
            "PROXIFYRE_AUTO_START",
            HealthSeverity::Warn,
            Warning::ProxifyreAutoStart,
        ),
        (
            "SERVICE_NOT_INSTALLED",
            HealthSeverity::Warn,
            Warning::ServiceNotInstalled,
        ),
        ("SERVICE_STOPPED", HealthSeverity::Warn, Warning::ServiceStopped),
        (
            "SERVICE_CALLER_MISMATCH",
            HealthSeverity::Warn,
            Warning::ServiceCallerMismatch,
        ),
        (
            "PHYSICAL_ADAPTER_NOT_FOUND",
            HealthSeverity::Warn,
            Warning::PhysicalAdapterNotFound,
        ),
        (
            "KILL_SWITCH_ENGAGE_FAILED",
            HealthSeverity::Error,
            Warning::KillSwitchEngageFailed {
                detail: "pipe closed".to_string(),
            },
        ),
        (
            "INTERCEPTOR_DEGRADED",
            HealthSeverity::Warn,
            Warning::InterceptorDegraded,
        ),
        (
            "PROTECTED_DNS_SERVICE_UNAVAILABLE",
            HealthSeverity::Warn,
            Warning::ProtectedDnsServiceUnavailable,
        ),
        (
            "PROTECTED_DNS_PORT_BUSY",
            HealthSeverity::Warn,
            Warning::ProtectedDnsPortBusy {
                protocol: "UDP".to_string(),
                owner: Some(PortOwner {
                    process_name: "helper.exe".to_string(),
                    pid: 4242,
                }),
            },
        ),
        (
            "PROTECTED_DNS_START_FAILED",
            HealthSeverity::Warn,
            Warning::ProtectedDnsStartFailed {
                detail: "bind failed".to_string(),
            },
        ),
        (
            "PROTECTED_DNS_NRPT_FAILED",
            HealthSeverity::Warn,
            Warning::ProtectedDnsNrptFailed {
                detail: "access denied".to_string(),
            },
        ),
        (
            "PROTECTED_DNS_UPSTREAM_DOWN",
            HealthSeverity::Error,
            Warning::ProtectedDnsUpstreamDown,
        ),
        (
            "CONFIG_PARSE_ERROR",
            HealthSeverity::Warn,
            Warning::ConfigParseError {
                file_name: "settings.json".to_string(),
                detail: "unexpected EOF".to_string(),
                backup_name: Some("settings.json.bak".to_string()),
            },
        ),
        (
            "KS_TARGET_UNRESOLVED",
            HealthSeverity::Warn,
            Warning::KillSwitchTargetUnresolved {
                app_name: "ExampleApp".to_string(),
                target: "C:\\Apps\\ExampleApp.exe".to_string(),
            },
        ),
        (
            "KS_TARGET_TRUNCATED",
            HealthSeverity::Warn,
            Warning::KillSwitchTargetTruncated {
                app_name: "ExampleSuite".to_string(),
                limit: 256,
                total: Some(128),
            },
        ),
        (
            "APP_TARGET_UNRESOLVED",
            HealthSeverity::Warn,
            Warning::AppTargetUnresolved {
                app_name: "Browser".to_string(),
                target: "C:\\Apps\\Browser.exe".to_string(),
            },
        ),
        (
            "MODULE",
            HealthSeverity::Error,
            Warning::Module {
                module_code: "MOD_TEST".to_string(),
                severity: HealthSeverity::Error,
                title: "Module warning".to_string(),
                detail: "Synthetic module detail".to_string(),
            },
        ),
    ]
}

#[test]
fn all_warning_variants_serialize_with_canonical_codes_round_trip_and_severity() {
    let cases = all_warnings();
    assert_eq!(cases.len(), 27);

    for (expected_code, expected_severity, warning) in cases {
        assert_eq!(warning.code(), expected_code);
        assert_eq!(warning.severity(), expected_severity);

        let value = serde_json::to_value(&warning).expect("serialize Warning");
        assert_eq!(value["code"], expected_code, "wire code mismatch for {warning:?}");

        let parsed: Warning = serde_json::from_value(value).expect("deserialize Warning");
        assert_eq!(parsed, warning);
    }
}

#[test]
fn warning_fields_use_camel_case_on_wire() {
    let port_busy = serde_json::to_value(Warning::ProtectedDnsPortBusy {
        protocol: "TCP".to_string(),
        owner: Some(PortOwner {
            process_name: "dns.exe".to_string(),
            pid: 53,
        }),
    })
    .expect("serialize ProtectedDnsPortBusy");
    assert_eq!(port_busy["code"], "PROTECTED_DNS_PORT_BUSY");
    assert_eq!(port_busy["owner"]["processName"], "dns.exe");
    assert!(port_busy["owner"].get("process_name").is_none());

    let parse_err = serde_json::to_value(Warning::ConfigParseError {
        file_name: "profiles.json".to_string(),
        detail: "invalid json".to_string(),
        backup_name: None,
    })
    .expect("serialize ConfigParseError");
    assert_eq!(parse_err["fileName"], "profiles.json");
    assert!(parse_err.get("file_name").is_none());
    assert!(parse_err.get("backupName").is_some());
    assert!(parse_err.get("backup_name").is_none());

    let module = serde_json::to_value(Warning::Module {
        module_code: "MOD_A".to_string(),
        severity: HealthSeverity::Warn,
        title: "Title".to_string(),
        detail: "Detail".to_string(),
    })
    .expect("serialize Module");
    assert_eq!(module["moduleCode"], "MOD_A");
    assert!(module.get("module_code").is_none());

    let truncated_unknown = Warning::KillSwitchTargetTruncated {
        app_name: "DeepSuite".to_string(),
        limit: 256,
        total: None,
    };
    let truncated_json = serde_json::to_value(&truncated_unknown).expect("serialize KillSwitchTargetTruncated");
    assert_eq!(truncated_json["code"], "KS_TARGET_TRUNCATED");
    assert_eq!(truncated_json["appName"], "DeepSuite");
    assert_eq!(truncated_json["limit"], 256);
    assert!(truncated_json["total"].is_null());
    assert_eq!(
        serde_json::from_value::<Warning>(truncated_json).expect("deserialize KillSwitchTargetTruncated"),
        truncated_unknown
    );
}

fn all_app_error_payloads() -> Vec<(&'static str, ErrorCategory, AppErrorPayload)> {
    vec![
        (
            "PORT_BUSY",
            ErrorCategory::Validation,
            AppErrorPayload::PortBusy {
                protocol: "TCP".to_string(),
                port: 10808,
                role: PortRole::Standard,
                owner: Some(PortOwner {
                    process_name: "app.exe".to_string(),
                    pid: 99,
                }),
            },
        ),
        (
            "PORTS_MUST_DIFFER",
            ErrorCategory::Validation,
            AppErrorPayload::PortsMustDiffer,
        ),
        (
            "NO_ACTIVE_PROFILE",
            ErrorCategory::NotFound,
            AppErrorPayload::NoActiveProfile,
        ),
        (
            "PORTABLE_NOT_WRITABLE",
            ErrorCategory::PortableNotWritable,
            AppErrorPayload::PortableNotWritable {
                path: Some("C:\\Lark".to_string()),
            },
        ),
        (
            "INTERNAL_PORT_ALLOCATION_FAILED",
            ErrorCategory::Mihomo,
            AppErrorPayload::InternalPortAllocationFailed,
        ),
        (
            "NDISRD_NOT_ACTIVE",
            ErrorCategory::Interceptor,
            AppErrorPayload::NdisrdNotActive,
        ),
        (
            "PROXIFYRE_NOT_ACTIVE",
            ErrorCategory::Interceptor,
            AppErrorPayload::ProxifyreNotActive,
        ),
        (
            "MIHOMO_NOT_FOUND",
            ErrorCategory::Mihomo,
            AppErrorPayload::MihomoNotFound,
        ),
        (
            "MIHOMO_BIND_FAILED",
            ErrorCategory::Mihomo,
            AppErrorPayload::MihomoBindFailed {
                detail: "address in use".to_string(),
            },
        ),
        (
            "MIHOMO_EXITED_EARLY",
            ErrorCategory::Mihomo,
            AppErrorPayload::MihomoExitedEarly {
                excerpt: Some("fatal config error".to_string()),
            },
        ),
        (
            "MIHOMO_VERSION_TOO_OLD",
            ErrorCategory::Validation,
            AppErrorPayload::MihomoVersionTooOld {
                version: "1.18.0".to_string(),
            },
        ),
        (
            "WATCHDOG_MIHOMO_EXITED",
            ErrorCategory::Mihomo,
            AppErrorPayload::WatchdogMihomoExited {
                kill_switch_failed: false,
            },
        ),
        (
            "WATCHDOG_INTERCEPTOR_STOPPED",
            ErrorCategory::Interceptor,
            AppErrorPayload::WatchdogInterceptorStopped {
                kill_switch_failed: true,
                detail: Some("pipe closed".to_string()),
            },
        ),
        (
            "SERVICE_NOT_INSTALLED",
            ErrorCategory::Service,
            AppErrorPayload::ServiceNotInstalled,
        ),
        ("UAC_CANCELLED", ErrorCategory::Service, AppErrorPayload::UacCancelled),
        (
            "SERVICE_UNAUTHORIZED_CALLER",
            ErrorCategory::Service,
            AppErrorPayload::ServiceUnauthorizedCaller,
        ),
        (
            "SERVICE_PIPE_UNAVAILABLE",
            ErrorCategory::Service,
            AppErrorPayload::ServicePipeUnavailable,
        ),
        (
            "SERVICE_ACCESS_DENIED",
            ErrorCategory::Service,
            AppErrorPayload::ServiceAccessDenied,
        ),
        (
            "PROFILE_NOT_FOUND",
            ErrorCategory::NotFound,
            AppErrorPayload::ProfileNotFound {
                profile_id: "p1".to_string(),
            },
        ),
        (
            "INVALID_PROFILE_ID",
            ErrorCategory::Validation,
            AppErrorPayload::InvalidProfileId {
                profile_id: "bad/id".to_string(),
            },
        ),
        (
            "INVALID_PORT",
            ErrorCategory::Validation,
            AppErrorPayload::InvalidPort { port: 80 },
        ),
        (
            "INVALID_PORT_RANGE",
            ErrorCategory::Validation,
            AppErrorPayload::InvalidPortRange,
        ),
        (
            "UDP_DIAGNOSTICS_REQUIRES_VPN",
            ErrorCategory::Validation,
            AppErrorPayload::UdpDiagnosticsRequiresVpn,
        ),
        (
            "INVALID_NETWORK_RULE",
            ErrorCategory::Validation,
            AppErrorPayload::InvalidNetworkRule {
                reason: NetworkRuleInvalidReason::BadDomain,
                value: Some("https://example.com".to_string()),
            },
        ),
        (
            "APP_FOLDER_INVALID",
            ErrorCategory::Validation,
            AppErrorPayload::AppFolderInvalid,
        ),
        (
            "APP_RULE_ID_INVALID",
            ErrorCategory::Validation,
            AppErrorPayload::AppRuleIdInvalid,
        ),
        (
            "APP_RULE_NOT_FOUND",
            ErrorCategory::NotFound,
            AppErrorPayload::AppRuleNotFound {
                app_id: "app1".to_string(),
            },
        ),
        (
            "APP_PATH_EMPTY",
            ErrorCategory::Validation,
            AppErrorPayload::AppPathEmpty,
        ),
        (
            "COMPONENT_ASSET_MISSING",
            ErrorCategory::NotFound,
            AppErrorPayload::ComponentAssetMissing {
                component: ManagedComponentId::Mihomo,
            },
        ),
        (
            "GITHUB_RATE_LIMIT",
            ErrorCategory::Network,
            AppErrorPayload::GithubRateLimit,
        ),
        (
            "UPDATER_CHECKSUM_MISSING",
            ErrorCategory::Validation,
            AppErrorPayload::UpdaterChecksumMissing {
                component: ManagedComponentId::Proxifyre,
            },
        ),
        (
            "UPDATER_CHECKSUM_MISMATCH",
            ErrorCategory::Validation,
            AppErrorPayload::UpdaterChecksumMismatch {
                component: ManagedComponentId::Geodb,
            },
        ),
        (
            "INSTALLER_CANCELLED",
            ErrorCategory::Interceptor,
            AppErrorPayload::InstallerCancelled { uac_rejected: true },
        ),
        (
            "INSTALLER_TIMED_OUT",
            ErrorCategory::Interceptor,
            AppErrorPayload::InstallerTimedOut { still_running: false },
        ),
        (
            "INSTALLER_EXIT_CODE",
            ErrorCategory::Interceptor,
            AppErrorPayload::InstallerExitCode { exit_code: 1603 },
        ),
        (
            "MODULE_BLOCKED",
            ErrorCategory::ModuleBlocked,
            AppErrorPayload::ModuleBlocked {
                detail: "policy".to_string(),
            },
        ),
        (
            "TECHNICAL",
            ErrorCategory::Network,
            AppErrorPayload::Technical {
                category: ErrorCategory::Network,
                detail: "timeout".to_string(),
            },
        ),
    ]
}

#[test]
fn all_app_error_payload_variants_serialize_round_trip_and_classify() {
    let cases = all_app_error_payloads();
    assert_eq!(cases.len(), 37);

    for (expected_code, expected_category, payload) in cases {
        assert_eq!(payload.code(), expected_code);
        assert_eq!(payload.category(), expected_category);
        assert!(
            !payload.to_string().trim().is_empty(),
            "empty Display output for {payload:?}"
        );

        let value = serde_json::to_value(&payload).expect("serialize AppErrorPayload");
        assert_eq!(value["code"], expected_code, "wire code mismatch for {payload:?}");

        let parsed: AppErrorPayload = serde_json::from_value(value).expect("deserialize AppErrorPayload");
        assert_eq!(parsed, payload);
    }
}

#[test]
fn app_error_payload_serializes_and_maps_legacy_errors() {
    let port_busy = AppErrorPayload::PortBusy {
        protocol: "TCP".to_string(),
        port: 10808,
        role: PortRole::Standard,
        owner: Some(PortOwner {
            process_name: "app.exe".to_string(),
            pid: 99,
        }),
    };
    let value = serde_json::to_value(&port_busy).expect("serialize PortBusy");
    assert_eq!(value["code"], "PORT_BUSY");
    assert_eq!(value["role"], "standard");
    assert_eq!(value["owner"]["processName"], "app.exe");
    assert_eq!(
        serde_json::from_value::<AppErrorPayload>(value).expect("deserialize PortBusy"),
        port_busy
    );

    assert_eq!(
        AppErrorPayload::from_app_error(&AppError::PortableNotWritable("C:\\Lark".to_string())),
        AppErrorPayload::PortableNotWritable {
            path: Some("C:\\Lark".to_string()),
        }
    );
    assert_eq!(
        AppErrorPayload::from_app_error(&AppError::PortableNotWritable("   ".to_string())),
        AppErrorPayload::PortableNotWritable { path: None }
    );
    assert_eq!(
        AppErrorPayload::from_app_error(&AppError::ModuleBlocked("policy".to_string())),
        AppErrorPayload::ModuleBlocked {
            detail: "policy".to_string(),
        }
    );
    assert_eq!(
        AppErrorPayload::from_app_error(&AppError::Network("timeout".to_string())),
        AppErrorPayload::Technical {
            category: ErrorCategory::Network,
            detail: "timeout".to_string(),
        }
    );
}

#[test]
fn warning_and_error_payload_ts_decls_are_discriminated_unions() {
    let warning_decl = Warning::decl();
    for expected in [
        "\"code\": \"PORTABLE_NOT_WRITABLE\"",
        "\"code\": \"KS_DNS_UNPROTECTED\"",
        "\"code\": \"PROTECTED_DNS_START_FAILED\"",
        "\"code\": \"KS_TARGET_UNRESOLVED\"",
        "\"code\": \"KS_TARGET_TRUNCATED\"",
        "\"code\": \"MODULE\"",
        "proxyServer: string",
        "fileName: string",
        "backupName: string | null",
        "appName: string",
        "moduleCode: string",
        "total: number | null",
    ] {
        assert!(
            warning_decl.contains(expected),
            "missing `{expected}` in Warning::decl():\n{warning_decl}"
        );
    }
    assert!(
        !warning_decl.contains("bigint"),
        "unexpected bigint in Warning::decl():\n{warning_decl}"
    );

    let err_decl = AppErrorPayload::decl();
    for expected in [
        "\"code\": \"PORT_BUSY\"",
        "\"code\": \"UAC_CANCELLED\"",
        "\"code\": \"SERVICE_UNAUTHORIZED_CALLER\"",
        "\"code\": \"SERVICE_PIPE_UNAVAILABLE\"",
        "\"code\": \"SERVICE_ACCESS_DENIED\"",
        "\"code\": \"TECHNICAL\"",
        "profileId: string",
    ] {
        assert!(
            err_decl.contains(expected),
            "missing `{expected}` in AppErrorPayload::decl():\n{err_decl}"
        );
    }
    assert!(
        !err_decl.contains("bigint"),
        "unexpected bigint in AppErrorPayload::decl():\n{err_decl}"
    );
}
