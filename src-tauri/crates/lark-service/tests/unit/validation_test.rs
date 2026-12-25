//! Table-driven unit tests for pure trust-boundary input validators in `lark-service`.
//! Covers current validator contracts using strictly synthetic / RFC fixtures.

use std::path::Path;

use lark_ipc::{
    InterceptorApplyRequest, InterceptorProxyEntry, KillSwitchStateRequest, KillSwitchTarget, NrptPolicyRequest,
    NrptScope, NrptZoneRule,
};

use crate::error::ServiceError;
use crate::hardening::validate_replace_target;
use crate::installer::validate_install_caller_args;
use crate::nrpt::{validate_nrpt_request, NrptRuleSpec, MAX_DNS_SERVERS_PER_RULE, MAX_NRPT_RULES};
use crate::proxifyre_manager::{
    validate_apply_request, validate_proxifyre_config_path_with_scm_dir, MAX_ALIAS_LIST, MAX_APP_NAMES, MAX_EXCLUDES,
    MAX_PROXIES, MAX_TEXT_ENTRY_LEN,
};
use crate::secure_fs::validate_dirty_state_path;
use crate::wfp::{
    validate_executable_path, validate_interface_alias, validate_kill_switch_request, validate_safe_path,
};

// Mirrors `src/wfp/constants.rs` and `src/wfp/target_paths.rs` limits.
const MAX_KILL_SWITCH_TARGETS: usize = 512;
const MAX_KILL_SWITCH_EXES_PER_TARGET: usize = 512;
const MAX_BLOCKED_LOOPBACK_PORTS: usize = 64;
const MAX_INTERFACE_ALIASES: usize = 64;
const MAX_PACKAGE_FAMILY_LEN: usize = 256;
const MAX_INTERFACE_ALIAS_LEN: usize = 128;
const MAX_SAFE_PATH_LEN: usize = 32_767;
const VALID_CALLER_SID: &str = "S-1-5-21-100-200-300-1001";
const MAX_SID_SUFFIX_LEN: usize = 128;

fn assert_validation_err<T>(res: Result<T, ServiceError>, case: &str) {
    match res {
        Err(ServiceError::Validation(_)) => {}
        Err(other) => panic!("case '{case}': expected ServiceError::Validation, got {other:?}"),
        Ok(_) => panic!("case '{case}': expected ServiceError::Validation, got Ok(..)"),
    }
}

fn valid_target(app_id: &str) -> KillSwitchTarget {
    KillSwitchTarget {
        app_id: app_id.to_string(),
        executable_paths: vec![r"C:\Program Files\Example App\app.exe".to_string()],
        package_family_name: None,
        persistent: true,
    }
}

fn empty_kill_switch_request() -> KillSwitchStateRequest {
    KillSwitchStateRequest {
        block_active: true,
        targets: Vec::new(),
        transient_targets: Vec::new(),
        block_inbound_interfaces: Vec::new(),
        blocked_loopback_ports: Vec::new(),
    }
}

fn valid_proxy_entry() -> InterceptorProxyEntry {
    InterceptorProxyEntry {
        app_names: vec![r"C:\Program Files\Example App\app.exe".to_string()],
        socks5_proxy_endpoint: "127.0.0.1:10808".to_string(),
        username: None,
        password: None,
        supported_protocols: vec!["TCP".to_string(), "UDP".to_string()],
    }
}

fn valid_apply_request() -> InterceptorApplyRequest {
    InterceptorApplyRequest {
        proxifyre_config_path: r"C:\Program Files\ProxiFyre\app-config.json".to_string(),
        proxifyre_exe_path: r"C:\Program Files\ProxiFyre\ProxiFyre.exe".to_string(),
        log_level: "Info".to_string(),
        excludes: vec!["helper.exe".to_string()],
        proxies: vec![valid_proxy_entry()],
        start_service: true,
        block_inbound_interfaces: vec!["Ethernet".to_string()],
        virtual_interface_aliases: vec!["ExampleVPN".to_string()],
    }
}

fn nrpt_request(scope: NrptScope, enabled: bool, rules: Vec<NrptZoneRule>) -> NrptPolicyRequest {
    NrptPolicyRequest {
        enabled,
        rules,
        dirty_state_path: r"C:\Tools\Lark\runtime\dirty-state.json".to_string(),
        scope,
    }
}

// ---------------------------------------------------------------------------
// validate_safe_path & validate_executable_path
// ---------------------------------------------------------------------------

#[test]
fn safe_path_rejects_unsafe_characters_empty_and_oversized() {
    let oversized = format!(r"C:\{}\app.exe", "a".repeat(MAX_SAFE_PATH_LEN));
    let invalid_cases = [
        ("empty", ""),
        ("nul_byte", "C:\\Apps\\app\0.exe"),
        ("carriage_return", "C:\\Apps\\app\r.exe"),
        ("line_feed", "C:\\Apps\\app\n.exe"),
        ("double_quote", r#"C:\Apps\"app".exe"#),
        ("oversized", oversized.as_str()),
    ];

    for (label, input) in invalid_cases {
        assert_validation_err(validate_safe_path(input), label);
    }

    let at_limit = format!(r"C:\{}.exe", "a".repeat(MAX_SAFE_PATH_LEN - 7));
    assert_eq!(at_limit.len(), MAX_SAFE_PATH_LEN);
    assert!(validate_safe_path(&at_limit).is_ok());
}

#[test]
fn executable_path_validates_absolute_paths_without_parent_traversal() {
    let valid_cases = [
        ("ascii_spaces", r"C:\Program Files\Example App\app.exe"),
        ("unicode_cyrillic", r"C:\Программы\Приложение\app.exe"),
        ("portable_root", r"D:\Tools\app.exe"),
        ("extended_prefix", r"\\?\C:\Program Files\Example App\app.exe"),
    ];
    for (label, input) in valid_cases {
        assert!(
            validate_executable_path(input).is_ok(),
            "case '{label}' should be accepted: {input}"
        );
    }

    let invalid_cases = [
        ("empty", ""),
        ("bare_relative", "foo.exe"),
        ("dot_relative", r".\app.exe"),
        ("subdir_relative", r"Apps\app.exe"),
        ("parent_traversal_mid", r"C:\Apps\..\Windows\app.exe"),
        ("parent_traversal_end", r"C:\Apps\foo\.."),
        ("nul_byte", "C:\\Apps\\app\0.exe"),
        ("carriage_return", "C:\\Apps\\app\r.exe"),
        ("line_feed", "C:\\Apps\\app\n.exe"),
        ("double_quote", r#"C:\Apps\"app".exe"#),
    ];
    for (label, input) in invalid_cases {
        assert_validation_err(validate_executable_path(input), label);
    }
}

// ---------------------------------------------------------------------------
// validate_interface_alias
// ---------------------------------------------------------------------------

#[test]
fn interface_alias_validates_length_and_allowed_character_set() {
    let valid_cases = [
        ("ethernet", "Ethernet", "Ethernet"),
        ("wifi", "Wi-Fi", "Wi-Fi"),
        ("trimmed", "  Ethernet 2  ", "Ethernet 2"),
        ("cyrillic", "Беспроводная сеть", "Беспроводная сеть"),
        ("punctuation_allowed", "vEth (Corp_1) #2.0", "vEth (Corp_1) #2.0"),
    ];
    for (label, raw, expected) in valid_cases {
        let got = validate_interface_alias(raw).unwrap_or_else(|e| panic!("case '{label}' should succeed: {e}"));
        assert_eq!(got, expected, "case '{label}'");
    }

    let at_limit = "a".repeat(MAX_INTERFACE_ALIAS_LEN);
    assert!(validate_interface_alias(&at_limit).is_ok());

    let over_limit = "a".repeat(MAX_INTERFACE_ALIAS_LEN + 1);
    let invalid_cases = [
        ("empty", ""),
        ("whitespace_only", "   \t  "),
        ("over_limit", over_limit.as_str()),
        ("nul_byte", "Eth\0ernet"),
        ("newline", "Eth\nernet"),
        ("carriage_return", "Eth\rernet"),
        ("tab_middle", "Eth\ternet"),
        ("semicolon", "Ethernet;calc"),
        ("pipe", "Ethernet|whoami"),
        ("double_quote", r#"Ethernet""#),
        ("single_quote", "Ethernet'"),
        ("backslash", r"Eth\0"),
        ("slash", "Eth/0"),
        ("dollar", "$Ethernet"),
        ("ampersand", "Eth&0"),
        ("backtick", "Eth`0"),
    ];
    for (label, raw) in invalid_cases {
        assert_validation_err(validate_interface_alias(raw), label);
    }
}

// ---------------------------------------------------------------------------
// validate_dirty_state_path
// ---------------------------------------------------------------------------

#[test]
fn dirty_state_path_requires_absolute_non_traversing_dirty_state_filename() {
    let valid_cases = [
        ("portable_runtime", r"C:\Tools\Lark\runtime\dirty-state.json"),
        ("uppercase_filename", r"D:\Lark\DIRTY-STATE.JSON"),
        ("unicode_dir", r"C:\Программы\Lark\dirty-state.json"),
    ];
    for (label, input) in valid_cases {
        assert!(
            validate_dirty_state_path(input).is_ok(),
            "case '{label}' should be accepted: {input}"
        );
    }

    let invalid_cases = [
        ("empty", ""),
        ("relative_file", "dirty-state.json"),
        ("relative_dot", r".\runtime\dirty-state.json"),
        ("parent_traversal", r"C:\Tools\Lark\..\runtime\dirty-state.json"),
        ("trailing_parent", r"C:\Tools\Lark\dirty-state.json\.."),
        ("wrong_filename", r"C:\Tools\Lark\runtime\other.json"),
        ("wrong_extension", r"C:\Tools\Lark\runtime\dirty-state.bak"),
        ("directory_only", r"C:\Tools\Lark\runtime"),
    ];
    for (label, input) in invalid_cases {
        assert_validation_err(validate_dirty_state_path(input), label);
    }
}

// ---------------------------------------------------------------------------
// validate_kill_switch_request
// ---------------------------------------------------------------------------

#[test]
fn kill_switch_request_accepts_valid_payloads_and_sorts_dedups_ports() {
    let empty_ports =
        validate_kill_switch_request(&empty_kill_switch_request()).expect("empty Kill-Switch request must be valid");
    assert!(empty_ports.is_empty());

    let mut req = KillSwitchStateRequest {
        block_active: true,
        targets: vec![
            valid_target("app-exe"),
            KillSwitchTarget {
                app_id: "app-msix".to_string(),
                executable_paths: Vec::new(),
                package_family_name: Some("Example.App_1234567890abc".to_string()),
                persistent: true,
            },
        ],
        transient_targets: vec![valid_target("app-transient")],
        block_inbound_interfaces: vec!["Ethernet".to_string()],
        blocked_loopback_ports: vec![10809, 10808, 10809, 1080, 65535],
    };
    let ports = validate_kill_switch_request(&req).expect("valid Kill-Switch request must pass");
    assert_eq!(ports, vec![1080, 10808, 10809, 65535]);

    req.block_active = false;
    assert_eq!(
        validate_kill_switch_request(&req).expect("release request must pass"),
        vec![1080, 10808, 10809, 65535]
    );
}

#[test]
fn kill_switch_request_rejects_limit_overflows_port_zero_and_bad_pfn() {
    let mut too_many_targets = empty_kill_switch_request();
    too_many_targets.targets = (0..=MAX_KILL_SWITCH_TARGETS)
        .map(|i| valid_target(&format!("app-{i}")))
        .collect();
    assert_validation_err(validate_kill_switch_request(&too_many_targets), "too_many_targets");

    let mut too_many_transient = empty_kill_switch_request();
    too_many_transient.transient_targets = (0..=MAX_KILL_SWITCH_TARGETS)
        .map(|i| valid_target(&format!("t-{i}")))
        .collect();
    assert_validation_err(
        validate_kill_switch_request(&too_many_transient),
        "too_many_transient_targets",
    );

    let mut too_many_ifaces = empty_kill_switch_request();
    too_many_ifaces.block_inbound_interfaces = (0..=MAX_INTERFACE_ALIASES).map(|i| format!("Ethernet {i}")).collect();
    assert_validation_err(
        validate_kill_switch_request(&too_many_ifaces),
        "too_many_block_inbound_interfaces",
    );

    let mut too_many_ports = empty_kill_switch_request();
    too_many_ports.blocked_loopback_ports = (1..=(MAX_BLOCKED_LOOPBACK_PORTS as u16 + 1)).collect();
    assert_validation_err(
        validate_kill_switch_request(&too_many_ports),
        "too_many_blocked_loopback_ports",
    );

    let mut port_zero = empty_kill_switch_request();
    port_zero.blocked_loopback_ports = vec![10808, 0];
    assert_validation_err(validate_kill_switch_request(&port_zero), "port_zero");

    let mut too_many_exes = empty_kill_switch_request();
    too_many_exes.targets = vec![KillSwitchTarget {
        app_id: "heavy".to_string(),
        executable_paths: (0..=MAX_KILL_SWITCH_EXES_PER_TARGET)
            .map(|i| format!(r"C:\Apps\app_{i}.exe"))
            .collect(),
        package_family_name: None,
        persistent: false,
    }];
    assert_validation_err(validate_kill_switch_request(&too_many_exes), "too_many_exes_in_target");

    let mut too_many_transient_exes = empty_kill_switch_request();
    too_many_transient_exes.transient_targets = too_many_exes.targets.clone();
    assert_validation_err(
        validate_kill_switch_request(&too_many_transient_exes),
        "too_many_exes_in_transient_target",
    );

    for (label, bad_pfn) in [
        ("oversized_pfn", "a".repeat(MAX_PACKAGE_FAMILY_LEN + 1)),
        ("pfn_with_nul", "Example.App\0_abc".to_string()),
        ("pfn_with_newline", "Example.App\n_abc".to_string()),
        ("pfn_with_tab", "Example.App\t_abc".to_string()),
    ] {
        let mut req = empty_kill_switch_request();
        req.targets = vec![KillSwitchTarget {
            app_id: "msix".to_string(),
            executable_paths: Vec::new(),
            package_family_name: Some(bad_pfn),
            persistent: true,
        }];
        assert_validation_err(validate_kill_switch_request(&req), label);
    }

    let mut pfn_at_limit = empty_kill_switch_request();
    pfn_at_limit.targets = vec![KillSwitchTarget {
        app_id: "msix".to_string(),
        executable_paths: Vec::new(),
        package_family_name: Some("a".repeat(MAX_PACKAGE_FAMILY_LEN)),
        persistent: true,
    }];
    assert!(validate_kill_switch_request(&pfn_at_limit).is_ok());
}

// ---------------------------------------------------------------------------
// validate_apply_request & validate_proxifyre_config_path_with_scm_dir
// ---------------------------------------------------------------------------

#[test]
fn apply_request_accepts_valid_ipv4_ipv6_and_mixed_case_protocols() {
    let mut req = valid_apply_request();
    assert!(validate_apply_request(&req).is_ok());

    req.proxies[0].socks5_proxy_endpoint = " [::1]:10808 ".to_string();
    req.proxies[0].supported_protocols = vec!["tcp".to_string(), "Udp".to_string()];
    assert!(validate_apply_request(&req).is_ok());

    req.proxies[0].socks5_proxy_endpoint = "192.0.2.10:1080".to_string();
    req.proxies[0].supported_protocols = Vec::new();
    assert!(validate_apply_request(&req).is_ok());
}

#[test]
fn apply_request_rejects_oversized_lists_bad_entries_endpoints_and_protocols() {
    let mut too_many_proxies = valid_apply_request();
    too_many_proxies.proxies = (0..=MAX_PROXIES).map(|_| valid_proxy_entry()).collect();
    assert_validation_err(validate_apply_request(&too_many_proxies), "too_many_proxies");

    let mut too_many_excludes = valid_apply_request();
    too_many_excludes.excludes = (0..=MAX_EXCLUDES).map(|i| format!("ex_{i}.exe")).collect();
    assert_validation_err(validate_apply_request(&too_many_excludes), "too_many_excludes");

    let mut too_many_inbound = valid_apply_request();
    too_many_inbound.block_inbound_interfaces = (0..=MAX_ALIAS_LIST).map(|i| format!("eth{i}")).collect();
    assert_validation_err(
        validate_apply_request(&too_many_inbound),
        "too_many_block_inbound_interfaces",
    );

    let mut too_many_virtual = valid_apply_request();
    too_many_virtual.virtual_interface_aliases = (0..=MAX_ALIAS_LIST).map(|i| format!("vpn{i}")).collect();
    assert_validation_err(
        validate_apply_request(&too_many_virtual),
        "too_many_virtual_interface_aliases",
    );

    let mut too_many_apps = valid_apply_request();
    too_many_apps.proxies = vec![
        InterceptorProxyEntry {
            app_names: (0..MAX_APP_NAMES).map(|i| format!("a{i}.exe")).collect(),
            ..valid_proxy_entry()
        },
        InterceptorProxyEntry {
            app_names: vec!["overflow.exe".to_string()],
            ..valid_proxy_entry()
        },
    ];
    assert_validation_err(
        validate_apply_request(&too_many_apps),
        "too_many_app_names_across_proxies",
    );

    let oversized_text = "x".repeat(MAX_TEXT_ENTRY_LEN + 1);
    for (label, bad_text) in [
        ("nul", "bad\0entry"),
        ("cr", "bad\rentry"),
        ("lf", "bad\nentry"),
        ("oversized", oversized_text.as_str()),
    ] {
        let mut req_ex = valid_apply_request();
        req_ex.excludes = vec![bad_text.to_string()];
        assert_validation_err(validate_apply_request(&req_ex), &format!("exclude_{label}"));

        let mut req_app = valid_apply_request();
        req_app.proxies[0].app_names = vec![bad_text.to_string()];
        assert_validation_err(validate_apply_request(&req_app), &format!("app_{label}"));
    }

    for (label, endpoint) in [
        ("empty", ""),
        ("hostname", "proxy.example.test:1080"),
        ("missing_port", "127.0.0.1"),
        ("port_zero", "127.0.0.1:0"),
        ("ipv6_port_zero", "[::1]:0"),
        ("port_overflow", "127.0.0.1:65536"),
    ] {
        let mut req = valid_apply_request();
        req.proxies[0].socks5_proxy_endpoint = endpoint.to_string();
        assert_validation_err(validate_apply_request(&req), &format!("endpoint_{label}"));
    }

    for (label, proto) in [("icmp", "ICMP"), ("quic", "QUIC"), ("empty", "")] {
        let mut req = valid_apply_request();
        req.proxies[0].supported_protocols = vec![proto.to_string()];
        assert_validation_err(validate_apply_request(&req), &format!("proto_{label}"));
    }
}

#[test]
fn proxifyre_config_path_enforces_filename_absolute_no_traversal_and_scm_dir() {
    let scm_dir = Path::new(r"C:\Program Files\ProxiFyre");

    assert!(
        validate_proxifyre_config_path_with_scm_dir(r"C:\Program Files\ProxiFyre\app-config.json", Some(scm_dir))
            .is_ok()
    );
    assert!(
        validate_proxifyre_config_path_with_scm_dir(r"c:\program files\proxifyre\APP-CONFIG.JSON", Some(scm_dir))
            .is_ok()
    );
    assert!(validate_proxifyre_config_path_with_scm_dir(r"D:\Portable\ProxiFyre\app-config.json", None).is_ok());

    let invalid_cases = [
        ("empty", ""),
        ("relative", "app-config.json"),
        ("wrong_filename", r"C:\Program Files\ProxiFyre\other.json"),
        ("outside_scm_dir", r"C:\Tools\Other\app-config.json"),
        (
            "nested_under_scm_dir",
            r"C:\Program Files\ProxiFyre\sub\app-config.json",
        ),
        (
            "traversal_escape",
            r"C:\Program Files\ProxiFyre\..\Other\app-config.json",
        ),
        (
            "traversal_same_dir",
            r"C:\Program Files\ProxiFyre\sub\..\app-config.json",
        ),
    ];
    for (label, path) in invalid_cases {
        assert_validation_err(validate_proxifyre_config_path_with_scm_dir(path, Some(scm_dir)), label);
    }
}

// ---------------------------------------------------------------------------
// validate_nrpt_request
// ---------------------------------------------------------------------------

#[test]
fn nrpt_request_short_circuits_when_disabled_or_empty() {
    let disabled_with_invalid_rule = nrpt_request(
        NrptScope::ProtectedDns,
        false,
        vec![NrptZoneRule {
            namespace: "not valid !!".to_string(),
            dns_servers: vec!["not-an-ip".to_string()],
        }],
    );
    let validated = validate_nrpt_request(&disabled_with_invalid_rule).expect("disabled must short-circuit");
    assert_eq!(validated.scope, NrptScope::ProtectedDns);
    assert!(validated.rules.is_empty());

    let empty_enabled = nrpt_request(NrptScope::Module, true, Vec::new());
    let validated_empty = validate_nrpt_request(&empty_enabled).expect("empty rules must short-circuit");
    assert_eq!(validated_empty.scope, NrptScope::Module);
    assert!(validated_empty.rules.is_empty());
}

#[test]
fn nrpt_request_accepts_catch_all_suffix_and_trimmed_ipv4_ipv6_servers() {
    let req = nrpt_request(
        NrptScope::Module,
        true,
        vec![
            NrptZoneRule {
                namespace: " . ".to_string(),
                dns_servers: vec![" 127.0.0.1 ".to_string(), " 2001:0db8::0001 ".to_string()],
            },
            NrptZoneRule {
                namespace: ".example.test".to_string(),
                dns_servers: vec!["192.0.2.53".to_string(), "198.51.100.53".to_string()],
            },
        ],
    );
    let validated = validate_nrpt_request(&req).expect("valid NRPT request must pass");
    assert_eq!(validated.scope, NrptScope::Module);
    assert_eq!(
        validated.rules,
        vec![
            NrptRuleSpec {
                namespace: ".".to_string(),
                dns_servers: vec!["127.0.0.1".to_string(), "2001:db8::1".to_string()],
            },
            NrptRuleSpec {
                namespace: ".example.test".to_string(),
                dns_servers: vec!["192.0.2.53".to_string(), "198.51.100.53".to_string()],
            },
        ]
    );
}

#[test]
fn nrpt_request_rejects_limits_bad_namespaces_and_non_ip_servers() {
    let too_many_rules = nrpt_request(
        NrptScope::Module,
        true,
        (0..=MAX_NRPT_RULES)
            .map(|i| NrptZoneRule {
                namespace: format!(".sub{i}.example.test"),
                dns_servers: vec!["192.0.2.1".to_string()],
            })
            .collect(),
    );
    assert_validation_err(validate_nrpt_request(&too_many_rules), "too_many_rules");

    let empty_dns = nrpt_request(
        NrptScope::Module,
        true,
        vec![NrptZoneRule {
            namespace: ".example.test".to_string(),
            dns_servers: Vec::new(),
        }],
    );
    assert_validation_err(validate_nrpt_request(&empty_dns), "empty_dns_servers");

    let too_many_dns = nrpt_request(
        NrptScope::Module,
        true,
        vec![NrptZoneRule {
            namespace: ".example.test".to_string(),
            dns_servers: (0..=MAX_DNS_SERVERS_PER_RULE).map(|i| format!("192.0.2.{i}")).collect(),
        }],
    );
    assert_validation_err(validate_nrpt_request(&too_many_dns), "too_many_dns_servers");

    for (label, server) in [
        ("empty", ""),
        ("text", "not-an-ip"),
        ("hostname", "dns.example.com"),
        ("ipv4_with_port", "192.0.2.1:53"),
        ("out_of_range", "999.0.0.1"),
    ] {
        let req = nrpt_request(
            NrptScope::Module,
            true,
            vec![NrptZoneRule {
                namespace: ".example.test".to_string(),
                dns_servers: vec![server.to_string()],
            }],
        );
        assert_validation_err(validate_nrpt_request(&req), &format!("dns_{label}"));
    }

    let oversized_ns = format!(".{}.example.test", "a".repeat(250));
    for (label, ns) in [
        ("empty", ""),
        ("whitespace_only", "   "),
        ("oversized", oversized_ns.as_str()),
        ("nul_byte", ".example\0.test"),
        ("double_dot", "..example.test"),
        ("trailing_dot", "example.com."),
        ("space_inside", ".example test"),
        ("unicode", ".пример.test"),
        ("wildcard", "*.example.test"),
        ("slash", ".example.test/path"),
    ] {
        let req = nrpt_request(
            NrptScope::Module,
            true,
            vec![NrptZoneRule {
                namespace: ns.to_string(),
                dns_servers: vec!["192.0.2.1".to_string()],
            }],
        );
        assert_validation_err(validate_nrpt_request(&req), &format!("ns_{label}"));
    }
}

// ---------------------------------------------------------------------------
// validate_install_caller_args & validate_replace_target
// ---------------------------------------------------------------------------

#[test]
fn install_caller_args_validate_sid_and_caller_executable() {
    let valid = validate_install_caller_args(
        Some(&format!("  {VALID_CALLER_SID}  ")),
        Some(r#" "C:\Tools\Lark\lark.exe" "#),
    )
    .expect("valid caller args must pass");
    assert_eq!(valid.sid, VALID_CALLER_SID);
    assert_eq!(valid.exe_path, r"C:\Tools\Lark\lark.exe");

    let oversized_sid = format!("S-1-{}", "1".repeat(MAX_SID_SUFFIX_LEN + 1));
    let invalid_cases = [
        ("missing_sid", None, Some(r"C:\Tools\Lark\lark.exe")),
        ("empty_sid", Some("   "), Some(r"C:\Tools\Lark\lark.exe")),
        ("bad_sid_prefix", Some("S-2-5-18"), Some(r"C:\Tools\Lark\lark.exe")),
        ("bad_sid_text", Some("not-a-sid"), Some(r"C:\Tools\Lark\lark.exe")),
        ("bad_sid_empty_part", Some("S-1-5--18"), Some(r"C:\Tools\Lark\lark.exe")),
        (
            "bad_sid_trailing_dash",
            Some("S-1-5-18-"),
            Some(r"C:\Tools\Lark\lark.exe"),
        ),
        (
            "oversized_sid",
            Some(oversized_sid.as_str()),
            Some(r"C:\Tools\Lark\lark.exe"),
        ),
        ("missing_exe", Some(VALID_CALLER_SID), None),
        ("empty_exe", Some(VALID_CALLER_SID), Some("  \"\"  ")),
        ("relative_exe", Some(VALID_CALLER_SID), Some(r"Tools\lark.exe")),
        (
            "traversal_exe",
            Some(VALID_CALLER_SID),
            Some(r"C:\Tools\..\Lark\lark.exe"),
        ),
        ("non_exe_dll", Some(VALID_CALLER_SID), Some(r"C:\Tools\Lark\lark.dll")),
        ("non_exe_bat", Some(VALID_CALLER_SID), Some(r"C:\Tools\Lark\lark.bat")),
        ("no_extension", Some(VALID_CALLER_SID), Some(r"C:\Tools\Lark\lark")),
        (
            "nul_in_exe",
            Some(VALID_CALLER_SID),
            Some("C:\\Tools\\Lark\\la\0rk.exe"),
        ),
        ("cr_in_exe", Some(VALID_CALLER_SID), Some("C:\\Tools\\Lark\\la\rrk.exe")),
        ("lf_in_exe", Some(VALID_CALLER_SID), Some("C:\\Tools\\Lark\\la\nrk.exe")),
    ];
    for (label, sid, exe) in invalid_cases {
        assert_validation_err(validate_install_caller_args(sid, exe), label);
    }
}

#[test]
fn replace_target_validates_exact_directory_and_binary_name() {
    let current = Path::new(r"C:\Tools\Lark\lark-service.new.exe");
    let valid_cases = [
        ("same_dir", r"C:\Tools\Lark\lark-service.exe"),
        ("quoted_and_spaced", r#"  "C:\Tools\Lark\lark-service.exe"  "#),
        ("case_insensitive", r"c:\tools\lark\LARK-SERVICE.EXE"),
        ("extended_prefix", r"\\?\C:\Tools\Lark\lark-service.exe"),
        ("mixed_slashes", "C:/Tools/Lark/lark-service.exe"),
    ];
    for (label, raw) in valid_cases {
        assert!(
            validate_replace_target(current, raw).is_ok(),
            "case '{label}' should be accepted: {raw}"
        );
    }

    let invalid_cases = [
        ("empty", ""),
        ("whitespace_only", "   "),
        ("relative", "lark-service.exe"),
        ("wrong_dir", r"C:\Windows\System32\lark-service.exe"),
        ("different_drive", r"D:\Tools\Lark\lark-service.exe"),
        ("subdir", r"C:\Tools\Lark\sub\lark-service.exe"),
        ("wrong_filename", r"C:\Tools\Lark\other.exe"),
        ("backup_extension", r"C:\Tools\Lark\lark-service.exe.bak"),
        ("traversal_same_dir", r"C:\Tools\Lark\..\Lark\lark-service.exe"),
        ("traversal_other_dir", r"C:\Tools\Lark\..\Other\lark-service.exe"),
        ("traversal_quoted", r#""C:\Tools\Lark\..\Lark\lark-service.exe""#),
    ];
    for (label, raw) in invalid_cases {
        assert_validation_err(validate_replace_target(current, raw), label);
    }

    let rootless = Path::new("lark-service.new.exe");
    assert_validation_err(
        validate_replace_target(rootless, r"C:\Tools\Lark\lark-service.exe"),
        "current_exe_without_parent_dir",
    );
}
