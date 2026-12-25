use serde_json::{json, Map};
use serde_yaml::Value as YamlValue;

use crate::config_generator::MihomoConfigInput;
use crate::hooks::ModuleHooksSnapshot;
use crate::models::{AppSettings, Ipv6Policy, Profile};
use crate::profile_parser::parse_import_input;

use super::{generate_mihomo_yaml, sample_app_rule, sample_reality_profile};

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
    assert_eq!(parsed["external-controller"].as_str(), Some("127.0.0.1:19090"));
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
    assert_eq!(parsed["sniffer"]["override-destination"].as_bool(), Some(true));
    assert_eq!(
        parsed["sniffer"]["sniff"]["HTTP"]["override-destination"].as_bool(),
        Some(true)
    );

    // Verify proxies count (1 active + 2 external) and PROXY select group.
    let proxies = parsed["proxies"].as_sequence().unwrap();
    assert_eq!(proxies.len(), 3);
    assert_eq!(proxies[0]["reality-opts"]["short-id"].as_str(), Some("00a1b2"));
    assert_eq!(proxies[1]["reality-opts"]["short-id"].as_str(), Some("01234567"));
    assert_eq!(proxies[2]["reality-opts"]["short-id"].as_str(), Some("78901234"));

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
fn deduplicates_proxy_names_and_handles_reserved_names_and_ipv6_policy() {
    let mut extra = Map::new();
    extra.insert("private-key".to_string(), json!("priv"));
    extra.insert("public-key".to_string(), json!("pub"));
    extra.insert("ipv6".to_string(), json!("fd00::2"));
    extra.insert("custom-keep".to_string(), json!("preserved"));

    let active = Profile {
        id: "id-1".into(),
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
        id: "id-2".into(),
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
    assert_eq!(parsed["proxy-groups"][0]["proxies"][0].as_str(), Some("PROXY (node)"));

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
    assert_eq!(awg_opts["header-protection-key"].as_str(), Some("SGVhZGVyS2V5"));
    assert_eq!(awg_opts["random-trailers"].as_bool(), Some(true));
    assert!(proxies[0].get("mtu").is_none());

    assert_eq!(proxies[1]["network"].as_str(), Some("xhttp"));
    assert_eq!(proxies[1]["xhttp-opts"]["x-padding-bytes"].as_str(), Some("100-1000"));
}
