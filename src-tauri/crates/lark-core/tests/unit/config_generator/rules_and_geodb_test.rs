use serde_yaml::Value as YamlValue;

use crate::config_generator::{generate_mihomo_config, GeoDbStatus, MihomoConfigInput};
use crate::hooks::ModuleHooksSnapshot;
use crate::models::{AppRule, AppSettings, AppTarget, Ipv6Policy, NetworkRule, Profile, RuleAction, RuleMatchType};

use super::{generate_mihomo_yaml, generate_mihomo_yaml_with_geodb, sample_app_rule, sample_reality_profile};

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
            id: "r1".into(),
            match_type: RuleMatchType::Domain,
            value: "api.example.com".to_string(),
            action: RuleAction::Proxy,
            enabled: true,
            comment: None,
        },
        NetworkRule {
            id: "r2".into(),
            match_type: RuleMatchType::DomainSuffix,
            value: "*.ads.example.net".to_string(),
            action: RuleAction::Block,
            enabled: true,
            comment: None,
        },
        NetworkRule {
            id: "r3".into(),
            match_type: RuleMatchType::DomainKeyword,
            value: "tracker".to_string(),
            action: RuleAction::Block,
            enabled: false, // disabled -> must be omitted
            comment: None,
        },
        NetworkRule {
            id: "r4".into(),
            match_type: RuleMatchType::IpCidr,
            value: "10.20.30.40".to_string(),
            action: RuleAction::Direct,
            enabled: true,
            comment: None,
        },
        NetworkRule {
            id: "r5".into(),
            match_type: RuleMatchType::IpCidr6,
            value: "2001:db8::/32".to_string(),
            action: RuleAction::Direct,
            enabled: true,
            comment: None,
        },
        NetworkRule {
            id: "r6".into(),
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
fn tcp_only_app_emits_mihomo_udp_reject_and_loopback_proxy_skips_interface_name() {
    let loopback_profile = Profile {
        id: "local-relay".into(),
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

    let settings = AppSettings {
        standard_port: 18080,
        strict_port: 18081,
        ..Default::default()
    };

    let app_rules = vec![AppRule {
        id: "browser-tcp".into(),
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

    let hooks = ModuleHooksSnapshot {
        outbound_interface_override: Some("Wi-Fi".to_string()),
        ..Default::default()
    };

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
        id: "r-plus".into(),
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
