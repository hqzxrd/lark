use serde_json::{json, Map};
use serde_yaml::Value as YamlValue;

use crate::config_generator::{
    generate_mihomo_config, generate_mihomo_config_with_options, GeoDbStatus, MihomoConfigInput, ProtectedDnsMode,
};
use crate::hooks::ModuleHooksSnapshot;
use crate::models::{AppSettings, Ipv6Policy, NetworkRule, Profile, RuleAction, RuleMatchType};
use crate::profile_parser::parse_import_input;

use super::{generate_mihomo_yaml, sample_app_rule, sample_reality_profile};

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
        id: "broken-wg".into(),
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
        generated
            .profile_proxy_names
            .get(reality.id.as_str())
            .map(String::as_str),
        Some("Reality-PQ")
    );
    assert!(generated.profile_proxy_names.contains_key(awg.id.as_str()));
    assert!(generated.profile_proxy_names.contains_key(hy2.id.as_str()));
    assert!(!generated.profile_proxy_names.contains_key("broken-wg"));

    // If the real workspace bin/mihomo.exe exists, validate generated YAML with `mihomo -t`!
    let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if let Some(workspace_root) = manifest_dir.ancestors().nth(3) {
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
            id: "priv-direct".into(),
            match_type: RuleMatchType::IpCidr,
            value: "10.50.0.0/16".to_string(),
            action: RuleAction::Direct,
            enabled: true,
            comment: None,
        },
        NetworkRule {
            id: "pub-ip-direct".into(),
            match_type: RuleMatchType::IpCidr,
            value: "198.51.100.8/32".to_string(),
            action: RuleAction::Direct,
            enabled: true,
            comment: None,
        },
        NetworkRule {
            id: "pub-dom-direct".into(),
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
            generate_mihomo_config_with_options(&input, geo_db, ProtectedDnsMode::Enabled).expect("config built");
        // Profile named "DIRECT-PHYS" must be disambiguated as reserved!
        assert_eq!(generated.active_proxy_name, "DIRECT-PHYS (node)");

        let parsed: YamlValue = serde_yaml::from_str(&generated.yaml).unwrap();
        assert_eq!(parsed["dns"]["enable"].as_bool(), Some(true));
        assert_eq!(parsed["dns"]["listen"].as_str(), Some("127.0.0.1:53"));
        assert_eq!(parsed["dns"]["enhanced-mode"].as_str(), Some("normal"));
        assert_eq!(parsed["dns"]["respect-rules"].as_bool(), Some(true));
        assert_eq!(parsed["dns"]["fallback-filter"]["geoip"].as_bool(), Some(false));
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
        // Top-priority domain and private RFC1918 CIDR stay on OS `DIRECT`,
        // while public user Direct rules and RU -> Direct use `DIRECT-PHYS`.
        assert!(rules.contains(&"DOMAIN-SUFFIX,corp.internal,DIRECT"));
        assert!(rules.contains(&"IP-CIDR,10.50.0.0/16,DIRECT,no-resolve"));
        assert!(rules.contains(&"IP-CIDR,198.51.100.8/32,DIRECT-PHYS,no-resolve"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,gosuslugi.ru,DIRECT-PHYS"));
        assert!(rules.contains(&"DOMAIN-SUFFIX,ru,DIRECT-PHYS"));

        let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        if let Some(workspace_root) = manifest_dir.ancestors().nth(3) {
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
        id: "wg-yaml".into(),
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
        id: "wg-false".into(),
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
        top_priority_direct_domains: vec!["private.example".to_string(), "auth.example.com".to_string()],
        top_priority_dns_domains: Some(vec!["private.example".to_string()]),
        top_priority_direct_dns_servers: vec!["10.10.0.53".to_string()],
        outbound_interface_override: Some("Wi-Fi".to_string()),
        ..ModuleHooksSnapshot::default()
    };
    let network_rules = vec![
        NetworkRule {
            id: "local-dom".into(),
            match_type: RuleMatchType::DomainSuffix,
            value: "printer.local".to_string(),
            action: RuleAction::Direct,
            enabled: true,
            comment: None,
        },
        NetworkRule {
            id: "single-label".into(),
            match_type: RuleMatchType::Domain,
            value: "intranet".to_string(),
            action: RuleAction::Direct,
            enabled: true,
            comment: None,
        },
        NetworkRule {
            id: "supernet-v4".into(),
            match_type: RuleMatchType::IpCidr,
            value: "172.0.0.0/8".to_string(),
            action: RuleAction::Direct,
            enabled: true,
            comment: None,
        },
        NetworkRule {
            id: "public-dom".into(),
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

    // Public auth domain stays in DIRECT rules, but NOT in private module DNS nameserver-policy.
    let policy = parsed["dns"]["nameserver-policy"].as_mapping().unwrap();
    assert!(policy.contains_key(YamlValue::String("+.private.example".to_string())));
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

    // YAML WireGuard defaults `remote-dns-resolve: true` + `dns`, while explicit `false` is kept.
    let proxies = parsed["proxies"].as_sequence().unwrap();
    assert_eq!(proxies[0]["remote-dns-resolve"].as_bool(), Some(true));
    assert_eq!(proxies[0]["dns"][0].as_str(), Some("1.1.1.1"));
    assert_eq!(proxies[1]["remote-dns-resolve"].as_bool(), Some(false));
    assert!(proxies[1].get("dns").is_none());

    // Proxies with explicit `dialer-proxy` must NOT have `interface-name` injected.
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
