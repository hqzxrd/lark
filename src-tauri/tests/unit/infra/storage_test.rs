use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::infra::storage::{detect_restricted_location, random_u64, PortableStorage};
use lark_core::error::AppError;
use lark_core::models::{AppRule, AppTarget, NetworkRule, Profile, RuleAction, RuleMatchType};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "lark-storage-test-{tag}-{}-{:016x}",
            std::process::id(),
            random_u64()
        ));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct SampleModuleConfig {
    enabled: bool,
    label: String,
}

#[test]
fn writable_check_rejects_protected_system_paths() {
    for protected in [
        r"C:\Program Files\Lark",
        r"C:\Program Files (x86)\Lark",
        r"C:\Windows\Lark",
        r"C:\Windows\System32\Lark",
    ] {
        let storage = PortableStorage::from_dir(PathBuf::from(protected));
        let writability = storage.check_writable();
        assert!(!writability.is_writable(), "expected {protected} to be rejected");
        assert!(writability.into_reason().is_some());
    }

    for allowed_user_path in [
        r"C:\Users\Alice\Desktop\windows\Lark",
        r"D:\Projects\Program Files\Lark",
        r"C:\Windows_Portable\Lark",
    ] {
        assert!(
            detect_restricted_location(Path::new(allowed_user_path)).is_none(),
            "expected {allowed_user_path} not to be flagged as restricted"
        );
    }
}

#[test]
fn writable_check_and_subpaths_in_temp_dir() {
    let tmp = TempDirGuard::new("writable");
    let storage = PortableStorage::from_dir(tmp.path.clone());

    let writability = storage.check_writable();
    assert!(
        writability.is_writable(),
        "expected temp dir to be writable: {writability:?}"
    );
    assert!(writability.into_reason().is_none());

    assert_eq!(storage.config_dir(), tmp.path.join("config"));
    assert_eq!(storage.profiles_dir(), tmp.path.join("config").join("profiles"));
    assert_eq!(storage.modules_config_dir(), tmp.path.join("config").join("modules"));
    assert_eq!(storage.runtime_dir(), tmp.path.join("runtime"));
    assert_eq!(storage.bin_dir(), tmp.path.join("bin"));
    assert_eq!(
        storage.mihomo_config_path(),
        tmp.path.join("runtime").join("mihomo.yaml")
    );
    assert_eq!(
        storage.dirty_state_path(),
        tmp.path.join("runtime").join("dirty-state.json")
    );
    assert_eq!(storage.mihomo_log_path(), tmp.path.join("runtime").join("mihomo.log"));
}

#[test]
fn settings_profiles_rules_and_module_config_roundtrip() {
    let tmp = TempDirGuard::new("roundtrip");
    let storage = PortableStorage::from_dir(tmp.path.clone());

    let default_settings = storage.load_settings().expect("default settings");
    assert!(default_settings.ru_direct);
    assert_eq!(default_settings.standard_port, 10808);
    assert!(storage.list_profiles().expect("empty profiles").is_empty());
    assert!(storage.load_app_rules().expect("empty app rules").is_empty());
    assert!(storage.load_network_rules().expect("empty net rules").is_empty());

    let mut settings = default_settings;
    settings.ru_direct = false;
    settings.active_profile_id = Some("srv-eu".into());
    storage.save_settings(&settings).expect("save settings");
    let loaded_settings = storage.load_settings().expect("reload settings");
    assert!(!loaded_settings.ru_direct);
    assert_eq!(
        loaded_settings.active_profile_id.as_ref().map(|id| id.as_str()),
        Some("srv-eu")
    );

    let mut extra = Map::new();
    extra.insert("udp".to_string(), Value::Bool(true));
    let p1 = Profile {
        id: "srv-eu".into(),
        name: "Zulu Relay".to_string(),
        protocol: "vless".to_string(),
        server: "1.2.3.4".to_string(),
        port: 443,
        supports_ipv6: false,
        source_format: Some("uri".to_string()),
        subscription_url: None,
        latency_ms: Some(42),
        extra_fields: extra.clone(),
        updated_at: "2026-12-24T00:00:00Z".to_string(),
    };
    let p2 = Profile {
        id: "srv-alpha".into(),
        name: "Alpha Relay".to_string(),
        protocol: "wireguard".to_string(),
        server: "5.6.7.8".to_string(),
        port: 51820,
        supports_ipv6: true,
        source_format: Some("conf".to_string()),
        subscription_url: None,
        latency_ms: None,
        extra_fields: extra,
        updated_at: "2026-12-24T00:00:00Z".to_string(),
    };
    storage.save_profile(&p1).expect("save p1");
    storage.save_profile(&p2).expect("save p2");

    let listed = storage.list_profiles().expect("list profiles");
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].id.as_str(), "srv-alpha");
    assert_eq!(listed[1].id.as_str(), "srv-eu");

    storage.delete_profile("srv-alpha").expect("delete p2");
    assert_eq!(storage.list_profiles().expect("list after delete").len(), 1);
    assert!(matches!(
        storage.delete_profile("srv-alpha"),
        Err(AppError::NotFound(_))
    ));

    let app_rules = vec![AppRule {
        id: "discord".into(),
        display_name: "Discord".to_string(),
        target: AppTarget::PathPrefix {
            prefix: r"C:\Users\Alice\AppData\Local\Discord".to_string(),
        },
        enabled: true,
        kill_switch: true,
        kill_switch_persistent: false,
        tcp_only: false,
        pinned: true,
        icon_data_url: None,
    }];
    storage.save_app_rules(&app_rules).expect("save app rules");
    let loaded_apps = storage.load_app_rules().expect("load app rules");
    assert_eq!(loaded_apps.len(), 1);
    assert_eq!(loaded_apps[0].id.as_str(), "discord");

    let net_rules = vec![NetworkRule {
        id: "r1".into(),
        match_type: RuleMatchType::DomainSuffix,
        value: "example.org".to_string(),
        action: RuleAction::Proxy,
        enabled: true,
        comment: Some("test rule".to_string()),
    }];
    storage.save_network_rules(&net_rules).expect("save net rules");
    let loaded_net = storage.load_network_rules().expect("load net rules");
    assert_eq!(loaded_net.len(), 1);
    assert_eq!(loaded_net[0].value, "example.org");

    let def_mod: SampleModuleConfig = storage
        .load_module_config("sample-guard")
        .expect("default module config");
    assert_eq!(def_mod, SampleModuleConfig::default());

    let mod_cfg = SampleModuleConfig {
        enabled: true,
        label: "strict".to_string(),
    };
    storage
        .save_module_config("sample-guard", &mod_cfg)
        .expect("save module config");
    let loaded_mod: SampleModuleConfig = storage
        .load_module_config("sample-guard")
        .expect("reload module config");
    assert_eq!(loaded_mod, mod_cfg);

    let yaml_path = storage
        .write_runtime_mihomo_yaml("mixed-port: 0\n")
        .expect("write runtime yaml");
    assert_eq!(yaml_path, storage.mihomo_config_path());
    assert_eq!(fs::read_to_string(&yaml_path).expect("read yaml"), "mixed-port: 0\n");
}

#[test]
fn loads_utf8_bom_json_settings_and_profiles() {
    let tmp = TempDirGuard::new("utf8-bom");
    let storage = PortableStorage::from_dir(tmp.path.clone());
    storage.ensure_layout().expect("ensure layout");

    let bom_settings = "\u{FEFF}{\"standardPort\":18080,\"strictPort\":18081}";
    fs::write(storage.settings_path(), bom_settings.as_bytes()).expect("write bom settings");
    let loaded_settings = storage.load_settings().expect("load bom settings");
    assert_eq!(loaded_settings.standard_port, 18080);
    assert_eq!(loaded_settings.strict_port, 18081);

    let bom_profile = "\u{FEFF}{\"id\":\"bom-node\",\"name\":\"BomNode\",\"protocol\":\"socks5\",\"server\":\"127.0.0.1\",\"port\":1080}";
    fs::write(storage.profiles_dir().join("bom-node.json"), bom_profile.as_bytes()).expect("write bom profile");
    let profiles = storage.list_profiles().expect("list bom profiles");
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0].name, "BomNode");
}

#[test]
fn rejects_path_traversal_ids() {
    let tmp = TempDirGuard::new("traversal");
    let storage = PortableStorage::from_dir(tmp.path.clone());

    assert!(matches!(
        storage.delete_profile("../outside"),
        Err(AppError::Validation(_))
    ));
    assert!(matches!(
        storage.load_module_config::<SampleModuleConfig>("..\\evil"),
        Err(AppError::Validation(_))
    ));
}

#[test]
fn list_profiles_aligns_mismatched_or_unsafe_manual_ids_and_skips_invalid_stems() {
    let tmp = TempDirGuard::new("manual-profile-align");
    let storage = PortableStorage::from_dir(tmp.path.clone());
    storage.ensure_layout().expect("ensure layout");

    let mismatched = r#"{"id":"My Unsafe / ID","name":"Manual EU","protocol":"vless","server":"1.1.1.1","port":443}"#;
    fs::write(storage.profiles_dir().join("manual-eu.json"), mismatched.as_bytes()).expect("write manual-eu.json");

    fs::write(storage.profiles_dir().join("bad stem!.json"), mismatched.as_bytes()).expect("write bad stem");

    let listed = storage.list_profiles().expect("list profiles");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id.as_str(), "manual-eu");
    let loaded = storage.load_profile("manual-eu").expect("load manual-eu");
    assert_eq!(loaded.id.as_str(), "manual-eu");
    storage
        .save_profile(&loaded)
        .expect("aligned manual profile must be editable/savable");
    storage
        .delete_profile(listed[0].id.as_str())
        .expect("aligned manual profile must be deletable");
    assert!(storage.list_profiles().unwrap().is_empty());
}
