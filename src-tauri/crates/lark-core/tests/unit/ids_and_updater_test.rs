use std::collections::BTreeSet;
use std::collections::HashSet;

use ts_rs::TS;

use crate::diagnostics::{AppErrorPayload, ErrorCategory};
use crate::models::{
    AppFolderScopeInfo, AppRuleId, ComponentProgressEvent, ComponentUpdateResult, ComponentUpdateStage,
    ComponentVersionInfo, ComponentsCheckReport, EnrichedConnection, GeoDbInstallStateDto, ManagedComponentId,
    NetworkRuleId, Profile, ProfileId, ServiceStatus, TrafficSample,
};

#[test]
fn typed_ids_serialize_transparently_and_support_ordering_and_hashing() {
    let p1 = ProfileId::new("alpha");
    let p2 = ProfileId::from("beta");
    let p3 = ProfileId::from("alpha".to_string());

    assert_eq!(p1, p3);
    assert!(p1 < p2);
    assert_eq!(p1.as_str(), "alpha");
    assert_eq!(p1.as_ref(), "alpha");
    assert_eq!(p1.to_string(), "alpha");
    assert_eq!(p3.into_inner(), "alpha");

    let json = serde_json::to_value(&p1).expect("serialize ProfileId");
    assert_eq!(json, serde_json::Value::String("alpha".to_string()));
    assert_eq!(
        serde_json::from_value::<ProfileId>(json).expect("deserialize ProfileId"),
        p1
    );

    let mut ordered = BTreeSet::new();
    ordered.insert(AppRuleId::from("z-app"));
    ordered.insert(AppRuleId::from("a-app"));
    assert_eq!(
        ordered.into_iter().map(|id| id.into_inner()).collect::<Vec<_>>(),
        vec!["a-app", "z-app"]
    );

    let mut hashed = HashSet::new();
    hashed.insert(NetworkRuleId::from("rule-1"));
    assert!(hashed.contains(&NetworkRuleId::new("rule-1")));
}

#[test]
fn updater_dtos_serialize_with_structured_camel_case_fields() {
    let report = ComponentsCheckReport {
        mihomo: ComponentVersionInfo {
            id: ManagedComponentId::Mihomo,
            installed_version: Some("1.19.0".to_string()),
            geodb_state: None,
            latest_version: Some("1.19.1".to_string()),
            update_available: true,
            asset_name: Some("mihomo.zip".to_string()),
            asset_size_bytes: Some(12_345_678),
            download_url: Some("https://example.com/mihomo.zip".to_string()),
            sha256_url: None,
            release_url: Some("https://example.com/releases".to_string()),
            error: None,
        },
        proxifyre: ComponentVersionInfo {
            id: ManagedComponentId::Proxifyre,
            installed_version: Some("2.9.0".to_string()),
            geodb_state: None,
            latest_version: None,
            update_available: false,
            asset_name: None,
            asset_size_bytes: None,
            download_url: None,
            sha256_url: None,
            release_url: None,
            error: Some(AppErrorPayload::Technical {
                category: ErrorCategory::Network,
                detail: "timeout".to_string(),
            }),
        },
        geodb: ComponentVersionInfo {
            id: ManagedComponentId::Geodb,
            installed_version: None,
            geodb_state: Some(GeoDbInstallStateDto::Installed { total_bytes: 4_096_000 }),
            latest_version: None,
            update_available: false,
            asset_name: None,
            asset_size_bytes: None,
            download_url: None,
            sha256_url: None,
            release_url: None,
            error: None,
        },
    };

    let json = serde_json::to_value(&report).expect("serialize ComponentsCheckReport");
    assert_eq!(json["mihomo"]["id"], "mihomo");
    assert_eq!(json["mihomo"]["assetSizeBytes"], 12_345_678);
    assert_eq!(json["geodb"]["geodbState"]["kind"], "installed");
    assert_eq!(json["geodb"]["geodbState"]["totalBytes"], 4_096_000);
    assert_eq!(
        serde_json::from_value::<ComponentsCheckReport>(json).expect("deserialize ComponentsCheckReport"),
        report
    );

    let progress = ComponentProgressEvent {
        component: ManagedComponentId::Geodb,
        stage: ComponentUpdateStage::Downloading,
        downloaded_bytes: 1024,
        total_bytes: Some(2048),
    };
    let progress_json = serde_json::to_value(&progress).expect("serialize progress");
    assert_eq!(progress_json["stage"], "downloading");
    assert_eq!(progress_json["downloadedBytes"], 1024);
    assert_eq!(progress_json["totalBytes"], 2048);

    let result = ComponentUpdateResult {
        component: ManagedComponentId::Mihomo,
        version: "1.19.1".to_string(),
        reconnected: true,
    };
    let result_json = serde_json::to_value(&result).expect("serialize result");
    assert_eq!(result_json["reconnected"], true);
}

#[test]
fn ts_declarations_emit_transparent_ids_records_and_no_bigints() {
    assert!(
        ProfileId::decl().contains("= string"),
        "ProfileId decl: {}",
        ProfileId::decl()
    );
    assert!(
        AppRuleId::decl().contains("= string"),
        "AppRuleId decl: {}",
        AppRuleId::decl()
    );
    assert!(
        NetworkRuleId::decl().contains("= string"),
        "NetworkRuleId decl: {}",
        NetworkRuleId::decl()
    );

    let profile_decl = Profile::decl();
    assert!(
        profile_decl.contains("Record<string, unknown>"),
        "Profile decl: {profile_decl}"
    );

    for (name, decl) in [
        ("EnrichedConnection", EnrichedConnection::decl()),
        ("TrafficSample", TrafficSample::decl()),
        ("AppFolderScopeInfo", AppFolderScopeInfo::decl()),
        ("ServiceStatus", ServiceStatus::decl()),
        ("GeoDbInstallStateDto", GeoDbInstallStateDto::decl()),
        ("ComponentVersionInfo", ComponentVersionInfo::decl()),
        ("ComponentProgressEvent", ComponentProgressEvent::decl()),
    ] {
        assert!(!decl.contains("bigint"), "unexpected bigint in {name}::decl(): {decl}");
    }

    assert!(
        ComponentVersionInfo::decl().contains("number | null"),
        "ComponentVersionInfo decl: {}",
        ComponentVersionInfo::decl()
    );
    assert!(
        ComponentProgressEvent::decl().contains("number | null"),
        "ComponentProgressEvent decl: {}",
        ComponentProgressEvent::decl()
    );
}
