use crate::models::AppTarget;

#[test]
fn msix_target_serializes_fields_in_camel_case_and_accepts_legacy_snake_case() {
    let target = AppTarget::MsixPackageFamily {
        package_family_name: "Claude_pzs8sxrjxfjjc".to_string(),
        extra_data_prefixes: vec![r"C:\Users\test\AppData\Local\Claude-Data".to_string()],
    };

    let json = serde_json::to_value(&target).expect("serialize AppTarget");
    assert_eq!(json["kind"], "msixPackageFamily");
    assert_eq!(json["packageFamilyName"], "Claude_pzs8sxrjxfjjc");
    assert_eq!(json["extraDataPrefixes"][0], r"C:\Users\test\AppData\Local\Claude-Data");
    assert!(json.get("package_family_name").is_none());

    let legacy =
        r#"{"kind":"msixPackageFamily","package_family_name":"Legacy_abc","extra_data_prefixes":["C:\\Data"]}"#;
    let parsed: AppTarget = serde_json::from_str(legacy).expect("deserialize legacy");
    assert_eq!(
        parsed,
        AppTarget::MsixPackageFamily {
            package_family_name: "Legacy_abc".to_string(),
            extra_data_prefixes: vec![r"C:\Data".to_string()],
        }
    );
}
