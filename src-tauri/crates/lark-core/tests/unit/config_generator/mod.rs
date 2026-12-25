mod core_config_test;
mod dns_and_physical_test;
mod rules_and_geodb_test;

use crate::config_generator::{
    generate_mihomo_config, generate_mihomo_config_with_geodb, GeoDbStatus, MihomoConfigInput,
};
use crate::error::AppResult;
use crate::models::{AppRule, AppTarget, Profile};
use crate::profile_parser::parse_import_input;

pub(super) fn generate_mihomo_yaml(input: &MihomoConfigInput<'_>) -> AppResult<String> {
    generate_mihomo_config(input).map(|cfg| cfg.yaml)
}

pub(super) fn generate_mihomo_yaml_with_geodb(input: &MihomoConfigInput<'_>, geo_db: GeoDbStatus) -> AppResult<String> {
    generate_mihomo_config_with_geodb(input, geo_db).map(|cfg| cfg.yaml)
}

pub(super) fn sample_reality_profile(name: &str, sid: &str) -> Profile {
    let uri = format!(
        "vless://11111111-2222-3333-4444-555555555555@198.51.100.7:443?security=reality&sni=www.example.com&pbk=RealityPubKey&sid={sid}&flow=xtls-rprx-vision&type=tcp#{name}"
    );
    parse_import_input(&uri).unwrap().pop().unwrap()
}

pub(super) fn sample_app_rule(id: &str, enabled: bool, kill_switch: bool) -> AppRule {
    AppRule {
        id: id.into(),
        display_name: id.to_string(),
        target: AppTarget::ExactPath {
            path: format!("C:\\Apps\\{id}.exe"),
        },
        enabled,
        kill_switch,
        kill_switch_persistent: false,
        tcp_only: false,
        pinned: true,
        icon_data_url: None,
    }
}
