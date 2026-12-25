//! Pure runtime `mihomo.yaml` generator derived from validated profiles, rules, and hooks.
//! Emits deterministic YAML with per-app listeners, DNS policy, proxies, and routing rules.

mod builder;
mod constants;
mod dns;
mod listeners;
mod network_match;
mod proxies;
mod rules;
mod types;

pub use self::builder::{
    generate_mihomo_config, generate_mihomo_config_with_geodb, generate_mihomo_config_with_options,
};
pub use self::constants::{
    APP_USER_PREFIX, COUNTRY_MMDB_FILENAME, DIRECT_PHYS_PROXY_NAME, DNS_LISTEN_ADDR, GEOIP_DAT_FILENAME,
    GEOIP_METADB_FILENAME, GEOSITE_DAT_FILENAME, GEO_FILES, LISTENER_VPN_APP_STANDARD, LISTENER_VPN_APP_STRICT,
    LISTENER_VPN_STANDARD, LISTENER_VPN_STRICT, LOOPBACK_IPV4, PROXY_GROUP_NAME,
};
pub use self::network_match::{
    is_loopback_server, normalize_domain_suffix, validate_and_normalize_ipv4_cidr, validate_and_normalize_ipv6_cidr,
};
pub use self::types::{GeneratedMihomoConfig, GeoDbStatus, MihomoConfigInput, ProtectedDnsMode};

use serde_yaml::{Mapping as YamlMapping, Value as YamlValue};

pub(super) fn insert_str(map: &mut YamlMapping, key: &str, value: YamlValue) {
    map.insert(YamlValue::String(key.to_string()), value);
}
