//! Input and output parameter structs (`MihomoConfigInput`, `GeoDbStatus`, `ProtectedDnsMode`,
//! `GeneratedMihomoConfig`) for `config_generator`.

use std::collections::HashMap;

use crate::hooks::ModuleHooksSnapshot;
use crate::models::{AppRule, AppSettings, NetworkRule, Profile};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectedDnsMode {
    Disabled,
    Enabled,
}

impl ProtectedDnsMode {
    pub const fn from_enabled(enabled: bool) -> Self {
        if enabled {
            Self::Enabled
        } else {
            Self::Disabled
        }
    }

    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GeoDbStatus {
    pub has_geosite: bool,
    pub has_mmdb: bool,
    pub has_geoip_dat: bool,
}

impl GeoDbStatus {
    pub const fn all_present() -> Self {
        Self {
            has_geosite: true,
            has_mmdb: true,
            has_geoip_dat: true,
        }
    }

    pub const fn has_any_geoip(self) -> bool {
        self.has_mmdb || self.has_geoip_dat
    }
}

impl Default for GeoDbStatus {
    fn default() -> Self {
        Self::all_present()
    }
}

#[derive(Debug, Clone)]
pub struct MihomoConfigInput<'a> {
    pub profile: &'a Profile,
    pub settings: &'a AppSettings,
    pub app_rules: &'a [AppRule],
    pub network_rules: &'a [NetworkRule],
    pub module_hooks: &'a ModuleHooksSnapshot,
    pub api_port: u16,
    /// Dedicated internal loopback SOCKS5 port for authenticated ProxiFyre standard rules
    /// (`IN-USER` tagging), keeping user-facing `standard_port` auth-free.
    pub app_standard_port: Option<u16>,
    /// Dedicated internal loopback SOCKS5 port for authenticated ProxiFyre strict rules,
    /// keeping user-facing `strict_port` auth-free.
    pub app_strict_port: Option<u16>,
    pub api_secret: &'a str,
    pub session_auth_password: &'a str,
    pub external_profiles: &'a [Profile],
}

#[derive(Debug, Clone)]
pub struct GeneratedMihomoConfig {
    pub yaml: String,
    pub active_proxy_name: String,
    /// Maps each included `Profile::id` to its deduplicated proxy `name` emitted in `mihomo.yaml`.
    pub profile_proxy_names: HashMap<String, String>,
}
