//! Persistent user settings schema (`AppSettings`) and routing/appearance enums.
//! Preserves backwards-compatible serde defaults and strict `ts-rs` DTO contracts
//! consumed by the desktop runtime and settings UI.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::default_true;
use super::ids::ProfileId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, TS)]
#[serde(rename_all = "camelCase")]
pub enum Ipv6Policy {
    /// Reject IPv6 cleanly inside mihomo when active profile has no IPv6 support
    /// so Happy Eyeballs falls back to IPv4 in <5ms with zero direct leaks.
    #[default]
    RejectWhenUnsupported,
    Enable,
    ForceReject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, TS)]
#[serde(rename_all = "camelCase")]
pub enum ThemeMode {
    #[default]
    System,
    Dark,
    Light,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    #[serde(default = "default_true")]
    pub ru_direct: bool,
    #[serde(default)]
    pub active_profile_id: Option<ProfileId>,
    #[serde(default = "default_standard_port")]
    pub standard_port: u16,
    #[serde(default = "default_strict_port")]
    pub strict_port: u16,
    #[serde(default)]
    pub mihomo_path: Option<String>,
    #[serde(default)]
    pub proxifyre_dir: Option<String>,
    #[serde(default)]
    pub ipv6_policy: Ipv6Policy,
    /// Rejects HTTP/3 QUIC (`UDP/443`) inside mihomo so browsers immediately switch to
    /// fast TCP HTTP/2 instead of stalling on 1350+ byte QUIC packets over MTU 1280 tunnels.
    /// Does not affect Discord voice, calls, or games on non-443 UDP ports.
    #[serde(default = "default_true")]
    pub block_quic: bool,
    /// Binds mihomo outbound proxies and public DIRECT traffic (`DIRECT-PHYS`) directly to the
    /// active physical network adapter so traffic never leaks into third-party or corporate VPN
    /// virtual adapters (OpenVPN, WireGuard, FortiClient, GlobalProtect, Cisco, ViPNet, etc.).
    #[serde(default = "default_true")]
    pub bind_physical_interface: bool,
    /// Runs an encrypted DoH DNS listener inside mihomo on `127.0.0.1:53` (`enhanced-mode: normal`,
    /// `respect-rules: true`) paired with a temporary scoped Windows NRPT catch-all rule
    /// (`.` -> `127.0.0.1`) while VPN is connected to prevent ISP DNS leaks and DNS spoofing.
    #[serde(default)]
    pub protected_dns: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    #[serde(default)]
    pub autostart: bool,
    #[serde(default)]
    pub theme: ThemeMode,
    #[serde(default = "default_log_level")]
    pub log_level: String,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            ru_direct: true,
            active_profile_id: None,
            standard_port: default_standard_port(),
            strict_port: default_strict_port(),
            mihomo_path: None,
            proxifyre_dir: None,
            ipv6_policy: Ipv6Policy::default(),
            block_quic: true,
            bind_physical_interface: true,
            protected_dns: false,
            minimize_to_tray: true,
            autostart: false,
            theme: ThemeMode::System,
            log_level: default_log_level(),
        }
    }
}

fn default_standard_port() -> u16 {
    10808
}

fn default_strict_port() -> u16 {
    10809
}

fn default_log_level() -> String {
    "info".to_string()
}
