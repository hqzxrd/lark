//! Runtime status snapshot and connection lifecycle DTOs reported to the frontend.
//! Tracks session state, health warnings, structured last errors, and per-listener
//! port/interceptor metadata across reconnects and degraded states.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::diagnostics::{AppErrorPayload, Warning};

use super::ids::ProfileId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, TS)]
#[serde(rename_all = "camelCase")]
pub enum ConnectionState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Degraded,
    Error,
}

impl ConnectionState {
    /// True while a VPN session is connecting, connected, or degraded.
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Connected | Self::Connecting | Self::Degraded)
    }

    /// True while the tunnel runtime is live (connected or degraded).
    pub const fn is_running(self) -> bool {
        matches!(self, Self::Connected | Self::Degraded)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum HealthSeverity {
    Ok,
    Warn,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeStatus {
    pub state: ConnectionState,
    pub active_profile_id: Option<ProfileId>,
    pub active_profile_name: Option<String>,
    pub active_protocol: Option<String>,
    pub mihomo_version: Option<String>,
    pub mihomo_running: bool,
    pub interceptor_active: bool,
    pub proxifyre_version: Option<String>,
    pub service_connected: bool,
    pub kill_switch_active: bool,
    pub standard_port: u16,
    pub strict_port: u16,
    pub portable_dir: String,
    pub portable_writable: bool,
    pub warnings: Vec<Warning>,
    pub last_error: Option<AppErrorPayload>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct ServiceStatus {
    pub installed: bool,
    pub running: bool,
    pub pipe_connected: bool,
    pub proxifyre_installed: bool,
    pub proxifyre_running: bool,
    pub proxifyre_version: Option<String>,
    pub proxifyre_start_type: Option<String>,
    pub ndisrd_running: bool,
    pub wfp_dynamic_active: bool,
    #[ts(type = "number")]
    pub active_nrpt_count: usize,
    #[serde(default)]
    pub firewall_profile_disabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct UdpDiagnosticsReport {
    pub socks_reachable: bool,
    pub mtu_1200_ok: bool,
    pub mtu_1350_ok: bool,
    pub mtu_1400_ok: bool,
    pub nat_type: String,
    pub mapped_address: Option<String>,
    pub notes: Vec<String>,
}
