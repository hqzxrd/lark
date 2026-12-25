use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum ConnectionState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Degraded,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HealthSeverity {
    Ok,
    Warn,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthWarning {
    pub code: String,
    pub title: String,
    pub detail: String,
    pub severity: HealthSeverity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeStatus {
    pub state: ConnectionState,
    pub active_profile_id: Option<String>,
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
    pub warnings: Vec<HealthWarning>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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
    pub active_nrpt_count: usize,
    #[serde(default)]
    pub firewall_profile_disabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
