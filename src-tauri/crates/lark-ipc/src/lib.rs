use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Named pipe endpoint served by `lark-service.exe`.
pub const PIPE_NAME: &str = r"\\.\pipe\lark-privileged-v1";

/// Windows service name for Lark's privileged helper.
pub const SERVICE_NAME: &str = "LarkHelperService";
pub const SERVICE_DISPLAY_NAME: &str = "Lark Privileged Network Helper";

/// Managed comment prefix for NRPT rules created by Lark.
/// Used for safe startup cleanup after crashes or power loss.
pub const NRPT_MANAGED_TAG: &str = "Lark-NRPT-Managed";

/// Comment tag for base Protected DNS NRPT rules (starts with `NRPT_MANAGED_TAG` so crash
/// recovery cleans it automatically, while remaining distinct from optional module NRPT rules).
pub const NRPT_PROTECTED_DNS_TAG: &str = "Lark-NRPT-Managed:ProtectedDns";

/// Scope identifier for base Protected DNS NRPT requests (`NrptPolicyRequest::scope`).
pub const NRPT_SCOPE_PROTECTED_DNS: &str = "protected-dns";

/// Managed prefix for persistent Windows Firewall rules created by Lark.
pub const FIREWALL_RULE_PREFIX: &str = "Lark-Managed-";

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("IPC transport error: {0}")]
    Transport(String),
    #[error("IPC serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Service rejected request: {0}")]
    Rejected(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterceptorProxyEntry {
    pub app_names: Vec<String>,
    pub socks5_proxy_endpoint: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub supported_protocols: Vec<String>,
    pub supported_address_families: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterceptorApplyRequest {
    pub proxifyre_config_path: String,
    pub proxifyre_exe_path: String,
    pub log_level: String,
    pub excludes: Vec<String>,
    pub proxies: Vec<InterceptorProxyEntry>,
    pub start_service: bool,
    /// Optional interface aliases where ALL inbound connections must be blocked.
    pub block_inbound_interfaces: Vec<String>,
    /// Virtual/VPN adapter aliases where inbound connections specifically to `ProxiFyre.exe`
    /// must be blocked (preventing exposure on third-party VPNs without disrupting WSL/Docker).
    #[serde(default)]
    pub virtual_interface_aliases: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KillSwitchTarget {
    pub app_id: String,
    pub executable_paths: Vec<String>,
    pub package_family_name: Option<String>,
    pub persistent: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KillSwitchStateRequest {
    /// When true, outbound traffic for listed targets (except loopback) is blocked.
    /// When false, dynamic session blocks are released while VPN + interceptor are healthy.
    pub block_active: bool,
    pub targets: Vec<KillSwitchTarget>,
    /// Optional ephemeral fail-closed targets blocked ONLY in dynamic WFP while `block_active == true`
    /// (used to shield already-enabled non-Kill-Switch VPN apps during brief ProxiFyreService reloads).
    /// Never persisted to Windows Firewall rules or crash-recovery Kill-Switch state.
    #[serde(default)]
    pub transient_targets: Vec<KillSwitchTarget>,
    /// Path to `ProxiFyre.exe` so inbound allow rules are guaranteed before enabling firewall profiles.
    pub proxifyre_exe_path: Option<String>,
    /// Interfaces to protect from inbound exposure when firewall rules are ensured.
    pub block_inbound_interfaces: Vec<String>,
    /// Local loopback ports (e.g. `vpn-standard` 10808) blocked specifically for Kill-Switch apps
    /// at higher WFP weight than the generic loopback PERMIT so KS apps cannot connect directly
    /// to `vpn-standard` and bypass strict `PROXY`-only routing.
    #[serde(default)]
    pub blocked_loopback_ports: Vec<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NrptZoneRule {
    /// Namespace such as `.example.local` or `.` for catch-all.
    pub namespace: String,
    pub dns_servers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NrptPolicyRequest {
    pub enabled: bool,
    pub rules: Vec<NrptZoneRule>,
    /// Path to `runtime/dirty-state.json` so the service records managed state for crash recovery.
    pub dirty_state_path: String,
    /// Optional NRPT scope (`None` / `"module"` for optional modules vs `Some("protected-dns")`
    /// for base Protected DNS) so both can coexist without clobbering each other.
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterfaceInboundBlockRequest {
    pub interface_aliases: Vec<String>,
    pub enabled: bool,
}

/// Strictly typed RPC commands accepted by `lark-service.exe`.
/// Arbitrary shell/PowerShell execution is intentionally unsupported.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum ServiceRequest {
    HealthCheck {
        proxifyre_exe_path: Option<String>,
    },
    ApplyInterceptorConfig(InterceptorApplyRequest),
    StopInterceptor {
        proxifyre_config_path: Option<String>,
    },
    SetKillSwitchState(KillSwitchStateRequest),
    SetNrptPolicy(NrptPolicyRequest),
    SetInterfaceInboundBlock(InterfaceInboundBlockRequest),
    /// Enables or disables Windows 11 global UDP Receive/Send Offload (URO/USO)
    /// which conflicts with WinpkFilter (`ndisrd.sys`) user-mode packet inspection.
    SetUdpOffload {
        enabled: bool,
    },
    ResetAllClean {
        proxifyre_config_path: Option<String>,
        dirty_state_path: Option<String>,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceHealthPayload {
    pub service_version: String,
    pub proxifyre_installed: bool,
    pub proxifyre_running: bool,
    pub proxifyre_version: Option<String>,
    pub proxifyre_start_type: Option<String>,
    pub ndisrd_running: bool,
    pub wfp_dynamic_active: bool,
    pub active_nrpt_count: usize,
    /// True when Windows Defender Firewall is disabled on at least one currently active network
    /// profile (Domain / Private / Public), meaning persistent COM Firewall rules will not enforce.
    #[serde(default)]
    pub firewall_profile_disabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum ServiceResponse {
    Ok {
        message: String,
    },
    Health(ServiceHealthPayload),
    Error {
        code: String,
        message: String,
    },
}

/// Persisted by `lark-service` when applying system-wide rules that survive reboots (e.g. NRPT).
/// On Windows boot, `lark-service` inspects this file and removes stale managed rules automatically.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirtyState {
    pub nrpt_active: bool,
    pub interceptor_active: bool,
    pub proxifyre_config_path: Option<String>,
    pub updated_at: Option<String>,
}

/// Wire framing helper: newline-delimited JSON.
pub fn encode_message<T: Serialize>(value: &T) -> Result<Vec<u8>, serde_json::Error> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub fn decode_message<T: for<'de> Deserialize<'de>>(line: &[u8]) -> Result<T, serde_json::Error> {
    serde_json::from_slice(line)
}
