//! Wire protocol types for `lark-service` Named Pipe RPC (v2).
//!
//! Defines typed request/response envelopes, NRPT scopes, and crash-recovery state
//! shared between the desktop app and the privileged Windows helper service.

use serde::{Deserialize, Serialize};

/// Per-application proxy entry written into ProxiFyre's configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterceptorProxyEntry {
    pub app_names: Vec<String>,
    pub socks5_proxy_endpoint: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub supported_protocols: Vec<String>,
}

/// Request payload to write ProxiFyre configuration, configure inbound rules, and start/stop it.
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

/// Application target covered by dynamic WFP and/or persistent Windows Firewall Kill-Switch rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KillSwitchTarget {
    pub app_id: String,
    pub executable_paths: Vec<String>,
    pub package_family_name: Option<String>,
    pub persistent: bool,
}

/// Request payload to engage or release Kill-Switch filters across dynamic WFP and Windows Firewall.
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
    /// Interfaces to protect from inbound exposure when firewall rules are ensured.
    pub block_inbound_interfaces: Vec<String>,
    /// Local loopback ports (e.g. `vpn-standard` 10808) blocked specifically for Kill-Switch apps
    /// at higher WFP weight than the generic loopback PERMIT so KS apps cannot connect directly
    /// to `vpn-standard` and bypass strict `PROXY`-only routing.
    #[serde(default)]
    pub blocked_loopback_ports: Vec<u16>,
}

/// Single Windows NRPT namespace routing rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NrptZoneRule {
    /// Namespace such as `.example.local` or `.` for catch-all.
    pub namespace: String,
    pub dns_servers: Vec<String>,
}

/// Logical scope owning a set of managed Windows NRPT DNS policy rules.
///
/// Separating `Module` and `ProtectedDns` scopes allows base Protected DNS and optional
/// modules to update their rules independently without clobbering each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NrptScope {
    #[default]
    Module,
    ProtectedDns,
}

/// Request payload to apply or clear managed NRPT rules for a specific scope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NrptPolicyRequest {
    pub enabled: bool,
    pub rules: Vec<NrptZoneRule>,
    /// Path to `runtime/dirty-state.json` so the service records managed state for crash recovery.
    pub dirty_state_path: String,
    /// NRPT scope (`Module` by default for optional modules vs `ProtectedDns` for base
    /// Protected DNS) so both can coexist without clobbering each other.
    #[serde(default)]
    pub scope: NrptScope,
}

/// Request payload to toggle full inbound WFP/Firewall blocking on specified interface aliases.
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

/// Health snapshot returned by `ServiceRequest::HealthCheck`.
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

/// Tagged RPC response returned by `lark-service.exe`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum ServiceResponse {
    Ok { message: String },
    Health(ServiceHealthPayload),
    Error { code: String, message: String },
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
