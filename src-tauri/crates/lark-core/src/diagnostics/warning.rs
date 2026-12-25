//! Typed runtime health warnings serialized as tagged JSON (`code` in `SCREAMING_SNAKE_CASE`).
//!
//! Covers all 26 core warning scenarios (splitting Protected DNS port-busy vs start failure)
//! plus the neutral [`Warning::Module`] escape hatch for optional modules.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::models::warning_codes::{
    WARN_APP_TARGET_UNRESOLVED, WARN_CONFIG_PARSE_ERROR, WARN_FIREWALL_PROFILE_DISABLED, WARN_GEODB_MISSING,
    WARN_INTERCEPTOR_DEGRADED, WARN_KILL_SWITCH_ENGAGE_FAILED, WARN_KS_DNS_UNPROTECTED, WARN_KS_TARGET_TRUNCATED,
    WARN_KS_TARGET_UNRESOLVED, WARN_MIHOMO_OLD_VERSION, WARN_NDISRD_NOT_RUNNING, WARN_PHYSICAL_ADAPTER_NOT_FOUND,
    WARN_PORTABLE_NOT_WRITABLE, WARN_PROTECTED_DNS_NRPT_FAILED, WARN_PROTECTED_DNS_PORT_BUSY,
    WARN_PROTECTED_DNS_SERVICE_UNAVAILABLE, WARN_PROTECTED_DNS_UPSTREAM_DOWN, WARN_PROXIFYRE_AUTO_START,
    WARN_PROXIFYRE_NOT_INSTALLED, WARN_PROXIFYRE_OLD_VERSION, WARN_SERVICE_CALLER_MISMATCH, WARN_SERVICE_NOT_INSTALLED,
    WARN_SERVICE_STOPPED, WARN_WINDOWS_SYSTEM_PROXY_ACTIVE, WARN_WINDOWS_UDP_OFFLOAD_ENABLED,
};
use crate::models::HealthSeverity;

const WARN_PROTECTED_DNS_START_FAILED: &str = "PROTECTED_DNS_START_FAILED";
const WARN_MODULE: &str = "MODULE";

/// Process identified as holding a conflicting TCP/UDP port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct PortOwner {
    pub process_name: String,
    pub pid: u32,
}

/// Structured, locale-independent warning emitted to the UI and diagnostics APIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "code", rename_all = "SCREAMING_SNAKE_CASE", rename_all_fields = "camelCase")]
pub enum Warning {
    PortableNotWritable {
        detail: Option<String>,
    },
    GeodbMissing,
    MihomoOldVersion {
        version: String,
    },
    WindowsSystemProxyActive {
        proxy_server: String,
    },
    WindowsUdpOffloadEnabled,
    #[serde(rename = "KS_DNS_UNPROTECTED")]
    KillSwitchDnsUnprotected,
    FirewallProfileDisabled,
    ProxifyreNotInstalled,
    NdisrdNotRunning,
    ProxifyreOldVersion {
        version: String,
    },
    ProxifyreAutoStart,
    ServiceNotInstalled,
    ServiceStopped,
    ServiceCallerMismatch,
    PhysicalAdapterNotFound,
    KillSwitchEngageFailed {
        detail: String,
    },
    InterceptorDegraded,
    ProtectedDnsServiceUnavailable,
    ProtectedDnsPortBusy {
        protocol: String,
        owner: Option<PortOwner>,
    },
    ProtectedDnsStartFailed {
        detail: String,
    },
    ProtectedDnsNrptFailed {
        detail: String,
    },
    ProtectedDnsUpstreamDown,
    ConfigParseError {
        file_name: String,
        detail: String,
        backup_name: Option<String>,
    },
    #[serde(rename = "KS_TARGET_UNRESOLVED")]
    KillSwitchTargetUnresolved {
        app_name: String,
        target: String,
    },
    #[serde(rename = "KS_TARGET_TRUNCATED")]
    KillSwitchTargetTruncated {
        app_name: String,
        limit: u32,
        total: Option<u32>,
    },
    AppTargetUnresolved {
        app_name: String,
        target: String,
    },
    Module {
        module_code: String,
        severity: HealthSeverity,
        title: String,
        detail: String,
    },
}

impl Warning {
    /// Returns the wire `code` string matching the serialized tag.
    pub fn code(&self) -> &str {
        match self {
            Self::PortableNotWritable { .. } => WARN_PORTABLE_NOT_WRITABLE,
            Self::GeodbMissing => WARN_GEODB_MISSING,
            Self::MihomoOldVersion { .. } => WARN_MIHOMO_OLD_VERSION,
            Self::WindowsSystemProxyActive { .. } => WARN_WINDOWS_SYSTEM_PROXY_ACTIVE,
            Self::WindowsUdpOffloadEnabled => WARN_WINDOWS_UDP_OFFLOAD_ENABLED,
            Self::KillSwitchDnsUnprotected => WARN_KS_DNS_UNPROTECTED,
            Self::FirewallProfileDisabled => WARN_FIREWALL_PROFILE_DISABLED,
            Self::ProxifyreNotInstalled => WARN_PROXIFYRE_NOT_INSTALLED,
            Self::NdisrdNotRunning => WARN_NDISRD_NOT_RUNNING,
            Self::ProxifyreOldVersion { .. } => WARN_PROXIFYRE_OLD_VERSION,
            Self::ProxifyreAutoStart => WARN_PROXIFYRE_AUTO_START,
            Self::ServiceNotInstalled => WARN_SERVICE_NOT_INSTALLED,
            Self::ServiceStopped => WARN_SERVICE_STOPPED,
            Self::ServiceCallerMismatch => WARN_SERVICE_CALLER_MISMATCH,
            Self::PhysicalAdapterNotFound => WARN_PHYSICAL_ADAPTER_NOT_FOUND,
            Self::KillSwitchEngageFailed { .. } => WARN_KILL_SWITCH_ENGAGE_FAILED,
            Self::InterceptorDegraded => WARN_INTERCEPTOR_DEGRADED,
            Self::ProtectedDnsServiceUnavailable => WARN_PROTECTED_DNS_SERVICE_UNAVAILABLE,
            Self::ProtectedDnsPortBusy { .. } => WARN_PROTECTED_DNS_PORT_BUSY,
            Self::ProtectedDnsStartFailed { .. } => WARN_PROTECTED_DNS_START_FAILED,
            Self::ProtectedDnsNrptFailed { .. } => WARN_PROTECTED_DNS_NRPT_FAILED,
            Self::ProtectedDnsUpstreamDown => WARN_PROTECTED_DNS_UPSTREAM_DOWN,
            Self::ConfigParseError { .. } => WARN_CONFIG_PARSE_ERROR,
            Self::KillSwitchTargetUnresolved { .. } => WARN_KS_TARGET_UNRESOLVED,
            Self::KillSwitchTargetTruncated { .. } => WARN_KS_TARGET_TRUNCATED,
            Self::AppTargetUnresolved { .. } => WARN_APP_TARGET_UNRESOLVED,
            Self::Module { .. } => WARN_MODULE,
        }
    }

    /// Returns the health severity matching existing runtime diagnostics.
    pub fn severity(&self) -> HealthSeverity {
        match self {
            Self::PortableNotWritable { .. }
            | Self::ProxifyreNotInstalled
            | Self::NdisrdNotRunning
            | Self::KillSwitchEngageFailed { .. }
            | Self::ProtectedDnsUpstreamDown => HealthSeverity::Error,
            Self::Module { severity, .. } => *severity,
            Self::GeodbMissing
            | Self::MihomoOldVersion { .. }
            | Self::WindowsSystemProxyActive { .. }
            | Self::WindowsUdpOffloadEnabled
            | Self::KillSwitchDnsUnprotected
            | Self::FirewallProfileDisabled
            | Self::ProxifyreOldVersion { .. }
            | Self::ProxifyreAutoStart
            | Self::ServiceNotInstalled
            | Self::ServiceStopped
            | Self::ServiceCallerMismatch
            | Self::PhysicalAdapterNotFound
            | Self::InterceptorDegraded
            | Self::ProtectedDnsServiceUnavailable
            | Self::ProtectedDnsPortBusy { .. }
            | Self::ProtectedDnsStartFailed { .. }
            | Self::ProtectedDnsNrptFailed { .. }
            | Self::ConfigParseError { .. }
            | Self::KillSwitchTargetUnresolved { .. }
            | Self::KillSwitchTargetTruncated { .. }
            | Self::AppTargetUnresolved { .. } => HealthSeverity::Warn,
        }
    }
}
