//! Serializable error payloads crossing the IPC boundary to the frontend.
//!
//! Frequent user-facing failures use dedicated variants with structured parameters,
//! while rare OS/IO/network failures carry a stable [`ErrorCategory`] and concise
//! English detail.

use std::fmt;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::diagnostics::PortOwner;
use crate::error::AppError;
use crate::models::updater::ManagedComponentId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum PortRole {
    Standard,
    Strict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum NetworkRuleInvalidReason {
    Empty,
    BadChars,
    BadDomain,
    EmptySuffix,
    InvalidIpv4Cidr,
    InvalidIpv6Cidr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCategory {
    Storage,
    PortableNotWritable,
    ProfileParse,
    ConfigGeneration,
    Mihomo,
    Interceptor,
    Service,
    Firewall,
    Process,
    Network,
    Validation,
    NotFound,
    ModuleBlocked,
    Io,
}

impl ErrorCategory {
    pub fn from_app_error(err: &AppError) -> Self {
        match err {
            AppError::Coded(payload) => payload.category(),
            AppError::Storage(_) => Self::Storage,
            AppError::PortableNotWritable(_) => Self::PortableNotWritable,
            AppError::ProfileParse(_) => Self::ProfileParse,
            AppError::ConfigGeneration(_) => Self::ConfigGeneration,
            AppError::Mihomo(_) => Self::Mihomo,
            AppError::Interceptor(_) => Self::Interceptor,
            AppError::Service(_) => Self::Service,
            AppError::Firewall(_) => Self::Firewall,
            AppError::Process(_) => Self::Process,
            AppError::Network(_) => Self::Network,
            AppError::Validation(_) => Self::Validation,
            AppError::NotFound(_) => Self::NotFound,
            AppError::ModuleBlocked(_) => Self::ModuleBlocked,
            AppError::Io(_) => Self::Io,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "code", rename_all = "SCREAMING_SNAKE_CASE", rename_all_fields = "camelCase")]
pub enum AppErrorPayload {
    PortBusy {
        protocol: String,
        port: u16,
        role: PortRole,
        owner: Option<PortOwner>,
    },
    PortsMustDiffer,
    NoActiveProfile,
    PortableNotWritable {
        path: Option<String>,
    },
    InternalPortAllocationFailed,
    NdisrdNotActive,
    ProxifyreNotActive,
    MihomoNotFound,
    MihomoBindFailed {
        detail: String,
    },
    MihomoExitedEarly {
        excerpt: Option<String>,
    },
    MihomoVersionTooOld {
        version: String,
    },
    WatchdogMihomoExited {
        kill_switch_failed: bool,
    },
    WatchdogInterceptorStopped {
        kill_switch_failed: bool,
        detail: Option<String>,
    },
    ServiceNotInstalled,
    UacCancelled,
    ServiceUnauthorizedCaller,
    ServicePipeUnavailable,
    ServiceAccessDenied,
    ProfileNotFound {
        profile_id: String,
    },
    InvalidProfileId {
        profile_id: String,
    },
    InvalidPort {
        port: u16,
    },
    InvalidPortRange,
    UdpDiagnosticsRequiresVpn,
    InvalidNetworkRule {
        reason: NetworkRuleInvalidReason,
        value: Option<String>,
    },
    AppFolderInvalid,
    AppRuleIdInvalid,
    AppRuleNotFound {
        app_id: String,
    },
    AppPathEmpty,
    ComponentAssetMissing {
        component: ManagedComponentId,
    },
    GithubRateLimit,
    UpdaterChecksumMissing {
        component: ManagedComponentId,
    },
    UpdaterChecksumMismatch {
        component: ManagedComponentId,
    },
    InstallerCancelled {
        uac_rejected: bool,
    },
    InstallerTimedOut {
        still_running: bool,
    },
    InstallerExitCode {
        exit_code: u32,
    },
    ModuleBlocked {
        detail: String,
    },
    Technical {
        category: ErrorCategory,
        detail: String,
    },
}

impl AppErrorPayload {
    /// Returns the wire `code` string matching the serialized JSON tag.
    pub fn code(&self) -> &'static str {
        match self {
            Self::PortBusy { .. } => "PORT_BUSY",
            Self::PortsMustDiffer => "PORTS_MUST_DIFFER",
            Self::NoActiveProfile => "NO_ACTIVE_PROFILE",
            Self::PortableNotWritable { .. } => "PORTABLE_NOT_WRITABLE",
            Self::InternalPortAllocationFailed => "INTERNAL_PORT_ALLOCATION_FAILED",
            Self::NdisrdNotActive => "NDISRD_NOT_ACTIVE",
            Self::ProxifyreNotActive => "PROXIFYRE_NOT_ACTIVE",
            Self::MihomoNotFound => "MIHOMO_NOT_FOUND",
            Self::MihomoBindFailed { .. } => "MIHOMO_BIND_FAILED",
            Self::MihomoExitedEarly { .. } => "MIHOMO_EXITED_EARLY",
            Self::MihomoVersionTooOld { .. } => "MIHOMO_VERSION_TOO_OLD",
            Self::WatchdogMihomoExited { .. } => "WATCHDOG_MIHOMO_EXITED",
            Self::WatchdogInterceptorStopped { .. } => "WATCHDOG_INTERCEPTOR_STOPPED",
            Self::ServiceNotInstalled => "SERVICE_NOT_INSTALLED",
            Self::UacCancelled => "UAC_CANCELLED",
            Self::ServiceUnauthorizedCaller => "SERVICE_UNAUTHORIZED_CALLER",
            Self::ServicePipeUnavailable => "SERVICE_PIPE_UNAVAILABLE",
            Self::ServiceAccessDenied => "SERVICE_ACCESS_DENIED",
            Self::ProfileNotFound { .. } => "PROFILE_NOT_FOUND",
            Self::InvalidProfileId { .. } => "INVALID_PROFILE_ID",
            Self::InvalidPort { .. } => "INVALID_PORT",
            Self::InvalidPortRange => "INVALID_PORT_RANGE",
            Self::UdpDiagnosticsRequiresVpn => "UDP_DIAGNOSTICS_REQUIRES_VPN",
            Self::InvalidNetworkRule { .. } => "INVALID_NETWORK_RULE",
            Self::AppFolderInvalid => "APP_FOLDER_INVALID",
            Self::AppRuleIdInvalid => "APP_RULE_ID_INVALID",
            Self::AppRuleNotFound { .. } => "APP_RULE_NOT_FOUND",
            Self::AppPathEmpty => "APP_PATH_EMPTY",
            Self::ComponentAssetMissing { .. } => "COMPONENT_ASSET_MISSING",
            Self::GithubRateLimit => "GITHUB_RATE_LIMIT",
            Self::UpdaterChecksumMissing { .. } => "UPDATER_CHECKSUM_MISSING",
            Self::UpdaterChecksumMismatch { .. } => "UPDATER_CHECKSUM_MISMATCH",
            Self::InstallerCancelled { .. } => "INSTALLER_CANCELLED",
            Self::InstallerTimedOut { .. } => "INSTALLER_TIMED_OUT",
            Self::InstallerExitCode { .. } => "INSTALLER_EXIT_CODE",
            Self::ModuleBlocked { .. } => "MODULE_BLOCKED",
            Self::Technical { .. } => "TECHNICAL",
        }
    }

    /// Returns the coarse [`ErrorCategory`] for logging and `AppError` classification.
    pub fn category(&self) -> ErrorCategory {
        match self {
            Self::PortBusy { .. }
            | Self::PortsMustDiffer
            | Self::InvalidProfileId { .. }
            | Self::InvalidPort { .. }
            | Self::InvalidPortRange
            | Self::UdpDiagnosticsRequiresVpn
            | Self::InvalidNetworkRule { .. }
            | Self::AppFolderInvalid
            | Self::AppRuleIdInvalid
            | Self::AppPathEmpty
            | Self::MihomoVersionTooOld { .. }
            | Self::UpdaterChecksumMissing { .. }
            | Self::UpdaterChecksumMismatch { .. } => ErrorCategory::Validation,
            Self::NoActiveProfile
            | Self::ProfileNotFound { .. }
            | Self::AppRuleNotFound { .. }
            | Self::ComponentAssetMissing { .. } => ErrorCategory::NotFound,
            Self::PortableNotWritable { .. } => ErrorCategory::PortableNotWritable,
            Self::InternalPortAllocationFailed
            | Self::MihomoNotFound
            | Self::MihomoBindFailed { .. }
            | Self::MihomoExitedEarly { .. }
            | Self::WatchdogMihomoExited { .. } => ErrorCategory::Mihomo,
            Self::NdisrdNotActive
            | Self::ProxifyreNotActive
            | Self::WatchdogInterceptorStopped { .. }
            | Self::InstallerCancelled { .. }
            | Self::InstallerTimedOut { .. }
            | Self::InstallerExitCode { .. } => ErrorCategory::Interceptor,
            Self::ServiceNotInstalled
            | Self::UacCancelled
            | Self::ServiceUnauthorizedCaller
            | Self::ServicePipeUnavailable
            | Self::ServiceAccessDenied => ErrorCategory::Service,
            Self::GithubRateLimit => ErrorCategory::Network,
            Self::ModuleBlocked { .. } => ErrorCategory::ModuleBlocked,
            Self::Technical { category, .. } => *category,
        }
    }

    /// Converts an [`AppError`] into a structured, language-neutral payload.
    pub fn from_app_error(err: &AppError) -> Self {
        match err {
            AppError::Coded(payload) => payload.clone(),
            AppError::PortableNotWritable(path) => Self::PortableNotWritable {
                path: (!path.trim().is_empty()).then(|| path.clone()),
            },
            AppError::ModuleBlocked(detail) => Self::ModuleBlocked { detail: detail.clone() },
            AppError::Storage(detail)
            | AppError::ProfileParse(detail)
            | AppError::ConfigGeneration(detail)
            | AppError::Mihomo(detail)
            | AppError::Interceptor(detail)
            | AppError::Service(detail)
            | AppError::Firewall(detail)
            | AppError::Process(detail)
            | AppError::Network(detail)
            | AppError::Validation(detail)
            | AppError::NotFound(detail) => Self::Technical {
                category: ErrorCategory::from_app_error(err),
                detail: detail.clone(),
            },
            AppError::Io(io_err) => Self::Technical {
                category: ErrorCategory::Io,
                detail: io_err.to_string(),
            },
        }
    }
}

impl fmt::Display for AppErrorPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PortBusy {
                protocol,
                port,
                role,
                owner,
            } => {
                let role_name = match role {
                    PortRole::Standard => "vpn-standard",
                    PortRole::Strict => "vpn-strict",
                };
                match owner {
                    Some(proc_info) => write!(
                        f,
                        "Port {protocol} 127.0.0.1:{port} ({role_name}) is already in use by {} (PID {})",
                        proc_info.process_name, proc_info.pid
                    ),
                    None => write!(f, "Port {protocol} 127.0.0.1:{port} ({role_name}) is already in use"),
                }
            }
            Self::PortsMustDiffer => {
                write!(f, "vpn-standard and vpn-strict ports must differ")
            }
            Self::NoActiveProfile => write!(f, "No active profile available"),
            Self::PortableNotWritable { path: Some(path) } => {
                write!(f, "Portable directory is not writable: {path}")
            }
            Self::PortableNotWritable { path: None } => {
                write!(f, "Portable directory is not writable")
            }
            Self::InternalPortAllocationFailed => {
                write!(f, "Failed to allocate a free internal loopback port")
            }
            Self::NdisrdNotActive => write!(f, "WinpkFilter driver (ndisrd) is not running"),
            Self::ProxifyreNotActive => write!(f, "ProxiFyre service is not active"),
            Self::MihomoNotFound => write!(f, "mihomo binary not found"),
            Self::MihomoBindFailed { detail } => {
                write!(f, "mihomo failed to bind local listener: {detail}")
            }
            Self::MihomoExitedEarly { excerpt: Some(excerpt) } => write!(f, "mihomo exited during startup: {excerpt}"),
            Self::MihomoExitedEarly { excerpt: None } => {
                write!(f, "mihomo exited during startup")
            }
            Self::MihomoVersionTooOld { version } => {
                write!(
                    f,
                    "Downloaded mihomo version {version} is below minimum required 1.19.34"
                )
            }
            Self::WatchdogMihomoExited {
                kill_switch_failed: true,
            } => write!(f, "mihomo process exited unexpectedly (Kill-Switch engage failed)"),
            Self::WatchdogMihomoExited {
                kill_switch_failed: false,
            } => write!(f, "mihomo process exited unexpectedly"),
            Self::WatchdogInterceptorStopped {
                kill_switch_failed: true,
                detail: Some(detail),
            } => write!(f, "ProxiFyre interceptor stopped (Kill-Switch engage failed: {detail})"),
            Self::WatchdogInterceptorStopped {
                kill_switch_failed: true,
                detail: None,
            } => write!(f, "ProxiFyre interceptor stopped (Kill-Switch engage failed)"),
            Self::WatchdogInterceptorStopped {
                kill_switch_failed: false,
                ..
            } => write!(f, "ProxiFyre interceptor or ndisrd driver stopped"),
            Self::ServiceNotInstalled => write!(f, "Privileged helper service is not installed"),
            Self::UacCancelled => write!(f, "UAC elevation prompt was cancelled by user"),
            Self::ServiceUnauthorizedCaller => write!(
                f,
                "Application is not authorized to invoke the privileged helper service"
            ),
            Self::ServicePipeUnavailable => {
                write!(f, "Privileged helper service is not running (Named Pipe unavailable)")
            }
            Self::ServiceAccessDenied => {
                write!(f, "Access denied to privileged helper service pipe")
            }
            Self::ProfileNotFound { profile_id } => write!(f, "Profile '{profile_id}' not found"),
            Self::InvalidProfileId { profile_id } => {
                write!(f, "Invalid profile identifier: '{profile_id}'")
            }
            Self::InvalidPort { port } => {
                write!(f, "Port {port} must be in range 1024..65535")
            }
            Self::InvalidPortRange => {
                write!(f, "Local proxy ports must be in range 1024..65535")
            }
            Self::UdpDiagnosticsRequiresVpn => {
                write!(f, "Active VPN connection is required for UDP diagnostics")
            }
            Self::InvalidNetworkRule { reason, value } => match (reason, value) {
                (NetworkRuleInvalidReason::Empty, _) => write!(f, "Network rule value is empty"),
                (NetworkRuleInvalidReason::BadChars, _) => {
                    write!(f, "Network rule value contains forbidden characters")
                }
                (NetworkRuleInvalidReason::BadDomain, _) => {
                    write!(f, "Network rule domain must not include scheme, spaces, or path")
                }
                (NetworkRuleInvalidReason::EmptySuffix, _) => {
                    write!(f, "Network rule domain suffix is empty")
                }
                (NetworkRuleInvalidReason::InvalidIpv4Cidr, Some(val)) => {
                    write!(f, "Invalid IPv4 address or CIDR: '{val}'")
                }
                (NetworkRuleInvalidReason::InvalidIpv6Cidr, Some(val)) => {
                    write!(f, "Invalid IPv6 address or CIDR: '{val}'")
                }
                (NetworkRuleInvalidReason::InvalidIpv4Cidr, None) => {
                    write!(f, "Invalid IPv4 address or CIDR")
                }
                (NetworkRuleInvalidReason::InvalidIpv6Cidr, None) => {
                    write!(f, "Invalid IPv6 address or CIDR")
                }
            },
            Self::AppFolderInvalid => write!(f, "Invalid application folder path"),
            Self::AppRuleIdInvalid => write!(f, "Invalid application rule identifier"),
            Self::AppRuleNotFound { app_id } => write!(f, "App rule '{app_id}' not found"),
            Self::AppPathEmpty => write!(f, "Application path must not be empty"),
            Self::ComponentAssetMissing { component } => {
                write!(f, "Required release asset missing for {component:?}")
            }
            Self::GithubRateLimit => write!(f, "GitHub API rate limit exceeded (HTTP 403)"),
            Self::UpdaterChecksumMissing { component } => {
                write!(f, "SHA-256 checksum missing for {component:?}")
            }
            Self::UpdaterChecksumMismatch { component } => {
                write!(f, "SHA-256 checksum mismatch for {component:?}")
            }
            Self::InstallerCancelled { uac_rejected: true } => {
                write!(f, "Installer cancelled (UAC elevation rejected)")
            }
            Self::InstallerCancelled { uac_rejected: false } => write!(f, "Installer cancelled by user"),
            Self::InstallerTimedOut { still_running: true } => write!(f, "Installer timed out while still running"),
            Self::InstallerTimedOut { still_running: false } => write!(f, "Installer timed out and was terminated"),
            Self::InstallerExitCode { exit_code } => {
                write!(f, "Installer exited with code {exit_code}")
            }
            Self::ModuleBlocked { detail } => write!(f, "{detail}"),
            Self::Technical { detail, .. } => write!(f, "{detail}"),
        }
    }
}
