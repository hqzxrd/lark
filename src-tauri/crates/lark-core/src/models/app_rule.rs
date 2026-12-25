//! Per-application tunneling and Kill-Switch rule models (`AppRule` and `AppTarget`).
//! Supports exact executables, folder prefixes, wildcards, and MSIX package families
//! with stable rule IDs shared between `ProxiFyre` and `mihomo` `IN-USER` credentials.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::default_true;
use super::ids::AppRuleId;

/// Typed target descriptor for per-app tunneling and Kill-Switch rules.
/// Supports auto-updating applications (Squirrel/Electron, MSIX/WindowsApps, game folders)
/// without breaking when versioned subdirectories change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum AppTarget {
    ExactPath {
        path: String,
    },
    PathPrefix {
        prefix: String,
    },
    WildcardPattern {
        pattern: String,
    },
    MsixPackageFamily {
        #[serde(alias = "package_family_name")]
        package_family_name: String,
        #[serde(default, alias = "extra_data_prefixes")]
        extra_data_prefixes: Vec<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct AppRule {
    /// Stable slug also used to build SOCKS5 `IN-USER` credentials (`app:<id>`).
    pub id: AppRuleId,
    pub display_name: String,
    pub target: AppTarget,
    /// Whether this application's traffic should be tunneled through VPN.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Strict mode: routes through `vpn-strict` listener (above `RU -> Direct`)
    /// and engages WFP Kill-Switch whenever VPN/interceptor is offline or degraded.
    #[serde(default)]
    pub kill_switch: bool,
    /// When true, outbound block persists even when Lark itself is closed.
    #[serde(default)]
    pub kill_switch_persistent: bool,
    /// Optional TCP-only capture (disables UDP/QUIC interception for browsers on tight MTU).
    #[serde(default)]
    pub tcp_only: bool,
    #[serde(default = "default_true")]
    pub pinned: bool,
    #[serde(default)]
    pub icon_data_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct RunningProcessInfo {
    pub pid: u32,
    pub name: String,
    pub display_name: String,
    pub executable_path: String,
    pub suggested_target: AppTarget,
    pub package_family_name: Option<String>,
    pub icon_data_url: Option<String>,
    pub has_active_sockets: bool,
    pub is_elevated_or_protected: bool,
}

/// Safe folder-scope metadata for an `ExactPath` app rule, enabling a one-click
/// "File <-> Folder" toggle and surfacing uncovered sibling `.exe` binaries in the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct AppFolderScopeInfo {
    pub app_id: AppRuleId,
    pub folder_path: String,
    #[ts(type = "number")]
    pub total_executables: usize,
    pub sibling_executables: Vec<String>,
}
