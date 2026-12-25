use serde::{Deserialize, Serialize};

/// Typed target descriptor for per-app tunneling and Kill-Switch rules.
/// Supports auto-updating applications (Squirrel/Electron, MSIX/WindowsApps, game folders)
/// without breaking when versioned subdirectories change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppRule {
    /// Stable slug also used to build SOCKS5 `IN-USER` credentials (`app:<id>`).
    pub id: String,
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

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppFolderScopeInfo {
    pub app_id: String,
    pub folder_path: String,
    pub total_executables: usize,
    pub sibling_executables: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msix_target_serializes_fields_in_camel_case_and_accepts_legacy_snake_case() {
        let target = AppTarget::MsixPackageFamily {
            package_family_name: "Claude_pzs8sxrjxfjjc".to_string(),
            extra_data_prefixes: vec![r"C:\Users\test\AppData\Local\Claude-Data".to_string()],
        };

        let json = serde_json::to_value(&target).expect("serialize AppTarget");
        assert_eq!(json["kind"], "msixPackageFamily");
        assert_eq!(json["packageFamilyName"], "Claude_pzs8sxrjxfjjc");
        assert_eq!(
            json["extraDataPrefixes"][0],
            r"C:\Users\test\AppData\Local\Claude-Data"
        );
        assert!(json.get("package_family_name").is_none());

        let legacy = r#"{"kind":"msixPackageFamily","package_family_name":"Legacy_abc","extra_data_prefixes":["C:\\Data"]}"#;
        let parsed: AppTarget = serde_json::from_str(legacy).expect("deserialize legacy");
        assert_eq!(
            parsed,
            AppTarget::MsixPackageFamily {
                package_family_name: "Legacy_abc".to_string(),
                extra_data_prefixes: vec![r"C:\Data".to_string()],
            }
        );
    }
}
