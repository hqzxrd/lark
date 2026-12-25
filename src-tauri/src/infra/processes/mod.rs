//! Running process discovery, socket attribution, icon/version extraction, and target normalization.

mod enumeration;
mod folder_scope;
mod icons;
#[cfg(windows)]
mod sockets;
mod target_normalization;
#[cfg(windows)]
mod version_info;

use std::collections::HashMap;
use std::path::Path;

pub use enumeration::list_running_processes;
pub use folder_scope::{inspect_app_folder_scope, resolve_safe_app_folder_for_exe};
pub use icons::extract_icon_data_url;
pub use target_normalization::normalize_target_for_path;

/// Lowercase executable names of pure OS background binaries and Lark's own components
/// filtered out of the interactive application picker.
const EXCLUDED_SYSTEM_BINARIES: &[&str] = &[
    "svchost.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "smss.exe",
    "dwm.exe",
    "conhost.exe",
    "fontdrvhost.exe",
    "runtimebroker.exe",
    "searchhost.exe",
    "systemsettings.exe",
    "lark.exe",
    "lark-service.exe",
    "mihomo.exe",
    "proxifyre.exe",
];

pub(crate) fn is_excluded_system_binary(file_name: &str) -> bool {
    let lower = file_name.trim().to_ascii_lowercase();
    EXCLUDED_SYSTEM_BINARIES.contains(&lower.as_str())
}

pub(super) fn evict_half_entries<K: Clone + Eq + std::hash::Hash, V>(map: &mut HashMap<K, V>) {
    let remove_count = (map.len() / 2).max(1);
    let keys: Vec<K> = map.keys().take(remove_count).cloned().collect();
    for k in keys {
        map.remove(&k);
    }
}

#[cfg(windows)]
pub(super) fn file_name_stem(path: &str, fallback_name: &str) -> String {
    Path::new(path)
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            fallback_name
                .strip_suffix(".exe")
                .or_else(|| fallback_name.strip_suffix(".EXE"))
                .unwrap_or(fallback_name)
                .to_string()
        })
}
