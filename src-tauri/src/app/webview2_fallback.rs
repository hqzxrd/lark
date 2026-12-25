//! Fallback discovery for the Microsoft Edge WebView2 Runtime on Windows.
//!
//! Normally `WebView2Loader` resolves Evergreen WebView2 via the `EdgeUpdate` registry key
//! `{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}` (`pv`). Only when registered versions are missing
//! or stale does this helper point `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER` at the newest valid
//! on-disk runtime directory.

use std::path::PathBuf;

/// Must be called early during startup before Tokio/Tauri spawns background threads.
pub fn ensure_runtime_env() {
    #[cfg(windows)]
    windows_impl::ensure_runtime_env();
}

/// Parses a dotted numeric version directory name (e.g. `"159.0.4402.78"`) into a comparable key.
pub(crate) fn parse_version_tuple(name: &str) -> Option<Vec<u64>> {
    let mut parts = Vec::new();
    for seg in name.split('.') {
        if seg.is_empty() {
            return None;
        }
        parts.push(seg.parse::<u64>().ok()?);
    }
    (!parts.is_empty()).then_some(parts)
}

/// Picks the newest version subdirectory containing `msedgewebview2.exe` across `base_dirs`.
pub(crate) fn find_newest_webview2_dir(base_dirs: &[PathBuf]) -> Option<PathBuf> {
    let mut best: Option<(Vec<u64>, PathBuf)> = None;

    for base in base_dirs {
        let Ok(entries) = std::fs::read_dir(base) else {
            continue;
        };
        for entry in entries.flatten() {
            let Some((ver, path)) = parse_valid_runtime_entry(&entry.path()) else {
                continue;
            };
            let is_newer = best.as_ref().is_none_or(|(cur, _)| ver > *cur);
            if is_newer {
                best = Some((ver, path));
            }
        }
    }

    best.map(|(_, path)| path)
}

pub(crate) fn registered_version_exists_on_disk(versions: &[String], base_dirs: &[PathBuf]) -> bool {
    versions.iter().any(|ver| {
        let trimmed = ver.trim();
        !trimmed.is_empty()
            && trimmed != "0.0.0.0"
            && base_dirs
                .iter()
                .any(|base| base.join(trimmed).join("msedgewebview2.exe").is_file())
    })
}

fn parse_valid_runtime_entry(path: &std::path::Path) -> Option<(Vec<u64>, PathBuf)> {
    if !path.is_dir() || !path.join("msedgewebview2.exe").is_file() {
        return None;
    }
    let name = path.file_name()?.to_str()?;
    Some((parse_version_tuple(name)?, path.to_path_buf()))
}

#[cfg(windows)]
mod windows_impl {
    use std::path::PathBuf;

    use tracing::warn;
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    use crate::infra::win32::registry::read_reg_string;

    use super::{find_newest_webview2_dir, registered_version_exists_on_disk};

    const WEBVIEW2_CLIENT_SUBKEY_WOW64: &str =
        r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
    const WEBVIEW2_CLIENT_SUBKEY_NATIVE: &str =
        r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";

    pub fn ensure_runtime_env() {
        if std::env::var_os("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER")
            .filter(|v| !v.is_empty())
            .is_some()
        {
            return;
        }

        let base_dirs = candidate_application_dirs();
        let mut registered = Vec::new();
        for (root, subkey) in [
            (HKEY_LOCAL_MACHINE, WEBVIEW2_CLIENT_SUBKEY_WOW64),
            (HKEY_LOCAL_MACHINE, WEBVIEW2_CLIENT_SUBKEY_NATIVE),
            (HKEY_CURRENT_USER, WEBVIEW2_CLIENT_SUBKEY_NATIVE),
            (HKEY_CURRENT_USER, WEBVIEW2_CLIENT_SUBKEY_WOW64),
        ] {
            if let Some(pv) = read_reg_string(root, subkey, "pv") {
                let trimmed = pv.trim().to_string();
                if !trimmed.is_empty() {
                    registered.push(trimmed);
                }
            }
        }

        if registered_version_exists_on_disk(&registered, &base_dirs) {
            return;
        }

        if let Some(fallback_dir) = find_newest_webview2_dir(&base_dirs) {
            warn!(
                "Registered WebView2 pv ({:?}) missing on disk; falling back to '{}'",
                registered,
                fallback_dir.display()
            );
            std::env::set_var("WEBVIEW2_BROWSER_EXECUTABLE_FOLDER", &fallback_dir);
        }
    }

    fn candidate_application_dirs() -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        for env_var in ["ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"] {
            if let Some(root) = std::env::var_os(env_var).filter(|v| !v.is_empty()) {
                let p = PathBuf::from(root)
                    .join("Microsoft")
                    .join("EdgeWebView")
                    .join("Application");
                if !dirs.contains(&p) {
                    dirs.push(p);
                }
            }
        }
        dirs
    }
}
