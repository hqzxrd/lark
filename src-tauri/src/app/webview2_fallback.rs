//! Fallback discovery for the Microsoft Edge WebView2 Runtime on Windows.
//!
//! Normally `WebView2Loader` resolves Evergreen WebView2 via the `EdgeUpdate` registry key
//! `{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}` (`pv`). In Windows Sandbox or on systems where a
//! partial EdgeUpdate left a stale `pv` pointing at a removed version folder while a newer
//! `<ver>\msedgewebview2.exe` is present on disk, standard discovery fails with
//! *"Could not find the WebView2 Runtime"*.
//!
//! When standard Evergreen registration already points to an existing `msedgewebview2.exe` on
//! disk, this helper does nothing. Only when registered versions are missing or stale does it
//! point `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER` at the newest valid on-disk runtime directory.

use std::path::PathBuf;

/// Must be called early during startup before Tokio/Tauri spawns background threads.
pub fn ensure_runtime_env() {
    #[cfg(windows)]
    windows_impl::ensure_runtime_env();
}

/// Parses a dotted numeric version directory name (e.g. `"159.0.4402.78"`) into a comparable key.
fn parse_version_tuple(name: &str) -> Option<Vec<u64>> {
    let mut parts = Vec::new();
    for seg in name.split('.') {
        if seg.is_empty() {
            return None;
        }
        parts.push(seg.parse::<u64>().ok()?);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts)
    }
}

/// Picks the newest version subdirectory containing `msedgewebview2.exe` across the provided
/// `EdgeWebView\Application` base directories.
fn find_newest_webview2_dir(base_dirs: &[PathBuf]) -> Option<PathBuf> {
    let mut best: Option<(Vec<u64>, PathBuf)> = None;

    for base in base_dirs {
        let Ok(entries) = std::fs::read_dir(base) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            if !path.join("msedgewebview2.exe").is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(ver) = parse_version_tuple(name) else {
                continue;
            };
            let is_newer = best
                .as_ref()
                .map(|(cur_ver, _)| ver > *cur_ver)
                .unwrap_or(true);
            if is_newer {
                best = Some((ver, path));
            }
        }
    }

    best.map(|(_, path)| path)
}

fn registered_version_exists_on_disk(versions: &[String], base_dirs: &[PathBuf]) -> bool {
    for ver in versions {
        let trimmed = ver.trim();
        if trimmed.is_empty() || trimmed == "0.0.0.0" {
            continue;
        }
        for base in base_dirs {
            if base.join(trimmed).join("msedgewebview2.exe").is_file() {
                return true;
            }
        }
    }
    false
}

#[cfg(windows)]
mod windows_impl {
    use std::path::PathBuf;

    use tracing::warn;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_QUERY_VALUE, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
    };

    use super::{find_newest_webview2_dir, registered_version_exists_on_disk};

    const WEBVIEW2_CLIENT_SUBKEY_WOW64: &str =
        r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
    const WEBVIEW2_CLIENT_SUBKEY_NATIVE: &str =
        r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                let _ = unsafe { RegCloseKey(self.0) };
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn read_reg_sz(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
        let subkey_w = to_wide_null(subkey);
        let value_w = to_wide_null(value_name);
        let mut hkey = HKEY::default();

        let open_err = unsafe {
            RegOpenKeyExW(
                root,
                PCWSTR(subkey_w.as_ptr()),
                0,
                KEY_QUERY_VALUE,
                &mut hkey,
            )
        };
        if open_err != ERROR_SUCCESS {
            return None;
        }
        let guard = RegKeyGuard(hkey);

        let mut value_type = REG_VALUE_TYPE::default();
        let mut data_len: u32 = 0;
        let probe = unsafe {
            RegQueryValueExW(
                guard.0,
                PCWSTR(value_w.as_ptr()),
                None,
                Some(&mut value_type),
                None,
                Some(&mut data_len),
            )
        };
        if probe != ERROR_SUCCESS
            || data_len < 2
            || (value_type != REG_SZ && value_type != REG_EXPAND_SZ)
        {
            return None;
        }

        let mut buf = vec![0u8; data_len as usize];
        let query = unsafe {
            RegQueryValueExW(
                guard.0,
                PCWSTR(value_w.as_ptr()),
                None,
                Some(&mut value_type),
                Some(buf.as_mut_ptr()),
                Some(&mut data_len),
            )
        };
        if query != ERROR_SUCCESS {
            return None;
        }

        let wide: Vec<u16> = buf[..data_len as usize]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&u| u != 0)
            .collect();
        let value = String::from_utf16_lossy(&wide).trim().to_string();
        if value.is_empty() {
            None
        } else {
            Some(value)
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
            if let Some(pv) = read_reg_sz(root, subkey, "pv") {
                registered.push(pv);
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn picks_highest_valid_webview2_version_folder() {
        let root = std::env::temp_dir().join(format!(
            "lark-wv2-test-{}",
            uuid::Uuid::new_v4()
        ));
        let v_old = root.join("159.0.4402.72");
        let v_new = root.join("159.0.4402.100");
        let v_broken = root.join("160.0.0.1");
        let non_ver = root.join("SetupMetrics");

        fs::create_dir_all(&v_old).unwrap();
        fs::create_dir_all(&v_new).unwrap();
        fs::create_dir_all(&v_broken).unwrap();
        fs::create_dir_all(&non_ver).unwrap();

        fs::write(v_old.join("msedgewebview2.exe"), b"stub").unwrap();
        fs::write(v_new.join("msedgewebview2.exe"), b"stub").unwrap();
        // v_broken has no msedgewebview2.exe, so it must be ignored

        let found = find_newest_webview2_dir(&[root.clone()]);
        assert_eq!(found, Some(v_new.clone()));
        assert!(!registered_version_exists_on_disk(
            &["159.0.4402.99".to_string()],
            &[root.clone()]
        ));
        assert!(registered_version_exists_on_disk(
            &["159.0.4402.100".to_string()],
            &[root.clone()]
        ));

        let _ = fs::remove_dir_all(&root);
    }
}
