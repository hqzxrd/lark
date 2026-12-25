//! Non-elevated enumeration and deduplication of running user apps with icons and socket activity.

use lark_core::error::AppResult;
use lark_core::models::RunningProcessInfo;

/// Enumerates running user applications without requiring administrator privileges,
/// deduplicating multi-process apps (browsers, Electron, etc.) by executable path,
/// merging active external TCP/UDP socket ownership across child PIDs, and extracting
/// friendly names, MSIX package family identities, normalized targets, and 32x32 PNG icons.
pub fn list_running_processes() -> AppResult<Vec<RunningProcessInfo>> {
    #[cfg(windows)]
    {
        win_enum::list_running_processes()
    }
    #[cfg(not(windows))]
    {
        Ok(Vec::new())
    }
}

#[cfg(windows)]
mod win_enum {
    use std::collections::{HashMap, HashSet};
    use std::ffi::c_void;
    use std::path::Path;

    use windows::core::PWSTR;
    use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE};
    use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows::Win32::Storage::Packaging::Appx::GetPackageFamilyName;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    use super::super::icons::resolve_icons_batch;
    use super::super::is_excluded_system_binary;
    use super::super::sockets::collect_active_socket_pids;
    use super::super::target_normalization::{normalize_target_for_path, parse_msix_family_from_path};
    use super::super::version_info::extract_friendly_name;
    use crate::infra::win32::handles::HandleGuard;
    use lark_core::error::{AppError, AppResult};
    use lark_core::models::RunningProcessInfo;

    struct DedupProcessEntry {
        pid: u32,
        name: String,
        executable_path: String,
        package_family_name: Option<String>,
        has_active_sockets: bool,
        is_elevated_or_protected: bool,
    }

    pub(super) fn list_running_processes() -> AppResult<Vec<RunningProcessInfo>> {
        let active_socket_pids = collect_active_socket_pids();

        // SAFETY: Taking a read-only snapshot of all processes requires no elevation.
        let snapshot_handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
            .map_err(|err| AppError::Process(format!("CreateToolhelp32Snapshot failed: {err}")))?;
        let snapshot = HandleGuard(snapshot_handle);

        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        let mut dedup: HashMap<String, DedupProcessEntry> = HashMap::new();

        // SAFETY: `snapshot.0` is a valid ToolHelp snapshot handle and `entry.dwSize` is initialized.
        let mut has_next = unsafe { Process32FirstW(snapshot.0, &mut entry) }.is_ok();
        while has_next {
            let pid = entry.th32ProcessID;
            if pid > 4 {
                let exe_name = wide_array_to_string(&entry.szExeFile);
                if !exe_name.is_empty() && !is_excluded_system_binary(&exe_name) {
                    inspect_and_merge_process(pid, &exe_name, &active_socket_pids, &mut dedup);
                }
            }

            // SAFETY: Advancing iteration on the valid snapshot with properly sized `entry`.
            has_next = unsafe { Process32NextW(snapshot.0, &mut entry) }.is_ok();
        }

        let dedup_items: Vec<DedupProcessEntry> = dedup.into_values().collect();
        let icons = resolve_icons_batch(dedup_items.iter().map(|item| item.executable_path.as_str()));

        let mut results: Vec<RunningProcessInfo> = dedup_items
            .into_iter()
            .map(|item| {
                let display_name = extract_friendly_name(&item.executable_path, &item.name);
                let suggested_target =
                    normalize_target_for_path(&item.executable_path, item.package_family_name.as_deref());
                let icon_key = item.executable_path.trim().to_ascii_lowercase();
                let icon_data_url = icons.get(&icon_key).cloned().flatten();

                RunningProcessInfo {
                    pid: item.pid,
                    name: item.name,
                    display_name,
                    executable_path: item.executable_path,
                    suggested_target,
                    package_family_name: item.package_family_name,
                    icon_data_url,
                    has_active_sockets: item.has_active_sockets,
                    is_elevated_or_protected: item.is_elevated_or_protected,
                }
            })
            .collect();

        results.sort_by(|a, b| {
            b.has_active_sockets
                .cmp(&a.has_active_sockets)
                .then_with(|| a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()))
                .then_with(|| a.executable_path.to_lowercase().cmp(&b.executable_path.to_lowercase()))
        });

        Ok(results)
    }

    fn inspect_and_merge_process(
        pid: u32,
        exe_name: &str,
        active_socket_pids: &HashSet<u32>,
        dedup: &mut HashMap<String, DedupProcessEntry>,
    ) {
        // SAFETY: `PROCESS_QUERY_LIMITED_INFORMATION` works without elevation even for
        // elevated or protected processes on Windows 11.
        let Ok(proc_handle_raw) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
            return;
        };
        let proc_handle = HandleGuard(proc_handle_raw);
        let Some(full_path) = query_process_image_path(proc_handle.0) else {
            return;
        };

        let path_file_name = Path::new(&full_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(exe_name)
            .to_string();

        if is_excluded_system_binary(&path_file_name) {
            return;
        }

        let has_sockets = active_socket_pids.contains(&pid);
        let key = full_path.to_ascii_lowercase();

        if let Some(existing) = dedup.get_mut(&key) {
            if has_sockets && !existing.has_active_sockets {
                existing.pid = pid;
            }
            existing.has_active_sockets |= has_sockets;
            if !existing.is_elevated_or_protected {
                existing.is_elevated_or_protected = is_process_elevated_or_protected(proc_handle.0);
            }
            if existing.package_family_name.is_none() {
                existing.package_family_name = query_package_family_name(proc_handle.0);
            }
            return;
        }

        let elevated = is_process_elevated_or_protected(proc_handle.0);
        let pfn = query_package_family_name(proc_handle.0).or_else(|| parse_msix_family_from_path(&full_path));
        dedup.insert(
            key,
            DedupProcessEntry {
                pid,
                name: path_file_name,
                executable_path: full_path,
                package_family_name: pfn,
                has_active_sockets: has_sockets,
                is_elevated_or_protected: elevated,
            },
        );
    }

    fn wide_array_to_string(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    fn query_process_image_path(handle: HANDLE) -> Option<String> {
        for cap in [1024usize, 4096usize] {
            let mut buf = vec![0u16; cap];
            let mut len = buf.len() as u32;
            // SAFETY: `buf` is a mutable UTF-16 buffer of length `len` and `handle` is open with
            // `PROCESS_QUERY_LIMITED_INFORMATION`.
            let res =
                unsafe { QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len) };
            match res {
                Ok(()) if len > 0 => {
                    let safe_len = (len as usize).min(buf.len());
                    return Some(String::from_utf16_lossy(&buf[..safe_len]));
                }
                Ok(()) => return None,
                Err(err) => {
                    // Only retry with a larger buffer on ERROR_INSUFFICIENT_BUFFER (122).
                    if (err.code().0 & 0xFFFF) as u32 != ERROR_INSUFFICIENT_BUFFER.0 {
                        return None;
                    }
                }
            }
        }
        None
    }

    fn is_process_elevated_or_protected(handle: HANDLE) -> bool {
        let mut token_raw = HANDLE::default();
        // SAFETY: `handle` is an open process handle; if access is denied for token query, the
        // target process has a higher integrity level or is protected.
        let open_res = unsafe { OpenProcessToken(handle, TOKEN_QUERY, &mut token_raw) };
        if open_res.is_err() {
            return true;
        }
        let token = HandleGuard(token_raw);

        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned_len: u32 = 0;
        // SAFETY: `token.0` is opened with `TOKEN_QUERY` and `elevation` matches `TokenElevation`.
        let info_res = unsafe {
            GetTokenInformation(
                token.0,
                TokenElevation,
                Some(&mut elevation as *mut _ as *mut c_void),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned_len,
            )
        };
        match info_res {
            Ok(()) => elevation.TokenIsElevated != 0,
            Err(_) => true,
        }
    }

    fn query_package_family_name(handle: HANDLE) -> Option<String> {
        const MAX_PFN_WCHARS: u32 = 4096;
        let mut len: u32 = 0;
        // SAFETY: Probing required length with `PWSTR::null()`.
        let err = unsafe { GetPackageFamilyName(handle, &mut len, PWSTR::null()) };
        if err != ERROR_INSUFFICIENT_BUFFER || len == 0 || len > MAX_PFN_WCHARS {
            return None;
        }

        let mut buf = vec![0u16; len as usize];
        // SAFETY: `buf` has exact capacity `len` UTF-16 code units as reported by the probe call.
        let err = unsafe { GetPackageFamilyName(handle, &mut len, PWSTR(buf.as_mut_ptr())) };
        if err != ERROR_SUCCESS {
            return None;
        }
        let s = wide_array_to_string(&buf);
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }
}
