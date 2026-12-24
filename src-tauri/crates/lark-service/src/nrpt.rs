use std::net::IpAddr;
use std::path::Path;
use std::process::Command;

use chrono::Utc;
use lark_ipc::{DirtyState, NrptPolicyRequest, NRPT_MANAGED_TAG};
use tracing::{info, warn};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ, KEY_WRITE, REG_DWORD,
    REG_MULTI_SZ, REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE,
};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Registry key storing Lark helper configuration (allowed caller SID/exe, last dirty-state path).
pub(crate) const HELPER_REG_SUBKEY: &str = r"SOFTWARE\Lark\Helper";
pub(crate) const REG_VAL_CALLER_SID: &str = "AllowedCallerSid";
pub(crate) const REG_VAL_CALLER_EXE: &str = "AllowedCallerExe";
pub(crate) const REG_VAL_LAST_DIRTY_PATH: &str = "LastDirtyStatePath";
pub(crate) const REG_VAL_LAST_PROXIFYRE_CFG: &str = "LastProxifyreConfigPath";

/// Windows Name Resolution Policy Table (NRPT) registry root.
const NRPT_ROOT_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

/// RAII wrapper ensuring Win32 `HKEY` handles are always closed on drop.
pub(crate) struct RegKeyGuard(pub(crate) HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

pub(crate) fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn to_multi_sz_wide(values: &[&str]) -> Vec<u16> {
    let mut out = Vec::new();
    for v in values {
        if v.is_empty() {
            continue;
        }
        out.extend(v.encode_utf16());
        out.push(0);
    }
    if out.is_empty() {
        out.push(0);
    }
    out.push(0);
    out
}

fn u16_slice_as_bytes(slice: &[u16]) -> &[u8] {
    unsafe { std::slice::from_raw_parts(slice.as_ptr().cast::<u8>(), std::mem::size_of_val(slice)) }
}

pub(crate) fn open_hklm(subkey: &str, access: windows::Win32::System::Registry::REG_SAM_FLAGS) -> Result<RegKeyGuard, String> {
    let wide = to_wide_null(subkey);
    let mut hkey = HKEY::default();
    let status = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(wide.as_ptr()), 0, access, &mut hkey) };
    if status == ERROR_SUCCESS {
        Ok(RegKeyGuard(hkey))
    } else {
        Err(format!("RegOpenKeyExW(HKLM\\{subkey}) failed: {:?}", status))
    }
}

pub(crate) fn create_hklm(subkey: &str, access: windows::Win32::System::Registry::REG_SAM_FLAGS) -> Result<RegKeyGuard, String> {
    let wide = to_wide_null(subkey);
    let mut hkey = HKEY::default();
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(wide.as_ptr()),
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            access,
            None,
            &mut hkey,
            None,
        )
    };
    if status == ERROR_SUCCESS {
        Ok(RegKeyGuard(hkey))
    } else {
        Err(format!("RegCreateKeyExW(HKLM\\{subkey}) failed: {:?}", status))
    }
}

fn read_reg_sz(hkey: HKEY, value_name: &str) -> Option<String> {
    let wide_name = to_wide_null(value_name);
    let mut value_type = REG_VALUE_TYPE::default();
    let mut byte_len: u32 = 0;

    let status = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut value_type),
            None,
            Some(&mut byte_len),
        )
    };
    if status != ERROR_SUCCESS || byte_len == 0 || value_type != REG_SZ {
        return None;
    }

    let u16_len = (byte_len as usize).div_ceil(2);
    let mut buf = vec![0u16; u16_len];
    let mut actual_len = (buf.len() * 2) as u32;
    let status = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            None,
            Some(&mut value_type),
            Some(buf.as_mut_ptr().cast::<u8>()),
            Some(&mut actual_len),
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }

    let chars = (actual_len as usize) / 2;
    let slice = &buf[..chars.min(buf.len())];
    let trimmed_len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    Some(String::from_utf16_lossy(&slice[..trimmed_len]))
}

fn write_reg_sz(hkey: HKEY, value_name: &str, value: &str) -> Result<(), String> {
    let wide_name = to_wide_null(value_name);
    let wide_val = to_wide_null(value);
    let status = unsafe {
        RegSetValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            0,
            REG_SZ,
            Some(u16_slice_as_bytes(&wide_val)),
        )
    };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!("RegSetValueExW({value_name}) failed: {:?}", status))
    }
}

fn write_reg_multi_sz(hkey: HKEY, value_name: &str, values: &[&str]) -> Result<(), String> {
    let wide_name = to_wide_null(value_name);
    let wide_val = to_multi_sz_wide(values);
    let status = unsafe {
        RegSetValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            0,
            REG_MULTI_SZ,
            Some(u16_slice_as_bytes(&wide_val)),
        )
    };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!(
            "RegSetValueExW({value_name}, REG_MULTI_SZ) failed: {:?}",
            status
        ))
    }
}

fn write_reg_dword(hkey: HKEY, value_name: &str, value: u32) -> Result<(), String> {
    let wide_name = to_wide_null(value_name);
    let bytes = value.to_le_bytes();
    let status = unsafe {
        RegSetValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            0,
            REG_DWORD,
            Some(&bytes),
        )
    };
    if status == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!(
            "RegSetValueExW({value_name}, REG_DWORD) failed: {:?}",
            status
        ))
    }
}

pub(crate) fn read_helper_reg_string(value_name: &str) -> Option<String> {
    let key = open_hklm(HELPER_REG_SUBKEY, KEY_READ).ok()?;
    read_reg_sz(key.0, value_name).filter(|s| !s.trim().is_empty())
}

pub(crate) fn write_helper_reg_string(value_name: &str, value: &str) -> Result<(), String> {
    let key = create_hklm(HELPER_REG_SUBKEY, KEY_WRITE)?;
    write_reg_sz(key.0, value_name, value)
}

pub(crate) fn read_dirty_state(path: &str) -> Option<DirtyState> {
    let data = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<DirtyState>(data.trim_start_matches('\u{FEFF}')).ok()
}

fn validate_dirty_state_path(path: &str) -> Result<(), String> {
    let target = Path::new(path);
    if !target.is_absolute() {
        return Err(format!("dirty_state_path must be absolute: '{path}'"));
    }
    if target
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "dirty_state_path must not contain parent traversal: '{path}'"
        ));
    }
    let file_ok = target
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("dirty-state.json"));
    if !file_ok {
        return Err(format!(
            "dirty_state_path must point to dirty-state.json: '{path}'"
        ));
    }
    // Reject symlinks/reparse points on existing target to prevent SYSTEM overwrite tricks.
    if let Ok(meta) = std::fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing to write dirty-state.json through symlink: '{path}'"
            ));
        }
    }
    Ok(())
}

pub(crate) fn update_dirty_state(
    path: &str,
    mutate: impl FnOnce(&mut DirtyState),
) -> Result<(), String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    validate_dirty_state_path(trimmed)?;

    let mut state = read_dirty_state(trimmed).unwrap_or_default();
    mutate(&mut state);
    state.updated_at = Some(Utc::now().to_rfc3339());

    let target = Path::new(trimmed);
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create dirty-state directory: {e}"))?;
        }
    }

    let json = serde_json::to_string_pretty(&state)
        .map_err(|e| format!("Failed to serialize dirty-state.json: {e}"))?;

    let tmp_path = format!("{trimmed}.tmp.{}", std::process::id());
    std::fs::write(&tmp_path, json.as_bytes())
        .map_err(|e| format!("Failed to write temp dirty-state file: {e}"))?;
    let mut last_err = None;
    let mut committed = false;
    for attempt in 0..5 {
        match std::fs::rename(&tmp_path, target) {
            Ok(()) => {
                committed = true;
                break;
            }
            Err(e) => {
                last_err = Some(e);
                if attempt + 1 < 5 {
                    std::thread::sleep(std::time::Duration::from_millis(40));
                }
            }
        }
    }
    if !committed {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed to commit dirty-state.json: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_string())
        ));
    }

    if let Err(e) = write_helper_reg_string(REG_VAL_LAST_DIRTY_PATH, trimmed) {
        warn!("Could not persist LastDirtyStatePath in HKLM: {e}");
    }

    Ok(())
}

/// Enumerate all subkey names under a Registry key.
fn enum_subkeys(parent: HKEY) -> Vec<String> {
    let mut names = Vec::new();
    let mut index: u32 = 0;

    loop {
        let mut buf = vec![0u16; 260];
        let mut len = buf.len() as u32;
        let status = unsafe {
            RegEnumKeyExW(
                parent,
                index,
                PWSTR(buf.as_mut_ptr()),
                &mut len,
                None,
                PWSTR::null(),
                None,
                None,
            )
        };
        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        if status != ERROR_SUCCESS {
            break;
        }
        names.push(String::from_utf16_lossy(&buf[..len as usize]));
        index = index.saturating_add(1);
    }

    names
}

fn is_managed_nrpt_subkey(parent: HKEY, subkey_name: &str) -> bool {
    let wide = to_wide_null(subkey_name);
    let mut child = HKEY::default();
    let status = unsafe { RegOpenKeyExW(parent, PCWSTR(wide.as_ptr()), 0, KEY_READ, &mut child) };
    if status != ERROR_SUCCESS {
        return false;
    }
    let guard = RegKeyGuard(child);
    read_reg_sz(guard.0, "Comment")
        .map(|comment| comment.starts_with(NRPT_MANAGED_TAG))
        .unwrap_or(false)
}

/// Count currently active NRPT rules tagged with `Lark-NRPT-Managed`.
pub fn count_managed_rules() -> usize {
    let Ok(root) = open_hklm(NRPT_ROOT_SUBKEY, KEY_READ) else {
        return 0;
    };
    enum_subkeys(root.0)
        .into_iter()
        .filter(|name| is_managed_nrpt_subkey(root.0, name))
        .count()
}

/// Delete ONLY NRPT subkeys whose `Comment` starts with `Lark-NRPT-Managed`.
/// Corporate or OS-managed NRPT entries are never touched.
pub fn clear_managed_rules() -> Result<usize, String> {
    let root = match open_hklm(NRPT_ROOT_SUBKEY, KEY_ALL_ACCESS) {
        Ok(k) => k,
        Err(_) => {
            // Check if key simply does not exist yet.
            let wide = to_wide_null(NRPT_ROOT_SUBKEY);
            let mut tmp = HKEY::default();
            let status =
                unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(wide.as_ptr()), 0, KEY_READ, &mut tmp) };
            if status == ERROR_FILE_NOT_FOUND {
                return Ok(0);
            }
            if status == ERROR_SUCCESS {
                let _guard = RegKeyGuard(tmp);
            }
            return Err(format!(
                "Unable to open HKLM\\{NRPT_ROOT_SUBKEY} for cleanup (status: {:?})",
                status
            ));
        }
    };

    let subkeys = enum_subkeys(root.0);
    let mut removed = 0usize;

    for subkey in subkeys {
        if !is_managed_nrpt_subkey(root.0, &subkey) {
            continue;
        }
        let wide_sub = to_wide_null(&subkey);
        let status = unsafe { RegDeleteTreeW(root.0, PCWSTR(wide_sub.as_ptr())) };
        if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
            removed += 1;
        } else {
            return Err(format!(
                "Failed to delete managed NRPT subkey '{subkey}': {:?}",
                status
            ));
        }
    }

    if removed > 0 {
        info!("Removed {removed} Lark-managed NRPT rule(s)");
    }

    Ok(removed)
}

fn validate_namespace(ns: &str) -> Result<String, String> {
    let trimmed = ns.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err(format!("Invalid NRPT namespace length: '{trimmed}'"));
    }
    if trimmed.contains('\0')
        || trimmed.contains("..")
        || (trimmed != "." && trimmed.ends_with('.'))
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(format!("Invalid characters in NRPT namespace: '{trimmed}'"));
    }
    Ok(trimmed.to_string())
}

fn validate_dns_servers(servers: &[String]) -> Result<Vec<String>, String> {
    if servers.is_empty() {
        return Err("NRPT rule must specify at least one DNS server IP".to_string());
    }
    let mut out = Vec::with_capacity(servers.len());
    for raw in servers {
        let trimmed = raw.trim();
        let parsed: IpAddr = trimmed
            .parse()
            .map_err(|_| format!("Invalid DNS server IP address in NRPT rule: '{trimmed}'"))?;
        out.push(parsed.to_string());
    }
    Ok(out)
}

/// Apply or clear Lark-managed NRPT policy rules cleanly, flush DNS cache, and record dirty state.
pub fn apply_policy(req: &NrptPolicyRequest) -> Result<String, String> {
    // Validate ALL requested rules upfront BEFORE mutating or clearing active Registry entries.
    let mut validated = Vec::new();
    if req.enabled && !req.rules.is_empty() {
        validated.reserve(req.rules.len());
        for rule in &req.rules {
            let ns = validate_namespace(&rule.namespace)?;
            let servers = validate_dns_servers(&rule.dns_servers)?;
            validated.push((ns, servers));
        }
    }

    // Clear previous Lark-managed rules only after validation succeeded.
    let cleared = clear_managed_rules()?;

    let mut created = 0usize;
    if !validated.is_empty() {
        let _root = create_hklm(NRPT_ROOT_SUBKEY, KEY_ALL_ACCESS)?;

        for (idx, (ns, servers)) in validated.into_iter().enumerate() {
            let subkey_path = format!(r"{NRPT_ROOT_SUBKEY}\Lark-NRPT-{idx}");
            let write_res = (|| -> Result<(), String> {
                let subkey = create_hklm(&subkey_path, KEY_WRITE)?;
                // Write Name and GenericDNSServers BEFORE enabling ConfigOptions = 8 so Dnscache
                // never observes a half-populated NRPT rule (prevents Event ID 1023).
                write_reg_sz(subkey.0, "Comment", NRPT_MANAGED_TAG)?;
                write_reg_dword(subkey.0, "Version", 2u32)?;
                write_reg_multi_sz(subkey.0, "Name", &[ns.as_str()])?;
                write_reg_sz(subkey.0, "GenericDNSServers", &servers.join(";"))?;
                write_reg_dword(subkey.0, "ConfigOptions", 8u32)?;
                Ok(())
            })();
            if let Err(e) = write_res {
                let _ = clear_managed_rules();
                flush_dns_cache();
                return Err(e);
            }
            created += 1;
        }
    }

    flush_dns_cache();

    let active = created > 0;
    if !req.dirty_state_path.trim().is_empty() {
        if let Err(e) = update_dirty_state(&req.dirty_state_path, |st| {
            st.nrpt_active = active;
        }) {
            warn!("Failed to update dirty-state.json after NRPT change: {e}");
        }
    }

    Ok(format!(
        "NRPT policy applied (cleared={cleared}, created={created})"
    ))
}

/// Trigger Windows DNS client cache refresh cleanly with hidden window.
pub fn flush_dns_cache() {
    let result = Command::new("ipconfig")
        .arg("/flushdns")
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    match result {
        Ok(out) if out.status.success() => {
            info!("Flushed Windows DNS cache");
        }
        Ok(out) => {
            warn!(
                "ipconfig /flushdns exited with status {:?}: {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Err(e) => {
            warn!("Failed to invoke ipconfig /flushdns: {e}");
        }
    }
}
