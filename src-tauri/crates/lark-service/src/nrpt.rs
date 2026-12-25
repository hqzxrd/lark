use std::ffi::c_void;
use std::io::Write;
use std::net::IpAddr;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::Utc;
use lark_ipc::{
    DirtyState, NrptPolicyRequest, NRPT_MANAGED_TAG, NRPT_PROTECTED_DNS_TAG,
    NRPT_SCOPE_PROTECTED_DNS,
};
use tracing::{info, warn};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    GetLastError, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
};
use windows::Win32::Storage::FileSystem::{
    GetFileAttributesW, MoveFileExW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    INVALID_FILE_ATTRIBUTES, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW, RegOpenKeyExW,
    RegQueryValueExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ,
    KEY_WRITE, REG_DWORD, REG_MULTI_SZ, REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE,
};

#[link(name = "kernel32")]
extern "system" {
    fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
}

#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(
        h_algorithm: *mut c_void,
        pb_buffer: *mut u8,
        cb_buffer: u32,
        dw_flags: u32,
    ) -> i32;
}

const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Registry key storing Lark helper configuration (allowed caller SID/exe, last dirty-state path).
pub(crate) const LARK_REG_ROOT_SUBKEY: &str = r"SOFTWARE\Lark";
pub(crate) const HELPER_REG_SUBKEY: &str = r"SOFTWARE\Lark\Helper";
pub(crate) const REG_VAL_CALLER_SID: &str = "AllowedCallerSid";
pub(crate) const REG_VAL_CALLER_EXE: &str = "AllowedCallerExe";
pub(crate) const REG_VAL_LAST_DIRTY_PATH: &str = "LastDirtyStatePath";
pub(crate) const REG_VAL_LAST_PROXIFYRE_CFG: &str = "LastProxifyreConfigPath";
pub(crate) const REG_VAL_PERSISTENT_KS_STATE: &str = "PersistentKillSwitchState";
pub(crate) const REG_VAL_ORIG_UDP_OFFLOAD: &str = "OriginalUdpOffloadState";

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

pub(crate) fn delete_helper_reg_value(value_name: &str) {
    if let Ok(key) = open_hklm(HELPER_REG_SUBKEY, KEY_WRITE) {
        let wide_name = to_wide_null(value_name);
        let _ = unsafe { RegDeleteValueW(key.0, PCWSTR(wide_name.as_ptr())) };
    }
}

pub(crate) fn delete_lark_registry_tree() {
    let wide = to_wide_null(LARK_REG_ROOT_SUBKEY);
    let status = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, PCWSTR(wide.as_ptr())) };
    if status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND {
        warn!(
            "RegDeleteTreeW(HKLM\\{LARK_REG_ROOT_SUBKEY}) returned {:?}",
            status
        );
    }
}

/// Resolve an authoritative `<System32>\<exe_name>` path via `GetSystemDirectoryW`
/// so elevated command execution never relies on `%PATH%` or working-directory search.
pub(crate) fn system32_exe_path(exe_name: &str) -> PathBuf {
    let mut buf = vec![0u16; 512];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if len as usize >= buf.len() {
        buf.resize(len as usize + 1, 0);
        let len2 = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        if len2 > 0 && (len2 as usize) < buf.len() {
            return PathBuf::from(String::from_utf16_lossy(&buf[..len2 as usize])).join(exe_name);
        }
    } else if len > 0 {
        return PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])).join(exe_name);
    }

    let windir = std::env::var("SystemRoot")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\Windows".to_string());
    PathBuf::from(windir).join("System32").join(exe_name)
}

/// Check whether `path` currently exists with `FILE_ATTRIBUTE_REPARSE_POINT` (NTFS junction,
/// symlink, mount point, or any custom reparse tag). Non-existent paths return `Ok(false)`.
pub(crate) fn path_has_reparse_point(path: &Path) -> Result<bool, String> {
    let raw = path.to_string_lossy();
    let check_str = if raw.len() == 2 && raw.as_bytes()[1] == b':' {
        format!(r"{raw}\")
    } else {
        raw.into_owned()
    };
    let wide = to_wide_null(&check_str);
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        let err = unsafe { GetLastError() };
        if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
            return Ok(false);
        }
        return Err(format!(
            "GetFileAttributesW('{}') failed: {:?}",
            path.display(),
            err
        ));
    }
    Ok((attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0)
}

/// Walk `target` and EVERY existing ancestor directory, rejecting any `FILE_ATTRIBUTE_REPARSE_POINT`.
pub(crate) fn reject_reparse_points_in_ancestors(target: &Path) -> Result<(), String> {
    for ancestor in target.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if path_has_reparse_point(ancestor)? {
            return Err(format!(
                "Refusing path '{}' because '{}' is a reparse point (junction/symlink)",
                target.display(),
                ancestor.display()
            ));
        }
    }
    Ok(())
}

pub(crate) fn random_hex_128() -> String {
    static FALLBACK_SEQ: AtomicU64 = AtomicU64::new(1);
    let mut bytes = [0u8; 16];
    let nt_status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if nt_status != 0 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = FALLBACK_SEQ.fetch_add(1, Ordering::Relaxed) as u128;
        let pid = (std::process::id() as u128) << 64;
        let addr_entropy = (&bytes as *const _ as usize) as u128;
        let mixed = nanos ^ pid ^ (seq.wrapping_mul(0x9E37_79B9_7F4A_7C15_u128)) ^ addr_entropy;
        bytes = mixed.to_le_bytes();
    }
    let val = u128::from_le_bytes(bytes);
    format!("{val:032x}")
}

/// Atomically write `bytes` to `target` using an unpredictable 128-bit temp file opened with
/// `create_new(true)` + `FILE_FLAG_OPEN_REPARSE_POINT`, verifying no ancestor is a reparse point
/// before and after directory creation and right before `MoveFileExW`.
pub(crate) fn write_file_atomic_secure(target: &Path, bytes: &[u8]) -> Result<(), String> {
    reject_reparse_points_in_ancestors(target)?;

    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Failed to create parent directory '{}': {e}",
                    parent.display()
                )
            })?;
        }
    }

    reject_reparse_points_in_ancestors(target)?;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("Target path has no valid UTF-8 file name: '{}'", target.display()))?;
    let token = random_hex_128();
    let tmp_path = target.with_file_name(format!(".{file_name}.tmp.{token}"));

    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(&tmp_path)
            .map_err(|e| {
                format!(
                    "Failed to exclusively create temp file '{}': {e}",
                    tmp_path.display()
                )
            })?;
        if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!(
                "Failed to write/flush temp file '{}': {e}",
                tmp_path.display()
            ));
        }
    }

    let tmp_str = tmp_path
        .to_str()
        .ok_or_else(|| "Temp file path is not valid UTF-8".to_string())?;
    let dst_str = target
        .to_str()
        .ok_or_else(|| "Target file path is not valid UTF-8".to_string())?;
    let tmp_w = to_wide_null(tmp_str);
    let dst_w = to_wide_null(dst_str);

    let mut last_err = None;
    for attempt in 0..5 {
        if let Err(e) = reject_reparse_points_in_ancestors(target) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        match unsafe {
            MoveFileExW(
                PCWSTR(tmp_w.as_ptr()),
                PCWSTR(dst_w.as_ptr()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        } {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if attempt + 1 < 5 {
                    std::thread::sleep(std::time::Duration::from_millis(40));
                }
            }
        }
    }

    let _ = std::fs::remove_file(&tmp_path);
    Err(format!(
        "Failed to atomically commit '{}': {}",
        target.display(),
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".to_string())
    ))
}

pub(crate) fn read_dirty_state(path: &str) -> Option<DirtyState> {
    let trimmed = path.trim();
    validate_dirty_state_path(trimmed).ok()?;
    let data = std::fs::read_to_string(trimmed).ok()?;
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
    // Reject symlinks/junctions/reparse points on target AND every existing ancestor directory.
    reject_reparse_points_in_ancestors(target)?;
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
    let json = serde_json::to_string_pretty(&state)
        .map_err(|e| format!("Failed to serialize dirty-state.json: {e}"))?;

    write_file_atomic_secure(target, json.as_bytes())?;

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

#[derive(Default)]
struct ScopedNrptCache {
    module_rules: Vec<(String, Vec<String>)>,
    protected_dns_rules: Vec<(String, Vec<String>)>,
    generation: u64,
}

fn scoped_nrpt_cache() -> &'static Mutex<ScopedNrptCache> {
    static CACHE: OnceLock<Mutex<ScopedNrptCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(ScopedNrptCache::default()))
}

fn is_protected_dns_scope(scope: Option<&str>) -> bool {
    scope.is_some_and(|s| s.trim().eq_ignore_ascii_case(NRPT_SCOPE_PROTECTED_DNS))
}

/// Delete ONLY NRPT subkeys whose `Comment` starts with `Lark-NRPT-Managed`
/// (covering both optional module NRPT rules and base Protected DNS NRPT rules),
/// and reset in-memory scoped NRPT state.
pub fn clear_managed_rules() -> Result<usize, String> {
    if let Ok(mut cache) = scoped_nrpt_cache().lock() {
        cache.module_rules.clear();
        cache.protected_dns_rules.clear();
    }
    clear_managed_registry_subkeys()
}

fn clear_managed_registry_subkeys() -> Result<usize, String> {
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

fn compose_scoped_nrpt_plan_with_gen(
    module_rules: &[(String, Vec<String>)],
    protected_dns_rules: &[(String, Vec<String>)],
    generation: Option<u64>,
) -> Vec<(String, String, &'static str, String, Vec<String>)> {
    let protected_has_catch_all = protected_dns_rules.iter().any(|(ns, _)| ns == ".");
    let mut plan = Vec::with_capacity(module_rules.len() + protected_dns_rules.len());

    for (idx, (ns, servers)) in module_rules.iter().enumerate() {
        if protected_has_catch_all && ns == "." {
            // Suppress module catch-all while Protected DNS owns `.` -> `127.0.0.1`
            // so Dnscache never evaluates two competing `.` NRPT rules.
            continue;
        }
        let subkey_name = match generation {
            Some(g) => format!("Lark-NRPT-g{g}-{idx}"),
            None => format!("Lark-NRPT-{idx}"),
        };
        plan.push((
            format!(r"{NRPT_ROOT_SUBKEY}\{subkey_name}"),
            subkey_name,
            NRPT_MANAGED_TAG,
            ns.clone(),
            servers.clone(),
        ));
    }
    for (idx, (ns, servers)) in protected_dns_rules.iter().enumerate() {
        let subkey_name = match generation {
            Some(g) => format!("Lark-NRPT-ProtectedDns-g{g}-{idx}"),
            None => format!("Lark-NRPT-ProtectedDns-{idx}"),
        };
        plan.push((
            format!(r"{NRPT_ROOT_SUBKEY}\{subkey_name}"),
            subkey_name,
            NRPT_PROTECTED_DNS_TAG,
            ns.clone(),
            servers.clone(),
        ));
    }
    plan
}

#[cfg(test)]
fn compose_scoped_nrpt_plan(
    module_rules: &[(String, Vec<String>)],
    protected_dns_rules: &[(String, Vec<String>)],
) -> Vec<(String, &'static str, String, Vec<String>)> {
    compose_scoped_nrpt_plan_with_gen(module_rules, protected_dns_rules, None)
        .into_iter()
        .map(|(path, _name, tag, ns, servers)| (path, tag, ns, servers))
        .collect()
}

fn delete_named_nrpt_subkeys(subkey_names: &[String]) -> Result<usize, String> {
    if subkey_names.is_empty() {
        return Ok(0);
    }
    let root = match open_hklm(NRPT_ROOT_SUBKEY, KEY_ALL_ACCESS) {
        Ok(k) => k,
        Err(_) => {
            let wide = to_wide_null(NRPT_ROOT_SUBKEY);
            let mut tmp = HKEY::default();
            let status = unsafe {
                RegOpenKeyExW(
                    HKEY_LOCAL_MACHINE,
                    PCWSTR(wide.as_ptr()),
                    0,
                    KEY_READ,
                    &mut tmp,
                )
            };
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

    let mut removed = 0usize;
    for subkey in subkey_names {
        let wide_sub = to_wide_null(subkey);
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
    Ok(removed)
}

fn list_managed_nrpt_subkeys() -> Vec<String> {
    let Ok(root) = open_hklm(NRPT_ROOT_SUBKEY, KEY_READ) else {
        return Vec::new();
    };
    enum_subkeys(root.0)
        .into_iter()
        .filter(|name| is_managed_nrpt_subkey(root.0, name))
        .collect()
}

/// Apply or clear Lark-managed NRPT policy rules cleanly, composing optional module rules
/// (`scope = None` / `"module"`) with base Protected DNS rules (`scope = Some("protected-dns")`)
/// without clobbering or creating duplicate `"."` catch-all rules in Windows `Dnscache`.
///
/// Writes new generation-tagged subkeys BEFORE deleting obsolete managed subkeys so `Dnscache`
/// never observes a zero-rule DNS leak window, and rolls back ONLY the newly staged subkeys +
/// failing scope cache on write error (preserving the unaffected scope).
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

    let is_protected = is_protected_dns_scope(req.scope.as_deref());

    let (prev_scope_rules, render_plan) = {
        let mut cache = scoped_nrpt_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        cache.generation = cache.generation.wrapping_add(1);
        let gen = cache.generation;
        let prev = if is_protected {
            std::mem::replace(&mut cache.protected_dns_rules, validated)
        } else {
            std::mem::replace(&mut cache.module_rules, validated)
        };
        let plan =
            compose_scoped_nrpt_plan_with_gen(&cache.module_rules, &cache.protected_dns_rules, Some(gen));
        (prev, plan)
    };

    let existing_before = list_managed_nrpt_subkeys();

    let mut created_names: Vec<String> = Vec::with_capacity(render_plan.len());
    if !render_plan.is_empty() {
        if let Err(e) = create_hklm(NRPT_ROOT_SUBKEY, KEY_ALL_ACCESS) {
            let mut cache = scoped_nrpt_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if is_protected {
                cache.protected_dns_rules = prev_scope_rules;
            } else {
                cache.module_rules = prev_scope_rules;
            }
            return Err(e);
        }

        for (subkey_path, subkey_name, comment_tag, ns, servers) in render_plan {
            let write_res = (|| -> Result<(), String> {
                let subkey = create_hklm(&subkey_path, KEY_WRITE)?;
                // Write Name and GenericDNSServers BEFORE enabling ConfigOptions = 8 so Dnscache
                // never observes a half-populated NRPT rule (prevents Event ID 1023).
                write_reg_sz(subkey.0, "Comment", comment_tag)?;
                write_reg_dword(subkey.0, "Version", 2u32)?;
                write_reg_multi_sz(subkey.0, "Name", &[ns.as_str()])?;
                write_reg_sz(subkey.0, "GenericDNSServers", &servers.join(";"))?;
                write_reg_dword(subkey.0, "ConfigOptions", 8u32)?;
                Ok(())
            })();
            if let Err(e) = write_res {
                // Clean up ONLY the partially staged new subkeys and restore ONLY the failing scope's
                // cached rules — never wipe the other scope's live NRPT rules.
                created_names.push(subkey_name);
                let _ = delete_named_nrpt_subkeys(&created_names);
                let mut cache = scoped_nrpt_cache()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if is_protected {
                    cache.protected_dns_rules = prev_scope_rules;
                } else {
                    cache.module_rules = prev_scope_rules;
                }
                flush_dns_cache();
                return Err(e);
            }
            created_names.push(subkey_name);
        }
    }

    let obsolete: Vec<String> = existing_before
        .into_iter()
        .filter(|old| !created_names.iter().any(|n| n.eq_ignore_ascii_case(old)))
        .collect();
    let cleared = delete_named_nrpt_subkeys(&obsolete)?;
    let created = created_names.len();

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
    let ipconfig_exe = system32_exe_path("ipconfig.exe");
    let result = Command::new(ipconfig_exe)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_hex_128_produces_distinct_32_char_tokens() {
        let a = random_hex_128();
        let b = random_hex_128();
        assert_eq!(a.len(), 32);
        assert_eq!(b.len(), 32);
        assert_ne!(a, b);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn rejects_dirty_state_junction_ancestors_and_commits_clean_paths() {
        let base = std::env::temp_dir().join(format!("lark_nrpt_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let real_dir = base.join("real_target");
        let junction_dir = base.join("junction_runtime");
        std::fs::create_dir_all(&real_dir).unwrap();

        let clean_dirty = real_dir.join("dirty-state.json");
        write_file_atomic_secure(&clean_dirty, br#"{"nrptActive":true,"interceptorActive":false}"#)
            .expect("atomic write on real directory must succeed");
        let loaded = read_dirty_state(clean_dirty.to_str().unwrap()).expect("must read clean dirty-state");
        assert!(loaded.nrpt_active);

        // Create an unprivileged NTFS directory junction and verify ancestor reparse detection rejects it.
        let mklink = Command::new("cmd.exe")
            .args([
                "/C",
                "mklink",
                "/J",
                junction_dir.to_str().unwrap(),
                real_dir.to_str().unwrap(),
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output();

        if mklink.is_ok_and(|o| o.status.success()) {
            let poisoned = junction_dir.join("nested").join("dirty-state.json");
            let err = validate_dirty_state_path(poisoned.to_str().unwrap());
            assert!(
                err.is_err(),
                "expected NTFS junction ancestor to be rejected: {poisoned:?}"
            );
            assert!(
                read_dirty_state(junction_dir.join("dirty-state.json").to_str().unwrap()).is_none(),
                "read_dirty_state must refuse reading through junction ancestor"
            );
            let _ = std::fs::remove_dir(&junction_dir);
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn composes_module_and_protected_dns_nrpt_without_duplicate_catch_all() {
        let module_rules = vec![
            (".".to_string(), vec!["192.168.1.1".to_string()]),
            (".corp.internal".to_string(), vec!["10.10.0.53".to_string()]),
        ];
        let protected_rules = vec![(".".to_string(), vec!["127.0.0.1".to_string()])];

        let both = compose_scoped_nrpt_plan(&module_rules, &protected_rules);
        assert_eq!(both.len(), 2);
        // Module domain suffix stays pinned to module DNS with NRPT_MANAGED_TAG:
        assert_eq!(both[0].1, NRPT_MANAGED_TAG);
        assert_eq!(both[0].2, ".corp.internal");
        assert_eq!(both[0].3, vec!["10.10.0.53"]);
        // Catch-all `.` is owned solely by Protected DNS (`127.0.0.1`) with NRPT_PROTECTED_DNS_TAG:
        assert_eq!(both[1].1, NRPT_PROTECTED_DNS_TAG);
        assert_eq!(both[1].2, ".");
        assert_eq!(both[1].3, vec!["127.0.0.1"]);

        // Once Protected DNS disconnects (`protected_rules = []`), module catch-all `.` is restored!
        let restored = compose_scoped_nrpt_plan(&module_rules, &[]);
        assert_eq!(restored.len(), 2);
        assert_eq!(restored[0].2, ".");
        assert_eq!(restored[0].3, vec!["192.168.1.1"]);
        assert_eq!(restored[1].2, ".corp.internal");
    }
}
