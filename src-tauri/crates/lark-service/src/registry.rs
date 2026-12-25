//! Low-level Win32 HKLM registry helpers, RAII `HKEY` guard, and `System32` path resolution.
//! Owns the `HKLM\SOFTWARE\Lark\Helper` value name constants used across upgrades.

use std::path::PathBuf;

use tracing::warn;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD, REG_MULTI_SZ, REG_OPTION_NON_VOLATILE,
    REG_SAM_FLAGS, REG_SZ, REG_VALUE_TYPE,
};

use crate::error::{ServiceError, ServiceResult};

#[link(name = "kernel32")]
extern "system" {
    fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
}

pub(crate) const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const REG_SUBKEY_ENUM_INITIAL_LEN: usize = 260;
const SYSTEM_DIR_INITIAL_LEN: usize = 512;
const DEFAULT_WINDOWS_ROOT: &str = r"C:\Windows";
const SYSTEM32_DIR_NAME: &str = "System32";

/// Registry key storing Lark helper configuration (allowed caller SID/exe, last dirty-state path).
const LARK_REG_ROOT_SUBKEY: &str = r"SOFTWARE\Lark";
const HELPER_REG_SUBKEY: &str = r"SOFTWARE\Lark\Helper";

pub(crate) const REG_VAL_CALLER_SID: &str = "AllowedCallerSid";
pub(crate) const REG_VAL_CALLER_EXE: &str = "AllowedCallerExe";
pub(crate) const REG_VAL_LAST_DIRTY_PATH: &str = "LastDirtyStatePath";
// Keep exact HKLM registry value string for backwards compatibility across upgrades.
pub(crate) const REG_VAL_LAST_PROXIFYRE_CONFIG: &str = "LastProxifyreConfigPath";
pub(crate) const REG_VAL_PERSISTENT_KILL_SWITCH_STATE: &str = "PersistentKillSwitchState";
pub(crate) const REG_VAL_ORIG_UDP_OFFLOAD: &str = "OriginalUdpOffloadState";

/// RAII wrapper ensuring Win32 `HKEY` handles are always closed on drop.
pub(crate) struct RegKeyGuard(pub(crate) HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an owned Win32 registry handle opened by this guard.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

pub(crate) fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn open_hklm(subkey: &str, access: REG_SAM_FLAGS) -> ServiceResult<RegKeyGuard> {
    let wide = to_wide_null(subkey);
    let mut hkey = HKEY::default();
    // SAFETY: `wide` is null-terminated UTF-16 valid for the call and `&mut hkey` is writable.
    let status = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(wide.as_ptr()), 0, access, &mut hkey) };
    if status != ERROR_SUCCESS {
        return Err(ServiceError::Registry(format!(
            "RegOpenKeyExW(HKLM\\{subkey}) failed: {:?}",
            status
        )));
    }
    Ok(RegKeyGuard(hkey))
}

pub(crate) fn create_hklm(subkey: &str, access: REG_SAM_FLAGS) -> ServiceResult<RegKeyGuard> {
    let wide = to_wide_null(subkey);
    let mut hkey = HKEY::default();
    // SAFETY: `wide` is null-terminated UTF-16 valid for the call and `&mut hkey` is writable.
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
    if status != ERROR_SUCCESS {
        return Err(ServiceError::Registry(format!(
            "RegCreateKeyExW(HKLM\\{subkey}) failed: {:?}",
            status
        )));
    }
    Ok(RegKeyGuard(hkey))
}

pub(crate) fn read_reg_sz(hkey: HKEY, value_name: &str) -> Option<String> {
    let wide_name = to_wide_null(value_name);
    let mut value_type = REG_VALUE_TYPE::default();
    let mut byte_len: u32 = 0;

    // SAFETY: `hkey` is a valid open registry handle, `wide_name` is null-terminated UTF-16,
    // and passing `None` for the data buffer queries only the required byte length and type.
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
    // SAFETY: `buf` is allocated with `actual_len` writable bytes matching `buf.len() * 2`,
    // `hkey` is open, and `wide_name` is null-terminated UTF-16.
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

pub(crate) fn write_reg_sz(hkey: HKEY, value_name: &str, value: &str) -> ServiceResult<()> {
    let wide_name = to_wide_null(value_name);
    let wide_val = to_wide_null(value);
    // SAFETY: `hkey` is open with write access, `wide_name` and `wide_val` are null-terminated
    // UTF-16 buffers valid for the duration of the call.
    let status = unsafe {
        RegSetValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            0,
            REG_SZ,
            Some(u16_slice_as_bytes(&wide_val)),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(ServiceError::Registry(format!(
            "RegSetValueExW({value_name}) failed: {:?}",
            status
        )));
    }
    Ok(())
}

pub(crate) fn write_reg_multi_sz(hkey: HKEY, value_name: &str, values: &[&str]) -> ServiceResult<()> {
    let wide_name = to_wide_null(value_name);
    let wide_val = to_multi_sz_wide(values);
    // SAFETY: `hkey` is open with write access, `wide_name` is null-terminated UTF-16, and
    // `wide_val` is double-null-terminated `REG_MULTI_SZ` UTF-16 valid for the call.
    let status = unsafe {
        RegSetValueExW(
            hkey,
            PCWSTR(wide_name.as_ptr()),
            0,
            REG_MULTI_SZ,
            Some(u16_slice_as_bytes(&wide_val)),
        )
    };
    if status != ERROR_SUCCESS {
        return Err(ServiceError::Registry(format!(
            "RegSetValueExW({value_name}, REG_MULTI_SZ) failed: {:?}",
            status
        )));
    }
    Ok(())
}

pub(crate) fn write_reg_dword(hkey: HKEY, value_name: &str, value: u32) -> ServiceResult<()> {
    let wide_name = to_wide_null(value_name);
    let bytes = value.to_le_bytes();
    // SAFETY: `hkey` is open with write access, `wide_name` is null-terminated UTF-16, and
    // `bytes` is a 4-byte little-endian `REG_DWORD` slice valid for the call.
    let status = unsafe { RegSetValueExW(hkey, PCWSTR(wide_name.as_ptr()), 0, REG_DWORD, Some(&bytes)) };
    if status != ERROR_SUCCESS {
        return Err(ServiceError::Registry(format!(
            "RegSetValueExW({value_name}, REG_DWORD) failed: {:?}",
            status
        )));
    }
    Ok(())
}

/// Enumerate all subkey names under a Registry key.
pub(crate) fn enum_subkeys(parent: HKEY) -> Vec<String> {
    let mut names = Vec::new();
    let mut index: u32 = 0;

    loop {
        let mut buf = vec![0u16; REG_SUBKEY_ENUM_INITIAL_LEN];
        let mut len = buf.len() as u32;
        // SAFETY: `parent` is an open registry key handle, `buf` holds `len` writable `u16`
        // elements, and `RegEnumKeyExW` writes at most `len` UTF-16 code units.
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
        if status == ERROR_NO_MORE_ITEMS || status != ERROR_SUCCESS {
            break;
        }
        names.push(String::from_utf16_lossy(&buf[..len as usize]));
        index = index.saturating_add(1);
    }

    names
}

pub(crate) fn read_helper_reg_string(value_name: &str) -> Option<String> {
    let key = open_hklm(HELPER_REG_SUBKEY, KEY_READ).ok()?;
    read_reg_sz(key.0, value_name).filter(|s| !s.trim().is_empty())
}

pub(crate) fn write_helper_reg_string(value_name: &str, value: &str) -> ServiceResult<()> {
    let key = create_hklm(HELPER_REG_SUBKEY, KEY_WRITE)?;
    write_reg_sz(key.0, value_name, value)
}

pub(crate) fn delete_helper_reg_value(value_name: &str) {
    if let Ok(key) = open_hklm(HELPER_REG_SUBKEY, KEY_WRITE) {
        let wide_name = to_wide_null(value_name);
        // SAFETY: `key.0` is an open writable registry handle and `wide_name` is null-terminated UTF-16.
        let status = unsafe { RegDeleteValueW(key.0, PCWSTR(wide_name.as_ptr())) };
        if status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND {
            warn!("RegDeleteValueW({value_name}) returned {:?}", status);
        }
    }
}

pub(crate) fn delete_lark_registry_tree() {
    let wide = to_wide_null(LARK_REG_ROOT_SUBKEY);
    // SAFETY: `HKEY_LOCAL_MACHINE` is a predefined root handle and `wide` is null-terminated UTF-16.
    let status = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, PCWSTR(wide.as_ptr())) };
    if status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND {
        warn!("RegDeleteTreeW(HKLM\\{LARK_REG_ROOT_SUBKEY}) returned {:?}", status);
    }
}

/// Resolve an authoritative `<System32>\<exe_name>` path via `GetSystemDirectoryW`
/// so elevated command execution never relies on `%PATH%` or working-directory search.
pub(crate) fn system32_exe_path(exe_name: &str) -> PathBuf {
    let mut buf = vec![0u16; SYSTEM_DIR_INITIAL_LEN];
    // SAFETY: `buf` is a valid writable UTF-16 buffer of length `buf.len() as u32`.
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if (len as usize) < buf.len() {
        if len > 0 {
            return PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])).join(exe_name);
        }
    } else {
        buf.resize(len as usize + 1, 0);
        // SAFETY: `buf` was resized to hold the required UTF-16 code units plus null terminator.
        let len2 = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        if len2 > 0 && (len2 as usize) < buf.len() {
            return PathBuf::from(String::from_utf16_lossy(&buf[..len2 as usize])).join(exe_name);
        }
    }

    let windir = std::env::var("SystemRoot")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_WINDOWS_ROOT.to_string());
    PathBuf::from(windir).join(SYSTEM32_DIR_NAME).join(exe_name)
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
    // SAFETY: `slice` is a valid initialized `&[u16]`; viewing its raw bytes for Win32
    // `RegSetValueExW` has alignment 1 and exact byte length `size_of_val(slice)`.
    unsafe { std::slice::from_raw_parts(slice.as_ptr().cast::<u8>(), std::mem::size_of_val(slice)) }
}
