//! Bounded read-only helpers for querying `REG_SZ`, `REG_EXPAND_SZ`, and `REG_DWORD` registry values.

use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows::Win32::System::Registry::{
    RegOpenKeyExW, RegQueryValueExW, HKEY, KEY_QUERY_VALUE, REG_DWORD, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
};

use super::handles::RegKeyGuard;
use super::strings::to_wide_null;

const MAX_REG_STRING_BYTES: u32 = 64 * 1024;

/// Reads a `REG_SZ` or `REG_EXPAND_SZ` string value from the given registry key.
pub(crate) fn read_reg_string(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    let subkey_w = to_wide_null(subkey);
    let mut hkey = HKEY::default();
    // SAFETY: `root` is a valid predefined HKEY, `subkey_w` is NUL-terminated UTF-16.
    let open_err = unsafe { RegOpenKeyExW(root, PCWSTR(subkey_w.as_ptr()), 0, KEY_QUERY_VALUE, &mut hkey) };
    if open_err != ERROR_SUCCESS {
        return None;
    }
    let guard = RegKeyGuard(hkey);
    query_reg_string_from_key(guard.0, value_name).ok().flatten()
}

/// Reads a `REG_SZ` or `REG_EXPAND_SZ` string value from an already-opened key handle.
pub(crate) fn query_reg_string_from_key(hkey: HKEY, value_name: &str) -> Result<Option<String>, u32> {
    let value_w = to_wide_null(value_name);
    let mut value_type = REG_VALUE_TYPE::default();
    let mut data_len: u32 = 0;

    // SAFETY: `hkey` is open with `KEY_QUERY_VALUE`; passing `None` probes type and byte length.
    let probe = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(value_w.as_ptr()),
            None,
            Some(&mut value_type),
            None,
            Some(&mut data_len),
        )
    };
    if probe == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if probe != ERROR_SUCCESS {
        return Err(probe.0);
    }
    if (value_type != REG_SZ && value_type != REG_EXPAND_SZ) || !(2..=MAX_REG_STRING_BYTES).contains(&data_len) {
        return Ok(None);
    }

    let mut buf = vec![0u8; (data_len as usize) + 16];
    let mut buf_len = buf.len() as u32;
    // SAFETY: `buf` is writable and sized from the probed byte length plus slack.
    let read_err = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(value_w.as_ptr()),
            None,
            Some(&mut value_type),
            Some(buf.as_mut_ptr()),
            Some(&mut buf_len),
        )
    };
    if read_err == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if read_err != ERROR_SUCCESS {
        return Err(read_err.0);
    }

    let valid = &buf[..(buf_len as usize).min(buf.len())];
    let units: Vec<u16> = valid
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .take_while(|&u| u != 0)
        .collect();
    Ok(Some(String::from_utf16_lossy(&units)))
}

/// Reads a `REG_DWORD` value from an already-opened key handle.
pub(crate) fn query_reg_dword_from_key(hkey: HKEY, value_name: &str) -> Option<u32> {
    let value_w = to_wide_null(value_name);
    let mut value_type = REG_VALUE_TYPE::default();
    let mut val: u32 = 0;
    let mut len = std::mem::size_of::<u32>() as u32;
    // SAFETY: `hkey` is open with `KEY_QUERY_VALUE` and output buffer holds one `u32`.
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            PCWSTR(value_w.as_ptr()),
            None,
            Some(&mut value_type),
            Some((&mut val as *mut u32).cast::<u8>()),
            Some(&mut len),
        )
    };
    if rc == ERROR_SUCCESS && value_type == REG_DWORD {
        Some(val)
    } else {
        None
    }
}
