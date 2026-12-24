use crate::core::error::AppResult;

#[cfg(windows)]
const RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const VALUE_NAME: &str = "Lark";

/// Returns whether Lark is registered in `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
pub fn is_autostart_enabled() -> AppResult<bool> {
    #[cfg(windows)]
    {
        windows_impl::is_autostart_enabled()
    }
    #[cfg(not(windows))]
    {
        Ok(false)
    }
}

/// Enables or disables automatic startup for the current user via
/// `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` value `"Lark"`.
pub fn set_autostart(enabled: bool) -> AppResult<()> {
    #[cfg(windows)]
    {
        windows_impl::set_autostart(enabled)
    }
    #[cfg(not(windows))]
    {
        let _ = enabled;
        Err(crate::core::error::AppError::Storage(
            "Autostart registry management is only supported on Windows".to_string(),
        ))
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::os::windows::ffi::OsStrExt;

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_EXPAND_SZ,
        REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE,
    };

    use super::{RUN_KEY_PATH, VALUE_NAME};
    use crate::core::error::{AppError, AppResult};

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: `self.0` was successfully opened or created by `RegOpenKeyExW` or
                // `RegCreateKeyExW` and is owned exclusively by this guard.
                let _ = unsafe { RegCloseKey(self.0) };
            }
        }
    }

    fn to_wide_null(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn is_autostart_enabled() -> AppResult<bool> {
        let subkey_wide = to_wide_null(RUN_KEY_PATH);
        let value_wide = to_wide_null(VALUE_NAME);
        let mut hkey = HKEY::default();

        // SAFETY: `subkey_wide` is NUL-terminated UTF-16 and `hkey` receives the opened handle.
        let open_err = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey_wide.as_ptr()),
                0,
                KEY_QUERY_VALUE,
                &mut hkey,
            )
        };

        if open_err == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        if open_err != ERROR_SUCCESS {
            return Err(AppError::Storage(format!(
                "Failed to open HKCU Run registry key (Win32 error {})",
                open_err.0
            )));
        }
        let key_guard = RegKeyGuard(hkey);

        let mut value_type = REG_VALUE_TYPE::default();
        let mut data_len: u32 = 0;

        // SAFETY: Passing `None` for `lpdata` queries the required buffer size and value type.
        let query_err = unsafe {
            RegQueryValueExW(
                key_guard.0,
                PCWSTR(value_wide.as_ptr()),
                None,
                Some(&mut value_type),
                None,
                Some(&mut data_len),
            )
        };

        if query_err == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        if query_err != ERROR_SUCCESS {
            return Err(AppError::Storage(format!(
                "Failed to query autostart registry value '{}' (Win32 error {})",
                VALUE_NAME, query_err.0
            )));
        }

        let is_string_type = value_type == REG_SZ || value_type == REG_EXPAND_SZ;
        Ok(is_string_type && data_len > 2)
    }

    pub fn set_autostart(enabled: bool) -> AppResult<()> {
        let subkey_wide = to_wide_null(RUN_KEY_PATH);
        let value_wide = to_wide_null(VALUE_NAME);
        let mut hkey = HKEY::default();

        // SAFETY: `subkey_wide` is NUL-terminated UTF-16; `hkey` is wrapped in `RegKeyGuard`.
        let create_err = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey_wide.as_ptr()),
                0,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                None,
                &mut hkey,
                None,
            )
        };

        if create_err != ERROR_SUCCESS {
            return Err(AppError::Storage(format!(
                "Failed to open or create HKCU Run registry key (Win32 error {})",
                create_err.0
            )));
        }
        let key_guard = RegKeyGuard(hkey);

        if enabled {
            let exe = std::env::current_exe().map_err(|err| {
                AppError::Storage(format!(
                    "Failed to determine current executable path for autostart: {err}"
                ))
            })?;
            // Encode path losslessly as quoted UTF-16LE NUL-terminated string, stripping any
            // extended-length `\\?\` prefix that Windows Run key startup rejects.
            let mut raw_units: Vec<u16> = exe.as_os_str().encode_wide().collect();
            let ext_unc: [u16; 8] = [
                b'\\' as u16,
                b'\\' as u16,
                b'?' as u16,
                b'\\' as u16,
                b'U' as u16,
                b'N' as u16,
                b'C' as u16,
                b'\\' as u16,
            ];
            let ext_prefix: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];
            if raw_units.starts_with(&ext_unc) {
                let rest = raw_units[ext_unc.len()..].to_vec();
                raw_units = Vec::with_capacity(2 + rest.len());
                raw_units.push(b'\\' as u16);
                raw_units.push(b'\\' as u16);
                raw_units.extend_from_slice(&rest);
            } else if raw_units.starts_with(&ext_prefix) {
                raw_units = raw_units[ext_prefix.len()..].to_vec();
            }

            let mut data_wide = Vec::with_capacity(raw_units.len() + 3);
            data_wide.push(b'"' as u16);
            data_wide.extend_from_slice(&raw_units);
            data_wide.push(b'"' as u16);
            data_wide.push(0);

            let data_bytes: Vec<u8> = data_wide
                .iter()
                .flat_map(|unit| unit.to_le_bytes())
                .collect();

            // SAFETY: `value_wide` is NUL-terminated UTF-16 and `data_bytes` contains the
            // NUL-terminated UTF-16LE `REG_SZ` string payload.
            let set_err = unsafe {
                RegSetValueExW(
                    key_guard.0,
                    PCWSTR(value_wide.as_ptr()),
                    0,
                    REG_SZ,
                    Some(&data_bytes),
                )
            };

            if set_err != ERROR_SUCCESS {
                return Err(AppError::Storage(format!(
                    "Failed to write autostart registry value '{}' (Win32 error {})",
                    VALUE_NAME, set_err.0
                )));
            }
        } else {
            // SAFETY: `key_guard.0` is opened with `KEY_SET_VALUE` and `value_wide` is valid UTF-16.
            let del_err = unsafe { RegDeleteValueW(key_guard.0, PCWSTR(value_wide.as_ptr())) };
            if del_err != ERROR_SUCCESS && del_err != ERROR_FILE_NOT_FOUND {
                return Err(AppError::Storage(format!(
                    "Failed to delete autostart registry value '{}' (Win32 error {})",
                    VALUE_NAME, del_err.0
                )));
            }
        }

        Ok(())
    }
}
