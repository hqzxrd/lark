//! Reads and clears the per-user Windows System Proxy setting in `HKCU\...\Internet Settings`.

use lark_core::error::AppResult;

/// Returns the configured Windows System Proxy (`ProxyServer`) when `ProxyEnable == 1`
/// in `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`.
pub fn read_windows_system_proxy() -> Option<String> {
    #[cfg(windows)]
    {
        win_proxy::read_windows_system_proxy()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Disables the global Windows System Proxy (`ProxyEnable = 0`) and notifies WinINET so
/// browsers and Electron apps immediately stop routing to a stale global proxy.
pub fn disable_windows_system_proxy() -> AppResult<()> {
    #[cfg(windows)]
    {
        win_proxy::disable_windows_system_proxy()
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

#[cfg(windows)]
mod win_proxy {
    use std::ffi::c_void;

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{
        RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_DWORD,
    };

    use crate::infra::win32::handles::RegKeyGuard;
    use crate::infra::win32::registry::{query_reg_dword_from_key, query_reg_string_from_key};
    use crate::infra::win32::strings::to_wide_null;
    use lark_core::error::{AppError, AppResult};

    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(
            h_internet: *mut c_void,
            dw_option: u32,
            lp_buffer: *mut c_void,
            dw_buffer_length: u32,
        ) -> i32;
    }

    const INTERNET_OPTION_REFRESH: u32 = 37;
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    const INTERNET_SETTINGS_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    const REG_VAL_PROXY_ENABLE: &str = "ProxyEnable";
    const REG_VAL_PROXY_SERVER: &str = "ProxyServer";

    pub fn read_windows_system_proxy() -> Option<String> {
        let subkey = to_wide_null(INTERNET_SETTINGS_SUBKEY);
        let mut hkey = HKEY::default();
        // SAFETY: Read-only HKCU registry open with NUL-terminated UTF-16 path.
        let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(subkey.as_ptr()), 0, KEY_READ, &mut hkey) };
        if status != ERROR_SUCCESS {
            return None;
        }
        let guard = RegKeyGuard(hkey);

        if query_reg_dword_from_key(guard.0, REG_VAL_PROXY_ENABLE).unwrap_or(0) == 0 {
            return None;
        }
        let text = query_reg_string_from_key(guard.0, REG_VAL_PROXY_SERVER)
            .ok()
            .flatten()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Some(text.unwrap_or_else(|| "enabled".to_string()))
    }

    pub fn disable_windows_system_proxy() -> AppResult<()> {
        let subkey = to_wide_null(INTERNET_SETTINGS_SUBKEY);
        let mut hkey = HKEY::default();
        // SAFETY: Open HKCU Internet Settings for write.
        let status = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(subkey.as_ptr()), 0, KEY_SET_VALUE, &mut hkey) };
        if status != ERROR_SUCCESS {
            return Err(AppError::Network(format!(
                "Failed to open Internet Settings registry key (code {})",
                status.0
            )));
        }
        let guard = RegKeyGuard(hkey);

        let enable_name = to_wide_null(REG_VAL_PROXY_ENABLE);
        let disabled: u32 = 0;
        let bytes = disabled.to_ne_bytes();
        // SAFETY: Writing 4-byte REG_DWORD `0` to `ProxyEnable`.
        let rc = unsafe { RegSetValueExW(guard.0, PCWSTR(enable_name.as_ptr()), 0, REG_DWORD, Some(&bytes)) };
        if rc != ERROR_SUCCESS {
            return Err(AppError::Network(format!(
                "Failed to disable Windows system proxy (code {})",
                rc.0
            )));
        }

        // Notify WinINET listeners so browsers/Electron apps refresh immediately.
        // SAFETY: Standard WinINET broadcast calls with NULL handle and NULL buffer.
        unsafe {
            let _ = InternetSetOptionW(
                std::ptr::null_mut(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                std::ptr::null_mut(),
                0,
            );
            let _ = InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_REFRESH, std::ptr::null_mut(), 0);
        }
        Ok(())
    }
}
