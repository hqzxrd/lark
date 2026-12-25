/// Ensures only a single `lark.exe` instance runs per Windows user session.
/// When a second instance is launched, it signals the primary instance via a session-local
/// Win32 named event so the primary instance restores and focuses its own Tauri window
/// (keeping `tao`'s `WindowFlags::VISIBLE` synchronized and preserving maximized state).
pub struct SingleInstanceGuard {
    #[cfg(windows)]
    mutex_handle: windows::Win32::Foundation::HANDLE,
    #[cfg(windows)]
    event_handle: Option<usize>,
    #[cfg(windows)]
    event_name: String,
    #[cfg(windows)]
    is_custom_mutex: bool,
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if let Some(raw) = self.event_handle.take() {
            let h = windows::Win32::Foundation::HANDLE(raw as *mut core::ffi::c_void);
            if !h.is_invalid() && !h.0.is_null() {
                unsafe {
                    let _ = windows::Win32::Foundation::CloseHandle(h);
                }
            }
        }
        if !self.mutex_handle.is_invalid() && !self.mutex_handle.0.is_null() {
            // SAFETY: Handle was created by `CreateMutexW`.
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(self.mutex_handle);
            }
        }
    }
}

/// `Send`-safe handle used inside Tauri's `.setup()` to spawn the show-event listener
/// while keeping `SingleInstanceGuard` (and its Win32 mutex handle) alive for the full lifetime of `run()`.
pub struct FocusListenerConfig {
    #[cfg(windows)]
    event_handle: Option<usize>,
    #[cfg(windows)]
    event_name: String,
    #[cfg(windows)]
    is_custom_mutex: bool,
}

#[cfg(windows)]
impl Drop for FocusListenerConfig {
    fn drop(&mut self) {
        if let Some(raw) = self.event_handle.take() {
            let h = windows::Win32::Foundation::HANDLE(raw as *mut core::ffi::c_void);
            if !h.is_invalid() && !h.0.is_null() {
                unsafe {
                    let _ = windows::Win32::Foundation::CloseHandle(h);
                }
            }
        }
    }
}

impl FocusListenerConfig {
    pub fn start(mut self, app_handle: tauri::AppHandle) {
        #[cfg(windows)]
        {
            if self.is_custom_mutex {
                return;
            }
            let precreated = self.event_handle.take();
            let event_name = std::mem::take(&mut self.event_name);
            windows_impl::spawn_show_event_listener(precreated, event_name, app_handle);
        }
        #[cfg(not(windows))]
        {
            let _ = (&mut self, app_handle);
        }
    }
}

impl SingleInstanceGuard {
    /// Extract a `Send`-safe listener config (taking ownership of the pre-created activation
    /// event handle) so `SingleInstanceGuard` keeps the Win32 mutex alive in `run()`.
    pub fn take_focus_listener(&mut self) -> FocusListenerConfig {
        #[cfg(windows)]
        {
            FocusListenerConfig {
                event_handle: self.event_handle.take(),
                event_name: self.event_name.clone(),
                is_custom_mutex: self.is_custom_mutex,
            }
        }
        #[cfg(not(windows))]
        {
            FocusListenerConfig {}
        }
    }
}

pub fn acquire_or_focus_existing() -> Option<SingleInstanceGuard> {
    #[cfg(windows)]
    {
        windows_impl::acquire_or_focus_existing()
    }
    #[cfg(not(windows))]
    {
        Some(SingleInstanceGuard {})
    }
}

#[cfg(windows)]
mod windows_impl {
    use core::ffi::c_void;

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, HANDLE,
        WAIT_OBJECT_0, WIN32_ERROR,
    };
    use windows::Win32::Security::{
        GetTokenInformation, TokenUser, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::System::Threading::{
        CreateEventW, CreateMutexW, GetCurrentProcess, OpenEventW, OpenProcessToken, SetEvent,
        WaitForSingleObject, EVENT_MODIFY_STATE, INFINITE,
    };
    use windows::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow;

    use super::SingleInstanceGuard;

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    const DEFAULT_MUTEX_NAME: &str = "Local\\LarkDesktopClientSingleInstanceV1";
    const ASFW_ANY: u32 = u32::MAX;
    const SDDL_REVISION_1: u32 = 1;

    pub(super) struct LocalAllocGuard(*mut c_void);

    impl Drop for LocalAllocGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Memory was allocated by Win32 SDDL/SID conversion APIs via `LocalAlloc`.
                unsafe {
                    let _ = LocalFree(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0.0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct OwnedEventHandle(usize);

    impl Drop for OwnedEventHandle {
        fn drop(&mut self) {
            let h = HANDLE(self.0 as *mut c_void);
            if !h.is_invalid() && !h.0.is_null() {
                unsafe {
                    let _ = CloseHandle(h);
                }
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn effective_mutex_name() -> (String, bool) {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Ok(custom) = std::env::var("LARK_SINGLE_INSTANCE_MUTEX") {
            let trimmed = custom.trim();
            if !trimmed.is_empty() {
                return (trimmed.to_string(), true);
            }
        }
        (DEFAULT_MUTEX_NAME.to_string(), false)
    }

    fn current_user_sid_string() -> Option<String> {
        let mut token = HANDLE::default();
        // SAFETY: Querying our own process token with `TOKEN_QUERY`.
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.ok()?;
        let _token_guard = HandleGuard(token);

        let mut needed: u32 = 0;
        let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
        if needed == 0 || needed > 64 * 1024 {
            return None;
        }

        let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
        let mut aligned = vec![0u64; words];
        let cap = (words * std::mem::size_of::<u64>()) as u32;
        unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                Some(aligned.as_mut_ptr() as *mut c_void),
                cap,
                &mut needed,
            )
        }
        .ok()?;

        if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
            return None;
        }
        // SAFETY: `aligned` is 8-byte aligned and populated by `GetTokenInformation(TokenUser)`.
        let sid_ptr = unsafe { (*(aligned.as_ptr() as *const TOKEN_USER)).User.Sid.0 };
        if sid_ptr.is_null() {
            return None;
        }

        let mut str_sid_ptr: *mut u16 = std::ptr::null_mut();
        // SAFETY: `sid_ptr` points into live `aligned`; `str_sid_ptr` is freed via `LocalFree`.
        let ok = unsafe { ConvertSidToStringSidW(sid_ptr, &mut str_sid_ptr) };
        if ok == 0 || str_sid_ptr.is_null() {
            return None;
        }
        let _sid_mem = LocalAllocGuard(str_sid_ptr as *mut c_void);

        let mut len = 0usize;
        // SAFETY: `ConvertSidToStringSidW` returns a NUL-terminated UTF-16 string.
        unsafe {
            while len < 256 && *str_sid_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(str_sid_ptr, len);
            let sid = String::from_utf16_lossy(slice);
            if sid.starts_with("S-1-")
                && sid
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                Some(sid)
            } else {
                None
            }
        }
    }

    pub(super) fn build_show_event_security_descriptor() -> Option<LocalAllocGuard> {
        let user_sid = current_user_sid_string()?;
        // Grant SY and BA full access, grant current user's SID `SYNCHRONIZE | EVENT_MODIFY_STATE`
        // (`0x00100002`), and set Medium Mandatory Label (`S:(ML;;NW;;;ME)`) so a non-elevated
        // second launch can signal an elevated primary instance minimized to tray.
        let sddl =
            format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100002;;;{user_sid})S:(ML;;NW;;;ME)");
        let sddl_wide = to_wide_null(&sddl);
        let mut sd_ptr: *mut c_void = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_wide.as_ptr(),
                SDDL_REVISION_1,
                &mut sd_ptr,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || sd_ptr.is_null() {
            return None;
        }
        Some(LocalAllocGuard(sd_ptr))
    }

    pub(super) fn create_show_event(event_name: &str) -> Option<usize> {
        let wide = to_wide_null(event_name);
        let sd_guard = build_show_event_security_descriptor();
        // Auto-reset event (`manual_reset = false`, `initial_state = false`).
        let ev = if let Some(ref sd) = sd_guard {
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.0,
                bInheritHandle: false.into(),
            };
            unsafe { CreateEventW(Some(&sa), false, false, PCWSTR(wide.as_ptr())) }
                .or_else(|_| unsafe { CreateEventW(None, false, false, PCWSTR(wide.as_ptr())) })
                .ok()?
        } else {
            unsafe { CreateEventW(None, false, false, PCWSTR(wide.as_ptr())) }.ok()?
        };
        if ev.is_invalid() || ev.0.is_null() {
            return None;
        }
        Some(ev.0 as usize)
    }

    pub fn acquire_or_focus_existing() -> Option<SingleInstanceGuard> {
        let (mutex_name, is_custom_mutex) = effective_mutex_name();
        let event_name = format!("{mutex_name}_ShowEvent");
        let name = to_wide_null(&mutex_name);

        // SAFETY: Valid NUL-terminated UTF-16 mutex name.
        let handle = match unsafe { CreateMutexW(None, false, PCWSTR(name.as_ptr())) } {
            Ok(h) if !h.is_invalid() && !h.0.is_null() => h,
            Err(e) => {
                let err = WIN32_ERROR::from_error(&e).unwrap_or_else(|| unsafe { GetLastError() });
                // If an elevated primary instance owns the mutex, a non-elevated second launch
                // receives ERROR_ACCESS_DENIED — treat it as an existing instance rather than failing open.
                if err == ERROR_ACCESS_DENIED {
                    if !is_custom_mutex {
                        signal_existing_instance(&event_name);
                    }
                    return None;
                }
                return Some(SingleInstanceGuard {
                    mutex_handle: HANDLE::default(),
                    event_handle: None,
                    event_name,
                    is_custom_mutex,
                });
            }
            _ => {
                return Some(SingleInstanceGuard {
                    mutex_handle: HANDLE::default(),
                    event_handle: None,
                    event_name,
                    is_custom_mutex,
                });
            }
        };

        // SAFETY: Checked immediately after `CreateMutexW`.
        let last_err = unsafe { GetLastError() };
        if last_err == ERROR_ALREADY_EXISTS {
            // SAFETY: Close duplicate mutex handle before signaling primary window.
            unsafe {
                let _ = CloseHandle(handle);
            }
            if !is_custom_mutex {
                signal_existing_instance(&event_name);
            }
            return None;
        }

        // Create the activation event immediately after acquiring the mutex so a rapid
        // second launch before Tauri's `.setup()` finishes still latches the signal.
        let event_handle = if !is_custom_mutex {
            create_show_event(&event_name)
        } else {
            None
        };

        Some(SingleInstanceGuard {
            mutex_handle: handle,
            event_handle,
            event_name,
            is_custom_mutex,
        })
    }

    pub(super) fn signal_existing_instance(event_name: &str) {
        // Grant the existing process foreground-window focus permission before signaling it.
        unsafe {
            let _ = AllowSetForegroundWindow(ASFW_ANY);
        }
        let wide = to_wide_null(event_name);
        if let Ok(ev) = unsafe { OpenEventW(EVENT_MODIFY_STATE, false, PCWSTR(wide.as_ptr())) } {
            if !ev.is_invalid() && !ev.0.is_null() {
                unsafe {
                    let _ = SetEvent(ev);
                    let _ = CloseHandle(ev);
                }
            }
        }
    }

    pub fn spawn_show_event_listener(
        precreated_event: Option<usize>,
        event_name: String,
        app_handle: tauri::AppHandle,
    ) {
        // Wrap precreated handle in RAII `OwnedEventHandle` before spawning so even if
        // `Builder::spawn` fails (`Err`), dropping the closure closes the Win32 event handle.
        let precreated_guard = precreated_event.map(OwnedEventHandle);
        let _ = std::thread::Builder::new()
            .name("lark-single-instance".to_string())
            .spawn(move || {
                let Some(ev_guard) = precreated_guard
                    .or_else(|| create_show_event(&event_name).map(OwnedEventHandle))
                else {
                    return;
                };
                let ev = HANDLE(ev_guard.0 as *mut c_void);
                if ev.is_invalid() || ev.0.is_null() {
                    return;
                }

                loop {
                    let wait = unsafe { WaitForSingleObject(ev, INFINITE) };
                    if wait != WAIT_OBJECT_0 {
                        break;
                    }
                    let handle_for_main = app_handle.clone();
                    let _ = app_handle.run_on_main_thread(move || {
                        crate::app::tray::show_main_window(&handle_for_main);
                    });
                }
            });
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::windows_impl::{
        build_show_event_security_descriptor, create_show_event, signal_existing_instance,
    };
    use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::WaitForSingleObject;

    #[test]
    fn creates_show_event_with_medium_il_sddl_and_signals_it() {
        assert!(
            build_show_event_security_descriptor().is_some(),
            "SDDL security descriptor for single-instance show event must build cleanly"
        );
        let name = format!(
            "Local\\LarkSingleInstanceTestEvent_{}",
            std::process::id()
        );
        let raw = create_show_event(&name).expect("create show event");
        let h = HANDLE(raw as *mut core::ffi::c_void);
        signal_existing_instance(&name);
        let wait = unsafe { WaitForSingleObject(h, 500) };
        unsafe {
            let _ = CloseHandle(h);
        }
        assert_eq!(wait, WAIT_OBJECT_0);
    }
}
