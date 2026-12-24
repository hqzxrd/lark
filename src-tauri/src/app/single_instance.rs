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
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, HANDLE,
        WAIT_OBJECT_0, WIN32_ERROR,
    };
    use windows::Win32::System::Threading::{
        CreateEventW, CreateMutexW, OpenEventW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE,
        INFINITE,
    };
    use windows::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow;

    use super::SingleInstanceGuard;

    const DEFAULT_MUTEX_NAME: &str = "Local\\LarkDesktopClientSingleInstanceV1";
    const ASFW_ANY: u32 = u32::MAX;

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

    fn create_show_event(event_name: &str) -> Option<usize> {
        let wide = to_wide_null(event_name);
        // Auto-reset event (`manual_reset = false`, `initial_state = false`).
        let ev = unsafe { CreateEventW(None, false, false, PCWSTR(wide.as_ptr())) }.ok()?;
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

    fn signal_existing_instance(event_name: &str) {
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
        let _ = std::thread::Builder::new()
            .name("lark-single-instance".to_string())
            .spawn(move || {
                let raw = precreated_event.or_else(|| create_show_event(&event_name));
                let Some(raw) = raw else {
                    return;
                };
                let ev = HANDLE(raw as *mut core::ffi::c_void);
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

                unsafe {
                    let _ = CloseHandle(ev);
                }
            });
    }
}
