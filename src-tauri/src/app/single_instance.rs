//! Session-local single-instance guard and secondary-launch window activation.
//!
//! Holds a named Win32 mutex for the app lifetime and listens on a paired ACL-restricted
//! event so a second launch restores and focuses the running instance.

#[cfg(windows)]
struct OwnedEventHandle(usize);

#[cfg(windows)]
impl OwnedEventHandle {
    fn as_handle(&self) -> windows::Win32::Foundation::HANDLE {
        windows::Win32::Foundation::HANDLE(self.0 as *mut core::ffi::c_void)
    }
}

#[cfg(windows)]
impl Drop for OwnedEventHandle {
    fn drop(&mut self) {
        let _guard = crate::infra::win32::handles::HandleGuard(self.as_handle());
    }
}

/// Ensures only a single `lark.exe` instance runs per Windows user session.
/// When a second instance is launched, it signals the primary instance via a session-local
/// Win32 named event so the primary instance restores and focuses its own Tauri window
/// (keeping `tao`'s `WindowFlags::VISIBLE` synchronized and preserving maximized state).
pub struct SingleInstanceGuard {
    #[cfg(windows)]
    _mutex_handle: crate::infra::win32::handles::HandleGuard,
    #[cfg(windows)]
    event_handle: Option<OwnedEventHandle>,
    #[cfg(windows)]
    event_name: String,
    #[cfg(windows)]
    is_custom_mutex: bool,
}

/// `Send`-safe handle used inside Tauri's `.setup()` to spawn the show-event listener
/// while keeping `SingleInstanceGuard` (and its Win32 mutex handle) alive for the full lifetime of `run()`.
pub struct FocusListenerConfig {
    #[cfg(windows)]
    event_handle: Option<OwnedEventHandle>,
    #[cfg(windows)]
    event_name: String,
    #[cfg(windows)]
    is_custom_mutex: bool,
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

#[cfg(all(test, windows))]
pub(crate) fn create_show_event_for_test(event_name: &str) -> Option<usize> {
    windows_impl::create_show_event(event_name)
}

#[cfg(all(test, windows))]
pub(crate) fn signal_existing_instance_for_test(event_name: &str) {
    windows_impl::signal_existing_instance(event_name);
}

#[cfg(all(test, windows))]
pub(crate) fn build_show_event_sd_for_test() -> Option<crate::infra::win32::handles::LocalAllocPtrGuard> {
    windows_impl::build_show_event_security_descriptor()
}

#[cfg(windows)]
mod windows_impl {
    use core::ffi::c_void;

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, HANDLE, WAIT_OBJECT_0, WIN32_ERROR,
    };
    use windows::Win32::Security::SECURITY_ATTRIBUTES;
    use windows::Win32::System::Threading::{
        CreateEventW, CreateMutexW, OpenEventW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE, INFINITE,
    };
    use windows::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow;

    use crate::infra::win32::handles::{HandleGuard, LocalAllocPtrGuard};
    use crate::infra::win32::security::current_user_sid_string;
    use crate::infra::win32::strings::to_wide_null;

    use super::{OwnedEventHandle, SingleInstanceGuard};

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
    }

    const DEFAULT_MUTEX_NAME: &str = "Local\\LarkDesktopClientSingleInstanceV1";
    const ASFW_ANY: u32 = u32::MAX;
    const SDDL_REVISION_1: u32 = 1;

    pub fn acquire_or_focus_existing() -> Option<SingleInstanceGuard> {
        let (mutex_name, is_custom_mutex) = effective_mutex_name();
        let event_name = format!("{mutex_name}_ShowEvent");
        let name = to_wide_null(&mutex_name);

        // SAFETY: Valid NUL-terminated UTF-16 mutex name.
        let handle = match unsafe { CreateMutexW(None, false, PCWSTR(name.as_ptr())) } {
            Ok(h) if !h.is_invalid() && !h.0.is_null() => h,
            Err(e) => {
                let err = WIN32_ERROR::from_error(&e).unwrap_or_else(|| {
                    // SAFETY: Reading calling thread's last Win32 error immediately after `CreateMutexW`.
                    unsafe { GetLastError() }
                });
                if err == ERROR_ACCESS_DENIED {
                    if !is_custom_mutex {
                        signal_existing_instance(&event_name);
                    }
                    return None;
                }
                return Some(empty_guard(event_name, is_custom_mutex));
            }
            _ => return Some(empty_guard(event_name, is_custom_mutex)),
        };

        // SAFETY: Checked immediately after `CreateMutexW`.
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            let _dup = HandleGuard(handle);
            if !is_custom_mutex {
                signal_existing_instance(&event_name);
            }
            return None;
        }

        let event_handle = if !is_custom_mutex {
            create_show_event(&event_name).map(OwnedEventHandle)
        } else {
            None
        };

        Some(SingleInstanceGuard {
            _mutex_handle: HandleGuard(handle),
            event_handle,
            event_name,
            is_custom_mutex,
        })
    }

    pub(super) fn build_show_event_security_descriptor() -> Option<LocalAllocPtrGuard> {
        let user_sid = current_user_sid_string().ok()?;
        // Grant SY and BA full access, grant current user's SID `SYNCHRONIZE | EVENT_MODIFY_STATE`
        // (`0x00100002`), and set Medium Mandatory Label (`S:(ML;;NW;;;ME)`) so a non-elevated
        // second launch can signal an elevated primary instance minimized to tray.
        let sddl = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00100002;;;{user_sid})S:(ML;;NW;;;ME)");
        let sddl_wide = to_wide_null(&sddl);
        let mut sd_ptr: *mut c_void = std::ptr::null_mut();
        // SAFETY: `sddl_wide` is null-terminated UTF-16 and `&mut sd_ptr` receives a `LocalAlloc`
        // security descriptor immediately wrapped in `LocalAllocPtrGuard`.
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
        Some(LocalAllocPtrGuard(sd_ptr))
    }

    pub(super) fn create_show_event(event_name: &str) -> Option<usize> {
        let wide = to_wide_null(event_name);
        let sd_guard = build_show_event_security_descriptor();
        let ev = match sd_guard {
            Some(ref sd) => create_event_with_sd(&wide, sd.0).or_else(|| create_default_event(&wide)),
            None => create_default_event(&wide),
        }?;
        if ev.is_invalid() || ev.0.is_null() {
            return None;
        }
        Some(ev.0 as usize)
    }

    pub(super) fn signal_existing_instance(event_name: &str) {
        // SAFETY: `AllowSetForegroundWindow(ASFW_ANY)` has no pointer arguments or memory preconditions.
        unsafe {
            let _ = AllowSetForegroundWindow(ASFW_ANY);
        }
        let wide = to_wide_null(event_name);
        // SAFETY: `wide` is null-terminated UTF-16 valid for the duration of `OpenEventW`.
        let Ok(ev) = (unsafe { OpenEventW(EVENT_MODIFY_STATE, false, PCWSTR(wide.as_ptr())) }) else {
            return;
        };
        if ev.is_invalid() || ev.0.is_null() {
            return;
        }
        let guard = HandleGuard(ev);
        // SAFETY: `guard.0` is a valid event handle opened with `EVENT_MODIFY_STATE`.
        unsafe {
            let _ = SetEvent(guard.0);
        }
    }

    pub fn spawn_show_event_listener(
        precreated_event: Option<OwnedEventHandle>,
        event_name: String,
        app_handle: tauri::AppHandle,
    ) {
        let _ = std::thread::Builder::new()
            .name("lark-single-instance".to_string())
            .spawn(move || {
                let Some(ev_guard) = precreated_event.or_else(|| create_show_event(&event_name).map(OwnedEventHandle))
                else {
                    return;
                };
                let ev = ev_guard.as_handle();
                if ev.is_invalid() || ev.0.is_null() {
                    return;
                }
                loop {
                    // SAFETY: `ev` is a valid live event handle kept open by `ev_guard` for the entire loop.
                    if unsafe { WaitForSingleObject(ev, INFINITE) } != WAIT_OBJECT_0 {
                        break;
                    }
                    let handle_for_main = app_handle.clone();
                    let _ = app_handle.run_on_main_thread(move || {
                        crate::app::tray::show_main_window(&handle_for_main);
                    });
                }
            });
    }

    fn empty_guard(event_name: String, is_custom_mutex: bool) -> SingleInstanceGuard {
        SingleInstanceGuard {
            _mutex_handle: HandleGuard(HANDLE::default()),
            event_handle: None,
            event_name,
            is_custom_mutex,
        }
    }

    fn create_event_with_sd(wide: &[u16], sd: *mut c_void) -> Option<HANDLE> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: false.into(),
        };
        // SAFETY: `wide` is null-terminated UTF-16 and `sa` points to live `sd`.
        unsafe { CreateEventW(Some(&sa), false, false, PCWSTR(wide.as_ptr())) }.ok()
    }

    fn create_default_event(wide: &[u16]) -> Option<HANDLE> {
        // SAFETY: `wide` is null-terminated UTF-16 valid for the `CreateEventW` call.
        unsafe { CreateEventW(None, false, false, PCWSTR(wide.as_ptr())) }.ok()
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
}
