//! RAII guards for Win32 `HANDLE`, `HLOCAL`, and console Ctrl+C stop handlers.
//! Keeps drop ordering explicit so handlers unregister before closing event handles.

use std::ffi::c_void;
use std::sync::atomic::{AtomicPtr, Ordering};

use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
use windows::Win32::System::Threading::SetEvent;

/// Atomic raw HANDLE pointer used solely by the Ctrl+C console handler in `--console` mode.
static CONSOLE_STOP_EVENT: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

#[link(name = "kernel32")]
extern "system" {
    fn SetConsoleCtrlHandler(handler_routine: Option<unsafe extern "system" fn(u32) -> i32>, add: i32) -> i32;
}

/// RAII guard closing a Win32 `HANDLE` on drop.
pub(crate) struct HandleGuard(pub(crate) HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            // SAFETY: `self.0` is an owned non-null Win32 handle not yet closed.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Thread-safe RAII guard closing a Win32 kernel wait/event `HANDLE` on drop.
pub(crate) struct SendHandleGuard(pub(crate) HANDLE);

// SAFETY: Win32 kernel event/process wait handles (`HANDLE`) are thread-safe to transfer
// across threads and wait/signal concurrently until the last owner drops `SendHandleGuard`.
unsafe impl Send for SendHandleGuard {}

// SAFETY: Concurrent `SetEvent` and `WaitFor*Object(s)` calls on the same Win32 kernel handle
// are thread-safe, and `CloseHandle` runs once when the final owner drops `SendHandleGuard`.
unsafe impl Sync for SendHandleGuard {}

impl Drop for SendHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            // SAFETY: `self.0` is an owned non-null Win32 handle not yet closed.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// RAII guard freeing Win32 `LocalAlloc`-allocated memory (e.g. Security Descriptor or SID string).
pub(crate) struct LocalMemGuard(pub(crate) HLOCAL);

impl Drop for LocalMemGuard {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            // SAFETY: `self.0` is an owned pointer allocated by Win32 `LocalAlloc`.
            unsafe {
                let _ = LocalFree(self.0);
            }
        }
    }
}

/// RAII guard that unregisters `console_ctrl_handler` on drop.
/// Caller MUST declare this guard AFTER the stop-event `HandleGuard` so `Drop` unregisters
/// the handler before closing the underlying event handle.
pub(crate) struct ConsoleCtrlGuard;

impl Drop for ConsoleCtrlGuard {
    fn drop(&mut self) {
        CONSOLE_STOP_EVENT.store(std::ptr::null_mut(), Ordering::SeqCst);
        // SAFETY: Unregisters the previously registered static `console_ctrl_handler` callback.
        unsafe {
            SetConsoleCtrlHandler(Some(console_ctrl_handler), 0);
        }
    }
}

pub(crate) fn install_console_stop_handler(stop_event: HANDLE) -> ConsoleCtrlGuard {
    CONSOLE_STOP_EVENT.store(stop_event.0, Ordering::SeqCst);
    // SAFETY: Registers static `console_ctrl_handler`; caller keeps `stop_event` alive until
    // the returned `ConsoleCtrlGuard` drops and unregisters the handler.
    unsafe {
        SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }
    ConsoleCtrlGuard
}

// SAFETY: Registered with Win32 `SetConsoleCtrlHandler` and unregistered by `ConsoleCtrlGuard::drop`
// before the underlying stop-event `HandleGuard` is dropped, so any non-null `HANDLE` loaded from
// `CONSOLE_STOP_EVENT` refers to a valid live event handle.
unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> i32 {
    let ptr = CONSOLE_STOP_EVENT.load(Ordering::SeqCst);
    if !ptr.is_null() {
        let _ = SetEvent(HANDLE(ptr));
        1
    } else {
        0
    }
}
