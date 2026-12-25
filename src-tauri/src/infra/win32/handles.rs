//! RAII drop guards for owned Win32 kernel, registry, local-memory, and SCM handles.

use std::ffi::c_void;

use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
use windows::Win32::System::Registry::{RegCloseKey, HKEY};
use windows::Win32::System::Services::{CloseServiceHandle, SC_HANDLE};

/// RAII guard closing an owned non-null Win32 kernel `HANDLE` on drop.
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

/// RAII guard closing an owned Win32 registry `HKEY` on drop.
pub(crate) struct RegKeyGuard(pub(crate) HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an owned Win32 registry handle opened by `RegOpenKeyExW` or `RegCreateKeyExW`.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

/// RAII guard freeing memory allocated by Win32 `LocalAlloc` APIs (`HLOCAL`) on drop.
pub(crate) struct LocalMemGuard(pub(crate) HLOCAL);

impl Drop for LocalMemGuard {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            // SAFETY: `self.0` is an owned Win32 `LocalAlloc` allocation not yet freed.
            unsafe {
                let _ = LocalFree(self.0);
            }
        }
    }
}

/// RAII guard freeing a raw `LocalAlloc` pointer (`*mut c_void`) on drop.
pub(crate) struct LocalAllocPtrGuard(pub(crate) *mut c_void);

impl Drop for LocalAllocPtrGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by Win32 `LocalAlloc` and has not yet been freed.
            unsafe {
                let _ = LocalFree(HLOCAL(self.0));
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

/// RAII guard closing an owned Win32 SCM/service `SC_HANDLE` on drop.
pub(crate) struct ScHandleGuard(pub(crate) SC_HANDLE);

impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an owned Win32 SCM/service handle not yet closed.
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}
