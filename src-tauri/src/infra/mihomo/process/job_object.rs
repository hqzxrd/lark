//! Windows Job Object guard ensuring child `mihomo` processes terminate if Lark exits abruptly.

use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::process::Child;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};

use lark_core::error::{AppError, AppResult};

/// RAII Win32 Job Object handle configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
/// When closed (including on process crash or termination), the Windows kernel
/// immediately terminates all assigned child processes.
pub(super) struct JobObjectHandle(HANDLE);

// SAFETY: Win32 kernel `HANDLE`s are process-wide kernel object references and are safe to
// transfer across threads and close from any thread.
unsafe impl Send for JobObjectHandle {}

// SAFETY: We only pass the handle to thread-safe Win32 Job Object APIs (`AssignProcessToJobObject`,
// `TerminateJobObject`, `CloseHandle`).
unsafe impl Sync for JobObjectHandle {}

impl JobObjectHandle {
    pub(super) fn create_kill_on_close() -> AppResult<Self> {
        // SAFETY: Creating an anonymous Job Object with default security attributes.
        let handle = unsafe { CreateJobObjectW(None, PCWSTR::null()) }
            .map_err(|err| AppError::Mihomo(format!("Failed to create Win32 Job Object: {err}")))?;

        let guard = Self(handle);

        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        // SAFETY: `guard.0` is a valid Job Object handle and `info` is properly initialized
        // with exact byte size `size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()`.
        unsafe {
            SetInformationJobObject(
                guard.0,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        }
        .map_err(|err| AppError::Mihomo(format!("Failed to configure JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: {err}")))?;

        Ok(guard)
    }

    pub(super) fn assign_child(&self, child: &Child) -> AppResult<()> {
        let child_handle = HANDLE(child.as_raw_handle());
        // SAFETY: Both `self.0` (Job Object) and `child_handle` (owned by live `Child`) are
        // valid kernel handles for the duration of this call.
        unsafe { AssignProcessToJobObject(self.0, child_handle) }.map_err(|err| {
            AppError::Mihomo(format!(
                "Failed to assign mihomo process (PID {}) to Win32 Job Object: {err}",
                child.id()
            ))
        })
    }

    pub(super) fn terminate(&self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is a valid Job Object handle owned by `self`.
            let _ = unsafe { TerminateJobObject(self.0, 0) };
        }
    }
}

impl Drop for JobObjectHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is exclusively owned by `self` and closed exactly once.
            let _ = unsafe { CloseHandle(self.0) };
            self.0 = HANDLE::default();
        }
    }
}
