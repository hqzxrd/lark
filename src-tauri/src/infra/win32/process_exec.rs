//! Elevated `ShellExecuteExW` launcher, `System32` path resolution, and bounded child wait helper.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus};
use std::time::{Duration, Instant};

use thiserror::Error;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{GetLastError, ERROR_CANCELLED, WAIT_OBJECT_0, WAIT_TIMEOUT, WIN32_ERROR};
use windows::Win32::System::Threading::{GetExitCodeProcess, TerminateProcess, WaitForSingleObject};
use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};

use lark_core::error::{AppError, AppResult};

use super::handles::HandleGuard;
use super::strings::{path_to_wide_null, to_wide_null};

#[link(name = "kernel32")]
extern "system" {
    fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
}

/// Parameters for launching an elevated Windows process via `ShellExecuteExW("runas")`.
pub(crate) struct ElevatedExecSpec<'a> {
    pub(crate) file: &'a Path,
    pub(crate) params: Option<&'a str>,
    pub(crate) directory: Option<&'a Path>,
    pub(crate) show_cmd: i32,
    pub(crate) timeout_ms: u32,
    pub(crate) terminate_on_timeout: bool,
}

#[derive(Debug, Error)]
pub(crate) enum ElevatedExecError {
    #[error("{0}")]
    LaunchFailed(String),
    #[error("Process handle was not returned by ShellExecuteExW")]
    MissingProcessHandle,
    #[error("GetExitCodeProcess failed: {0}")]
    ExitCodeQueryFailed(String),
}

/// Outcome of an elevated `ShellExecuteExW` invocation.
pub(crate) enum ElevatedExecOutcome {
    Exited(u32),
    Cancelled,
    TimedOut { still_running: bool },
}

/// Resolves the canonical Windows `System32` directory via Win32 `GetSystemDirectoryW`
/// so system utilities (`netsh.exe`, `cmd.exe`, `msiexec.exe`) are never resolved from CWD or `PATH`.
pub(crate) fn system32_dir() -> AppResult<PathBuf> {
    let mut buf = vec![0u16; 260];
    // SAFETY: `buf` is a writable UTF-16 buffer of `buf.len()` WCHARs.
    let mut len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    if (len as usize) >= buf.len() {
        buf.resize((len as usize) + 1, 0);
        // SAFETY: Resized to the exact required length reported by `GetSystemDirectoryW`.
        len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
    }
    if len == 0 || (len as usize) >= buf.len() {
        return Err(AppError::Network(
            "Failed to resolve Windows System32 directory".to_string(),
        ));
    }
    let path = PathBuf::from(OsString::from_wide(&buf[..len as usize]));
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return Err(AppError::Network(
            "GetSystemDirectoryW returned an invalid System32 path".to_string(),
        ));
    }
    Ok(path)
}

/// Launches an elevated process via `ShellExecuteExW` and waits for exit, always closing
/// `sei.hProcess` cleanly through `HandleGuard`.
pub(crate) fn run_elevated_shell_execute(spec: ElevatedExecSpec<'_>) -> Result<ElevatedExecOutcome, ElevatedExecError> {
    let verb_w = to_wide_null("runas");
    let file_w = path_to_wide_null(spec.file);
    let params_w = spec.params.map(to_wide_null);
    let dir_w = spec.directory.map(path_to_wide_null);

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb_w.as_ptr()),
        lpFile: PCWSTR(file_w.as_ptr()),
        lpParameters: params_w.as_ref().map(|w| PCWSTR(w.as_ptr())).unwrap_or(PCWSTR::null()),
        lpDirectory: dir_w.as_ref().map(|w| PCWSTR(w.as_ptr())).unwrap_or(PCWSTR::null()),
        nShow: spec.show_cmd,
        ..Default::default()
    };

    // SAFETY: `sei.cbSize` matches `SHELLEXECUTEINFOW` and all NUL-terminated UTF-16 buffers
    // remain alive for the duration of `ShellExecuteExW`.
    if let Err(e) = unsafe { ShellExecuteExW(&mut sei) } {
        let last = WIN32_ERROR::from_error(&e).unwrap_or_else(|| {
            // SAFETY: Reading thread-local error immediately after `ShellExecuteExW` failed.
            unsafe { GetLastError() }
        });
        if last == ERROR_CANCELLED {
            return Ok(ElevatedExecOutcome::Cancelled);
        }
        return Err(ElevatedExecError::LaunchFailed(e.to_string()));
    }

    if sei.hProcess.is_invalid() || sei.hProcess.0.is_null() {
        return Err(ElevatedExecError::MissingProcessHandle);
    }
    let proc_guard = HandleGuard(sei.hProcess);

    // SAFETY: `proc_guard.0` is an owned live process handle returned by `ShellExecuteExW`.
    let wait = unsafe { WaitForSingleObject(proc_guard.0, spec.timeout_ms) };
    if wait != WAIT_OBJECT_0 {
        let still_running = if spec.terminate_on_timeout && wait == WAIT_TIMEOUT {
            // SAFETY: `proc_guard.0` is a valid owned process handle that timed out waiting.
            let terminated = unsafe { TerminateProcess(proc_guard.0, 1) }.is_ok();
            if terminated {
                // SAFETY: `proc_guard.0` remains valid and owned until `proc_guard` drops.
                unsafe { WaitForSingleObject(proc_guard.0, 5_000) != WAIT_OBJECT_0 }
            } else {
                true
            }
        } else {
            true
        };
        return Ok(ElevatedExecOutcome::TimedOut { still_running });
    }

    let mut exit_code: u32 = 1;
    // SAFETY: `proc_guard.0` is a valid signaled process handle and `exit_code` is writable.
    unsafe { GetExitCodeProcess(proc_guard.0, &mut exit_code) }
        .map_err(|e| ElevatedExecError::ExitCodeQueryFailed(e.to_string()))?;
    Ok(ElevatedExecOutcome::Exited(exit_code))
}

/// Polls a spawned child process until completion or `timeout`, killing it on timeout or error.
pub(crate) fn wait_child_with_timeout(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => return Some(st),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}
