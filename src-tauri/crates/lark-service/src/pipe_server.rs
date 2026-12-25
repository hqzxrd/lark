use std::time::{Duration, Instant};

use lark_ipc::{decode_message, encode_message, ServiceRequest, ServiceResponse, PIPE_NAME};
use tracing::{error, info, warn};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, BOOL, ERROR_BROKEN_PIPE, ERROR_IO_PENDING,
    ERROR_MORE_DATA, ERROR_NO_DATA, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{
    ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::Threading::{
    CreateEventW, OpenProcess, QueryFullProcessImageNameW, ResetEvent, WaitForMultipleObjects,
    WaitForSingleObject, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::nrpt::to_wide_null;

const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024; // 4 MiB hard cap per IPC transaction
const IO_TIMEOUT_MS: u32 = 10_000;
const PIPE_BUF_SIZE: u32 = 64 * 1024;

/// RAII guard closing a Win32 `HANDLE` on drop.
pub(crate) struct HandleGuard(pub(crate) HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// RAII guard freeing Win32 `LocalAlloc`-allocated memory (e.g. Security Descriptor).
pub(crate) struct LocalMemGuard(pub(crate) HLOCAL);

impl Drop for LocalMemGuard {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            unsafe {
                let _ = LocalFree(self.0);
            }
        }
    }
}

/// Strict validation of a Windows SID string (`S-1-...`) before embedding into SDDL.
pub fn is_valid_sid_string(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    !rest.is_empty()
        && rest.len() <= 128
        && rest
            .split('-')
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
}

/// Build strict DACL SDDL allowing ONLY `SY` (SYSTEM), `BA` (Administrators),
/// and optionally the registered `caller_sid` — NEVER `WD` (Everyone) or `AU`.
fn build_pipe_sddl(allowed_caller_sid: Option<&str>) -> String {
    if let Some(sid) = allowed_caller_sid.map(str::trim).filter(|s| !s.is_empty()) {
        if is_valid_sid_string(sid) {
            return format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})");
        }
        warn!("Ignoring invalid AllowedCallerSid in registry: '{sid}'");
    }
    "D:P(A;;GA;;;SY)(A;;GA;;;BA)".to_string()
}

pub(crate) fn create_secured_named_pipe(allowed_caller_sid: Option<&str>) -> Result<HandleGuard, String> {
    let sddl = build_pipe_sddl(allowed_caller_sid);
    let sddl_wide = to_wide_null(&sddl);
    let mut sd = PSECURITY_DESCRIPTOR::default();

    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_wide.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
    }
    .map_err(|e| format!("ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {e}"))?;
    let _sd_guard = LocalMemGuard(HLOCAL(sd.0));

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: BOOL(0),
    };

    let pipe_name_wide = to_wide_null(PIPE_NAME);
    let handle = unsafe {
        CreateNamedPipeW(
            PCWSTR(pipe_name_wide.as_ptr()),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            PIPE_BUF_SIZE,
            PIPE_BUF_SIZE,
            0,
            Some(&sa),
        )
    };

    if handle == INVALID_HANDLE_VALUE || handle.is_invalid() {
        let err = unsafe { GetLastError() };
        return Err(format!("CreateNamedPipeW('{PIPE_NAME}') failed: {:?}", err));
    }

    info!("Created secured Named Pipe '{PIPE_NAME}' with SDDL '{sddl}'");
    Ok(HandleGuard(handle))
}

/// Strictly validates an isolated test pipe name (`\\.\pipe\lark-test-<alnum/_/- only>`),
/// rejecting path traversal (`..`, `\`, `/`) so it can never target the production pipe.
#[cfg(feature = "test-hooks")]
pub(crate) fn is_valid_test_pipe_name(pipe_name: &str) -> bool {
    let Some(suffix) = pipe_name.strip_prefix(r"\\.\pipe\lark-test-") else {
        return false;
    };
    !suffix.is_empty()
        && suffix.len() <= 96
        && suffix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Create an isolated local Named Pipe for dry-run `--test-pipe` harness sessions.
/// Restricted strictly to `\\.\pipe\lark-test-<safe-id>` so it can never shadow the production pipe.
#[cfg(feature = "test-hooks")]
pub(crate) fn create_test_named_pipe(pipe_name: &str) -> Result<HandleGuard, String> {
    if !is_valid_test_pipe_name(pipe_name) {
        return Err(format!(
            "Refusing to bind non-test pipe name '{pipe_name}' (must match '\\\\.\\pipe\\lark-test-[A-Za-z0-9_-]+')"
        ));
    }
    let pipe_name_wide = to_wide_null(pipe_name);
    let handle = unsafe {
        CreateNamedPipeW(
            PCWSTR(pipe_name_wide.as_ptr()),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            PIPE_BUF_SIZE,
            PIPE_BUF_SIZE,
            0,
            None,
        )
    };

    if handle == INVALID_HANDLE_VALUE || handle.is_invalid() {
        let err = unsafe { GetLastError() };
        return Err(format!("CreateNamedPipeW('{pipe_name}') failed: {:?}", err));
    }

    info!("Created isolated test Named Pipe '{pipe_name}'");
    Ok(HandleGuard(handle))
}

fn normalize_exe_path(path: &str) -> String {
    let trimmed = path.trim().trim_matches('"');
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    stripped.replace('/', r"\").to_lowercase()
}

fn query_client_exe_path(pipe: HANDLE) -> Result<(u32, String), String> {
    let mut client_pid: u32 = 0;
    unsafe { GetNamedPipeClientProcessId(pipe, &mut client_pid) }
        .map_err(|e| format!("GetNamedPipeClientProcessId failed: {e}"))?;

    let proc_handle =
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, client_pid) }
            .map_err(|e| format!("OpenProcess(pid={client_pid}) failed: {e}"))?;
    let _proc_guard = HandleGuard(proc_handle);

    let mut buf = vec![0u16; 4096];
    let mut len = buf.len() as u32;
    unsafe {
        QueryFullProcessImageNameW(
            proc_handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    }
    .map_err(|e| format!("QueryFullProcessImageNameW(pid={client_pid}) failed: {e}"))?;

    let exe_path = String::from_utf16_lossy(&buf[..len as usize]);
    Ok((client_pid, exe_path))
}

fn verify_client_process(pipe: HANDLE, allowed_caller_exe: Option<&str>) -> Result<u32, String> {
    let (pid, actual_exe) = query_client_exe_path(pipe)?;

    if let Some(expected) = allowed_caller_exe.map(str::trim).filter(|s| !s.is_empty()) {
        let actual_norm = normalize_exe_path(&actual_exe);
        let expected_norm = normalize_exe_path(expected);
        if actual_norm != expected_norm {
            warn!(
                "Rejected unauthorized Named Pipe caller pid={pid} exe='{actual_exe}' (expected '{expected}')"
            );
            return Err(format!(
                "Caller executable '{actual_exe}' is not authorized to invoke {PIPE_NAME}"
            ));
        }
    }

    Ok(pid)
}

enum WaitOutcome {
    IoReady,
    StopRequested,
    TimedOut,
    Failed(String),
}

fn wait_io_or_stop(io_event: HANDLE, stop_event: HANDLE, timeout_ms: u32) -> WaitOutcome {
    let handles = [io_event, stop_event];
    let res = unsafe { WaitForMultipleObjects(&handles, false, timeout_ms) };
    if res == WAIT_OBJECT_0 {
        WaitOutcome::IoReady
    } else if res.0 == WAIT_OBJECT_0.0 + 1 {
        WaitOutcome::StopRequested
    } else if res == WAIT_TIMEOUT {
        WaitOutcome::TimedOut
    } else {
        WaitOutcome::Failed(format!("WaitForMultipleObjects returned 0x{:08X}", res.0))
    }
}

/// Cancel a pending overlapped I/O operation and synchronously wait for the kernel to release
/// `overlapped` and any associated stack buffer BEFORE the caller's stack frame returns.
fn cancel_overlapped_and_wait(pipe: HANDLE, overlapped: &OVERLAPPED) {
    let _ = unsafe { CancelIoEx(pipe, Some(overlapped)) };
    let mut transferred: u32 = 0;
    let _ = unsafe { GetOverlappedResult(pipe, overlapped, &mut transferred, true) };
}

fn remaining_deadline_ms(deadline: Instant) -> Option<u32> {
    let now = Instant::now();
    if now >= deadline {
        return None;
    }
    let ms = deadline
        .saturating_duration_since(now)
        .as_millis()
        .min(u32::MAX as u128) as u32;
    Some(ms.max(1))
}

fn read_chunk_overlapped(
    pipe: HANDLE,
    io_event: HANDLE,
    stop_event: HANDLE,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<usize, String> {
    let remaining_ms = remaining_deadline_ms(deadline)
        .ok_or_else(|| "Timed out waiting for client IPC request".to_string())?;

    let _ = unsafe { ResetEvent(io_event) };
    let mut overlapped = OVERLAPPED {
        hEvent: io_event,
        ..Default::default()
    };

    // With `FILE_FLAG_OVERLAPPED`, `lpNumberOfBytesRead` must be NULL; fetch the transferred
    // byte count via `GetOverlappedResult` even when `ReadFile` completes synchronously.
    let res = unsafe { ReadFile(pipe, Some(buf), None, Some(&mut overlapped)) };

    if res.is_ok() {
        let mut transferred: u32 = 0;
        return match unsafe { GetOverlappedResult(pipe, &overlapped, &mut transferred, false) } {
            Ok(()) => Ok(transferred as usize),
            Err(_) => {
                let gerr = unsafe { GetLastError() };
                if gerr == ERROR_BROKEN_PIPE || gerr == ERROR_NO_DATA {
                    Ok(0)
                } else {
                    Err(format!("GetOverlappedResult(read immediate) failed: {:?}", gerr))
                }
            }
        };
    }

    let err = unsafe { GetLastError() };
    if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
        return Ok(0);
    }
    if err != ERROR_IO_PENDING {
        return Err(format!("ReadFile failed: {:?}", err));
    }

    match wait_io_or_stop(io_event, stop_event, remaining_ms) {
        WaitOutcome::IoReady => {
            let mut transferred: u32 = 0;
            match unsafe { GetOverlappedResult(pipe, &overlapped, &mut transferred, false) } {
                Ok(()) => Ok(transferred as usize),
                Err(_) => {
                    let gerr = unsafe { GetLastError() };
                    if gerr == ERROR_BROKEN_PIPE || gerr == ERROR_NO_DATA {
                        Ok(0)
                    } else {
                        Err(format!("GetOverlappedResult(read) failed: {:?}", gerr))
                    }
                }
            }
        }
        WaitOutcome::StopRequested => {
            cancel_overlapped_and_wait(pipe, &overlapped);
            Err("Service stop requested during read".to_string())
        }
        WaitOutcome::TimedOut => {
            cancel_overlapped_and_wait(pipe, &overlapped);
            Err("Timed out waiting for client IPC request".to_string())
        }
        WaitOutcome::Failed(e) => {
            cancel_overlapped_and_wait(pipe, &overlapped);
            Err(e)
        }
    }
}

fn read_request_line(
    pipe: HANDLE,
    io_event: HANDLE,
    stop_event: HANDLE,
) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + Duration::from_millis(IO_TIMEOUT_MS as u64);
    let mut line = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];

    loop {
        let n = read_chunk_overlapped(pipe, io_event, stop_event, &mut chunk, deadline)?;
        if n == 0 {
            break;
        }
        if let Some(nl_pos) = chunk[..n].iter().position(|&b| b == b'\n') {
            if line.len() + nl_pos > MAX_REQUEST_BYTES {
                return Err("IPC request exceeds maximum allowed size".to_string());
            }
            line.extend_from_slice(&chunk[..nl_pos]);
            break;
        }
        if line.len() + n > MAX_REQUEST_BYTES {
            return Err("IPC request exceeds maximum allowed size".to_string());
        }
        line.extend_from_slice(&chunk[..n]);
    }

    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(line)
}

fn write_all_overlapped(
    pipe: HANDLE,
    io_event: HANDLE,
    stop_event: HANDLE,
    data: &[u8],
) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_millis(IO_TIMEOUT_MS as u64);
    let mut offset = 0usize;
    while offset < data.len() {
        let remaining_ms = remaining_deadline_ms(deadline)
            .ok_or_else(|| "Timed out writing IPC response".to_string())?;

        let _ = unsafe { ResetEvent(io_event) };
        let mut overlapped = OVERLAPPED {
            hEvent: io_event,
            ..Default::default()
        };

        // With `FILE_FLAG_OVERLAPPED`, `lpNumberOfBytesWritten` must be NULL; fetch the
        // transferred byte count via `GetOverlappedResult`.
        let res = unsafe { WriteFile(pipe, Some(&data[offset..]), None, Some(&mut overlapped)) };

        let written = if res.is_ok() {
            let mut transferred: u32 = 0;
            unsafe { GetOverlappedResult(pipe, &overlapped, &mut transferred, false) }
                .map_err(|e| format!("GetOverlappedResult(write immediate) failed: {e}"))?;
            transferred as usize
        } else {
            let err = unsafe { GetLastError() };
            if err != ERROR_IO_PENDING {
                return Err(format!("WriteFile failed: {:?}", err));
            }
            match wait_io_or_stop(io_event, stop_event, remaining_ms) {
                WaitOutcome::IoReady => {
                    let mut transferred: u32 = 0;
                    unsafe { GetOverlappedResult(pipe, &overlapped, &mut transferred, false) }
                        .map_err(|e| format!("GetOverlappedResult(write) failed: {e}"))?;
                    transferred as usize
                }
                WaitOutcome::StopRequested => {
                    cancel_overlapped_and_wait(pipe, &overlapped);
                    return Err("Service stop requested during write".to_string());
                }
                WaitOutcome::TimedOut => {
                    cancel_overlapped_and_wait(pipe, &overlapped);
                    return Err("Timed out writing IPC response".to_string());
                }
                WaitOutcome::Failed(e) => {
                    cancel_overlapped_and_wait(pipe, &overlapped);
                    return Err(e);
                }
            }
        };

        if written == 0 {
            return Err("WriteFile wrote 0 bytes".to_string());
        }
        offset += written;
    }

    Ok(())
}

/// Wait briefly (bounded by a single overall `Instant` deadline and cancellable on `stop_event`)
/// for the client to finish reading the response and close its pipe handle (signaling
/// `ERROR_BROKEN_PIPE` / 0-byte EOF), while draining and discarding any unread inbound request
/// bytes so `UNAUTHORIZED_CALLER` responses are never prematurely purged by `DisconnectNamedPipe`.
fn wait_for_client_drain(pipe: HANDLE, io_event: HANDLE, stop_event: HANDLE, timeout_ms: u32) {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
    let mut discard = [0u8; 4096];

    while let Some(remaining_ms) = remaining_deadline_ms(deadline) {
        if unsafe { WaitForSingleObject(stop_event, 0) } == WAIT_OBJECT_0 {
            break;
        }

        let _ = unsafe { ResetEvent(io_event) };
        let mut ov = OVERLAPPED {
            hEvent: io_event,
            ..Default::default()
        };
        let res = unsafe { ReadFile(pipe, Some(&mut discard), None, Some(&mut ov)) };
        if res.is_ok() {
            let mut n: u32 = 0;
            match unsafe { GetOverlappedResult(pipe, &ov, &mut n, false) } {
                Ok(()) if n == 0 => break,
                Ok(()) => continue,
                Err(_) => {
                    let gerr = unsafe { GetLastError() };
                    if gerr == ERROR_MORE_DATA {
                        continue;
                    }
                    break;
                }
            }
        }

        let err = unsafe { GetLastError() };
        if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
            break;
        }
        if err == ERROR_MORE_DATA {
            let mut n: u32 = 0;
            let _ = unsafe { GetOverlappedResult(pipe, &ov, &mut n, false) };
            continue;
        }
        if err != ERROR_IO_PENDING {
            break;
        }

        match wait_io_or_stop(io_event, stop_event, remaining_ms) {
            WaitOutcome::IoReady => {
                let mut n: u32 = 0;
                match unsafe { GetOverlappedResult(pipe, &ov, &mut n, false) } {
                    Ok(()) if n == 0 => break,
                    Ok(()) => continue,
                    Err(_) => {
                        let gerr = unsafe { GetLastError() };
                        if gerr == ERROR_MORE_DATA {
                            continue;
                        }
                        break;
                    }
                }
            }
            WaitOutcome::StopRequested
            | WaitOutcome::TimedOut
            | WaitOutcome::Failed(_) => {
                cancel_overlapped_and_wait(pipe, &ov);
                break;
            }
        }
    }
}

fn write_response(
    pipe: HANDLE,
    io_event: HANDLE,
    stop_event: HANDLE,
    resp: &ServiceResponse,
    drain_timeout_ms: Option<u32>,
) {
    match encode_message(resp) {
        Ok(bytes) => {
            if let Err(e) = write_all_overlapped(pipe, io_event, stop_event, &bytes) {
                warn!("Failed to send IPC response to client: {e}");
            } else if let Some(timeout_ms) = drain_timeout_ms {
                wait_for_client_drain(pipe, io_event, stop_event, timeout_ms);
            }
        }
        Err(e) => {
            error!("Failed to serialize ServiceResponse: {e}");
        }
    }
}

/// Run the single-instance secured Named Pipe server loop on an already-created pipe handle
/// until `stop_event` is signaled.
pub(crate) fn run_pipe_server_with_handle<F>(
    pipe_guard: HandleGuard,
    stop_event: HANDLE,
    allowed_caller_exe: Option<&str>,
    mut handler: F,
) -> Result<(), String>
where
    F: FnMut(u32, &ServiceRequest) -> ServiceResponse,
{
    let io_event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
        .map_err(|e| format!("CreateEventW(io_event) failed: {e}"))?;
    let io_event_guard = HandleGuard(io_event);

    loop {
        if unsafe { WaitForSingleObject(stop_event, 0) } == WAIT_OBJECT_0 {
            info!("Named Pipe server stopping gracefully");
            break;
        }

        let _ = unsafe { ResetEvent(io_event_guard.0) };
        let mut connect_ov = OVERLAPPED {
            hEvent: io_event_guard.0,
            ..Default::default()
        };

        let connect_res = unsafe { ConnectNamedPipe(pipe_guard.0, Some(&mut connect_ov)) };
        let connected = if connect_res.is_ok() {
            true
        } else {
            let err = unsafe { GetLastError() };
            if err == ERROR_PIPE_CONNECTED {
                true
            } else if err == ERROR_IO_PENDING {
                match wait_io_or_stop(io_event_guard.0, stop_event, windows::Win32::System::Threading::INFINITE) {
                    WaitOutcome::IoReady => {
                        let mut dummy: u32 = 0;
                        match unsafe {
                            GetOverlappedResult(pipe_guard.0, &connect_ov, &mut dummy, false)
                        } {
                            Ok(()) => true,
                            Err(e) => {
                                warn!("GetOverlappedResult(connect) failed: {e}");
                                false
                            }
                        }
                    }
                    WaitOutcome::StopRequested => {
                        cancel_overlapped_and_wait(pipe_guard.0, &connect_ov);
                        info!("Named Pipe server stopping gracefully");
                        break;
                    }
                    WaitOutcome::TimedOut => {
                        cancel_overlapped_and_wait(pipe_guard.0, &connect_ov);
                        false
                    }
                    WaitOutcome::Failed(e) => {
                        cancel_overlapped_and_wait(pipe_guard.0, &connect_ov);
                        error!("Named Pipe accept wait failed: {e}");
                        break;
                    }
                }
            } else {
                warn!("ConnectNamedPipe failed: {:?}", err);
                std::thread::sleep(std::time::Duration::from_millis(100));
                false
            }
        };

        if !connected {
            continue;
        }

        // Verify caller process identity before reading/executing any command.
        let client_pid = match verify_client_process(pipe_guard.0, allowed_caller_exe) {
            Ok(pid) => pid,
            Err(auth_err) => {
                let resp = ServiceResponse::Error {
                    code: "UNAUTHORIZED_CALLER".to_string(),
                    message: auth_err,
                };
                // Brief bounded drain (150ms) so relocated legitimate clients reliably receive
                // `UNAUTHORIZED_CALLER`, while hostile peers cannot stall or deadlock the server.
                write_response(pipe_guard.0, io_event_guard.0, stop_event, &resp, Some(150));
                let _ = unsafe { DisconnectNamedPipe(pipe_guard.0) };
                continue;
            }
        };

        // Read single newline-delimited JSON request per transaction.
        match read_request_line(pipe_guard.0, io_event_guard.0, stop_event) {
            Ok(line) if !line.is_empty() => match decode_message::<ServiceRequest>(&line) {
                Ok(req) => {
                    let resp = handler(client_pid, &req);
                    write_response(pipe_guard.0, io_event_guard.0, stop_event, &resp, Some(1_500));
                }
                Err(parse_err) => {
                    warn!("Invalid IPC JSON request: {parse_err}");
                    let resp = ServiceResponse::Error {
                        code: "INVALID_REQUEST".to_string(),
                        message: format!("Malformed ServiceRequest JSON: {parse_err}"),
                    };
                    write_response(pipe_guard.0, io_event_guard.0, stop_event, &resp, Some(1_500));
                }
            },
            Ok(_) => {
                // Client connected and closed cleanly without sending a request.
            }
            Err(read_err) => {
                warn!("IPC read error: {read_err}");
            }
        }

        let _ = unsafe { DisconnectNamedPipe(pipe_guard.0) };
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::c_void;
    use windows::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_NONE, OPEN_EXISTING,
    };
    use windows::Win32::System::Threading::SetEvent;

    #[test]
    fn unauthorized_caller_receives_structured_response_even_with_unread_inbound_bytes() {
        let pipe_name = format!(r"\\.\pipe\lark-test-unauth-drain-{}", std::process::id());
        let pipe_w = to_wide_null(&pipe_name);
        let srv_handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(pipe_w.as_ptr()),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                PIPE_BUF_SIZE,
                PIPE_BUF_SIZE,
                0,
                None,
            )
        };
        assert!(
            srv_handle != INVALID_HANDLE_VALUE && !srv_handle.is_invalid(),
            "CreateNamedPipeW failed"
        );
        let stop_ev = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.unwrap();
        let srv_raw = srv_handle.0 as usize;
        let stop_raw = stop_ev.0 as usize;

        let srv_thread = std::thread::spawn(move || {
            let guard = HandleGuard(HANDLE(srv_raw as *mut c_void));
            let stop_h = HANDLE(stop_raw as *mut c_void);
            run_pipe_server_with_handle(
                guard,
                stop_h,
                Some(r"C:\NonExistent\authorized-only-lark.exe"),
                |_pid, _req| ServiceResponse::Ok {
                    message: "should not reach handler".to_string(),
                },
            )
        });

        let client_handle = unsafe {
            CreateFileW(
                PCWSTR(pipe_w.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }
        .expect("CreateFileW failed");
        let client_guard = HandleGuard(client_handle);

        // Send a multi-hundred-byte request (>16 bytes) and slight pause before reading to
        // verify wait_for_client_drain drains all inbound bytes without prematurely disconnecting.
        let req = ServiceRequest::HealthCheck {
            proxifyre_exe_path: Some("C:\\Program Files\\ProxiFyre\\ProxiFyre.exe".repeat(4)),
        };
        let payload = encode_message(&req).unwrap();
        let mut written = 0u32;
        unsafe { WriteFile(client_guard.0, Some(&payload), Some(&mut written), None) }.unwrap();
        std::thread::sleep(Duration::from_millis(25));

        let mut resp_buf = [0u8; 4096];
        let mut read = 0u32;
        unsafe { ReadFile(client_guard.0, Some(&mut resp_buf), Some(&mut read), None) }
            .expect("client ReadFile must receive UNAUTHORIZED_CALLER before disconnect");
        assert!(read > 0, "expected non-empty UNAUTHORIZED_CALLER JSON");
        let line = &resp_buf[..read as usize];
        let trimmed = line.strip_suffix(b"\n").unwrap_or(line);
        let decoded: ServiceResponse = decode_message(trimmed).expect("valid ServiceResponse JSON");
        match decoded {
            ServiceResponse::Error { code, .. } => assert_eq!(code, "UNAUTHORIZED_CALLER"),
            other => panic!("expected UNAUTHORIZED_CALLER, got {other:?}"),
        }

        drop(client_guard);
        let stop_guard = HandleGuard(stop_ev);
        let _ = unsafe { SetEvent(stop_guard.0) };
        // Wake blocked ConnectNamedPipe cleanly if it re-entered accept before SetEvent.
        let _ = unsafe {
            CreateFileW(
                PCWSTR(pipe_w.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        };
        let _ = srv_thread.join();
    }
}
