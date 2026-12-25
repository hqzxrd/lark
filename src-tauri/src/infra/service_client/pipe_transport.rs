//! Overlapped Win32 Named Pipe request/response transport for `lark-ipc` v2 messages.
//!
//! Enforces explicit connect/read/write deadlines and guards pipe handles with RAII.

use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use lark_ipc::{decode_message, encode_message, ServiceRequest, ServiceResponse};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{
    GetLastError, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_MORE_DATA,
    ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING,
};
use windows::Win32::System::Pipes::WaitNamedPipeW;
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use crate::infra::win32::handles::HandleGuard;
use crate::infra::win32::strings::to_wide_null;
use crate::sync::MutexExt;
use lark_core::diagnostics::AppErrorPayload;
use lark_core::error::{AppError, AppResult};

const PIPE_WAIT_TIMEOUT_MS: u32 = 2_000;
const PIPE_IO_TIMEOUT_MS: u32 = 45_000;
const PIPE_BUSY_FALLBACK_DELAY: Duration = Duration::from_millis(60);
const PIPE_READ_BUF_BYTES: usize = 4096;
const PIPE_MAX_CONNECT_ATTEMPTS: usize = 8;
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

enum ChunkReadOutcome {
    Bytes(usize, bool),
    Eof,
}

enum OverlappedStep {
    Completed(u32),
    DeferredDisconnect(String),
}

pub(super) fn send_pipe_request(pipe_name: &str, req: ServiceRequest) -> AppResult<ServiceResponse> {
    let _guard = pipe_client_lock().lock_unpoisoned();
    let pipe = open_pipe(pipe_name)?;
    let payload =
        encode_message(&req).map_err(|e| AppError::Service(format!("Failed to serialize ServiceRequest: {e}")))?;

    // SAFETY: Creating an unnamed manual-reset Win32 event with default security attributes.
    let io_event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
        .map_err(|e| AppError::Service(format!("CreateEventW(pipe client I/O) failed: {e}")))?;
    let io_event_guard = HandleGuard(io_event);

    let deferred_write_err = write_request_overlapped(pipe.0, io_event_guard.0, &payload)?;
    let line = read_response_line_overlapped(pipe.0, io_event_guard.0)?;

    if line.is_empty() {
        if let Some(write_err) = deferred_write_err {
            return Err(AppError::Service(write_err));
        }
        return Err(AppError::Service(
            "Received empty response from Lark privileged helper service".to_string(),
        ));
    }

    decode_message::<ServiceResponse>(&line)
        .map_err(|e| AppError::Service(format!("Failed to decode ServiceResponse JSON: {e}")))
}

/// Serializes in-process Named Pipe transactions so concurrent startup/UI calls
/// (`get_status`, `get_service_status`, `connect`) never collide on the 1-instance pipe.
fn pipe_client_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn open_pipe(pipe_name: &str) -> AppResult<HandleGuard> {
    let pipe_wide = to_wide_null(pipe_name);
    for attempt in 0..PIPE_MAX_CONNECT_ATTEMPTS {
        // SAFETY: `pipe_wide` is null-terminated UTF-16 valid for the duration of `CreateFileW`.
        let handle_res = unsafe {
            CreateFileW(
                PCWSTR(pipe_wide.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED,
                None,
            )
        };
        let err = match handle_res {
            Ok(h) if h != INVALID_HANDLE_VALUE && !h.is_invalid() => return Ok(HandleGuard(h)),
            Ok(_) => {
                return Err(AppError::Service(format!(
                    "CreateFileW('{pipe_name}') returned invalid handle"
                )));
            }
            Err(e) => extract_win32_error(&e),
        };
        if err == ERROR_PIPE_BUSY && attempt + 1 < PIPE_MAX_CONNECT_ATTEMPTS {
            wait_busy_pipe(&pipe_wide);
            continue;
        }
        return Err(map_open_pipe_error(pipe_name, err));
    }

    Err(AppError::Service(format!(
        "Named Pipe '{pipe_name}' remained busy after {PIPE_MAX_CONNECT_ATTEMPTS} attempts"
    )))
}

fn wait_busy_pipe(pipe_wide: &[u16]) {
    // SAFETY: `pipe_wide` is null-terminated UTF-16 valid for `WaitNamedPipeW`.
    if unsafe { WaitNamedPipeW(PCWSTR(pipe_wide.as_ptr()), PIPE_WAIT_TIMEOUT_MS) }.as_bool() {
        return;
    }
    // Brief retry window in case server is cycling DisconnectNamedPipe -> ConnectNamedPipe.
    std::thread::sleep(PIPE_BUSY_FALLBACK_DELAY);
}

fn map_open_pipe_error(pipe_name: &str, err: WIN32_ERROR) -> AppError {
    if err == ERROR_FILE_NOT_FOUND {
        AppError::Coded(AppErrorPayload::ServicePipeUnavailable)
    } else if err == ERROR_ACCESS_DENIED {
        AppError::Coded(AppErrorPayload::ServiceAccessDenied)
    } else {
        AppError::Service(format!("Failed to open Named Pipe '{pipe_name}': {err:?}"))
    }
}

fn write_request_overlapped(pipe: HANDLE, io_event: HANDLE, payload: &[u8]) -> AppResult<Option<String>> {
    let mut offset = 0usize;
    while offset < payload.len() {
        match write_chunk_overlapped(pipe, io_event, &payload[offset..])? {
            OverlappedStep::Completed(0) => {
                return Err(AppError::Service("Named Pipe write returned 0 bytes".to_string()));
            }
            OverlappedStep::Completed(n) => offset += n as usize,
            OverlappedStep::DeferredDisconnect(msg) => return Ok(Some(msg)),
        }
    }
    Ok(None)
}

fn write_chunk_overlapped(pipe: HANDLE, io_event: HANDLE, slice: &[u8]) -> AppResult<OverlappedStep> {
    // SAFETY: `io_event` is a valid manual-reset event handle owned by the caller.
    let _ = unsafe { ResetEvent(io_event) };
    let mut ov = OVERLAPPED {
        hEvent: io_event,
        ..Default::default()
    };
    // SAFETY: `pipe` is overlapped; `slice` and `ov` stay live until completion or `CancelIoEx` + wait.
    let write_res = unsafe { WriteFile(pipe, Some(slice), None, Some(&mut ov)) };
    if let Err(e) = write_res {
        let err = extract_win32_error(&e);
        if is_disconnect_error(err) {
            return Ok(OverlappedStep::DeferredDisconnect(format!(
                "Named Pipe write failed: {e}"
            )));
        }
        if err != ERROR_IO_PENDING {
            return Err(AppError::Service(format!("Named Pipe write failed: {e}")));
        }
        wait_overlapped_event(pipe, &mut ov, io_event, PIPE_IO_TIMEOUT_MS, "write")?;
    }

    let mut written: u32 = 0;
    // SAFETY: `ov` has completed either synchronously or after `WAIT_OBJECT_0`.
    match unsafe { GetOverlappedResult(pipe, &ov, &mut written, false) } {
        Ok(()) => Ok(OverlappedStep::Completed(written)),
        Err(ov_err) if is_disconnect_error(extract_win32_error(&ov_err)) => Ok(OverlappedStep::DeferredDisconnect(
            format!("Named Pipe write failed: {ov_err}"),
        )),
        Err(ov_err) => Err(AppError::Service(format!("Named Pipe write failed: {ov_err}"))),
    }
}

fn read_chunk_overlapped(
    pipe: HANDLE,
    io_event: HANDLE,
    chunk: &mut [u8],
    remaining_ms: u32,
) -> AppResult<ChunkReadOutcome> {
    // SAFETY: `io_event` is a valid manual-reset event handle owned by the caller.
    let _ = unsafe { ResetEvent(io_event) };
    let mut ov = OVERLAPPED {
        hEvent: io_event,
        ..Default::default()
    };
    // SAFETY: `pipe` is overlapped; `chunk` and `ov` stay live until completion or `CancelIoEx` + wait.
    let res = unsafe { ReadFile(pipe, Some(chunk), None, Some(&mut ov)) };
    if let Err(e) = res {
        let err = extract_win32_error(&e);
        if err == ERROR_MORE_DATA {
            let mut transferred: u32 = 0;
            // SAFETY: `ov` completed with `ERROR_MORE_DATA`; querying bytes transferred does not wait.
            let _ = unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, false) };
            return Ok(ChunkReadOutcome::Bytes(transferred as usize, true));
        }
        if is_disconnect_error(err) {
            return Ok(ChunkReadOutcome::Eof);
        }
        if err != ERROR_IO_PENDING {
            return Err(AppError::Service(format!("Named Pipe read failed: {err:?}")));
        }
        wait_overlapped_event(pipe, &mut ov, io_event, remaining_ms, "read")?;
    }

    finish_overlapped_read(pipe, &ov)
}

fn finish_overlapped_read(pipe: HANDLE, ov: &OVERLAPPED) -> AppResult<ChunkReadOutcome> {
    let mut transferred: u32 = 0;
    // SAFETY: `ov` has completed either synchronously or after `WAIT_OBJECT_0`.
    match unsafe { GetOverlappedResult(pipe, ov, &mut transferred, false) } {
        Ok(()) => Ok(ChunkReadOutcome::Bytes(transferred as usize, false)),
        Err(ov_err) => {
            let gerr = extract_win32_error(&ov_err);
            if gerr == ERROR_MORE_DATA {
                Ok(ChunkReadOutcome::Bytes(transferred as usize, true))
            } else if is_disconnect_error(gerr) {
                Ok(ChunkReadOutcome::Eof)
            } else {
                Err(AppError::Service(format!("Named Pipe read failed: {gerr:?}")))
            }
        }
    }
}

fn wait_overlapped_event(
    pipe: HANDLE,
    ov: &mut OVERLAPPED,
    io_event: HANDLE,
    timeout_ms: u32,
    op_label: &str,
) -> AppResult<()> {
    // SAFETY: `io_event` is a valid event handle associated with `ov`.
    let wait = unsafe { WaitForSingleObject(io_event, timeout_ms) };
    if wait == WAIT_OBJECT_0 {
        return Ok(());
    }
    // SAFETY: Cancel pending I/O and block until kernel releases `ov` and caller buffer.
    unsafe {
        let _ = CancelIoEx(pipe, Some(ov));
        let mut dummy: u32 = 0;
        let _ = GetOverlappedResult(pipe, ov, &mut dummy, true);
    }
    Err(AppError::Service(if wait == WAIT_TIMEOUT {
        format!("Timed out waiting for Named Pipe {op_label} with Lark privileged helper service")
    } else {
        format!("Named Pipe {op_label} wait failed: 0x{:08X}", wait.0)
    }))
}

fn read_response_line_overlapped(pipe: HANDLE, io_event: HANDLE) -> AppResult<Vec<u8>> {
    // Do NOT call `FlushFileBuffers` before `ReadFile`: if the server rejects an unauthorized
    // caller before reading the request, `FlushFileBuffers` deadlocks both endpoints.
    let mut line = Vec::with_capacity(512);
    let mut chunk = [0u8; PIPE_READ_BUF_BYTES];
    let read_deadline = Instant::now() + Duration::from_millis(PIPE_IO_TIMEOUT_MS as u64);

    loop {
        let remaining_ms = read_deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(PIPE_IO_TIMEOUT_MS as u128) as u32;
        if remaining_ms == 0 {
            return Err(AppError::Service(
                "Timed out waiting for response from Lark privileged helper service".to_string(),
            ));
        }

        let (n, more_data) = match read_chunk_overlapped(pipe, io_event, &mut chunk, remaining_ms)? {
            ChunkReadOutcome::Bytes(n, more) => (n, more),
            ChunkReadOutcome::Eof => break,
        };

        let n = n.min(chunk.len());
        if n == 0 && !more_data {
            break;
        }
        if let Some(nl_pos) = chunk[..n].iter().position(|&b| b == b'\n') {
            if line.len() + nl_pos > MAX_RESPONSE_BYTES {
                return Err(AppError::Service(
                    "Named Pipe response exceeded maximum size".to_string(),
                ));
            }
            line.extend_from_slice(&chunk[..nl_pos]);
            break;
        }
        if line.len() + n > MAX_RESPONSE_BYTES {
            return Err(AppError::Service(
                "Named Pipe response exceeded maximum size".to_string(),
            ));
        }
        line.extend_from_slice(&chunk[..n]);
    }

    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(line)
}

fn extract_win32_error(err: &windows::core::Error) -> WIN32_ERROR {
    WIN32_ERROR::from_error(err).unwrap_or_else(|| {
        // SAFETY: Reading thread-local error immediately after a Win32 failure.
        unsafe { GetLastError() }
    })
}

fn is_disconnect_error(err: WIN32_ERROR) -> bool {
    err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA || err == ERROR_PIPE_NOT_CONNECTED
}
