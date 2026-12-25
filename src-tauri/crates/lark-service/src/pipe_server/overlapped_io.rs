//! Overlapped Win32 Named Pipe read/write helpers with bounded timeouts and stop awareness.
//! Always cancels and waits synchronously on `OVERLAPPED` operations before returning so
//! kernel buffers never dangle across stack unwinds.

use std::time::{Duration, Instant};

use lark_ipc::{encode_message, ServiceResponse};
use tracing::{error, warn};
use windows::Win32::Foundation::{
    GetLastError, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_MORE_DATA, ERROR_NO_DATA, HANDLE, WAIT_OBJECT_0,
    WAIT_TIMEOUT,
};
use windows::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows::Win32::System::Threading::{ResetEvent, WaitForMultipleObjects, WaitForSingleObject};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use crate::error::{ServiceError, ServiceResult};

const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024; // 4 MiB hard cap per IPC transaction
const IO_TIMEOUT_MS: u32 = 10_000;
const READ_LINE_INITIAL_CAP: usize = 1024;
const PIPE_CHUNK_SIZE: usize = 4096;

pub(super) enum WaitOutcome {
    IoReady,
    StopRequested,
    TimedOut,
    Failed(String),
}

pub(super) fn wait_io_or_stop(io_event: HANDLE, stop_event: HANDLE, timeout_ms: u32) -> WaitOutcome {
    let handles = [io_event, stop_event];
    // SAFETY: Both handles in `handles` are valid live Win32 event handles for the duration of the wait.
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
pub(super) fn cancel_overlapped_and_wait(pipe: HANDLE, overlapped: &OVERLAPPED) {
    // SAFETY: `pipe` is a valid overlapped handle and `overlapped` points to the active stack `OVERLAPPED`.
    let _ = unsafe { CancelIoEx(pipe, Some(overlapped)) };
    let mut transferred: u32 = 0;
    // SAFETY: Blocking (`bWait = true`) ensures the kernel releases `overlapped` and its buffer
    // before the caller's stack frame unwinds.
    let _ = unsafe { GetOverlappedResult(pipe, overlapped, &mut transferred, true) };
}

pub(super) fn read_request_line(pipe: HANDLE, io_event: HANDLE, stop_event: HANDLE) -> ServiceResult<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_millis(IO_TIMEOUT_MS as u64);
    let mut line = Vec::with_capacity(READ_LINE_INITIAL_CAP);
    let mut chunk = [0u8; PIPE_CHUNK_SIZE];

    loop {
        let n = read_chunk_overlapped(pipe, io_event, stop_event, &mut chunk, deadline)?;
        if n == 0 {
            break;
        }
        let (take, done) = match chunk[..n].iter().position(|&b| b == b'\n') {
            Some(nl_pos) => (nl_pos, true),
            None => (n, false),
        };
        if line.len() + take > MAX_REQUEST_BYTES {
            return Err(ServiceError::Pipe(
                "IPC request exceeds maximum allowed size".to_string(),
            ));
        }
        line.extend_from_slice(&chunk[..take]);
        if done {
            break;
        }
    }

    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(line)
}

pub(super) fn write_response(
    pipe: HANDLE,
    io_event: HANDLE,
    stop_event: HANDLE,
    resp: &ServiceResponse,
    drain_timeout_ms: Option<u32>,
) {
    let bytes = match encode_message(resp) {
        Ok(bytes) => bytes,
        Err(e) => {
            error!("Failed to serialize ServiceResponse: {e}");
            return;
        }
    };
    if let Err(e) = write_all_overlapped(pipe, io_event, stop_event, &bytes) {
        warn!("Failed to send IPC response to client: {e}");
        return;
    }
    if let Some(timeout_ms) = drain_timeout_ms {
        wait_for_client_drain(pipe, io_event, stop_event, timeout_ms);
    }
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

fn finish_overlapped_read(pipe: HANDLE, overlapped: &OVERLAPPED, context: &str) -> ServiceResult<usize> {
    let mut transferred: u32 = 0;
    // SAFETY: `overlapped` completed before this helper is invoked.
    match unsafe { GetOverlappedResult(pipe, overlapped, &mut transferred, false) } {
        Ok(()) => Ok(transferred as usize),
        Err(_) => {
            // SAFETY: Reading thread-local error immediately after `GetOverlappedResult` failed.
            let gerr = unsafe { GetLastError() };
            if gerr == ERROR_BROKEN_PIPE || gerr == ERROR_NO_DATA {
                Ok(0)
            } else {
                Err(ServiceError::Pipe(format!(
                    "GetOverlappedResult({context}) failed: {gerr:?}"
                )))
            }
        }
    }
}

fn read_chunk_overlapped(
    pipe: HANDLE,
    io_event: HANDLE,
    stop_event: HANDLE,
    buf: &mut [u8],
    deadline: Instant,
) -> ServiceResult<usize> {
    let remaining_ms = remaining_deadline_ms(deadline)
        .ok_or_else(|| ServiceError::Pipe("Timed out waiting for client IPC request".to_string()))?;

    // SAFETY: `io_event` is a valid manual-reset event handle.
    let _ = unsafe { ResetEvent(io_event) };
    let mut overlapped = OVERLAPPED {
        hEvent: io_event,
        ..Default::default()
    };

    // With `FILE_FLAG_OVERLAPPED`, `lpNumberOfBytesRead` must be NULL.
    // SAFETY: `pipe` is a valid overlapped handle; `buf` and `overlapped` stay live until
    // completion or `cancel_overlapped_and_wait`.
    if unsafe { ReadFile(pipe, Some(buf), None, Some(&mut overlapped)) }.is_ok() {
        return finish_overlapped_read(pipe, &overlapped, "read immediate");
    }

    // SAFETY: Reading thread-local error immediately after `ReadFile` failed.
    let err = unsafe { GetLastError() };
    if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
        return Ok(0);
    }
    if err != ERROR_IO_PENDING {
        return Err(ServiceError::Pipe(format!("ReadFile failed: {err:?}")));
    }

    match wait_io_or_stop(io_event, stop_event, remaining_ms) {
        WaitOutcome::IoReady => finish_overlapped_read(pipe, &overlapped, "read"),
        WaitOutcome::StopRequested => {
            cancel_overlapped_and_wait(pipe, &overlapped);
            Err(ServiceError::Pipe("Service stop requested during read".to_string()))
        }
        WaitOutcome::TimedOut => {
            cancel_overlapped_and_wait(pipe, &overlapped);
            Err(ServiceError::Pipe(
                "Timed out waiting for client IPC request".to_string(),
            ))
        }
        WaitOutcome::Failed(e) => {
            cancel_overlapped_and_wait(pipe, &overlapped);
            Err(ServiceError::Pipe(e))
        }
    }
}

fn write_all_overlapped(pipe: HANDLE, io_event: HANDLE, stop_event: HANDLE, data: &[u8]) -> ServiceResult<()> {
    let deadline = Instant::now() + Duration::from_millis(IO_TIMEOUT_MS as u64);
    let mut offset = 0usize;

    while offset < data.len() {
        let remaining_ms = remaining_deadline_ms(deadline)
            .ok_or_else(|| ServiceError::Pipe("Timed out writing IPC response".to_string()))?;
        let written = write_chunk_overlapped(pipe, io_event, stop_event, &data[offset..], remaining_ms)?;
        if written == 0 {
            return Err(ServiceError::Pipe("WriteFile wrote 0 bytes".to_string()));
        }
        offset += written;
    }

    Ok(())
}

fn finish_overlapped_write(pipe: HANDLE, overlapped: &OVERLAPPED, context: &str) -> ServiceResult<usize> {
    let mut transferred: u32 = 0;
    // SAFETY: `overlapped` completed before this helper is invoked.
    unsafe { GetOverlappedResult(pipe, overlapped, &mut transferred, false) }
        .map_err(|e| ServiceError::Pipe(format!("GetOverlappedResult({context}) failed: {e}")))?;
    Ok(transferred as usize)
}

fn write_chunk_overlapped(
    pipe: HANDLE,
    io_event: HANDLE,
    stop_event: HANDLE,
    slice: &[u8],
    remaining_ms: u32,
) -> ServiceResult<usize> {
    // SAFETY: `io_event` is a valid manual-reset event handle.
    let _ = unsafe { ResetEvent(io_event) };
    let mut overlapped = OVERLAPPED {
        hEvent: io_event,
        ..Default::default()
    };

    // SAFETY: `pipe` is a valid overlapped handle; `slice` and `overlapped` stay live until
    // completion or `cancel_overlapped_and_wait`.
    if unsafe { WriteFile(pipe, Some(slice), None, Some(&mut overlapped)) }.is_ok() {
        return finish_overlapped_write(pipe, &overlapped, "write immediate");
    }

    // SAFETY: Reading thread-local error immediately after `WriteFile` failed.
    let err = unsafe { GetLastError() };
    if err != ERROR_IO_PENDING {
        return Err(ServiceError::Pipe(format!("WriteFile failed: {err:?}")));
    }

    match wait_io_or_stop(io_event, stop_event, remaining_ms) {
        WaitOutcome::IoReady => finish_overlapped_write(pipe, &overlapped, "write"),
        WaitOutcome::StopRequested => {
            cancel_overlapped_and_wait(pipe, &overlapped);
            Err(ServiceError::Pipe("Service stop requested during write".to_string()))
        }
        WaitOutcome::TimedOut => {
            cancel_overlapped_and_wait(pipe, &overlapped);
            Err(ServiceError::Pipe("Timed out writing IPC response".to_string()))
        }
        WaitOutcome::Failed(e) => {
            cancel_overlapped_and_wait(pipe, &overlapped);
            Err(ServiceError::Pipe(e))
        }
    }
}

/// Wait briefly for the client to finish reading the response and close its pipe handle,
/// draining inbound bytes so `UNAUTHORIZED_CALLER` responses are never purged on disconnect.
fn wait_for_client_drain(pipe: HANDLE, io_event: HANDLE, stop_event: HANDLE, timeout_ms: u32) {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
    let mut discard = [0u8; PIPE_CHUNK_SIZE];

    while let Some(remaining_ms) = remaining_deadline_ms(deadline) {
        // SAFETY: `stop_event` is a valid Win32 event handle owned by the caller.
        if unsafe { WaitForSingleObject(stop_event, 0) } == WAIT_OBJECT_0 {
            break;
        }
        if !drain_single_chunk(pipe, io_event, stop_event, &mut discard, remaining_ms) {
            break;
        }
    }
}

fn drain_single_chunk(
    pipe: HANDLE,
    io_event: HANDLE,
    stop_event: HANDLE,
    discard: &mut [u8],
    remaining_ms: u32,
) -> bool {
    // SAFETY: `io_event` is a valid manual-reset event handle.
    let _ = unsafe { ResetEvent(io_event) };
    let mut ov = OVERLAPPED {
        hEvent: io_event,
        ..Default::default()
    };
    // SAFETY: `pipe` is valid; `discard` and `ov` stay live until completion or cancellation.
    if unsafe { ReadFile(pipe, Some(discard), None, Some(&mut ov)) }.is_ok() {
        return check_drain_result(pipe, &ov);
    }

    // SAFETY: Reading thread-local error immediately after `ReadFile` returned failure.
    let err = unsafe { GetLastError() };
    if err == ERROR_MORE_DATA {
        let mut n: u32 = 0;
        // SAFETY: `ov` completed with `ERROR_MORE_DATA`; non-blocking result fetch is safe.
        let _ = unsafe { GetOverlappedResult(pipe, &ov, &mut n, false) };
        return true;
    }
    if err != ERROR_IO_PENDING {
        return false;
    }

    match wait_io_or_stop(io_event, stop_event, remaining_ms) {
        WaitOutcome::IoReady => check_drain_result(pipe, &ov),
        WaitOutcome::StopRequested | WaitOutcome::TimedOut | WaitOutcome::Failed(_) => {
            cancel_overlapped_and_wait(pipe, &ov);
            false
        }
    }
}

fn check_drain_result(pipe: HANDLE, ov: &OVERLAPPED) -> bool {
    let mut n: u32 = 0;
    // SAFETY: `ov` completed before calling `GetOverlappedResult`.
    match unsafe { GetOverlappedResult(pipe, ov, &mut n, false) } {
        Ok(()) => n > 0,
        Err(_) => {
            // SAFETY: Reading thread-local error immediately after `GetOverlappedResult`.
            unsafe { GetLastError() == ERROR_MORE_DATA }
        }
    }
}
