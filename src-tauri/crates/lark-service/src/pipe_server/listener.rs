//! Accept loop and per-request dispatch for the secured Named Pipe server.
//! Authenticates each connected client process before forwarding decoded IPC requests
//! to the service runtime handler.

use std::time::Duration;

use lark_ipc::{decode_message, ServiceRequest, ServiceResponse};
use tracing::{error, info, warn};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{GetLastError, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE, WAIT_OBJECT_0};
use windows::Win32::System::Pipes::{ConnectNamedPipe, DisconnectNamedPipe};
use windows::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject, INFINITE};
use windows::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};

use crate::constants::{ERR_INVALID_REQUEST, ERR_UNAUTHORIZED_CALLER};
use crate::error::{ServiceError, ServiceResult};
use crate::win32_guards::HandleGuard;

use super::overlapped_io::{
    cancel_overlapped_and_wait, read_request_line, wait_io_or_stop, write_response, WaitOutcome,
};
use super::security::verify_client_process;

pub(crate) const PIPE_BUF_SIZE: u32 = 64 * 1024;
const UNAUTH_DRAIN_TIMEOUT_MS: u32 = 150;
const RESPONSE_DRAIN_TIMEOUT_MS: u32 = 1_500;
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);

enum AcceptOutcome {
    Connected,
    Retry,
    Stop,
}

/// Run the single-instance secured Named Pipe server loop on an already-created pipe handle
/// until `stop_event` is signaled.
pub(crate) fn run_pipe_server_with_handle<F>(
    pipe_guard: HandleGuard,
    stop_event: HANDLE,
    allowed_caller_exe: Option<&str>,
    mut handler: F,
) -> ServiceResult<()>
where
    F: FnMut(u32, &ServiceRequest) -> ServiceResponse,
{
    // SAFETY: Creating an unnamed manual-reset Win32 event with default security attributes.
    let io_event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
        .map_err(|e| ServiceError::Pipe(format!("CreateEventW(io_event) failed: {e}")))?;
    let io_event_guard = HandleGuard(io_event);

    loop {
        // SAFETY: `stop_event` is a valid Win32 event handle owned by the caller for the loop duration.
        if unsafe { WaitForSingleObject(stop_event, 0) } == WAIT_OBJECT_0 {
            info!("Named Pipe server stopping gracefully");
            break;
        }

        match accept_pipe_client(pipe_guard.0, io_event_guard.0, stop_event) {
            AcceptOutcome::Connected => {}
            AcceptOutcome::Retry => continue,
            AcceptOutcome::Stop => break,
        }

        handle_connected_client(
            pipe_guard.0,
            io_event_guard.0,
            stop_event,
            allowed_caller_exe,
            &mut handler,
        );

        // SAFETY: `pipe_guard.0` is an open server pipe handle owned by this function.
        let _ = unsafe { DisconnectNamedPipe(pipe_guard.0) };
    }

    Ok(())
}

fn handle_connected_client<F>(
    pipe: HANDLE,
    io_event: HANDLE,
    stop_event: HANDLE,
    allowed_caller_exe: Option<&str>,
    handler: &mut F,
) where
    F: FnMut(u32, &ServiceRequest) -> ServiceResponse,
{
    let client_pid = match verify_client_process(pipe, allowed_caller_exe) {
        Ok(pid) => pid,
        Err(auth_err) => {
            let resp = ServiceResponse::Error {
                code: ERR_UNAUTHORIZED_CALLER.to_string(),
                message: auth_err.to_string(),
            };
            // Brief bounded drain so relocated legitimate clients reliably receive
            // `UNAUTHORIZED_CALLER`, while hostile peers cannot stall or deadlock the server.
            write_response(pipe, io_event, stop_event, &resp, Some(UNAUTH_DRAIN_TIMEOUT_MS));
            return;
        }
    };

    let line = match read_request_line(pipe, io_event, stop_event) {
        Ok(line) if !line.is_empty() => line,
        Ok(_) => return,
        Err(read_err) => {
            warn!("IPC read error: {read_err}");
            return;
        }
    };

    let resp = match decode_message::<ServiceRequest>(&line) {
        Ok(req) => handler(client_pid, &req),
        Err(parse_err) => {
            warn!("Invalid IPC JSON request: {parse_err}");
            ServiceResponse::Error {
                code: ERR_INVALID_REQUEST.to_string(),
                message: format!("Malformed ServiceRequest JSON: {parse_err}"),
            }
        }
    };
    write_response(pipe, io_event, stop_event, &resp, Some(RESPONSE_DRAIN_TIMEOUT_MS));
}

fn accept_pipe_client(pipe: HANDLE, io_event: HANDLE, stop_event: HANDLE) -> AcceptOutcome {
    // SAFETY: `io_event` is a valid manual-reset event handle created for this loop.
    let _ = unsafe { ResetEvent(io_event) };
    let mut connect_ov = OVERLAPPED {
        hEvent: io_event,
        ..Default::default()
    };

    // SAFETY: `pipe` is an overlapped server pipe handle and `connect_ov` stays pinned on
    // this stack frame until synchronous completion or `cancel_overlapped_and_wait`.
    if unsafe { ConnectNamedPipe(pipe, Some(&mut connect_ov)) }.is_ok() {
        return AcceptOutcome::Connected;
    }

    // SAFETY: `GetLastError` reads the calling thread's error immediately after `ConnectNamedPipe`.
    let err = unsafe { GetLastError() };
    if err == ERROR_PIPE_CONNECTED {
        return AcceptOutcome::Connected;
    }
    if err != ERROR_IO_PENDING {
        warn!("ConnectNamedPipe failed: {:?}", err);
        std::thread::sleep(ACCEPT_RETRY_DELAY);
        return AcceptOutcome::Retry;
    }

    match wait_io_or_stop(io_event, stop_event, INFINITE) {
        WaitOutcome::IoReady => {
            let mut dummy: u32 = 0;
            // SAFETY: `connect_ov` is the pending `OVERLAPPED` whose event just signaled.
            match unsafe { GetOverlappedResult(pipe, &connect_ov, &mut dummy, false) } {
                Ok(()) => AcceptOutcome::Connected,
                Err(e) => {
                    warn!("GetOverlappedResult(connect) failed: {e}");
                    AcceptOutcome::Retry
                }
            }
        }
        WaitOutcome::StopRequested => {
            cancel_overlapped_and_wait(pipe, &connect_ov);
            info!("Named Pipe server stopping gracefully");
            AcceptOutcome::Stop
        }
        WaitOutcome::TimedOut => {
            cancel_overlapped_and_wait(pipe, &connect_ov);
            AcceptOutcome::Retry
        }
        WaitOutcome::Failed(e) => {
            cancel_overlapped_and_wait(pipe, &connect_ov);
            error!("Named Pipe accept wait failed: {e}");
            AcceptOutcome::Stop
        }
    }
}
