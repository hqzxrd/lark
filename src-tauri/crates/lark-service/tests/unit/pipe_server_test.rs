use std::ffi::c_void;
use std::time::Duration;

use lark_ipc::{decode_message, encode_message, ServiceRequest, ServiceResponse};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::Threading::{CreateEventW, SetEvent};

use crate::pipe_server::{run_pipe_server_with_handle, PIPE_BUF_SIZE};
use crate::registry::to_wide_null;
use crate::win32_guards::HandleGuard;

#[test]
fn unauthorized_caller_receives_structured_response_even_with_unread_inbound_bytes() {
    let pipe_name = format!(r"\\.\pipe\lark-test-unauth-drain-{}", std::process::id());
    let pipe_w = to_wide_null(&pipe_name);
    // SAFETY: Creating an isolated test named pipe with null-terminated UTF-16 name.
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
    // SAFETY: Creating an unnamed manual-reset Win32 event for test shutdown.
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

    // SAFETY: Connecting test client to the just-created isolated test pipe.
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

    let req = ServiceRequest::HealthCheck {
        proxifyre_exe_path: Some("C:\\Program Files\\ProxiFyre\\ProxiFyre.exe".repeat(4)),
    };
    let payload = encode_message(&req).unwrap();
    let mut written = 0u32;
    // SAFETY: `client_guard.0` is open and `payload` is live for the call.
    unsafe { WriteFile(client_guard.0, Some(&payload), Some(&mut written), None) }.unwrap();
    std::thread::sleep(Duration::from_millis(25));

    let mut resp_buf = [0u8; 4096];
    let mut read = 0u32;
    // SAFETY: `client_guard.0` is open and `resp_buf` is writable.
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
    // SAFETY: `stop_guard.0` is a live event handle owned by this test.
    let _ = unsafe { SetEvent(stop_guard.0) };
    // Wake blocked ConnectNamedPipe cleanly if it re-entered accept before SetEvent.
    // SAFETY: Best-effort dummy client connection to unblock accept loop.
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
