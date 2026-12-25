use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use lark_ipc::{encode_message, ServiceHealthPayload, ServiceRequest, ServiceResponse};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{GetLastError, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE};
use windows::Win32::Storage::FileSystem::{FlushFileBuffers, ReadFile, WriteFile, PIPE_ACCESS_DUPLEX};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_WAIT,
};

use crate::infra::service_client::{is_valid_test_pipe_name, ServiceClient};
use crate::infra::win32::handles::HandleGuard;
use crate::infra::win32::strings::to_wide_null;

#[test]
fn concurrent_named_pipe_clients_serialize_without_pipe_busy_errors() {
    const THREADS: usize = 16;
    let pipe_name = format!(r"\\.\pipe\lark-test-unit-stress-{}", std::process::id());
    let pipe_w = to_wide_null(&pipe_name);
    // SAFETY: `pipe_w` is NUL-terminated UTF-16 and all parameters match Win32 docs.
    let pipe_handle = unsafe {
        CreateNamedPipeW(
            PCWSTR(pipe_w.as_ptr()),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            65536,
            65536,
            0,
            None,
        )
    };
    assert!(
        pipe_handle != INVALID_HANDLE_VALUE && !pipe_handle.is_invalid(),
        "CreateNamedPipeW failed"
    );
    let raw_handle = pipe_handle.0 as usize;
    let served = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let served_srv = served.clone();
    let stop_srv = stop.clone();

    let server = std::thread::spawn(move || {
        let h = HANDLE(raw_handle as *mut c_void);
        let _guard = HandleGuard(h);
        while !stop_srv.load(Ordering::SeqCst) && served_srv.load(Ordering::SeqCst) < THREADS {
            // SAFETY: `h` is a valid pipe handle owned by `_guard`.
            let connected = match unsafe { ConnectNamedPipe(h, None) } {
                Ok(()) => true,
                Err(_) => {
                    // SAFETY: Retrieving thread-local last error immediately after failure.
                    let err = unsafe { GetLastError() };
                    err == ERROR_PIPE_CONNECTED
                }
            };
            if !connected {
                continue;
            }
            let mut buf = [0u8; 4096];
            let mut read = 0u32;
            // SAFETY: `h` is connected and `buf` is valid writable memory.
            let _ = unsafe { ReadFile(h, Some(&mut buf), Some(&mut read), None) };
            if read > 0 {
                let resp = ServiceResponse::Health(ServiceHealthPayload {
                    service_version: "0.1.0-test".to_string(),
                    proxifyre_installed: true,
                    proxifyre_running: false,
                    proxifyre_version: Some("2.9.0".to_string()),
                    proxifyre_start_type: Some("Manual".to_string()),
                    ndisrd_running: true,
                    wfp_dynamic_active: false,
                    active_nrpt_count: 0,
                    firewall_profile_disabled: false,
                });
                if let Ok(bytes) = encode_message(&resp) {
                    let mut written = 0u32;
                    // SAFETY: `h` is connected and `bytes` is a valid readable slice.
                    let _ = unsafe { WriteFile(h, Some(&bytes), Some(&mut written), None) };
                    // SAFETY: `h` is a valid pipe handle.
                    let _ = unsafe { FlushFileBuffers(h) };
                }
                served_srv.fetch_add(1, Ordering::SeqCst);
            }
            // SAFETY: `h` is a valid pipe handle.
            let _ = unsafe { DisconnectNamedPipe(h) };
        }
    });

    let client = ServiceClient::with_pipe_name(pipe_name);
    let mut joins = Vec::with_capacity(THREADS);
    for _ in 0..THREADS {
        let c = client.clone();
        joins.push(std::thread::spawn(move || {
            c.send_request(ServiceRequest::HealthCheck {
                proxifyre_exe_path: None,
            })
        }));
    }

    let mut ok_count = 0usize;
    for j in joins {
        let res = j.join().expect("client thread panicked");
        assert!(res.is_ok(), "concurrent Named Pipe call failed: {res:?}");
        ok_count += 1;
    }
    stop.store(true, Ordering::SeqCst);
    let _ = server.join();
    assert_eq!(ok_count, THREADS);
    assert_eq!(served.load(Ordering::SeqCst), THREADS);
}

#[test]
fn rejects_pipe_path_traversal_names() {
    assert!(is_valid_test_pipe_name(r"\\.\pipe\lark-test-e2e_123"));
    assert!(!is_valid_test_pipe_name(r"\\.\pipe\lark-privileged-v1"));
    assert!(!is_valid_test_pipe_name(r"\\.\pipe\lark-test-\..\lark-privileged-v1"));
    assert!(!is_valid_test_pipe_name(r"\\.\pipe\lark-test-"));
    assert!(!is_valid_test_pipe_name(r"\\.\pipe\lark-test-a/b"));
}
