//! Named Pipe creation, SID validation, SDDL construction, and client executable verification.
//! Rejects remote clients and restricts pipe access to SYSTEM, Administrators, and the pinned caller SID.

#[cfg(feature = "test-hooks")]
use lark_ipc::is_valid_test_pipe_name;
use lark_ipc::PIPE_NAME;
use tracing::{info, warn};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{GetLastError, BOOL, HANDLE, HLOCAL, INVALID_HANDLE_VALUE};
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX};
use windows::Win32::System::Pipes::{
    CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    PIPE_WAIT,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::error::{ServiceError, ServiceResult};
use crate::registry::to_wide_null;
use crate::secure_fs::normalize_windows_path;
use crate::win32_guards::{HandleGuard, LocalMemGuard};

use super::listener::PIPE_BUF_SIZE;

const MAX_SID_SUFFIX_LEN: usize = 128;
const CLIENT_EXE_PATH_BUF_LEN: usize = 4096;
const PIPE_SDDL_BASE: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

/// Strict validation of a Windows SID string (`S-1-...`) before embedding into SDDL.
pub fn is_valid_sid_string(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    !rest.is_empty()
        && rest.len() <= MAX_SID_SUFFIX_LEN
        && rest
            .split('-')
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
}

pub(crate) fn create_secured_named_pipe(allowed_caller_sid: Option<&str>) -> ServiceResult<HandleGuard> {
    let sddl = build_pipe_sddl(allowed_caller_sid);
    let sddl_wide = to_wide_null(&sddl);
    let mut sd = PSECURITY_DESCRIPTOR::default();

    // SAFETY: `sddl_wide` is null-terminated UTF-16 and `&mut sd` receives a `LocalAlloc`-allocated
    // security descriptor immediately wrapped in `LocalMemGuard`.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(sddl_wide.as_ptr()), SDDL_REVISION_1, &mut sd, None)
    }
    .map_err(|e| {
        ServiceError::Pipe(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {e}"
        ))
    })?;
    let _sd_guard = LocalMemGuard(HLOCAL(sd.0));

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: BOOL(0),
    };

    let pipe_name_wide = to_wide_null(PIPE_NAME);
    // SAFETY: `pipe_name_wide` is null-terminated UTF-16 and `sa` references `sd` kept live by `_sd_guard`.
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
        // SAFETY: `GetLastError` reads the calling thread's error immediately after `CreateNamedPipeW`.
        let err = unsafe { GetLastError() };
        return Err(ServiceError::Pipe(format!(
            "CreateNamedPipeW('{PIPE_NAME}') failed: {:?}",
            err
        )));
    }

    info!("Created secured Named Pipe '{PIPE_NAME}' with SDDL '{sddl}'");
    Ok(HandleGuard(handle))
}

/// Create an isolated local Named Pipe for dry-run `--test-pipe` harness sessions.
#[cfg(feature = "test-hooks")]
pub(crate) fn create_test_named_pipe(pipe_name: &str) -> ServiceResult<HandleGuard> {
    if !is_valid_test_pipe_name(pipe_name) {
        return Err(ServiceError::Validation(format!(
            "Refusing to bind non-test pipe name '{pipe_name}' (must match '\\\\.\\pipe\\lark-test-[A-Za-z0-9_-]+')"
        )));
    }
    let pipe_name_wide = to_wide_null(pipe_name);
    // SAFETY: `pipe_name_wide` is null-terminated UTF-16 valid for the duration of `CreateNamedPipeW`.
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
        // SAFETY: `GetLastError` reads the calling thread's error immediately after `CreateNamedPipeW`.
        let err = unsafe { GetLastError() };
        return Err(ServiceError::Pipe(format!(
            "CreateNamedPipeW('{pipe_name}') failed: {:?}",
            err
        )));
    }

    info!("Created isolated test Named Pipe '{pipe_name}'");
    Ok(HandleGuard(handle))
}

struct ClientIdentity {
    pid: u32,
    exe_path: String,
}

pub(super) fn verify_client_process(pipe: HANDLE, allowed_caller_exe: Option<&str>) -> ServiceResult<u32> {
    let client = query_client_identity(pipe)?;

    if let Some(expected) = allowed_caller_exe.map(str::trim).filter(|s| !s.is_empty()) {
        if normalize_windows_path(&client.exe_path) != normalize_windows_path(expected) {
            warn!(
                "Rejected unauthorized Named Pipe caller pid={} exe='{}' (expected '{expected}')",
                client.pid, client.exe_path
            );
            return Err(ServiceError::Auth(format!(
                "Caller executable '{}' is not authorized to invoke {PIPE_NAME}",
                client.exe_path
            )));
        }
    }

    Ok(client.pid)
}

/// Build strict DACL SDDL allowing ONLY `SY` (SYSTEM), `BA` (Administrators),
/// and optionally the registered `caller_sid` — NEVER `WD` (Everyone) or `AU`.
fn build_pipe_sddl(allowed_caller_sid: Option<&str>) -> String {
    if let Some(sid) = allowed_caller_sid.map(str::trim).filter(|s| !s.is_empty()) {
        if is_valid_sid_string(sid) {
            return format!("{PIPE_SDDL_BASE}(A;;GRGW;;;{sid})");
        }
        warn!("Ignoring invalid AllowedCallerSid in registry: '{sid}'");
    }
    PIPE_SDDL_BASE.to_string()
}

fn query_client_identity(pipe: HANDLE) -> ServiceResult<ClientIdentity> {
    let mut client_pid: u32 = 0;
    // SAFETY: `pipe` is a connected server pipe handle and `&mut client_pid` is writable.
    unsafe { GetNamedPipeClientProcessId(pipe, &mut client_pid) }
        .map_err(|e| ServiceError::Auth(format!("GetNamedPipeClientProcessId failed: {e}")))?;

    // SAFETY: Opening client PID with limited query access; handle is immediately wrapped in RAII guard.
    let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, client_pid) }
        .map_err(|e| ServiceError::Auth(format!("OpenProcess(pid={client_pid}) failed: {e}")))?;
    let _proc_guard = HandleGuard(proc_handle);

    let mut buf = vec![0u16; CLIENT_EXE_PATH_BUF_LEN];
    let mut len = buf.len() as u32;
    // SAFETY: `proc_handle` is open with `PROCESS_QUERY_LIMITED_INFORMATION` and `buf` holds `len` u16s.
    unsafe { QueryFullProcessImageNameW(proc_handle, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len) }
        .map_err(|e| ServiceError::Auth(format!("QueryFullProcessImageNameW(pid={client_pid}) failed: {e}")))?;

    Ok(ClientIdentity {
        pid: client_pid,
        exe_path: String::from_utf16_lossy(&buf[..len as usize]),
    })
}
