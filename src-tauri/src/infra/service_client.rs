use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use lark_ipc::{decode_message, encode_message, ServiceRequest, ServiceResponse, PIPE_NAME, SERVICE_NAME};
use tracing::{info, warn};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_CANCELLED,
    ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_IO_PENDING, ERROR_MORE_DATA,
    ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE,
    HLOCAL, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT, WIN32_ERROR,
};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetFileVersionInfoSizeW, GetFileVersionInfoW, ReadFile, VerQueryValueW, WriteFile,
    FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING, VS_FIXEDFILEINFO,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::WaitNamedPipeW;
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceStatusEx,
    QUERY_SERVICE_CONFIGW, SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO,
    SERVICE_AUTO_START, SERVICE_BOOT_START, SERVICE_DEMAND_START, SERVICE_DISABLED,
    SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS_PROCESS,
    SERVICE_SYSTEM_START,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, ResetEvent,
    WaitForSingleObject,
};
use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

use crate::core::error::{AppError, AppResult};
use crate::core::models::ServiceStatus;

const PROXIFYRE_SERVICE_NAME: &str = "ProxiFyreService";
const NDISRD_SERVICE_NAME: &str = "ndisrd";
const DEFAULT_PROXIFYRE_EXE: &str = r"C:\Program Files\ProxiFyre\ProxiFyre.exe";

const PIPE_WAIT_TIMEOUT_MS: u32 = 2_000;
const PIPE_IO_TIMEOUT_MS: u32 = 45_000;
const PIPE_MAX_CONNECT_ATTEMPTS: usize = 8;
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const ELEVATED_WAIT_TIMEOUT_MS: u32 = 75_000;

/// Serializes in-process Named Pipe transactions so concurrent startup/UI calls
/// (`get_status`, `get_service_status`, `connect`) never collide on the 1-instance pipe.
fn pipe_client_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct ScHandleGuard(SC_HANDLE);

impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

struct LocalMemGuard(HLOCAL);

impl Drop for LocalMemGuard {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            unsafe {
                let _ = LocalFree(self.0);
            }
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Extract `major.minor.patch` file version from a Windows PE executable using `GetFileVersionInfoW`.
pub fn read_pe_file_version(exe_path: &Path) -> Option<String> {
    let path_str = exe_path.to_str()?;
    let wide = to_wide_null(path_str);

    let size = unsafe { GetFileVersionInfoSizeW(PCWSTR(wide.as_ptr()), None) };
    if size == 0 {
        return None;
    }

    let mut buffer = vec![0u8; size as usize];
    unsafe {
        GetFileVersionInfoW(
            PCWSTR(wide.as_ptr()),
            0,
            size,
            buffer.as_mut_ptr().cast::<c_void>(),
        )
        .ok()?;
    }

    let sub_block = to_wide_null(r"\");
    let mut info_ptr: *mut c_void = std::ptr::null_mut();
    let mut info_len: u32 = 0;

    let ok = unsafe {
        VerQueryValueW(
            buffer.as_ptr().cast::<c_void>(),
            PCWSTR(sub_block.as_ptr()),
            &mut info_ptr,
            &mut info_len,
        )
    };
    if !ok.as_bool()
        || info_ptr.is_null()
        || (info_len as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>()
    {
        return None;
    }

    let fixed = unsafe { std::ptr::read_unaligned(info_ptr.cast::<VS_FIXEDFILEINFO>()) };
    let major = (fixed.dwFileVersionMS >> 16) & 0xffff;
    let minor = fixed.dwFileVersionMS & 0xffff;
    let patch = (fixed.dwFileVersionLS >> 16) & 0xffff;
    Some(format!("{major}.{minor}.{patch}"))
}

fn strip_extended_prefix(path: &str) -> &str {
    path.strip_prefix(r"\\?\").unwrap_or(path)
}

fn quote_win32_arg(arg: &str) -> String {
    let clean = strip_extended_prefix(arg);
    let mut out = String::with_capacity(clean.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in clean.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn extract_exe_from_command_line(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path_str = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next()?
    } else {
        // Handle unquoted service paths containing spaces (e.g. `C:\Program Files\App\svc.exe -flag`).
        let lower = trimmed.to_ascii_lowercase();
        let mut found_exe = None;
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(".exe") {
            let end = search_from + rel + 4;
            if end == trimmed.len()
                || trimmed[end..].starts_with(|c: char| c.is_ascii_whitespace())
            {
                found_exe = Some(&trimmed[..end]);
                break;
            }
            search_from = end;
        }
        found_exe.or_else(|| trimmed.split_whitespace().next())?
    };
    if path_str.is_empty() {
        None
    } else {
        Some(PathBuf::from(path_str))
    }
}

struct ScmServiceQuery {
    installed: bool,
    running: bool,
    start_type: Option<String>,
    binary_path: Option<PathBuf>,
}

fn query_scm_service(scm: SC_HANDLE, name: &str, include_config: bool) -> ScmServiceQuery {
    let mut out = ScmServiceQuery {
        installed: false,
        running: false,
        start_type: None,
        binary_path: None,
    };

    let wide = to_wide_null(name);
    let access = if include_config {
        SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG
    } else {
        SERVICE_QUERY_STATUS
    };

    let Ok(svc) = (unsafe { OpenServiceW(scm, PCWSTR(wide.as_ptr()), access) }) else {
        return out;
    };
    let svc_guard = ScHandleGuard(svc);
    out.installed = true;

    let mut ssp = SERVICE_STATUS_PROCESS::default();
    let mut bytes_needed: u32 = 0;
    let status_buf = unsafe {
        std::slice::from_raw_parts_mut(
            (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
        )
    };
    if unsafe {
        QueryServiceStatusEx(
            svc_guard.0,
            SC_STATUS_PROCESS_INFO,
            Some(status_buf),
            &mut bytes_needed,
        )
    }
    .is_ok()
    {
        out.running = ssp.dwCurrentState == SERVICE_RUNNING;
    }

    if include_config {
        let mut needed: u32 = 0;
        let _ = unsafe { QueryServiceConfigW(svc_guard.0, None, 0, &mut needed) };
        if needed > 0 {
            // Allocate 8-byte aligned storage for `QUERY_SERVICE_CONFIGW` (contains pointer fields).
            let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
            let mut buf = vec![0u64; words];
            let buf_bytes = (buf.len() * std::mem::size_of::<u64>()) as u32;
            let cfg_ptr = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
            if unsafe { QueryServiceConfigW(svc_guard.0, Some(cfg_ptr), buf_bytes, &mut needed) }
                .is_ok()
            {
                let cfg = unsafe { &*cfg_ptr };
                out.start_type = Some(
                    match cfg.dwStartType {
                        SERVICE_AUTO_START => "Automatic",
                        SERVICE_DEMAND_START => "Manual",
                        SERVICE_DISABLED => "Disabled",
                        SERVICE_SYSTEM_START => "System",
                        SERVICE_BOOT_START => "Boot",
                        _ => "Unknown",
                    }
                    .to_string(),
                );
                if !cfg.lpBinaryPathName.is_null() {
                    if let Ok(raw) = unsafe { cfg.lpBinaryPathName.to_string() } {
                        out.binary_path = extract_exe_from_command_line(&raw);
                    }
                }
            }
        }
    }

    out
}

fn current_user_sid_string() -> AppResult<String> {
    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .map_err(|e| AppError::Service(format!("OpenProcessToken failed: {e}")))?;
    let token_guard = HandleGuard(token);

    let mut needed: u32 = 0;
    let first = unsafe { GetTokenInformation(token_guard.0, TokenUser, None, 0, &mut needed) };
    if first.is_ok() || needed == 0 {
        return Err(AppError::Service(
            "Unexpected empty response from GetTokenInformation(TokenUser)".to_string(),
        ));
    }
    let last_err = unsafe { GetLastError() };
    if last_err != ERROR_INSUFFICIENT_BUFFER {
        return Err(AppError::Service(format!(
            "GetTokenInformation(TokenUser) probe failed: {:?}",
            last_err
        )));
    }

    // Allocate 8-byte aligned storage for `TOKEN_USER` (contains `PSID` pointer).
    let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
    let mut buf = vec![0u64; words];
    let buf_bytes = (buf.len() * std::mem::size_of::<u64>()) as u32;
    unsafe {
        GetTokenInformation(
            token_guard.0,
            TokenUser,
            Some(buf.as_mut_ptr().cast::<c_void>()),
            buf_bytes,
            &mut needed,
        )
    }
    .map_err(|e| AppError::Service(format!("GetTokenInformation(TokenUser) failed: {e}")))?;

    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let mut sid_pwstr = PWSTR::null();
    unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_pwstr) }
        .map_err(|e| AppError::Service(format!("ConvertSidToStringSidW failed: {e}")))?;
    let _sid_guard = LocalMemGuard(HLOCAL(sid_pwstr.0.cast::<c_void>()));

    let sid = unsafe { sid_pwstr.to_string() }
        .map_err(|e| AppError::Service(format!("Invalid UTF-16 SID string: {e}")))?;
    Ok(sid)
}

/// Locates `lark.exe`, the target `lark-service.exe`, and any staged `lark-service.new.exe`
/// waiting to replace a previously locked running service binary on the next install/reinstall.
fn locate_service_binaries() -> AppResult<(PathBuf, PathBuf, Option<PathBuf>)> {
    let current_exe = std::env::current_exe()
        .map_err(|e| AppError::Service(format!("Failed to locate current executable: {e}")))?;
    let exe_dir = current_exe.parent().ok_or_else(|| {
        AppError::Service("Current executable has no parent directory".to_string())
    })?;

    let target = exe_dir.join("lark-service.exe");
    let staged = exe_dir.join("lark-service.new.exe");
    let staged_opt = staged.exists().then_some(staged);

    if target.exists() || staged_opt.is_some() {
        return Ok((current_exe, target, staged_opt));
    }

    Err(AppError::NotFound(format!(
        "Privileged helper binary not found next to application: {}",
        target.display()
    )))
}

fn locate_service_binary() -> AppResult<(PathBuf, PathBuf)> {
    match locate_service_binaries() {
        Ok((current_exe, target, staged)) => {
            if target.exists() {
                return Ok((current_exe, target));
            }
            if let Some(s) = staged {
                return Ok((current_exe, s));
            }
        }
        Err(orig_err) => {
            if let Ok(current_exe) = std::env::current_exe() {
                let pd = std::env::var("ProgramData")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| r"C:\ProgramData".to_string());
                let protected = PathBuf::from(pd.trim())
                    .join("Lark")
                    .join("Helper")
                    .join("lark-service.exe");
                if protected.exists() {
                    return Ok((current_exe, protected));
                }
            }
            return Err(orig_err);
        }
    }

    Err(AppError::NotFound(
        "Privileged helper binary not found".to_string(),
    ))
}

fn run_elevated_service_cli(service_exe: &Path, args: &str) -> AppResult<()> {
    let verb_w = to_wide_null("runas");
    let raw_file_str = service_exe
        .to_str()
        .ok_or_else(|| AppError::Service("Service executable path is not valid UTF-8".into()))?;
    let file_str = strip_extended_prefix(raw_file_str);
    let file_w = to_wide_null(file_str);
    let params_w = to_wide_null(args);
    let dir_w = service_exe
        .parent()
        .and_then(|p| p.to_str())
        .map(strip_extended_prefix)
        .filter(|s| !s.is_empty())
        .map(to_wide_null);

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb_w.as_ptr()),
        lpFile: PCWSTR(file_w.as_ptr()),
        lpParameters: PCWSTR(params_w.as_ptr()),
        lpDirectory: dir_w
            .as_ref()
            .map(|w| PCWSTR(w.as_ptr()))
            .unwrap_or(PCWSTR::null()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };

    if let Err(e) = unsafe { ShellExecuteExW(&mut sei) } {
        let last = WIN32_ERROR::from_error(&e).unwrap_or_else(|| unsafe { GetLastError() });
        if last == ERROR_CANCELLED {
            return Err(AppError::Service(
                "UAC elevation prompt was cancelled by user".to_string(),
            ));
        }
        return Err(AppError::Service(format!(
            "Failed to launch elevated lark-service.exe: {e}"
        )));
    }

    if sei.hProcess.is_invalid() || sei.hProcess.0.is_null() {
        return Err(AppError::Service(
            "Elevated helper process handle was not returned by ShellExecuteExW".to_string(),
        ));
    }
    let proc_guard = HandleGuard(sei.hProcess);

    let wait = unsafe { WaitForSingleObject(proc_guard.0, ELEVATED_WAIT_TIMEOUT_MS) };
    if wait != WAIT_OBJECT_0 {
        return Err(AppError::Service(
            "Timed out waiting for elevated lark-service.exe operation to complete".to_string(),
        ));
    }

    let mut exit_code: u32 = 1;
    unsafe { GetExitCodeProcess(proc_guard.0, &mut exit_code) }
        .map_err(|e| AppError::Service(format!("GetExitCodeProcess failed: {e}")))?;

    if exit_code != 0 {
        return Err(AppError::Service(format!(
            "Elevated lark-service.exe exited with error code {exit_code}"
        )));
    }

    Ok(())
}

/// Client for communicating with `LarkHelperService` over `\\.\pipe\lark-privileged-v1`
/// and performing read-only SCM queries or one-time UAC service installation.
#[derive(Debug, Clone, Default)]
pub struct ServiceClient {
    pipe_override: Option<String>,
}

#[cfg(any(test, feature = "test-hooks"))]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestServiceStateFile {
    #[serde(default)]
    installed: bool,
    #[serde(default)]
    running: bool,
    #[serde(default = "default_true_val")]
    proxifyre_installed: bool,
    #[serde(default)]
    proxifyre_running: bool,
    #[serde(default)]
    proxifyre_version: Option<String>,
    #[serde(default)]
    proxifyre_start_type: Option<String>,
    #[serde(default = "default_true_val")]
    ndisrd_running: bool,
    #[serde(default)]
    wfp_dynamic_active: bool,
    #[serde(default)]
    active_nrpt_count: usize,
    #[serde(default)]
    udp_offload_disabled: bool,
    #[serde(default)]
    recorded_requests: Vec<String>,
}

#[cfg(any(test, feature = "test-hooks"))]
fn default_true_val() -> bool {
    true
}

#[cfg(any(test, feature = "test-hooks"))]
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

#[cfg(any(test, feature = "test-hooks"))]
fn test_service_state_path(pipe_override: &Option<String>) -> Option<PathBuf> {
    if pipe_override.is_none() {
        return None;
    }
    std::env::var_os("LARK_TEST_SERVICE_STATE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

#[cfg(any(test, feature = "test-hooks"))]
fn read_test_service_state(path: &Path) -> TestServiceStateFile {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<TestServiceStateFile>(&raw).ok())
        .unwrap_or(TestServiceStateFile {
            installed: false,
            running: false,
            proxifyre_installed: true,
            proxifyre_running: false,
            proxifyre_version: Some("2.9.0".to_string()),
            proxifyre_start_type: Some("Manual".to_string()),
            ndisrd_running: true,
            wfp_dynamic_active: false,
            active_nrpt_count: 0,
            udp_offload_disabled: false,
            recorded_requests: Vec::new(),
        })
}

#[cfg(any(test, feature = "test-hooks"))]
fn write_test_service_state(path: &Path, state: &TestServiceStateFile) -> AppResult<()> {
    let json = serde_json::to_string_pretty(state)
        .map_err(|e| AppError::Service(format!("Failed to serialize test service state: {e}")))?;
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    std::fs::write(&tmp, json)
        .map_err(|e| AppError::Service(format!("Failed to write test service state: {e}")))?;
    std::fs::rename(&tmp, path)
        .map_err(|e| AppError::Service(format!("Failed to commit test service state: {e}")))?;
    Ok(())
}

impl ServiceClient {
    pub fn new() -> Self {
        #[cfg(any(test, feature = "test-hooks"))]
        let pipe_override = std::env::var("LARK_TEST_PIPE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| is_valid_test_pipe_name(s));
        #[cfg(not(any(test, feature = "test-hooks")))]
        let pipe_override = None;
        Self { pipe_override }
    }

    #[cfg(test)]
    pub fn with_pipe_name(pipe_name: String) -> Self {
        Self {
            pipe_override: Some(pipe_name),
        }
    }

    fn effective_pipe_name(&self) -> &str {
        self.pipe_override.as_deref().unwrap_or(PIPE_NAME)
    }

    fn open_pipe(&self) -> AppResult<HandleGuard> {
        let pipe_name = self.effective_pipe_name();
        let pipe_wide = to_wide_null(pipe_name);

        for attempt in 0..PIPE_MAX_CONNECT_ATTEMPTS {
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

            match handle_res {
                Ok(h) if h != INVALID_HANDLE_VALUE && !h.is_invalid() => {
                    return Ok(HandleGuard(h));
                }
                Ok(_) => {
                    return Err(AppError::Service(format!(
                        "CreateFileW('{pipe_name}') returned invalid handle"
                    )));
                }
                Err(e) => {
                    let err = WIN32_ERROR::from_error(&e)
                        .unwrap_or_else(|| unsafe { GetLastError() });
                    if err == ERROR_PIPE_BUSY && attempt + 1 < PIPE_MAX_CONNECT_ATTEMPTS {
                        let waited =
                            unsafe { WaitNamedPipeW(PCWSTR(pipe_wide.as_ptr()), PIPE_WAIT_TIMEOUT_MS) };
                        if waited.as_bool() {
                            continue;
                        }
                        let wait_err = unsafe { GetLastError() };
                        if wait_err == ERROR_FILE_NOT_FOUND {
                            // Brief retry window in case server is cycling DisconnectNamedPipe -> ConnectNamedPipe.
                            std::thread::sleep(Duration::from_millis(60));
                            continue;
                        }
                        std::thread::sleep(Duration::from_millis(60));
                        continue;
                    }
                    if err == ERROR_FILE_NOT_FOUND {
                        return Err(AppError::Service(
                            "Lark privileged helper service is not running (Named Pipe unavailable)"
                                .to_string(),
                        ));
                    }
                    if err == ERROR_ACCESS_DENIED {
                        return Err(AppError::Service(
                            "Access denied to Lark privileged helper pipe; reinstall the helper service"
                                .to_string(),
                        ));
                    }
                    return Err(AppError::Service(format!(
                        "Failed to open Named Pipe '{pipe_name}': {:?}",
                        err
                    )));
                }
            }
        }

        Err(AppError::Service(format!(
            "Named Pipe '{pipe_name}' remained busy after {PIPE_MAX_CONNECT_ATTEMPTS} attempts"
        )))
    }

    /// Send a single strictly typed `ServiceRequest` over `\\.\pipe\lark-privileged-v1`
    /// and read the newline-delimited JSON `ServiceResponse`.
    pub fn send_request(&self, req: ServiceRequest) -> AppResult<ServiceResponse> {
        let _guard = pipe_client_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let pipe = self.open_pipe()?;
        let payload = encode_message(&req).map_err(|e| {
            AppError::Service(format!("Failed to serialize ServiceRequest: {e}"))
        })?;

        let io_event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.map_err(|e| {
            AppError::Service(format!("CreateEventW(pipe client I/O) failed: {e}"))
        })?;
        let io_event_guard = HandleGuard(io_event);

        let mut offset = 0usize;
        let mut deferred_write_err: Option<String> = None;
        while offset < payload.len() {
            let _ = unsafe { ResetEvent(io_event_guard.0) };
            let mut ov = OVERLAPPED {
                hEvent: io_event_guard.0,
                ..Default::default()
            };
            let write_res =
                unsafe { WriteFile(pipe.0, Some(&payload[offset..]), None, Some(&mut ov)) };
            let written: u32 = match write_res {
                Ok(()) => {
                    let mut n: u32 = 0;
                    unsafe { GetOverlappedResult(pipe.0, &ov, &mut n, false) }.map_err(|e| {
                        AppError::Service(format!("GetOverlappedResult(write) failed: {e}"))
                    })?;
                    n
                }
                Err(e) => {
                    let err =
                        WIN32_ERROR::from_error(&e).unwrap_or_else(|| unsafe { GetLastError() });
                    if err == ERROR_IO_PENDING {
                        let wait =
                            unsafe { WaitForSingleObject(io_event_guard.0, PIPE_IO_TIMEOUT_MS) };
                        if wait == WAIT_OBJECT_0 {
                            let mut n: u32 = 0;
                            if let Err(ov_err) =
                                unsafe { GetOverlappedResult(pipe.0, &ov, &mut n, false) }
                            {
                                let gerr = WIN32_ERROR::from_error(&ov_err)
                                    .unwrap_or_else(|| unsafe { GetLastError() });
                                if gerr == ERROR_BROKEN_PIPE
                                    || gerr == ERROR_NO_DATA
                                    || gerr == ERROR_PIPE_NOT_CONNECTED
                                {
                                    deferred_write_err =
                                        Some(format!("Named Pipe write failed: {ov_err}"));
                                    break;
                                }
                                return Err(AppError::Service(format!(
                                    "Named Pipe write failed: {ov_err}"
                                )));
                            }
                            n
                        } else {
                            let _ = unsafe { CancelIoEx(pipe.0, Some(&ov)) };
                            let mut dummy: u32 = 0;
                            let _ = unsafe { GetOverlappedResult(pipe.0, &ov, &mut dummy, true) };
                            return Err(AppError::Service(if wait == WAIT_TIMEOUT {
                                "Timed out writing request to Lark privileged helper service"
                                    .to_string()
                            } else {
                                format!("Named Pipe write wait failed: 0x{:08X}", wait.0)
                            }));
                        }
                    } else if err == ERROR_BROKEN_PIPE
                        || err == ERROR_NO_DATA
                        || err == ERROR_PIPE_NOT_CONNECTED
                    {
                        // If the server rejected the caller before reading our request, it may already
                        // have queued an `UNAUTHORIZED_CALLER` JSON response before closing the pipe;
                        // attempt to read that structured error before failing.
                        deferred_write_err = Some(format!("Named Pipe write failed: {e}"));
                        break;
                    } else {
                        return Err(AppError::Service(format!("Named Pipe write failed: {e}")));
                    }
                }
            };
            if written == 0 {
                return Err(AppError::Service(
                    "Named Pipe write returned 0 bytes".to_string(),
                ));
            }
            offset += written as usize;
        }

        // Do NOT call `FlushFileBuffers` before `ReadFile`: if the server rejects an unauthorized
        // caller before reading the request, `FlushFileBuffers` deadlocks both endpoints.
        let mut line = Vec::with_capacity(512);
        let mut chunk = [0u8; 4096];
        let read_deadline = std::time::Instant::now() + Duration::from_millis(PIPE_IO_TIMEOUT_MS as u64);
        loop {
            let remaining_ms = read_deadline
                .saturating_duration_since(std::time::Instant::now())
                .as_millis()
                .min(PIPE_IO_TIMEOUT_MS as u128) as u32;
            if remaining_ms == 0 {
                return Err(AppError::Service(
                    "Timed out waiting for response from Lark privileged helper service"
                        .to_string(),
                ));
            }

            let _ = unsafe { ResetEvent(io_event_guard.0) };
            let mut ov = OVERLAPPED {
                hEvent: io_event_guard.0,
                ..Default::default()
            };
            let res = unsafe { ReadFile(pipe.0, Some(&mut chunk), None, Some(&mut ov)) };
            let (n, more_data) = match res {
                Ok(()) => {
                    let mut transferred: u32 = 0;
                    match unsafe { GetOverlappedResult(pipe.0, &ov, &mut transferred, false) } {
                        Ok(()) => (transferred as usize, false),
                        Err(ov_err) => {
                            let gerr = WIN32_ERROR::from_error(&ov_err)
                                .unwrap_or_else(|| unsafe { GetLastError() });
                            if gerr == ERROR_MORE_DATA {
                                (transferred as usize, true)
                            } else if gerr == ERROR_BROKEN_PIPE
                                || gerr == ERROR_NO_DATA
                                || gerr == ERROR_PIPE_NOT_CONNECTED
                            {
                                break;
                            } else {
                                return Err(AppError::Service(format!(
                                    "Named Pipe read failed: {:?}",
                                    gerr
                                )));
                            }
                        }
                    }
                }
                Err(e) => {
                    let err =
                        WIN32_ERROR::from_error(&e).unwrap_or_else(|| unsafe { GetLastError() });
                    if err == ERROR_IO_PENDING {
                        let wait = unsafe { WaitForSingleObject(io_event_guard.0, remaining_ms) };
                        if wait == WAIT_OBJECT_0 {
                            let mut transferred: u32 = 0;
                            match unsafe {
                                GetOverlappedResult(pipe.0, &ov, &mut transferred, false)
                            } {
                                Ok(()) => (transferred as usize, false),
                                Err(ov_err) => {
                                    let gerr = WIN32_ERROR::from_error(&ov_err)
                                        .unwrap_or_else(|| unsafe { GetLastError() });
                                    if gerr == ERROR_MORE_DATA {
                                        (transferred as usize, true)
                                    } else if gerr == ERROR_BROKEN_PIPE
                                        || gerr == ERROR_NO_DATA
                                        || gerr == ERROR_PIPE_NOT_CONNECTED
                                    {
                                        break;
                                    } else {
                                        return Err(AppError::Service(format!(
                                            "Named Pipe read failed: {:?}",
                                            gerr
                                        )));
                                    }
                                }
                            }
                        } else {
                            let _ = unsafe { CancelIoEx(pipe.0, Some(&ov)) };
                            let mut dummy: u32 = 0;
                            let _ = unsafe { GetOverlappedResult(pipe.0, &ov, &mut dummy, true) };
                            return Err(AppError::Service(if wait == WAIT_TIMEOUT {
                                "Timed out waiting for response from Lark privileged helper service"
                                    .to_string()
                            } else {
                                format!("Named Pipe read wait failed: 0x{:08X}", wait.0)
                            }));
                        }
                    } else if err == ERROR_MORE_DATA {
                        let mut transferred: u32 = 0;
                        let _ = unsafe { GetOverlappedResult(pipe.0, &ov, &mut transferred, false) };
                        (transferred as usize, true)
                    } else if err == ERROR_BROKEN_PIPE
                        || err == ERROR_NO_DATA
                        || err == ERROR_PIPE_NOT_CONNECTED
                    {
                        break;
                    } else {
                        return Err(AppError::Service(format!(
                            "Named Pipe read failed: {:?}",
                            err
                        )));
                    }
                }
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
        if line.is_empty() {
            if let Some(write_err) = deferred_write_err {
                return Err(AppError::Service(write_err));
            }
            return Err(AppError::Service(
                "Received empty response from Lark privileged helper service".to_string(),
            ));
        }

        decode_message::<ServiceResponse>(&line).map_err(|e| {
            AppError::Service(format!("Failed to decode ServiceResponse JSON: {e}"))
        })
    }

    /// Convenience helper sending a request and mapping `ServiceResponse::Error` into `AppError::Service`.
    pub fn send_ok(&self, req: ServiceRequest) -> AppResult<String> {
        match self.send_request(req)? {
            ServiceResponse::Ok { message } => Ok(message),
            ServiceResponse::Health(_) => Ok("OK".to_string()),
            ServiceResponse::Error { code, message } => {
                Err(AppError::Service(format!("[{code}] {message}")))
            }
        }
    }

    /// Query Windows SCM (read-only, no elevation required) for `LarkHelperService`,
    /// `ProxiFyreService`, and `ndisrd`, and enrich with live `HealthCheck` RPC data
    /// whenever the Named Pipe is reachable.
    pub fn query_status(&self, proxifyre_exe: Option<&str>) -> ServiceStatus {
        let mut status = ServiceStatus::default();

        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(state_path) = test_service_state_path(&self.pipe_override) {
            let st = read_test_service_state(&state_path);
            status.installed = st.installed;
            status.running = st.running;
            status.proxifyre_installed = st.proxifyre_installed;
            status.proxifyre_running = st.proxifyre_running;
            status.proxifyre_version = st.proxifyre_version;
            status.proxifyre_start_type = st.proxifyre_start_type;
            status.ndisrd_running = st.ndisrd_running;
            status.wfp_dynamic_active = st.wfp_dynamic_active;
            status.active_nrpt_count = st.active_nrpt_count;

            if status.running {
                let rpc_req = ServiceRequest::HealthCheck {
                    proxifyre_exe_path: proxifyre_exe.map(str::to_string),
                };
                match self.send_request(rpc_req) {
                    Ok(ServiceResponse::Health(health)) => {
                        status.pipe_connected = true;
                        status.proxifyre_installed = health.proxifyre_installed;
                        status.proxifyre_running = health.proxifyre_running;
                        if health.proxifyre_version.is_some() {
                            status.proxifyre_version = health.proxifyre_version;
                        }
                        if health.proxifyre_start_type.is_some() {
                            status.proxifyre_start_type = health.proxifyre_start_type;
                        }
                        status.ndisrd_running = health.ndisrd_running;
                        status.wfp_dynamic_active = health.wfp_dynamic_active;
                        status.active_nrpt_count = health.active_nrpt_count;
                        status.firewall_profile_disabled = health.firewall_profile_disabled;
                    }
                    Ok(ServiceResponse::Ok { .. }) => {
                        status.pipe_connected = true;
                    }
                    Ok(ServiceResponse::Error { code, message }) => {
                        warn!("Test service HealthCheck rejected: [{code}] {message}");
                    }
                    Err(e) => {
                        warn!("Test service running but Named Pipe probe failed: {e}");
                    }
                }
            }
            return status;
        }

        let mut exe_candidate: Option<PathBuf> = proxifyre_exe
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);

        if let Ok(scm) = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        {
            let scm_guard = ScHandleGuard(scm);

            let helper = query_scm_service(scm_guard.0, SERVICE_NAME, false);
            status.installed = helper.installed;
            status.running = helper.running;

            let pf = query_scm_service(scm_guard.0, PROXIFYRE_SERVICE_NAME, true);
            status.proxifyre_installed = pf.installed;
            status.proxifyre_running = pf.running;
            status.proxifyre_start_type = pf.start_type;
            let candidate_missing = exe_candidate.as_ref().map(|p| !p.exists()).unwrap_or(true);
            if candidate_missing && pf.binary_path.as_ref().is_some_and(|p| p.exists()) {
                exe_candidate = pf.binary_path;
            }

            let drv = query_scm_service(scm_guard.0, NDISRD_SERVICE_NAME, false);
            status.ndisrd_running = drv.running;
        }

        let resolved_exe = exe_candidate.unwrap_or_else(|| PathBuf::from(DEFAULT_PROXIFYRE_EXE));
        if resolved_exe.exists() {
            status.proxifyre_version = read_pe_file_version(&resolved_exe);
        }

        if status.running {
            let rpc_req = ServiceRequest::HealthCheck {
                proxifyre_exe_path: proxifyre_exe.map(str::to_string),
            };
            match self.send_request(rpc_req) {
                Ok(ServiceResponse::Health(health)) => {
                    status.pipe_connected = true;
                    status.proxifyre_installed = health.proxifyre_installed;
                    status.proxifyre_running = health.proxifyre_running;
                    if health.proxifyre_version.is_some() {
                        status.proxifyre_version = health.proxifyre_version;
                    }
                    if health.proxifyre_start_type.is_some() {
                        status.proxifyre_start_type = health.proxifyre_start_type;
                    }
                    status.ndisrd_running = health.ndisrd_running;
                    status.wfp_dynamic_active = health.wfp_dynamic_active;
                    status.active_nrpt_count = health.active_nrpt_count;
                    status.firewall_profile_disabled = health.firewall_profile_disabled;
                }
                Ok(ServiceResponse::Error { code, message }) => {
                    warn!("Service HealthCheck rejected: [{code}] {message}");
                }
                Ok(ServiceResponse::Ok { .. }) => {
                    status.pipe_connected = true;
                }
                Err(e) => {
                    warn!("Service is running in SCM but Named Pipe probe failed: {e}");
                }
            }
        }

        status
    }

    /// Perform ONE-TIME UAC elevation to install & start `LarkHelperService`, locking the
    /// Named Pipe DACL to the current interactive user's SID and current `lark.exe` path.
    pub fn install_service_elevated(&self) -> AppResult<()> {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(state_path) = test_service_state_path(&self.pipe_override) {
            let mut st = read_test_service_state(&state_path);
            st.installed = true;
            st.running = true;
            return write_test_service_state(&state_path, &st);
        }
        let (current_exe, target_service_exe, staged_new_exe) = locate_service_binaries()?;
        let sid = current_user_sid_string()?;

        let exe_str = current_exe.to_str().ok_or_else(|| {
            AppError::Service("Current executable path is not valid UTF-8".to_string())
        })?;
        let clean_exe_str = strip_extended_prefix(exe_str);

        if let Some(staged_exe) = staged_new_exe {
            let target_str = target_service_exe.to_str().ok_or_else(|| {
                AppError::Service("Service target path is not valid UTF-8".to_string())
            })?;
            let clean_target = strip_extended_prefix(target_str);
            let args = format!(
                "--install --caller-sid {sid} --caller-exe {} --replace-target {}",
                quote_win32_arg(clean_exe_str),
                quote_win32_arg(clean_target)
            );
            info!(
                "Launching elevated 1-click staged service update '{}' -> '{}' (caller SID={sid})",
                staged_exe.display(),
                target_service_exe.display()
            );
            run_elevated_service_cli(&staged_exe, &args)?;
            let _ = std::fs::remove_file(&staged_exe);
            return Ok(());
        }

        let args = format!(
            "--install --caller-sid {sid} --caller-exe {}",
            quote_win32_arg(clean_exe_str)
        );
        info!(
            "Launching elevated install for '{}' (caller SID={sid})",
            target_service_exe.display()
        );
        run_elevated_service_cli(&target_service_exe, &args)
    }

    /// Perform ONE-TIME UAC elevation to cleanly reset all managed rules and uninstall `LarkHelperService`.
    pub fn uninstall_service_elevated(&self) -> AppResult<()> {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(state_path) = test_service_state_path(&self.pipe_override) {
            let mut st = read_test_service_state(&state_path);
            st.installed = false;
            st.running = false;
            st.proxifyre_running = false;
            st.wfp_dynamic_active = false;
            st.active_nrpt_count = 0;
            return write_test_service_state(&state_path, &st);
        }
        let (_current_exe, service_exe) = locate_service_binary()?;
        info!(
            "Launching elevated uninstall for '{}'",
            service_exe.display()
        );
        run_elevated_service_cli(&service_exe, "--uninstall")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lark_ipc::ServiceHealthPayload;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use windows::Win32::Storage::FileSystem::FlushFileBuffers;
    use std::sync::Arc;
    use windows::Win32::Foundation::ERROR_PIPE_CONNECTED;
    use windows::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };

    #[test]
    fn concurrent_named_pipe_clients_serialize_without_pipe_busy_errors() {
        const THREADS: usize = 16;
        let pipe_name = format!(r"\\.\pipe\lark-test-unit-stress-{}", std::process::id());
        let pipe_w = to_wide_null(&pipe_name);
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
                let connected = match unsafe { ConnectNamedPipe(h, None) } {
                    Ok(()) => true,
                    Err(_) => {
                        let err = unsafe { GetLastError() };
                        err == ERROR_PIPE_CONNECTED
                    }
                };
                if !connected {
                    continue;
                }
                let mut buf = [0u8; 4096];
                let mut read = 0u32;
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
                        let _ = unsafe { WriteFile(h, Some(&bytes), Some(&mut written), None) };
                        let _ = unsafe { FlushFileBuffers(h) };
                    }
                    served_srv.fetch_add(1, Ordering::SeqCst);
                }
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
        assert!(!is_valid_test_pipe_name(
            r"\\.\pipe\lark-test-\..\lark-privileged-v1"
        ));
        assert!(!is_valid_test_pipe_name(r"\\.\pipe\lark-test-"));
        assert!(!is_valid_test_pipe_name(r"\\.\pipe\lark-test-a/b"));
    }
}
