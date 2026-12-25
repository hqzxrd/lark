//! Read-only Windows SCM queries for `lark-service`, `ProxiFyreService`, and `ndisrd`, plus PE versions.

use std::ffi::c_void;
use std::path::{Path, PathBuf};

use lark_ipc::{
    extract_exe_from_command_line, DEFAULT_PROXIFYRE_EXE, NDISRD_SERVICE_NAME, PROXIFYRE_SERVICE_NAME,
    PROXIFYRE_START_TYPE_AUTOMATIC, PROXIFYRE_START_TYPE_BOOT, PROXIFYRE_START_TYPE_DISABLED,
    PROXIFYRE_START_TYPE_MANUAL, PROXIFYRE_START_TYPE_SYSTEM, SERVICE_NAME,
};
use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FIXEDFILEINFO,
};
use windows::Win32::System::Services::{
    OpenSCManagerW, OpenServiceW, QueryServiceConfigW, QueryServiceStatusEx, QUERY_SERVICE_CONFIGW, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_AUTO_START, SERVICE_BOOT_START, SERVICE_DEMAND_START,
    SERVICE_DISABLED, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS_PROCESS,
    SERVICE_SYSTEM_START,
};

use crate::infra::win32::handles::ScHandleGuard;
use crate::infra::win32::strings::to_wide_null;
use lark_core::models::ServiceStatus;

/// Extract `major.minor.patch` file version from a Windows PE executable using `GetFileVersionInfoW`.
pub fn read_pe_file_version(exe_path: &Path) -> Option<String> {
    let path_str = exe_path.to_str()?;
    let wide = to_wide_null(path_str);

    // SAFETY: `wide` is null-terminated UTF-16 valid for the call; `None` ignores dummy out-param.
    let size = unsafe { GetFileVersionInfoSizeW(PCWSTR(wide.as_ptr()), None) };
    if size == 0 {
        return None;
    }

    let mut buffer = vec![0u8; size as usize];
    // SAFETY: `wide` is null-terminated UTF-16 and `buffer` has `size` writable bytes.
    unsafe {
        GetFileVersionInfoW(PCWSTR(wide.as_ptr()), 0, size, buffer.as_mut_ptr().cast::<c_void>()).ok()?;
    }

    let sub_block = to_wide_null(r"\");
    let mut info_ptr: *mut c_void = std::ptr::null_mut();
    let mut info_len: u32 = 0;

    // SAFETY: `buffer` holds the version resource block, `sub_block` is null-terminated UTF-16,
    // and `info_ptr` borrows into `buffer` for the remainder of this function.
    let ok = unsafe {
        VerQueryValueW(
            buffer.as_ptr().cast::<c_void>(),
            PCWSTR(sub_block.as_ptr()),
            &mut info_ptr,
            &mut info_len,
        )
    };
    if !ok.as_bool() || info_ptr.is_null() || (info_len as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>() {
        return None;
    }

    // SAFETY: `VerQueryValueW` verified `info_ptr` points to at least `size_of::<VS_FIXEDFILEINFO>()`
    // readable bytes inside `buffer`; `read_unaligned` handles arbitrary alignment safely.
    let fixed = unsafe { std::ptr::read_unaligned(info_ptr.cast::<VS_FIXEDFILEINFO>()) };
    let major = (fixed.dwFileVersionMS >> 16) & 0xffff;
    let minor = fixed.dwFileVersionMS & 0xffff;
    let patch = (fixed.dwFileVersionLS >> 16) & 0xffff;
    Some(format!("{major}.{minor}.{patch}"))
}

pub(super) fn query_live_scm_status(proxifyre_exe: Option<&str>) -> ServiceStatus {
    let mut status = ServiceStatus::default();
    let mut exe_candidate: Option<PathBuf> = proxifyre_exe
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    // SAFETY: Null machine/database names open the local SCM active database with read-only connect access.
    if let Ok(scm) = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) } {
        let scm_guard = ScHandleGuard(scm);

        let helper = query_scm_service(scm_guard.0, SERVICE_NAME, ScmQueryDetail::StatusOnly);
        status.installed = helper.installed;
        status.running = helper.running;

        let proxifyre = query_scm_service(scm_guard.0, PROXIFYRE_SERVICE_NAME, ScmQueryDetail::WithStartConfig);
        status.proxifyre_installed = proxifyre.installed;
        status.proxifyre_running = proxifyre.running;
        status.proxifyre_start_type = proxifyre.start_type;
        let candidate_missing = exe_candidate.as_ref().is_none_or(|p| !p.exists());
        if candidate_missing && proxifyre.binary_path.as_ref().is_some_and(|p| p.exists()) {
            exe_candidate = proxifyre.binary_path;
        }

        let drv = query_scm_service(scm_guard.0, NDISRD_SERVICE_NAME, ScmQueryDetail::StatusOnly);
        status.ndisrd_running = drv.running;
    }

    let resolved_exe = exe_candidate.unwrap_or_else(|| PathBuf::from(DEFAULT_PROXIFYRE_EXE));
    if resolved_exe.exists() {
        status.proxifyre_version = read_pe_file_version(&resolved_exe);
    }

    status
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScmQueryDetail {
    StatusOnly,
    WithStartConfig,
}

struct ScmServiceQuery {
    installed: bool,
    running: bool,
    start_type: Option<String>,
    binary_path: Option<PathBuf>,
}

fn query_scm_service(scm: SC_HANDLE, name: &str, detail: ScmQueryDetail) -> ScmServiceQuery {
    let mut out = ScmServiceQuery {
        installed: false,
        running: false,
        start_type: None,
        binary_path: None,
    };

    let wide = to_wide_null(name);
    let access = match detail {
        ScmQueryDetail::WithStartConfig => SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG,
        ScmQueryDetail::StatusOnly => SERVICE_QUERY_STATUS,
    };

    // SAFETY: `scm` is an open SCM handle and `wide` is null-terminated UTF-16.
    let Ok(svc) = (unsafe { OpenServiceW(scm, PCWSTR(wide.as_ptr()), access) }) else {
        return out;
    };
    let svc_guard = ScHandleGuard(svc);
    out.installed = true;
    out.running = is_service_running(svc_guard.0);
    if detail == ScmQueryDetail::WithStartConfig {
        let (start_type, binary_path) = query_service_config_fields(svc_guard.0);
        out.start_type = start_type;
        out.binary_path = binary_path;
    }
    out
}

fn is_service_running(svc: SC_HANDLE) -> bool {
    let mut ssp = SERVICE_STATUS_PROCESS::default();
    let mut bytes_needed: u32 = 0;
    // SAFETY: `ssp` is a POD struct initialized via `Default` with no aliasing references.
    let status_buf = unsafe {
        std::slice::from_raw_parts_mut(
            (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
        )
    };
    // SAFETY: `svc` is open with `SERVICE_QUERY_STATUS` and `status_buf` matches `SERVICE_STATUS_PROCESS`.
    unsafe { QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, Some(status_buf), &mut bytes_needed) }.is_ok()
        && ssp.dwCurrentState == SERVICE_RUNNING
}

fn query_service_config_fields(svc: SC_HANDLE) -> (Option<String>, Option<PathBuf>) {
    let mut needed: u32 = 0;
    // SAFETY: Passing `None` with size 0 probes the required byte length for `QUERY_SERVICE_CONFIGW`.
    let _ = unsafe { QueryServiceConfigW(svc, None, 0, &mut needed) };
    if needed == 0 {
        return (None, None);
    }

    let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
    let mut buf = vec![0u64; words];
    let buf_bytes = (buf.len() * std::mem::size_of::<u64>()) as u32;
    let config_ptr = buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    // SAFETY: `buf` is 8-byte aligned with `buf_bytes >= needed` writable bytes for `QUERY_SERVICE_CONFIGW`.
    if unsafe { QueryServiceConfigW(svc, Some(config_ptr), buf_bytes, &mut needed) }.is_err() {
        return (None, None);
    }

    // SAFETY: `QueryServiceConfigW` initialized `QUERY_SERVICE_CONFIGW` inside `buf`.
    let config = unsafe { &*config_ptr };
    let start_type = Some(
        match config.dwStartType {
            SERVICE_AUTO_START => PROXIFYRE_START_TYPE_AUTOMATIC,
            SERVICE_DEMAND_START => PROXIFYRE_START_TYPE_MANUAL,
            SERVICE_DISABLED => PROXIFYRE_START_TYPE_DISABLED,
            SERVICE_SYSTEM_START => PROXIFYRE_START_TYPE_SYSTEM,
            SERVICE_BOOT_START => PROXIFYRE_START_TYPE_BOOT,
            _ => "Unknown",
        }
        .to_string(),
    );
    let binary_path = if config.lpBinaryPathName.is_null() {
        None
    } else {
        // SAFETY: `config.lpBinaryPathName` points to a null-terminated UTF-16 string inside live `buf`.
        unsafe { config.lpBinaryPathName.to_string() }
            .ok()
            .and_then(|raw| extract_exe_from_command_line(&raw))
            .map(PathBuf::from)
    };
    (start_type, binary_path)
}
