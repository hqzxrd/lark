//! SCM queries and Win32 file-version inspection for `ProxiFyreService` and `ndisrd`.
//! Resolves the authoritative `ProxiFyre.exe` path from SCM configuration and enforces
//! `SERVICE_DEMAND_START` (`Manual`) start type.

use std::ffi::c_void;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use lark_ipc::{
    extract_exe_from_command_line, DEFAULT_PROXIFYRE_EXE, NDISRD_SERVICE_NAME, PROXIFYRE_SERVICE_NAME,
    PROXIFYRE_START_TYPE_AUTOMATIC, PROXIFYRE_START_TYPE_BOOT, PROXIFYRE_START_TYPE_DISABLED,
    PROXIFYRE_START_TYPE_MANUAL, PROXIFYRE_START_TYPE_SYSTEM,
};
use tracing::info;
use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FIXEDFILEINFO,
};
use windows::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, ENUM_SERVICE_TYPE,
    SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CHANGE_CONFIG, SERVICE_DEMAND_START, SERVICE_ERROR,
    SERVICE_NO_CHANGE, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS_PROCESS,
};
use windows_service::service::{Service, ServiceAccess, ServiceStartType, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::constants::SERVICE_POLL_INTERVAL;
use crate::error::{ServiceError, ServiceResult};
use crate::registry::to_wide_null;

const MAX_VERSION_INFO_BYTES: u32 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct ProxiFyreStatus {
    pub installed: bool,
    pub running: bool,
    pub version: Option<String>,
    pub start_type: Option<String>,
    pub ndisrd_running: bool,
}

struct ScHandleGuard(SC_HANDLE);

impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is an owned Win32 SCM/service handle not yet closed.
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

/// Resolve the authoritative `ProxiFyre.exe` path from SCM `ProxiFyreService` configuration.
pub fn resolve_scm_proxifyre_exe() -> Option<PathBuf> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
    let service = manager
        .open_service(PROXIFYRE_SERVICE_NAME, ServiceAccess::QUERY_CONFIG)
        .ok()?;
    let config = service.query_config().ok()?;
    extract_exe_path_from_command_line(&config.executable_path.to_string_lossy())
}

/// Query the live OS process ID (`dwProcessId`) of `ProxiFyreService` when running.
pub fn query_running_pid() -> Option<u32> {
    // SAFETY: Null machine/database names open the local SCM active database.
    let scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }.ok()?;
    let scm_guard = ScHandleGuard(scm);
    let name_wide = to_wide_null(PROXIFYRE_SERVICE_NAME);
    // SAFETY: `scm_guard.0` is open and `name_wide` is null-terminated UTF-16.
    let svc = unsafe { OpenServiceW(scm_guard.0, PCWSTR(name_wide.as_ptr()), SERVICE_QUERY_STATUS) }.ok()?;
    let svc_guard = ScHandleGuard(svc);

    let mut ssp = SERVICE_STATUS_PROCESS::default();
    let mut bytes_needed: u32 = 0;
    // SAFETY: `ssp` is a POD struct initialized via `Default`, viewed as exact-size mutable bytes.
    let status_buf = unsafe {
        std::slice::from_raw_parts_mut(
            (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
        )
    };
    // SAFETY: `svc_guard.0` is open with `SERVICE_QUERY_STATUS`.
    unsafe { QueryServiceStatusEx(svc_guard.0, SC_STATUS_PROCESS_INFO, Some(status_buf), &mut bytes_needed) }.ok()?;

    (ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId != 0).then_some(ssp.dwProcessId)
}

/// Query status of `ProxiFyreService`, `ndisrd` driver, and `ProxiFyre.exe` file version.
pub fn query_status(proxifyre_exe_override: Option<&str>) -> ProxiFyreStatus {
    let mut status = ProxiFyreStatus::default();
    let mut detected_exe_path = sanitize_exe_override(proxifyre_exe_override);

    if let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT) {
        inspect_proxifyre_service(&manager, &mut status, &mut detected_exe_path);
        if let Ok(drv) = manager.open_service(NDISRD_SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
            if let Ok(st) = drv.query_status() {
                status.ndisrd_running = st.current_state == ServiceState::Running;
            }
        }
    }

    let exe_candidate = detected_exe_path.unwrap_or_else(|| PathBuf::from(DEFAULT_PROXIFYRE_EXE));
    if exe_candidate.exists() {
        status.version = detect_file_version(&exe_candidate);
    }

    status
}

/// Switch `ProxiFyreService` to `DemandStart` (`Manual`) via `ChangeServiceConfigW`.
/// Returns `Ok(true)` if installed and now `Manual`, `Ok(false)` if not installed.
pub fn ensure_manual_start_type() -> ServiceResult<bool> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| ServiceError::ProxiFyre(format!("Failed to open ServiceManager: {e}")))?;

    let Ok(service) = manager.open_service(PROXIFYRE_SERVICE_NAME, ServiceAccess::QUERY_CONFIG) else {
        return Ok(false);
    };

    if let Ok(config) = service.query_config() {
        if config.start_type == ServiceStartType::OnDemand {
            return Ok(true);
        }
    }

    // SAFETY: Null machine/database names open the local SCM active database.
    let scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .map_err(|e| ServiceError::ProxiFyre(format!("OpenSCManagerW failed: {e}")))?;
    let scm_guard = ScHandleGuard(scm);

    let name_wide = to_wide_null(PROXIFYRE_SERVICE_NAME);
    // SAFETY: `scm_guard.0` is open and `name_wide` is null-terminated UTF-16.
    let handle = unsafe { OpenServiceW(scm_guard.0, PCWSTR(name_wide.as_ptr()), SERVICE_CHANGE_CONFIG) }
        .map_err(|e| ServiceError::ProxiFyre(format!("OpenServiceW({PROXIFYRE_SERVICE_NAME}) failed: {e}")))?;
    let svc_guard = ScHandleGuard(handle);

    // SAFETY: `svc_guard.0` is open with `SERVICE_CHANGE_CONFIG`; `SERVICE_NO_CHANGE` leaves
    // all unrelated fields unmodified.
    unsafe {
        ChangeServiceConfigW(
            svc_guard.0,
            ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
            SERVICE_DEMAND_START,
            SERVICE_ERROR(SERVICE_NO_CHANGE),
            PCWSTR::null(),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    }
    .map_err(|e| {
        ServiceError::ProxiFyre(format!(
            "ChangeServiceConfigW(Manual) for {PROXIFYRE_SERVICE_NAME} failed: {e}"
        ))
    })?;

    info!("Set {PROXIFYRE_SERVICE_NAME} start type to Manual (DemandStart)");
    Ok(true)
}

pub(crate) fn extract_exe_path_from_command_line(raw: &str) -> Option<PathBuf> {
    extract_exe_from_command_line(raw).map(PathBuf::from)
}

pub(super) fn wait_for_service_state(service: &Service, desired: ServiceState, timeout: Duration) -> ServiceResult<()> {
    let deadline = Instant::now() + timeout;
    let mut saw_start_pending = false;
    loop {
        let status = service
            .query_status()
            .map_err(|e| ServiceError::ProxiFyre(format!("Failed to query {PROXIFYRE_SERVICE_NAME} state: {e}")))?;
        let state = status.current_state;
        if state == desired {
            return Ok(());
        }
        if desired == ServiceState::Running {
            if state == ServiceState::StartPending {
                saw_start_pending = true;
            } else if saw_start_pending && state == ServiceState::Stopped {
                return Err(ServiceError::ProxiFyre(format!(
                    "{PROXIFYRE_SERVICE_NAME} exited during startup (exit_code={:?})",
                    status.exit_code
                )));
            }
        }
        if Instant::now() >= deadline {
            return Err(ServiceError::ProxiFyre(format!(
                "Timed out waiting for {PROXIFYRE_SERVICE_NAME} to reach {:?} (current: {:?})",
                desired, state
            )));
        }
        std::thread::sleep(SERVICE_POLL_INTERVAL);
    }
}

fn sanitize_exe_override(raw: Option<&str>) -> Option<PathBuf> {
    let trimmed = raw?.trim().trim_matches('"').trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains('\r') || trimmed.contains('\n') {
        return None;
    }
    let path = PathBuf::from(trimmed);
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    let is_exe = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
    is_exe.then_some(path)
}

fn inspect_proxifyre_service(
    manager: &ServiceManager,
    status: &mut ProxiFyreStatus,
    detected_exe_path: &mut Option<PathBuf>,
) {
    let Ok(service) = manager.open_service(
        PROXIFYRE_SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
    ) else {
        return;
    };
    status.installed = true;
    if let Ok(st) = service.query_status() {
        status.running = st.current_state == ServiceState::Running;
    }
    let Ok(config) = service.query_config() else {
        return;
    };
    status.start_type = Some(format_start_type(config.start_type));
    if detected_exe_path.as_ref().is_some_and(|p| p.exists()) {
        return;
    }
    let raw = config.executable_path.to_string_lossy();
    if let Some(parsed) = extract_exe_path_from_command_line(&raw) {
        if parsed.exists() {
            *detected_exe_path = Some(parsed);
        }
    }
}

fn format_start_type(st: ServiceStartType) -> String {
    match st {
        ServiceStartType::AutoStart => PROXIFYRE_START_TYPE_AUTOMATIC.to_string(),
        ServiceStartType::OnDemand => PROXIFYRE_START_TYPE_MANUAL.to_string(),
        ServiceStartType::Disabled => PROXIFYRE_START_TYPE_DISABLED.to_string(),
        ServiceStartType::BootStart => PROXIFYRE_START_TYPE_BOOT.to_string(),
        ServiceStartType::SystemStart => PROXIFYRE_START_TYPE_SYSTEM.to_string(),
    }
}

fn detect_file_version(exe_path: &Path) -> Option<String> {
    let path_str = exe_path.to_str()?;
    let wide = to_wide_null(path_str);

    // SAFETY: `wide` is null-terminated UTF-16 valid for the call.
    let size = unsafe { GetFileVersionInfoSizeW(PCWSTR(wide.as_ptr()), None) };
    if size == 0 || size > MAX_VERSION_INFO_BYTES {
        return None;
    }

    let mut buffer = vec![0u8; size as usize];
    // SAFETY: `wide` is null-terminated UTF-16 and `buffer` holds `size` writable bytes.
    unsafe {
        GetFileVersionInfoW(PCWSTR(wide.as_ptr()), 0, size, buffer.as_mut_ptr().cast::<c_void>()).ok()?;
    }

    let sub_block = to_wide_null(r"\");
    let mut info_ptr: *mut c_void = std::ptr::null_mut();
    let mut info_len: u32 = 0;

    // SAFETY: `buffer` was populated by `GetFileVersionInfoW` and `info_ptr` borrows into it.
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

    // SAFETY: `info_ptr` is verified non-null with at least `size_of::<VS_FIXEDFILEINFO>()` bytes.
    let fixed = unsafe { std::ptr::read_unaligned(info_ptr.cast::<VS_FIXEDFILEINFO>()) };
    let major = (fixed.dwFileVersionMS >> 16) & 0xffff;
    let minor = fixed.dwFileVersionMS & 0xffff;
    let patch = (fixed.dwFileVersionLS >> 16) & 0xffff;
    Some(format!("{major}.{minor}.{patch}"))
}
