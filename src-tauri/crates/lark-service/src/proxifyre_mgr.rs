use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use lark_ipc::{InterceptorApplyRequest, InterceptorProxyEntry};
use serde::Serialize;
use tracing::{info, warn};
use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FIXEDFILEINFO,
};
use windows::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
    SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CHANGE_CONFIG,
    SERVICE_DEMAND_START, SERVICE_NO_CHANGE, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_STATUS_PROCESS,
};
use windows_service::service::{ServiceAccess, ServiceStartType, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::nrpt::{reject_reparse_points_in_ancestors, to_wide_null, write_file_atomic_secure};

pub const PROXIFYRE_SERVICE_NAME: &str = "ProxiFyreService";
pub const NDISRD_SERVICE_NAME: &str = "ndisrd";
pub const DEFAULT_PROXIFYRE_EXE: &str = r"C:\Program Files\ProxiFyre\ProxiFyre.exe";
const DEFAULT_PROXIFYRE_CFG: &str = r"C:\Program Files\ProxiFyre\app-config.json";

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
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProxiFyreDnsConfig {
    /// ALWAYS `"Direct"` — `"Proxy"` intercepts OS-wide port 53 (`Dnscache`) and breaks LAN/private DNS.
    mode: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProxiFyreProxyJson {
    app_names: Vec<String>,
    socks5_proxy_endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<String>,
    socks5_transport: &'static str,
    supported_protocols: Vec<String>,
    supported_address_families: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ProxiFyreAppConfigJson {
    log_level: String,
    /// Always `true` so RFC1918 LAN / private routes bypass the SOCKS5 proxy and use the OS routing table.
    bypass_lan: bool,
    dns: ProxiFyreDnsConfig,
    excludes: Vec<String>,
    proxies: Vec<ProxiFyreProxyJson>,
}

fn format_start_type(st: ServiceStartType) -> String {
    match st {
        ServiceStartType::AutoStart => "Automatic".to_string(),
        ServiceStartType::OnDemand => "Manual".to_string(),
        ServiceStartType::Disabled => "Disabled".to_string(),
        ServiceStartType::BootStart => "Boot".to_string(),
        ServiceStartType::SystemStart => "System".to_string(),
    }
}

/// Normalize log level strictly to values accepted by ProxiFyre `ConfigurationLogLevel`:
/// `Error`, `Warning`, `Info`, `Debug`, `All` (`"None"` is rejected as `LOG_LEVEL_UNKNOWN`).
fn normalize_log_level(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "none" | "off" | "silent" | "error" | "err" => "Error".to_string(),
        "warn" | "warning" => "Warning".to_string(),
        "debug" => "Debug".to_string(),
        "trace" | "all" => "All".to_string(),
        _ => "Info".to_string(),
    }
}

/// Extract the file version (`major.minor.patch`) of a PE binary using `GetFileVersionInfoW`.
pub fn detect_file_version(exe_path: &Path) -> Option<String> {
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
    if !ok.as_bool() || info_ptr.is_null() || (info_len as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>() {
        return None;
    }

    let fixed = unsafe { std::ptr::read_unaligned(info_ptr.cast::<VS_FIXEDFILEINFO>()) };
    let major = (fixed.dwFileVersionMS >> 16) & 0xffff;
    let minor = fixed.dwFileVersionMS & 0xffff;
    let patch = (fixed.dwFileVersionLS >> 16) & 0xffff;

    Some(format!("{major}.{minor}.{patch}"))
}

/// Extract the clean executable path from a Windows SCM `lpBinaryPathName` command line
/// (e.g. `"C:\Program Files\ProxiFyre\ProxiFyre.exe" -displayname "ProxiFyre Service" -servicename "ProxiFyreService"`
/// or unquoted `C:\Program Files\ProxiFyre\ProxiFyre.exe -flag`).
pub(crate) fn extract_exe_from_command_line(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path_str = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next()?
    } else {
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
    let clean = path_str.trim();
    if clean.is_empty() {
        None
    } else {
        Some(PathBuf::from(clean))
    }
}

/// Resolve the authoritative `ProxiFyre.exe` path from SCM `ProxiFyreService` configuration.
pub fn resolve_scm_proxifyre_exe() -> Option<PathBuf> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).ok()?;
    let svc = manager
        .open_service(PROXIFYRE_SERVICE_NAME, ServiceAccess::QUERY_CONFIG)
        .ok()?;
    let cfg = svc.query_config().ok()?;
    let raw = cfg.executable_path.to_string_lossy();
    extract_exe_from_command_line(&raw)
}

/// Query the live OS process ID (`dwProcessId`) of `ProxiFyreService` when it is `SERVICE_RUNNING`.
pub fn query_running_pid() -> Option<u32> {
    let scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }.ok()?;
    let scm_guard = ScHandleGuard(scm);
    let name_wide = to_wide_null(PROXIFYRE_SERVICE_NAME);
    let svc =
        unsafe { OpenServiceW(scm_guard.0, PCWSTR(name_wide.as_ptr()), SERVICE_QUERY_STATUS) }
            .ok()?;
    let svc_guard = ScHandleGuard(svc);

    let mut ssp = SERVICE_STATUS_PROCESS::default();
    let mut bytes_needed: u32 = 0;
    let status_buf = unsafe {
        std::slice::from_raw_parts_mut(
            (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>(),
        )
    };
    unsafe {
        QueryServiceStatusEx(
            svc_guard.0,
            SC_STATUS_PROCESS_INFO,
            Some(status_buf),
            &mut bytes_needed,
        )
    }
    .ok()?;

    if ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId != 0 {
        Some(ssp.dwProcessId)
    } else {
        None
    }
}

fn normalize_dir_for_cmp(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim().trim_matches('"');
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    stripped
        .replace('/', r"\")
        .trim_end_matches('\\')
        .to_lowercase()
}

fn validate_proxifyre_config_path_with_scm_dir(
    config_path: &str,
    scm_dir: Option<&Path>,
) -> Result<(), String> {
    let target = Path::new(config_path);
    if !target.is_absolute() {
        return Err(format!("proxifyre_config_path must be absolute: '{config_path}'"));
    }
    if target
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "proxifyre_config_path must not contain parent traversal: '{config_path}'"
        ));
    }
    let name_ok = target
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("app-config.json"));
    if !name_ok {
        return Err(format!(
            "proxifyre_config_path must point to app-config.json: '{config_path}'"
        ));
    }
    if let Some(expected_dir) = scm_dir {
        let Some(target_dir) = target.parent() else {
            return Err(format!(
                "proxifyre_config_path has no parent directory: '{config_path}'"
            ));
        };
        if normalize_dir_for_cmp(target_dir) != normalize_dir_for_cmp(expected_dir) {
            return Err(format!(
                "proxifyre_config_path '{}' must reside inside ProxiFyreService directory '{}'",
                config_path,
                expected_dir.display()
            ));
        }
    }
    reject_reparse_points_in_ancestors(target)?;
    Ok(())
}

fn validate_proxifyre_config_path(config_path: &str) -> Result<(), String> {
    let scm_exe = resolve_scm_proxifyre_exe();
    let scm_dir = scm_exe.as_deref().and_then(Path::parent);
    validate_proxifyre_config_path_with_scm_dir(config_path, scm_dir)
}

/// Query status of `ProxiFyreService`, `ndisrd` driver, and `ProxiFyre.exe` file version.
pub fn query_status(proxifyre_exe_override: Option<&str>) -> ProxiFyreStatus {
    let mut status = ProxiFyreStatus::default();
    let mut detected_exe_path: Option<PathBuf> = proxifyre_exe_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    if let Ok(manager) = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
    {
        if let Ok(svc) = manager.open_service(
            PROXIFYRE_SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
        ) {
            status.installed = true;
            if let Ok(st) = svc.query_status() {
                status.running = st.current_state == ServiceState::Running;
            }
            if let Ok(cfg) = svc.query_config() {
                status.start_type = Some(format_start_type(cfg.start_type));
                let candidate_missing = detected_exe_path
                    .as_ref()
                    .map(|p| !p.exists())
                    .unwrap_or(true);
                if candidate_missing {
                    let raw = cfg.executable_path.to_string_lossy();
                    if let Some(parsed) = extract_exe_from_command_line(&raw) {
                        if parsed.exists() {
                            detected_exe_path = Some(parsed);
                        }
                    }
                }
            }
        }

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

/// Switch `ProxiFyreService` to `DemandStart` (`Manual`) using Win32 `ChangeServiceConfigW`
/// with `SERVICE_NO_CHANGE` for all other fields so its binary path/account are never altered.
///
/// Returns `Ok(true)` if `ProxiFyreService` exists and is now `Manual`, `Ok(false)` if not installed.
pub fn ensure_manual_start_type() -> Result<bool, String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("Failed to open ServiceManager: {e}"))?;

    let svc = match manager.open_service(PROXIFYRE_SERVICE_NAME, ServiceAccess::QUERY_CONFIG) {
        Ok(s) => s,
        Err(_) => return Ok(false),
    };

    if let Ok(cfg) = svc.query_config() {
        if cfg.start_type == ServiceStartType::OnDemand {
            return Ok(true);
        }
    }

    let scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) }
        .map_err(|e| format!("OpenSCManagerW failed: {e}"))?;
    let scm_guard = ScHandleGuard(scm);

    let name_wide = to_wide_null(PROXIFYRE_SERVICE_NAME);
    let handle =
        unsafe { OpenServiceW(scm_guard.0, PCWSTR(name_wide.as_ptr()), SERVICE_CHANGE_CONFIG) }
            .map_err(|e| format!("OpenServiceW(ProxiFyreService) failed: {e}"))?;
    let svc_guard = ScHandleGuard(handle);

    unsafe {
        ChangeServiceConfigW(
            svc_guard.0,
            windows::Win32::System::Services::ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
            SERVICE_DEMAND_START,
            windows::Win32::System::Services::SERVICE_ERROR(SERVICE_NO_CHANGE),
            PCWSTR::null(),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    }
    .map_err(|e| format!("ChangeServiceConfigW(Manual) for ProxiFyreService failed: {e}"))?;

    info!("Set ProxiFyreService start type to Manual (DemandStart)");
    Ok(true)
}

fn wait_for_service_state(
    svc: &windows_service::service::Service,
    desired: ServiceState,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    let mut saw_start_pending = false;
    loop {
        let status = svc
            .query_status()
            .map_err(|e| format!("Failed to query ProxiFyreService state: {e}"))?;
        let state = status.current_state;
        if state == desired {
            return Ok(());
        }
        if desired == ServiceState::Running {
            if state == ServiceState::StartPending {
                saw_start_pending = true;
            } else if saw_start_pending && state == ServiceState::Stopped {
                return Err(format!(
                    "ProxiFyreService exited during startup (exit_code={:?})",
                    status.exit_code
                ));
            }
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "Timed out waiting for ProxiFyreService to reach {:?} (current: {:?})",
                desired, state
            ));
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

fn stop_and_wait_stopped(
    svc: &windows_service::service::Service,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    let mut last_stop_sent: Option<Instant> = None;
    loop {
        let state = svc
            .query_status()
            .map_err(|e| format!("Failed to query ProxiFyreService status: {e}"))?
            .current_state;
        match state {
            ServiceState::Stopped => return Ok(()),
            ServiceState::Running | ServiceState::Paused => {
                if last_stop_sent.map_or(true, |t| t.elapsed() >= Duration::from_secs(1)) {
                    if let Err(e) = svc.stop() {
                        warn!("ProxiFyreService stop request returned error: {e}");
                    }
                    last_stop_sent = Some(Instant::now());
                }
            }
            ServiceState::StartPending
            | ServiceState::StopPending
            | ServiceState::ContinuePending
            | ServiceState::PausePending => {
                // Wait through pending transitions; if StartPending finishes into Running,
                // the next iteration issues svc.stop().
            }
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "Timed out waiting for ProxiFyreService to reach Stopped (current: {:?})",
                state
            ));
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

fn write_config_atomic(config_path: &str, cfg: &ProxiFyreAppConfigJson) -> Result<(), String> {
    validate_proxifyre_config_path(config_path)?;
    let target = Path::new(config_path);
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("Failed to serialize ProxiFyre app-config.json: {e}"))?;

    write_file_atomic_secure(target, json.as_bytes())
        .map_err(|e| format!("Failed to atomically replace ProxiFyre config '{config_path}': {e}"))
}

/// Resolve the target `app-config.json` path:
/// - If `requested` is provided (non-empty), validate it strictly (including SCM directory confinement
///   whenever `ProxiFyreService` is installed, plus ancestor reparse-point checks).
/// - If `requested` is `None` or empty, derive `<scm_dir>\app-config.json` from SCM.
fn resolve_validated_config_path(requested: Option<&str>) -> Result<Option<String>, String> {
    let scm_exe = resolve_scm_proxifyre_exe();
    let scm_dir = scm_exe.as_deref().and_then(Path::parent);

    if let Some(raw) = requested.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(dir) = scm_dir {
            if raw.eq_ignore_ascii_case(DEFAULT_PROXIFYRE_CFG)
                && normalize_dir_for_cmp(dir) != normalize_dir_for_cmp(Path::new(r"C:\Program Files\ProxiFyre"))
            {
                let remapped = dir.join("app-config.json");
                if let Some(s) = remapped.to_str() {
                    validate_proxifyre_config_path_with_scm_dir(s, Some(dir))?;
                    return Ok(Some(s.to_string()));
                }
            }
        }
        validate_proxifyre_config_path_with_scm_dir(raw, scm_dir)?;
        return Ok(Some(raw.to_string()));
    }
    if let Some(dir) = scm_dir {
        let scm_cfg = dir.join("app-config.json");
        if let Some(s) = scm_cfg.to_str() {
            validate_proxifyre_config_path_with_scm_dir(s, Some(dir))?;
            return Ok(Some(s.to_string()));
        }
    }
    Ok(None)
}

fn convert_proxy_entry(entry: &InterceptorProxyEntry) -> ProxiFyreProxyJson {
    let protocols = if entry.supported_protocols.is_empty() {
        vec!["TCP".to_string(), "UDP".to_string()]
    } else {
        entry.supported_protocols.clone()
    };

    ProxiFyreProxyJson {
        app_names: entry.app_names.clone(),
        socks5_proxy_endpoint: entry.socks5_proxy_endpoint.clone(),
        username: entry.username.clone(),
        password: entry.password.clone(),
        socks5_transport: "TCP",
        supported_protocols: protocols,
        // Always capture both IPv4 and IPv6 so IPv6 connections never bypass the proxy via Happy Eyeballs.
        supported_address_families: vec!["IPv4".to_string(), "IPv6".to_string()],
    }
}

/// Write `app-config.json` atomically (ALWAYS with `dns.mode = "Direct"` and `bypassLan = true`),
/// enforce `Manual` start type on `ProxiFyreService`, and start/restart or stop the service cleanly.
pub fn apply_config(req: &InterceptorApplyRequest) -> Result<String, String> {
    let config_path = resolve_validated_config_path(Some(&req.proxifyre_config_path))?
        .ok_or_else(|| "proxifyre_config_path must not be empty".to_string())?;

    let installed = ensure_manual_start_type()?;
    if !installed {
        return Err("ProxiFyreService is not installed on this system".to_string());
    }

    let proxies: Vec<ProxiFyreProxyJson> = req
        .proxies
        .iter()
        .filter(|p| !p.app_names.is_empty())
        .map(convert_proxy_entry)
        .collect();

    let app_cfg = ProxiFyreAppConfigJson {
        log_level: normalize_log_level(&req.log_level),
        bypass_lan: true,
        dns: ProxiFyreDnsConfig { mode: "Direct" },
        excludes: req.excludes.clone(),
        proxies,
    };

    let should_run = req.start_service && !app_cfg.proxies.is_empty();
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("Failed to open ServiceManager: {e}"))?;
    let svc = manager
        .open_service(
            PROXIFYRE_SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP,
        )
        .map_err(|e| format!("Failed to open ProxiFyreService: {e}"))?;

    // Stop ProxiFyreService BEFORE atomically replacing app-config.json so there is never
    // a file-lock conflict or half-reloaded config state.
    stop_and_wait_stopped(&svc, Duration::from_secs(15))?;

    write_config_atomic(&config_path, &app_cfg)?;

    if should_run {
        svc.start::<&str>(&[])
            .map_err(|e| format!("Failed to start ProxiFyreService: {e}"))?;
        wait_for_service_state(&svc, ServiceState::Running, Duration::from_secs(15))?;
        info!(
            "Applied ProxiFyre config ({} proxy group(s)) and started ProxiFyreService",
            app_cfg.proxies.len()
        );
        Ok(format!(
            "Applied ProxiFyre config ({} group(s)) and started service",
            app_cfg.proxies.len()
        ))
    } else {
        info!("Applied ProxiFyre config and stopped ProxiFyreService (no active proxies)");
        Ok("Stopped ProxiFyreService (no active proxy groups)".to_string())
    }
}

/// Stop `ProxiFyreService`, enforce `Manual` start type, and optionally clear active proxies
/// in `app-config.json` so a stale config can never hijack traffic if started unexpectedly.
pub fn stop_service(config_path: Option<&str>) -> Result<String, String> {
    let should_attempt_stop = match ensure_manual_start_type() {
        Ok(v) => v,
        Err(e) => {
            warn!("Could not enforce Manual start type on ProxiFyreService (will still attempt stop): {e}");
            true
        }
    };

    if should_attempt_stop {
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .map_err(|e| format!("Failed to open ServiceManager: {e}"))?;
        if let Ok(svc) = manager.open_service(
            PROXIFYRE_SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::STOP,
        ) {
            stop_and_wait_stopped(&svc, Duration::from_secs(15))?;
        }
    }

    let candidate_cfg = match resolve_validated_config_path(config_path) {
        Ok(p) => p,
        Err(e) => {
            warn!("Ignoring invalid proxifyre_config_path during stop_service ({e}); checking SCM config path");
            resolve_validated_config_path(None).unwrap_or(None)
        }
    };

    if let Some(path) = candidate_cfg {
        if Path::new(&path).exists() {
            let safe_empty = ProxiFyreAppConfigJson {
                log_level: "Info".to_string(),
                bypass_lan: true,
                dns: ProxiFyreDnsConfig { mode: "Direct" },
                excludes: vec![
                    r"\mihomo.exe".to_string(),
                    r"\lark.exe".to_string(),
                    r"\lark-service.exe".to_string(),
                    r"\ProxiFyre.exe".to_string(),
                ],
                proxies: Vec::new(),
            };
            if let Err(e) = write_config_atomic(&path, &safe_empty) {
                warn!("Failed to clear ProxiFyre app-config.json on stop: {e}");
            }
        }
    }

    Ok("ProxiFyreService stopped and set to Manual".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_proxifyre_exe_from_scm_command_line_with_arguments() {
        let real_scm = r#""C:\Program Files\ProxiFyre\ProxiFyre.exe" -displayname "ProxiFyre Service" -servicename "ProxiFyreService""#;
        assert_eq!(
            extract_exe_from_command_line(real_scm),
            Some(PathBuf::from(r"C:\Program Files\ProxiFyre\ProxiFyre.exe"))
        );

        let unquoted = r"C:\Program Files\ProxiFyre\ProxiFyre.exe -servicename ProxiFyreService";
        assert_eq!(
            extract_exe_from_command_line(unquoted),
            Some(PathBuf::from(r"C:\Program Files\ProxiFyre\ProxiFyre.exe"))
        );

        let bare = r"C:\Tools\ProxiFyre\ProxiFyre.exe";
        assert_eq!(
            extract_exe_from_command_line(bare),
            Some(PathBuf::from(r"C:\Tools\ProxiFyre\ProxiFyre.exe"))
        );
    }

    #[test]
    fn confines_proxifyre_config_path_to_scm_service_directory() {
        let scm_dir = Path::new(r"C:\Program Files\ProxiFyre");
        assert!(validate_proxifyre_config_path_with_scm_dir(
            r"C:\Program Files\ProxiFyre\app-config.json",
            Some(scm_dir)
        )
        .is_ok());
        assert!(validate_proxifyre_config_path_with_scm_dir(
            r"c:\program files\proxifyre\app-config.json",
            Some(scm_dir)
        )
        .is_ok());
        assert!(validate_proxifyre_config_path_with_scm_dir(
            r"C:\Users\Public\app-config.json",
            Some(scm_dir)
        )
        .is_err());
        assert!(validate_proxifyre_config_path_with_scm_dir(
            r"C:\Program Files\ProxiFyre\..\Public\app-config.json",
            Some(scm_dir)
        )
        .is_err());
    }
}
