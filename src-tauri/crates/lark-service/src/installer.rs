//! Windows Service installation, upgrade replacement, and clean uninstallation.
//! Validates caller SID/executable, registers `lark-service` with BFE dependency
//! and recovery actions, and tears down managed state on uninstall.

use std::ffi::OsString;
use std::path::{Component, Path};
use std::time::{Duration, Instant};

use lark_ipc::{PROXIFYRE_SERVICE_NAME, SERVICE_DISPLAY_NAME, SERVICE_NAME};
use tracing::{info, warn};
use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceDependency, ServiceErrorControl,
    ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::constants::{
    FILE_RETRY_INTERVAL, FILE_RETRY_TIMEOUT, FLAG_CALLER_EXE, FLAG_CALLER_SID, FLAG_INSTALL, HELPER_RECREATE_TIMEOUT,
    HELPER_REMOVAL_TIMEOUT, HELPER_START_TIMEOUT, HELPER_STOP_TIMEOUT_INSTALL, HELPER_STOP_TIMEOUT_UNINSTALL,
    SERVICE_POLL_INTERVAL, SERVICE_RECREATE_RETRY_INTERVAL, SERVICE_STOP_RESEND_INTERVAL, WIN32_ERROR_ACCESS_DENIED,
    WIN32_ERROR_SERVICE_DOES_NOT_EXIST, WIN32_ERROR_SERVICE_MARKED_FOR_DELETE,
};
use crate::error::{ServiceError, ServiceResult};
use crate::hardening::{
    copy_staged_binary_with_retry, resolve_protected_helper_paths, stage_protected_helper_binary,
    validate_replace_target,
};
use crate::nrpt;
use crate::pipe_server::is_valid_sid_string;
use crate::proxifyre_manager;
use crate::recovery::resolve_last_proxifyre_config_path;
use crate::registry::{
    delete_lark_registry_tree, read_helper_reg_string, write_helper_reg_string, REG_VAL_CALLER_EXE, REG_VAL_CALLER_SID,
    REG_VAL_LAST_DIRTY_PATH,
};
use crate::secure_fs::{
    normalize_path_for_cmp, read_dirty_state, reject_reparse_points_in_ancestors, update_dirty_state,
};
use crate::udp_offload::{restore_original_udp_offload_state, UdpOffloadRestoreMode};
use crate::wfp::WfpManager;

const HELPER_SERVICE_DESCRIPTION: &str =
    "Lark privileged network helper for per-app interception, dynamic Kill-Switch, and crash-safe DNS recovery";
const BFE_SERVICE_NAME: &str = "BFE";
const FAILURE_RESET_PERIOD: Duration = Duration::from_secs(86_400);
const RESTART_DELAY_FIRST: Duration = Duration::from_secs(1);
const RESTART_DELAY_SECOND: Duration = Duration::from_secs(5);
const RESTART_DELAY_THIRD: Duration = Duration::from_secs(15);

pub(crate) struct ValidatedInstallCaller {
    pub(crate) sid: String,
    pub(crate) exe_path: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopTimeoutPolicy {
    Fail,
    IgnoreAndContinue,
}

pub(crate) fn cmd_install(
    caller_sid: Option<&str>,
    caller_exe: Option<&str>,
    replace_target: Option<&str>,
) -> ServiceResult<()> {
    let caller = validate_install_caller_args(caller_sid, caller_exe)?;

    let exe_path = std::env::current_exe()
        .map_err(|e| ServiceError::ServiceControl(format!("Failed to resolve current_exe: {e}")))?;
    let validated_replace = match replace_target {
        Some(raw) => {
            let target = validate_replace_target(&exe_path, raw)?;
            reject_reparse_points_in_ancestors(&target)?;
            Some(target)
        }
        None => None,
    };
    let _ = resolve_protected_helper_paths()?;

    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| ServiceError::ServiceControl(format!("Failed to open ServiceManager (are you elevated?): {e}")))?;

    write_helper_reg_string(REG_VAL_CALLER_SID, &caller.sid)?;
    info!("Saved AllowedCallerSid in HKLM\\SOFTWARE\\Lark\\Helper");

    write_helper_reg_string(REG_VAL_CALLER_EXE, &caller.exe_path)?;
    info!("Saved AllowedCallerExe in HKLM\\SOFTWARE\\Lark\\Helper");

    match proxifyre_manager::ensure_manual_start_type() {
        Ok(true) => info!("Verified {PROXIFYRE_SERVICE_NAME} start type is Manual"),
        Ok(false) => info!("{PROXIFYRE_SERVICE_NAME} not installed yet; skipping start-type check"),
        Err(e) => warn!("Warning setting {PROXIFYRE_SERVICE_NAME} to Manual: {e}"),
    }

    let existing_service = manager
        .open_service(
            SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::STOP,
        )
        .ok();

    if let Some(ref existing) = existing_service {
        stop_service_with_deadline(existing, HELPER_STOP_TIMEOUT_INSTALL, StopTimeoutPolicy::Fail)?;
    }

    if let Some(ref target_exe) = validated_replace {
        if normalize_path_for_cmp(&exe_path) != normalize_path_for_cmp(target_exe) {
            reject_reparse_points_in_ancestors(target_exe)?;
            copy_staged_binary_with_retry(&exe_path, target_exe)?;
            info!(
                "Replaced '{}' from staged '{}'",
                target_exe.display(),
                exe_path.display()
            );
        }
    }

    let final_service_exe = stage_protected_helper_binary(&exe_path)?;
    let service_info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        // AutoStart guarantees crash-recovery cleanup runs automatically on Windows boot.
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: final_service_exe,
        launch_arguments: Vec::new(),
        // Depend strictly on BFE so WFP is ready on boot without depending on MpsSvc.
        dependencies: vec![ServiceDependency::Service(OsString::from(BFE_SERVICE_NAME))],
        account_name: None, // LocalSystem
        account_password: None,
    };

    let service = create_or_update_helper_service(&manager, existing_service, &service_info)?;
    configure_failure_actions_and_start(&service)
}

pub(crate) fn cmd_uninstall() -> ServiceResult<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| ServiceError::ServiceControl(format!("Failed to open ServiceManager: {e}")))?;

    let scm_error = remove_scm_helper_service(&manager)?;

    let dirty_path = read_helper_reg_string(REG_VAL_LAST_DIRTY_PATH);
    let dirty_state = dirty_path.as_deref().and_then(read_dirty_state);
    let config_path = resolve_last_proxifyre_config_path(dirty_state.as_ref());

    if let Err(e) = proxifyre_manager::stop_service(config_path.as_deref()) {
        warn!("Uninstall warning stopping {PROXIFYRE_SERVICE_NAME}: {e}");
    }

    let removed_fw = WfpManager::cleanup_managed_firewall_rules_static();
    info!("Uninstall removed {removed_fw} managed firewall rule(s)");

    match nrpt::clear_managed_rules() {
        Ok(n) => {
            info!("Uninstall removed {n} managed NRPT rule(s)");
            nrpt::flush_dns_cache();
        }
        Err(e) => warn!("Uninstall warning clearing NRPT rules: {e}"),
    }

    restore_original_udp_offload_state(UdpOffloadRestoreMode::CheckPersistedOnly);

    if let Some(path) = dirty_path {
        if let Err(e) = update_dirty_state(&path, |st| {
            st.nrpt_active = false;
            st.interceptor_active = false;
        }) {
            warn!("Uninstall warning updating dirty-state.json: {e}");
        }
    }

    remove_protected_helper_files();
    delete_lark_registry_tree();

    if let Some(err) = scm_error {
        return Err(ServiceError::ServiceControl(err));
    }

    info!("{SERVICE_NAME} uninstalled cleanly");
    Ok(())
}

pub(crate) fn validate_install_caller_args(
    caller_sid: Option<&str>,
    caller_exe: Option<&str>,
) -> ServiceResult<ValidatedInstallCaller> {
    let sid = caller_sid.map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| {
        ServiceError::Validation(format!("Missing required {FLAG_CALLER_SID} <SID> for {FLAG_INSTALL}"))
    })?;
    if !is_valid_sid_string(sid) {
        return Err(ServiceError::Validation(format!(
            "Invalid {FLAG_CALLER_SID} format: '{sid}'"
        )));
    }

    let clean_exe = caller_exe
        .map(|e| e.trim().trim_matches('"').trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ServiceError::Validation(format!("Missing required {FLAG_CALLER_EXE} <PATH> for {FLAG_INSTALL}"))
        })?;
    if clean_exe.contains('\0') || clean_exe.contains('\r') || clean_exe.contains('\n') {
        return Err(ServiceError::Validation(format!(
            "Invalid control characters in {FLAG_CALLER_EXE}: '{clean_exe}'"
        )));
    }

    let exe_path = Path::new(clean_exe);
    if !exe_path.is_absolute() {
        return Err(ServiceError::Validation(format!(
            "{FLAG_CALLER_EXE} must be an absolute path: '{clean_exe}'"
        )));
    }
    if exe_path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ServiceError::Validation(format!(
            "{FLAG_CALLER_EXE} must not contain parent traversal: '{clean_exe}'"
        )));
    }
    let is_exe = exe_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
    if !is_exe {
        return Err(ServiceError::Validation(format!(
            "{FLAG_CALLER_EXE} must point to an .exe file: '{clean_exe}'"
        )));
    }
    Ok(ValidatedInstallCaller {
        sid: sid.to_string(),
        exe_path: clean_exe.to_string(),
    })
}

pub(crate) fn stop_service_with_deadline(
    service: &Service,
    timeout: Duration,
    timeout_policy: StopTimeoutPolicy,
) -> ServiceResult<()> {
    let deadline = Instant::now() + timeout;
    let mut last_stop_sent: Option<Instant> = None;

    while Instant::now() < deadline {
        let status = match service.query_status() {
            Ok(st) => st,
            Err(e) if timeout_policy == StopTimeoutPolicy::Fail => {
                return Err(ServiceError::ServiceControl(format!(
                    "Failed to query service status while stopping: {e}"
                )));
            }
            Err(_) => return Ok(()),
        };
        match status.current_state {
            ServiceState::Stopped => return Ok(()),
            ServiceState::Running | ServiceState::Paused => {
                maybe_send_stop_request(service, &mut last_stop_sent);
            }
            _ => {
                // Pending transition — wait until settled.
            }
        }
        std::thread::sleep(SERVICE_POLL_INTERVAL);
    }

    if timeout_policy == StopTimeoutPolicy::IgnoreAndContinue {
        return Ok(());
    }
    let final_status = service
        .query_status()
        .map_err(|e| ServiceError::ServiceControl(format!("Failed to confirm service stopped after timeout: {e}")))?;
    if final_status.current_state != ServiceState::Stopped {
        return Err(ServiceError::ServiceControl(format!(
            "Timed out stopping service (state: {:?})",
            final_status.current_state
        )));
    }
    Ok(())
}

fn maybe_send_stop_request(service: &Service, last_stop_sent: &mut Option<Instant>) {
    if last_stop_sent.is_some_and(|t| t.elapsed() < SERVICE_STOP_RESEND_INTERVAL) {
        return;
    }
    if let Err(e) = service.stop() {
        warn!("Service stop request returned error: {e}");
    }
    *last_stop_sent = Some(Instant::now());
}

fn create_or_update_helper_service(
    manager: &ServiceManager,
    existing_service: Option<Service>,
    service_info: &ServiceInfo,
) -> ServiceResult<Service> {
    let access = ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::CHANGE_CONFIG;

    let Some(existing) = existing_service else {
        let created = manager
            .create_service(service_info, access)
            .map_err(|e| ServiceError::ServiceControl(format!("Failed to create {SERVICE_NAME}: {e}")))?;
        let _ = created.set_description(HELPER_SERVICE_DESCRIPTION);
        return Ok(created);
    };

    if existing.change_config(service_info).is_ok() {
        let _ = existing.set_description(HELPER_SERVICE_DESCRIPTION);
        return Ok(existing);
    }

    // Handle ERROR_SERVICE_MARKED_FOR_DELETE: drop handle, wait for SCM removal, recreate.
    drop(existing);
    let wait_deadline = Instant::now() + HELPER_RECREATE_TIMEOUT;
    while Instant::now() < wait_deadline {
        if let Ok(created) = manager.create_service(service_info, access) {
            let _ = created.set_description(HELPER_SERVICE_DESCRIPTION);
            return Ok(created);
        }
        std::thread::sleep(SERVICE_RECREATE_RETRY_INTERVAL);
    }
    Err(ServiceError::ServiceControl(format!(
        "Failed to update or recreate {SERVICE_NAME} config"
    )))
}

fn configure_failure_actions_and_start(service: &Service) -> ServiceResult<()> {
    let failure_actions = ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(FAILURE_RESET_PERIOD),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: RESTART_DELAY_FIRST,
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: RESTART_DELAY_SECOND,
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: RESTART_DELAY_THIRD,
            },
        ]),
    };
    if let Err(e) = service.update_failure_actions(failure_actions) {
        warn!("Could not configure SCM crash-recovery failure actions for {SERVICE_NAME}: {e}");
    }

    service
        .start::<&str>(&[])
        .map_err(|e| ServiceError::ServiceControl(format!("Failed to start {SERVICE_NAME}: {e}")))?;
    wait_helper_running(service, HELPER_START_TIMEOUT)
}

fn wait_helper_running(service: &Service, timeout: Duration) -> ServiceResult<()> {
    let deadline = Instant::now() + timeout;
    let mut saw_start_pending = false;
    loop {
        let status = service
            .query_status()
            .map_err(|e| ServiceError::ServiceControl(format!("Failed to query {SERVICE_NAME} status: {e}")))?;
        let state = status.current_state;
        if state == ServiceState::Running {
            info!("{SERVICE_NAME} installed and running");
            return Ok(());
        }
        if state == ServiceState::StartPending {
            saw_start_pending = true;
        } else if saw_start_pending && state == ServiceState::Stopped {
            return Err(ServiceError::ServiceControl(format!(
                "{SERVICE_NAME} aborted during startup (exit_code={:?})",
                status.exit_code
            )));
        }
        if Instant::now() >= deadline {
            return Err(ServiceError::ServiceControl(format!(
                "Timed out waiting for {SERVICE_NAME} to start (current state: {:?})",
                state
            )));
        }
        std::thread::sleep(SERVICE_POLL_INTERVAL);
    }
}

fn remove_scm_helper_service(manager: &ServiceManager) -> ServiceResult<Option<String>> {
    let service = match manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    ) {
        Ok(s) => s,
        Err(windows_service::Error::Winapi(ref io_err))
            if io_err.raw_os_error() == Some(WIN32_ERROR_SERVICE_DOES_NOT_EXIST) =>
        {
            info!("{SERVICE_NAME} is not installed; continuing cleanup");
            return Ok(None);
        }
        Err(windows_service::Error::Winapi(ref io_err)) if io_err.raw_os_error() == Some(WIN32_ERROR_ACCESS_DENIED) => {
            return Err(ServiceError::ServiceControl(format!(
                "Failed to open {SERVICE_NAME} for uninstall (elevation required): {io_err}"
            )));
        }
        Err(e) => {
            let msg = format!("Failed to open {SERVICE_NAME} for uninstall: {e}");
            warn!("{msg}; continuing best-effort cleanup");
            return Ok(Some(msg));
        }
    };

    let _ = stop_service_with_deadline(
        &service,
        HELPER_STOP_TIMEOUT_UNINSTALL,
        StopTimeoutPolicy::IgnoreAndContinue,
    );
    let mut scm_error = match service.delete() {
        Ok(()) => None,
        Err(windows_service::Error::Winapi(ref io_err))
            if io_err.raw_os_error() == Some(WIN32_ERROR_SERVICE_MARKED_FOR_DELETE) =>
        {
            None
        }
        Err(e) => {
            let msg = format!("Failed to delete {SERVICE_NAME}: {e}");
            warn!("{msg}");
            Some(msg)
        }
    };
    drop(service);

    let removed = wait_for_service_removal(manager, HELPER_REMOVAL_TIMEOUT);
    if !removed && scm_error.is_none() {
        let msg = format!(
            "{SERVICE_NAME} was marked for deletion but remained present in SCM after {}s (close Services MMC or reboot)",
            HELPER_REMOVAL_TIMEOUT.as_secs()
        );
        warn!("{msg}");
        scm_error = Some(msg);
    }
    Ok(scm_error)
}

fn wait_for_service_removal(manager: &ServiceManager, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if manager.open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS).is_err() {
            return true;
        }
        std::thread::sleep(SERVICE_POLL_INTERVAL);
    }
    false
}

fn remove_protected_helper_files() {
    let Ok(paths) = resolve_protected_helper_paths() else {
        return;
    };
    let is_self = std::env::current_exe()
        .ok()
        .is_some_and(|cur| normalize_path_for_cmp(&cur) == normalize_path_for_cmp(&paths.helper_exe));
    if is_self {
        return;
    }

    let rm_deadline = Instant::now() + FILE_RETRY_TIMEOUT;
    loop {
        match std::fs::remove_file(&paths.helper_exe) {
            Ok(()) => break,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => {
                if Instant::now() >= rm_deadline {
                    warn!("Uninstall warning removing '{}': {e}", paths.helper_exe.display());
                    break;
                }
                std::thread::sleep(FILE_RETRY_INTERVAL);
            }
        }
    }
    let _ = std::fs::remove_dir(&paths.helper_dir);
    let _ = std::fs::remove_dir(&paths.lark_dir);
}
