mod nrpt;
mod pipe_server;
mod proxifyre_mgr;
mod wfp;

use std::ffi::{c_void, OsString};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use lark_ipc::{
    KillSwitchStateRequest, KillSwitchTarget, ServiceHealthPayload, ServiceRequest,
    ServiceResponse, SERVICE_DISPLAY_NAME, SERVICE_NAME,
};
use tracing::{error, info, warn};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{BOOL, ERROR_SUCCESS, HANDLE, HLOCAL, LUID, WAIT_OBJECT_0};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, GetSecurityDescriptorDacl, GetSecurityDescriptorGroup,
    GetSecurityDescriptorOwner, LookupPrivilegeValueW, ACL, DACL_SECURITY_INFORMATION,
    GROUP_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{
    MoveFileExW, FILE_FLAG_OPEN_REPARSE_POINT, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcess, OpenProcessToken, SetEvent,
    WaitForMultipleObjects, WaitForSingleObject, INFINITE, PROCESS_SYNCHRONIZE,
};
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceDependency, ServiceErrorControl, ServiceExitCode, ServiceFailureActions,
    ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceStatus,
    ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::nrpt::{
    delete_helper_reg_value, delete_lark_registry_tree, path_has_reparse_point, read_dirty_state,
    read_helper_reg_string, reject_reparse_points_in_ancestors, system32_exe_path, to_wide_null,
    update_dirty_state, write_helper_reg_string, REG_VAL_CALLER_EXE, REG_VAL_CALLER_SID,
    REG_VAL_LAST_DIRTY_PATH, REG_VAL_LAST_PROXIFYRE_CFG, REG_VAL_ORIG_UDP_OFFLOAD,
    REG_VAL_PERSISTENT_KS_STATE,
};
#[cfg(feature = "test-hooks")]
use crate::pipe_server::create_test_named_pipe;
use crate::pipe_server::{
    create_secured_named_pipe, is_valid_sid_string, run_pipe_server_with_handle, HandleGuard,
    LocalMemGuard,
};
use crate::wfp::WfpManager;

const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");
const PROTECTED_HELPER_SDDL: &str =
    "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)";

/// Atomic raw HANDLE pointer used solely by the Ctrl+C console handler in `--console` mode.
static CONSOLE_STOP_EVENT: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

#[link(name = "kernel32")]
extern "system" {
    fn SetConsoleCtrlHandler(
        handler_routine: Option<unsafe extern "system" fn(u32) -> i32>,
        add: i32,
    ) -> i32;
}

#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(
        h_algorithm: *mut c_void,
        pb_buffer: *mut u8,
        cb_buffer: u32,
        dw_flags: u32,
    ) -> i32;
}

unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> i32 {
    let ptr = CONSOLE_STOP_EVENT.load(Ordering::SeqCst);
    if !ptr.is_null() {
        let _ = SetEvent(HANDLE(ptr));
        1
    } else {
        0
    }
}

struct ConsoleCtrlGuard;

impl Drop for ConsoleCtrlGuard {
    fn drop(&mut self) {
        CONSOLE_STOP_EVENT.store(std::ptr::null_mut(), Ordering::SeqCst);
        unsafe {
            SetConsoleCtrlHandler(Some(console_ctrl_handler), 0);
        }
    }
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedKsRecoveryState {
    persistent_ks_released: bool,
    persistent_ks_targets: Vec<KillSwitchTarget>,
}

fn read_persisted_ks_state() -> PersistedKsRecoveryState {
    read_helper_reg_string(REG_VAL_PERSISTENT_KS_STATE)
        .and_then(|raw| serde_json::from_str::<PersistedKsRecoveryState>(&raw).ok())
        .unwrap_or_default()
}

fn write_persisted_ks_state(state: &PersistedKsRecoveryState) {
    if !state.persistent_ks_released && state.persistent_ks_targets.is_empty() {
        delete_helper_reg_value(REG_VAL_PERSISTENT_KS_STATE);
        return;
    }
    match serde_json::to_string(state) {
        Ok(json) => {
            if let Err(e) = write_helper_reg_string(REG_VAL_PERSISTENT_KS_STATE, &json) {
                warn!("Failed to persist PersistentKillSwitchState in HKLM: {e}");
            }
        }
        Err(e) => warn!("Failed to serialize PersistentKillSwitchState: {e}"),
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct UdpOffloadSnapshot {
    uro: Option<bool>,
    uso: Option<bool>,
}

fn parse_udp_offload_dump_and_show(dump_stdout: &str, show_stdout: &str) -> UdpOffloadSnapshot {
    let mut uro: Option<bool> = None;
    let mut uso: Option<bool> = None;

    for token in dump_stdout.split_whitespace() {
        let lower = token.trim().to_ascii_lowercase();
        if let Some(val) = lower.strip_prefix("uro=") {
            if val.starts_with("disabled") || val == "no" {
                uro = Some(false);
            } else if val.starts_with("enabled") || val == "yes" {
                uro = Some(true);
            }
        } else if let Some(val) = lower.strip_prefix("uso=") {
            if val.starts_with("disabled") || val == "no" {
                uso = Some(false);
            } else if val.starts_with("enabled") || val == "yes" {
                uso = Some(true);
            }
        }
    }

    for line in show_stdout.lines() {
        let lower = line.to_ascii_lowercase();
        if uro.is_none() && (lower.contains("receive offload") || lower.contains("uro")) {
            if lower.contains("disabled") {
                uro = Some(false);
            } else if lower.contains("enabled") {
                uro = Some(true);
            }
        }
        if uso.is_none() && (lower.contains("send offload") || lower.contains("uso")) {
            if lower.contains("disabled") {
                uso = Some(false);
            } else if lower.contains("enabled") {
                uso = Some(true);
            }
        }
    }

    // `netsh int udp dump` omits global settings left at their Windows factory default (`enabled`).
    UdpOffloadSnapshot {
        uro: Some(uro.unwrap_or(true)),
        uso: Some(uso.unwrap_or(true)),
    }
}

fn snapshot_original_udp_offload_if_absent() {
    if read_helper_reg_string(REG_VAL_ORIG_UDP_OFFLOAD).is_some() {
        return;
    }
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let netsh = system32_exe_path("netsh.exe");

    let dump_stdout = std::process::Command::new(&netsh)
        .args(["int", "udp", "dump"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();

    let show_stdout = std::process::Command::new(&netsh)
        .args(["int", "udp", "show", "global"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();

    let snap = parse_udp_offload_dump_and_show(&dump_stdout, &show_stdout);
    if let Ok(json) = serde_json::to_string(&snap) {
        if let Err(e) = write_helper_reg_string(REG_VAL_ORIG_UDP_OFFLOAD, &json) {
            warn!("Could not persist OriginalUdpOffloadState in HKLM: {e}");
        }
    }
}

fn restore_original_udp_offload_state(had_in_memory_disable: bool) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let snap_opt = read_helper_reg_string(REG_VAL_ORIG_UDP_OFFLOAD)
        .and_then(|raw| serde_json::from_str::<UdpOffloadSnapshot>(&raw).ok());

    let Some(snap) = snap_opt else {
        if had_in_memory_disable {
            if let Err(e) = apply_udp_offload_setting(true) {
                warn!("Best-effort UDP offload restore warning: {e}");
            }
        }
        return;
    };

    let netsh = system32_exe_path("netsh.exe");
    for (param, opt_val) in [("uro", snap.uro), ("uso", snap.uso)] {
        if let Some(enabled) = opt_val {
            let state = if enabled { "enabled" } else { "disabled" };
            let _ = std::process::Command::new(&netsh)
                .args(["int", "udp", "set", "global", &format!("{param}={state}")])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
    }
    delete_helper_reg_value(REG_VAL_ORIG_UDP_OFFLOAD);
    info!(
        "Restored original UDP offload state (uro={:?}, uso={:?})",
        snap.uro, snap.uso
    );
}

/// Core state owned by the privileged service runtime.
struct ServiceRuntime {
    wfp: WfpManager,
    udp_offload_disabled: bool,
    interceptor_active: bool,
    nrpt_active: bool,
    persistent_ks_released: bool,
    last_proxifyre_cfg: Option<String>,
    last_proxifyre_exe: Option<String>,
    last_persistent_ks_targets: Vec<KillSwitchTarget>,
    last_session_ks_targets: Vec<KillSwitchTarget>,
    last_blocked_loopback_ports: Vec<u16>,
    owner_pid: Option<u32>,
    watch_gen: u64,
    pf_watch_gen: u64,
    pf_watcher: ProxiFyreCrashWatcher,
}

impl ServiceRuntime {
    fn new() -> Self {
        let persisted = read_persisted_ks_state();
        Self {
            wfp: WfpManager::new(),
            udp_offload_disabled: false,
            interceptor_active: false,
            nrpt_active: false,
            persistent_ks_released: persisted.persistent_ks_released,
            last_proxifyre_cfg: None,
            last_proxifyre_exe: None,
            last_persistent_ks_targets: persisted.persistent_ks_targets,
            last_session_ks_targets: Vec::new(),
            last_blocked_loopback_ports: Vec::new(),
            owner_pid: None,
            watch_gen: 0,
            pf_watch_gen: 0,
            pf_watcher: ProxiFyreCrashWatcher::new(),
        }
    }

    fn has_active_session(&self) -> bool {
        self.interceptor_active
            || self.nrpt_active
            || self.persistent_ks_released
            || self.wfp.is_dynamic_active()
    }

    fn cancel_proxifyre_watch(&mut self) {
        self.pf_watch_gen = self.pf_watch_gen.wrapping_add(1);
        self.pf_watcher.cancel();
    }

    fn ensure_proxifyre_watching(&mut self, runtime: Arc<Mutex<ServiceRuntime>>) {
        if self.interceptor_active {
            let gen = self.pf_watch_gen;
            self.pf_watcher.ensure_watching(gen, runtime);
        } else {
            self.pf_watcher.cancel();
        }
    }

    /// Invoked immediately if `ProxiFyreService` / `ProxiFyre.exe` exits unexpectedly while
    /// `interceptor_active == true`, engaging dynamic WFP blocks for `last_session_ks_targets`
    /// so Kill-Switch apps never leak traffic direct to ISP when the NDIS proxy daemon dies.
    fn handle_proxifyre_crash(&mut self, expected_pf_gen: u64) {
        if !self.interceptor_active || self.pf_watch_gen != expected_pf_gen {
            return;
        }
        self.pf_watch_gen = self.pf_watch_gen.wrapping_add(1);
        self.interceptor_active = false;

        error!(
            "ProxiFyreService exited unexpectedly while interceptor_active=true; engaging fail-closed Kill-Switch"
        );

        let targets = if !self.last_session_ks_targets.is_empty() {
            self.last_session_ks_targets.clone()
        } else {
            self.last_persistent_ks_targets.clone()
        };

        if !targets.is_empty() {
            let ks_req = KillSwitchStateRequest {
                block_active: true,
                targets,
                transient_targets: Vec::new(),
                proxifyre_exe_path: self.last_proxifyre_exe.clone(),
                block_inbound_interfaces: Vec::new(),
                blocked_loopback_ports: self.last_blocked_loopback_ports.clone(),
            };
            match self.wfp.set_kill_switch_state(&ks_req) {
                Ok(_) => {
                    self.persistent_ks_released = false;
                    write_persisted_ks_state(&PersistedKsRecoveryState {
                        persistent_ks_released: false,
                        persistent_ks_targets: self.last_persistent_ks_targets.clone(),
                    });
                }
                Err(e) => {
                    warn!("ProxiFyre crash recovery Kill-Switch warning: {e}");
                    if self.persistent_ks_released && !self.last_persistent_ks_targets.is_empty() {
                        if WfpManager::reengage_persistent_ks_rules_static(
                            &self.last_persistent_ks_targets,
                        )
                        .is_ok()
                        {
                            self.persistent_ks_released = false;
                            write_persisted_ks_state(&PersistedKsRecoveryState {
                                persistent_ks_released: false,
                                persistent_ks_targets: self.last_persistent_ks_targets.clone(),
                            });
                        }
                    }
                }
            }
        }

        if let Some(dirty_path) = read_helper_reg_string(REG_VAL_LAST_DIRTY_PATH) {
            let _ = update_dirty_state(&dirty_path, |st| {
                st.interceptor_active = false;
            });
        }
    }

    /// Invoked automatically by the client crash watchdog if `lark.exe` terminates unexpectedly
    /// while `ProxiFyreService`, managed NRPT rules, or released persistent Kill-Switch rules are active.
    fn handle_client_crash(&mut self, crashed_pid: u32, expected_gen: u64) {
        if self.owner_pid != Some(crashed_pid)
            || self.watch_gen != expected_gen
            || !self.has_active_session()
        {
            return;
        }
        self.owner_pid = None;
        self.watch_gen = self.watch_gen.wrapping_add(1);
        self.cancel_proxifyre_watch();

        warn!(
            "Client process PID {crashed_pid} terminated unexpectedly while session was active; running fail-closed crash cleanup"
        );

        // Engage dynamic WFP Kill-Switch blocks for ALL session KS targets (including running
        // non-persistent KS apps!) AND persistent firewall rules BEFORE stopping ProxiFyreService.
        let crash_targets = if !self.last_session_ks_targets.is_empty() {
            self.last_session_ks_targets.clone()
        } else {
            self.last_persistent_ks_targets.clone()
        };

        if !crash_targets.is_empty() {
            let ks_req = KillSwitchStateRequest {
                block_active: true,
                targets: crash_targets,
                transient_targets: Vec::new(),
                proxifyre_exe_path: self.last_proxifyre_exe.clone(),
                block_inbound_interfaces: Vec::new(),
                blocked_loopback_ports: self.last_blocked_loopback_ports.clone(),
            };
            match self.wfp.set_kill_switch_state(&ks_req) {
                Ok(_) => {
                    self.persistent_ks_released = false;
                    write_persisted_ks_state(&PersistedKsRecoveryState {
                        persistent_ks_released: false,
                        persistent_ks_targets: self.last_persistent_ks_targets.clone(),
                    });
                }
                Err(e) => {
                    warn!("Crash cleanup Kill-Switch warning: {e}");
                    if self.persistent_ks_released && !self.last_persistent_ks_targets.is_empty() {
                        if WfpManager::reengage_persistent_ks_rules_static(
                            &self.last_persistent_ks_targets,
                        )
                        .is_ok()
                        {
                            self.persistent_ks_released = false;
                            write_persisted_ks_state(&PersistedKsRecoveryState {
                                persistent_ks_released: false,
                                persistent_ks_targets: self.last_persistent_ks_targets.clone(),
                            });
                        }
                    }
                }
            }
        } else {
            // Clear any transient reload-shield WFP blocks if client crashed mid-reload with no KS rules.
            self.wfp.clear_dynamic_filters();
        }

        let cfg_path = self
            .last_proxifyre_cfg
            .clone()
            .or_else(|| read_helper_reg_string(REG_VAL_LAST_PROXIFYRE_CFG));
        if let Err(e) = proxifyre_mgr::stop_service(cfg_path.as_deref()) {
            warn!("Crash cleanup ProxiFyre stop warning: {e}");
        }
        self.interceptor_active = false;
        self.wfp.remove_proxifyre_inbound_rules();
        self.wfp.clear_all_interface_inbound_blocks();

        if self.nrpt_active || nrpt::count_managed_rules() > 0 {
            if let Err(e) = nrpt::clear_managed_rules() {
                warn!("Crash cleanup NRPT clear warning: {e}");
            } else {
                nrpt::flush_dns_cache();
            }
        }
        self.nrpt_active = false;

        if let Some(dirty_path) = read_helper_reg_string(REG_VAL_LAST_DIRTY_PATH) {
            let _ = update_dirty_state(&dirty_path, |st| {
                st.interceptor_active = false;
                st.nrpt_active = false;
            });
        }
    }

    fn dispatch(&mut self, req: &ServiceRequest) -> ServiceResponse {
        match req {
            ServiceRequest::HealthCheck { proxifyre_exe_path } => {
                let pf = proxifyre_mgr::query_status(proxifyre_exe_path.as_deref());
                let active_nrpt_count = nrpt::count_managed_rules();
                let firewall_profile_disabled = wfp::is_any_active_firewall_profile_disabled();
                ServiceResponse::Health(ServiceHealthPayload {
                    service_version: SERVICE_VERSION.to_string(),
                    proxifyre_installed: pf.installed,
                    proxifyre_running: pf.running,
                    proxifyre_version: pf.version,
                    proxifyre_start_type: pf.start_type,
                    ndisrd_running: pf.ndisrd_running,
                    wfp_dynamic_active: self.wfp.is_dynamic_active(),
                    active_nrpt_count,
                    firewall_profile_disabled,
                })
            }

            ServiceRequest::ApplyInterceptorConfig(apply_req) => {
                // Cancel any previous ProxiFyre watcher BEFORE stopping/restarting ProxiFyreService.
                self.cancel_proxifyre_watch();

                // Guarantee hardened ProxiFyre.exe Inbound Allow + LAN/virtual-interface Block rules
                // BEFORE starting/restarting ProxiFyreService (or clean them when not starting).
                let will_be_active = apply_req.start_service
                    && apply_req.proxies.iter().any(|p| !p.app_names.is_empty());
                if will_be_active && !apply_req.proxifyre_exe_path.trim().is_empty() {
                    if let Err(e) = self.wfp.ensure_proxifyre_inbound_allow(
                        &apply_req.proxifyre_exe_path,
                        &apply_req.virtual_interface_aliases,
                    ) {
                        return ServiceResponse::Error {
                            code: "FIREWALL_PROXIFYRE_ALLOW_FAILED".to_string(),
                            message: e,
                        };
                    }
                    self.last_proxifyre_exe = Some(apply_req.proxifyre_exe_path.clone());
                } else if !will_be_active {
                    self.wfp.remove_proxifyre_inbound_rules();
                }
                if !apply_req.block_inbound_interfaces.is_empty() {
                    if let Err(e) = self
                        .wfp
                        .set_interface_inbound_block(&apply_req.block_inbound_interfaces, true)
                    {
                        warn!(
                            "Best-effort interface inbound block warning during interceptor apply: {e}"
                        );
                    }
                }

                if apply_req.start_service && !self.udp_offload_disabled {
                    // Snapshot original URO/USO state once in HKLM before disabling for WinpkFilter.
                    snapshot_original_udp_offload_if_absent();
                    match apply_udp_offload_setting(false) {
                        Ok(msg) => {
                            info!("{msg}");
                            self.udp_offload_disabled = true;
                        }
                        Err(e) => warn!("Auto-disable UDP offload warning: {e}"),
                    }
                }

                match proxifyre_mgr::apply_config(apply_req) {
                    Ok(msg) => {
                        let active = apply_req.start_service
                            && apply_req.proxies.iter().any(|p| !p.app_names.is_empty());
                        self.interceptor_active = active;
                        let cfg_path = apply_req.proxifyre_config_path.trim();
                        if !cfg_path.is_empty() {
                            self.last_proxifyre_cfg = Some(cfg_path.to_string());
                            let _ = write_helper_reg_string(REG_VAL_LAST_PROXIFYRE_CFG, cfg_path);
                        }
                        if let Some(dirty_path) = read_helper_reg_string(REG_VAL_LAST_DIRTY_PATH) {
                            let cfg_path_owned = apply_req.proxifyre_config_path.clone();
                            let _ = update_dirty_state(&dirty_path, |st| {
                                st.interceptor_active = active;
                                st.proxifyre_config_path = Some(cfg_path_owned);
                            });
                        }
                        ServiceResponse::Ok { message: msg }
                    }
                    Err(e) => ServiceResponse::Error {
                        code: "INTERCEPTOR_APPLY_FAILED".to_string(),
                        message: e,
                    },
                }
            }

            ServiceRequest::StopInterceptor {
                proxifyre_config_path,
            } => {
                self.cancel_proxifyre_watch();
                self.wfp.remove_proxifyre_inbound_rules();
                match proxifyre_mgr::stop_service(proxifyre_config_path.as_deref()) {
                    Ok(msg) => {
                        self.interceptor_active = false;
                        if let Some(dirty_path) = read_helper_reg_string(REG_VAL_LAST_DIRTY_PATH) {
                            let _ = update_dirty_state(&dirty_path, |st| {
                                st.interceptor_active = false;
                            });
                        }
                        ServiceResponse::Ok { message: msg }
                    }
                    Err(e) => ServiceResponse::Error {
                        code: "INTERCEPTOR_STOP_FAILED".to_string(),
                        message: e,
                    },
                }
            }

            ServiceRequest::SetKillSwitchState(ks_req) => {
                if let Some(ref exe) = ks_req.proxifyre_exe_path {
                    if !exe.trim().is_empty() {
                        self.last_proxifyre_exe = Some(exe.clone());
                    }
                }

                let next_persistent: Vec<KillSwitchTarget> = ks_req
                    .targets
                    .iter()
                    .filter(|t| t.persistent)
                    .cloned()
                    .collect();

                let prev_released = self.persistent_ks_released;
                let prev_persistent = self.last_persistent_ks_targets.clone();
                let prev_session = self.last_session_ks_targets.clone();
                let prev_blocked_ports = self.last_blocked_loopback_ports.clone();

                if !ks_req.block_active {
                    // Persist `persistent_ks_released = true` to HKLM BEFORE removing persistent
                    // firewall rules so an unexpected power loss / BSOD re-engages them on boot.
                    let released = !next_persistent.is_empty();
                    write_persisted_ks_state(&PersistedKsRecoveryState {
                        persistent_ks_released: released,
                        persistent_ks_targets: next_persistent.clone(),
                    });
                    self.last_persistent_ks_targets = next_persistent.clone();
                    self.persistent_ks_released = released;
                    self.last_session_ks_targets = ks_req.targets.clone();
                    self.last_blocked_loopback_ports = ks_req.blocked_loopback_ports.clone();
                }

                match self.wfp.set_kill_switch_state(ks_req) {
                    Ok(msg) => {
                        if ks_req.block_active {
                            self.last_persistent_ks_targets = next_persistent.clone();
                            self.persistent_ks_released = false;
                            self.last_session_ks_targets = ks_req.targets.clone();
                            self.last_blocked_loopback_ports = ks_req.blocked_loopback_ports.clone();
                            write_persisted_ks_state(&PersistedKsRecoveryState {
                                persistent_ks_released: false,
                                persistent_ks_targets: self.last_persistent_ks_targets.clone(),
                            });
                        }
                        ServiceResponse::Ok { message: msg }
                    }
                    Err(e) => {
                        if !ks_req.block_active {
                            // Fail-closed release error: persistent firewall rules were NOT removed,
                            // so roll back the speculative HKLM / in-memory released state.
                            self.persistent_ks_released = prev_released;
                            self.last_persistent_ks_targets = prev_persistent.clone();
                            self.last_session_ks_targets = prev_session;
                            self.last_blocked_loopback_ports = prev_blocked_ports;
                            write_persisted_ks_state(&PersistedKsRecoveryState {
                                persistent_ks_released: prev_released,
                                persistent_ks_targets: prev_persistent,
                            });
                        }
                        ServiceResponse::Error {
                            code: "KILL_SWITCH_FAILED".to_string(),
                            message: e,
                        }
                    }
                }
            }

            ServiceRequest::SetNrptPolicy(nrpt_req) => match nrpt::apply_policy(nrpt_req) {
                Ok(msg) => {
                    self.nrpt_active = nrpt::count_managed_rules() > 0;
                    ServiceResponse::Ok { message: msg }
                }
                Err(e) => ServiceResponse::Error {
                    code: "NRPT_POLICY_FAILED".to_string(),
                    message: e,
                },
            },

            ServiceRequest::SetInterfaceInboundBlock(if_req) => {
                match self
                    .wfp
                    .set_interface_inbound_block(&if_req.interface_aliases, if_req.enabled)
                {
                    Ok(msg) => ServiceResponse::Ok { message: msg },
                    Err(e) => ServiceResponse::Error {
                        code: "INTERFACE_BLOCK_FAILED".to_string(),
                        message: e,
                    },
                }
            }

            ServiceRequest::SetUdpOffload { enabled } => {
                if !*enabled {
                    snapshot_original_udp_offload_if_absent();
                }
                match apply_udp_offload_setting(*enabled) {
                    Ok(msg) => {
                        self.udp_offload_disabled = !*enabled;
                        ServiceResponse::Ok { message: msg }
                    }
                    Err(e) => ServiceResponse::Error {
                        code: "UDP_OFFLOAD_FAILED".to_string(),
                        message: e,
                    },
                }
            }

            ServiceRequest::ResetAllClean {
                proxifyre_config_path,
                dirty_state_path,
            } => {
                let mut errors = Vec::new();
                self.cancel_proxifyre_watch();
                self.interceptor_active = false;
                self.nrpt_active = false;
                self.persistent_ks_released = false;
                self.last_persistent_ks_targets.clear();
                self.last_session_ks_targets.clear();
                delete_helper_reg_value(REG_VAL_PERSISTENT_KS_STATE);

                if let Err(e) = proxifyre_mgr::stop_service(proxifyre_config_path.as_deref()) {
                    errors.push(format!("proxifyre: {e}"));
                }
                if let Err(e) = self.wfp.cleanup_all() {
                    errors.push(format!("wfp/firewall: {e}"));
                }
                if let Err(e) = nrpt::clear_managed_rules() {
                    errors.push(format!("nrpt: {e}"));
                }
                nrpt::flush_dns_cache();

                restore_original_udp_offload_state(self.udp_offload_disabled);
                self.udp_offload_disabled = false;

                let target_dirty = dirty_state_path
                    .clone()
                    .or_else(|| read_helper_reg_string(REG_VAL_LAST_DIRTY_PATH));
                if let Some(path) = target_dirty {
                    let _ = update_dirty_state(&path, |st| {
                        st.nrpt_active = false;
                        st.interceptor_active = false;
                    });
                }

                if errors.is_empty() {
                    ServiceResponse::Ok {
                        message: "Full clean reset completed".to_string(),
                    }
                } else {
                    ServiceResponse::Error {
                        code: "RESET_PARTIAL_ERROR".to_string(),
                        message: errors.join("; "),
                    }
                }
            }
        }
    }
}

fn apply_udp_offload_setting(enabled: bool) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let state = if enabled { "enabled" } else { "disabled" };
    let netsh = system32_exe_path("netsh.exe");
    let mut applied = Vec::new();
    let mut errors = Vec::new();

    // Run `uro` and `uso` in separate netsh calls so older Win11 builds without `uso`
    // still disable `uro` cleanly instead of rejecting the combined command.
    for param in ["uro", "uso"] {
        match std::process::Command::new(&netsh)
            .args(["int", "udp", "set", "global", &format!("{param}={state}")])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            Ok(out) if out.status.success() => applied.push(param),
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let stdout = String::from_utf8_lossy(&out.stdout);
                errors.push(format!(
                    "{param} (exit {:?}): {} {}",
                    out.status.code(),
                    stdout.trim(),
                    stderr.trim()
                ));
            }
            Err(e) => errors.push(format!("{param}: {e}")),
        }
    }

    if !applied.is_empty() {
        Ok(format!(
            "UDP offload ({}) set to {state}",
            applied.join("/")
        ))
    } else {
        Err(format!("netsh int udp set global failed: {}", errors.join("; ")))
    }
}

fn resolve_last_proxifyre_cfg_path(dirty_state: Option<&lark_ipc::DirtyState>) -> Option<String> {
    dirty_state
        .and_then(|d| d.proxifyre_config_path.clone())
        .or_else(|| read_helper_reg_string(REG_VAL_LAST_PROXIFYRE_CFG))
}

/// Crash-recovery cleanup executed every time `lark-service` starts (including on Windows boot):
/// - Re-engages any persistent Kill-Switch firewall rules that were temporarily released while
///   connected before an unexpected reboot, power loss, or BSOD (fail-closed!).
/// - Removes any orphaned `Lark-Managed-InboundBlock-*` firewall rules and `Lark-NRPT-Managed` NRPT rules.
/// - Ensures `ProxiFyreService` is stopped and switched to `Manual` start type.
fn run_startup_crash_recovery() {
    let persisted_ks = read_persisted_ks_state();
    if persisted_ks.persistent_ks_released && !persisted_ks.persistent_ks_targets.is_empty() {
        info!(
            "Startup recovery: re-engaging {} released persistent Kill-Switch target(s) fail-closed",
            persisted_ks.persistent_ks_targets.len()
        );
        match WfpManager::reengage_persistent_ks_rules_static(&persisted_ks.persistent_ks_targets) {
            Ok(_) => {
                write_persisted_ks_state(&PersistedKsRecoveryState {
                    persistent_ks_released: false,
                    persistent_ks_targets: persisted_ks.persistent_ks_targets,
                });
            }
            Err(e) => warn!("Startup recovery persistent Kill-Switch re-engage warning: {e}"),
        }
    }

    let removed_if = WfpManager::cleanup_inbound_block_rules_static();
    if removed_if > 0 {
        info!("Startup recovery: removed {removed_if} orphaned Lark-Managed-InboundBlock-* rule(s)");
    }
    let removed_pf = WfpManager::cleanup_proxifyre_inbound_rules_static();
    if removed_pf > 0 {
        info!("Startup recovery: removed {removed_pf} orphaned Lark-Managed-ProxiFyre-* rule(s)");
    }

    let dirty_path = read_helper_reg_string(REG_VAL_LAST_DIRTY_PATH);
    let dirty_state = dirty_path.as_deref().and_then(read_dirty_state);

    let orphaned_nrpt = nrpt::count_managed_rules();
    let dirty_nrpt_flag = dirty_state.as_ref().is_some_and(|d| d.nrpt_active);
    if orphaned_nrpt > 0 || dirty_nrpt_flag {
        info!(
            "Startup recovery: clearing {orphaned_nrpt} orphaned Lark-NRPT-Managed rule(s) (dirty_flag={dirty_nrpt_flag})"
        );
        match nrpt::clear_managed_rules() {
            Ok(_) => nrpt::flush_dns_cache(),
            Err(e) => warn!("Startup recovery NRPT cleanup warning: {e}"),
        }
    }

    let cfg_path = resolve_last_proxifyre_cfg_path(dirty_state.as_ref());
    if let Err(e) = proxifyre_mgr::stop_service(cfg_path.as_deref()) {
        warn!("Startup recovery ProxiFyre stop/manual warning: {e}");
    }

    if let Some(path) = dirty_path {
        if let Err(e) = update_dirty_state(&path, |st| {
            st.nrpt_active = false;
            st.interceptor_active = false;
        }) {
            warn!("Startup recovery failed to clear dirty-state.json: {e}");
        }
    }
}

struct SendHandleGuard(HANDLE);

unsafe impl Send for SendHandleGuard {}
unsafe impl Sync for SendHandleGuard {}

impl Drop for SendHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

struct ProxiFyreCrashWatcher {
    watched_pid: Option<u32>,
    watched_gen: u64,
    cancelled: Option<Arc<AtomicBool>>,
    cancel_event: Option<Arc<SendHandleGuard>>,
}

impl ProxiFyreCrashWatcher {
    fn new() -> Self {
        Self {
            watched_pid: None,
            watched_gen: 0,
            cancelled: None,
            cancel_event: None,
        }
    }

    fn cancel(&mut self) {
        if let Some(flag) = self.cancelled.take() {
            flag.store(true, Ordering::SeqCst);
        }
        if let Some(ev) = self.cancel_event.take() {
            let _ = unsafe { SetEvent(ev.0) };
        }
        self.watched_pid = None;
    }

    fn ensure_watching(&mut self, watch_gen: u64, runtime: Arc<Mutex<ServiceRuntime>>) {
        let pid_opt = proxifyre_mgr::query_running_pid();
        if self.cancel_event.is_some()
            && self.watched_gen == watch_gen
            && (pid_opt.is_none() || self.watched_pid == pid_opt)
        {
            return;
        }
        self.cancel();

        let cancel_ev = match unsafe { CreateEventW(None, true, false, PCWSTR::null()) } {
            Ok(h) if !h.is_invalid() && !h.0.is_null() => h,
            Err(e) => {
                warn!("CreateEventW(ProxiFyre watchdog) failed: {e}");
                return;
            }
            _ => return,
        };
        let cancel_arc = Arc::new(SendHandleGuard(cancel_ev));
        let cancel_for_thread = Arc::clone(&cancel_arc);
        let cancelled_arc = Arc::new(AtomicBool::new(false));
        let cancelled_for_thread = Arc::clone(&cancelled_arc);

        let proc_guard = pid_opt
            .and_then(|pid| unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) }.ok())
            .filter(|h| !h.is_invalid() && !h.0.is_null())
            .map(SendHandleGuard);

        self.watched_pid = pid_opt;
        self.watched_gen = watch_gen;
        self.cancelled = Some(cancelled_arc);
        self.cancel_event = Some(cancel_arc);

        let spawn_res = std::thread::Builder::new()
            .name("lark-proxifyre-watch".to_string())
            .spawn(move || {
                if let Some(proc_guard) = proc_guard {
                    let handles = [proc_guard.0, cancel_for_thread.0];
                    let res = unsafe { WaitForMultipleObjects(&handles, false, INFINITE) };
                    if cancelled_for_thread.load(Ordering::SeqCst) {
                        return;
                    }
                    if res == WAIT_OBJECT_0 {
                        if let Ok(mut rt) = runtime.lock() {
                            if !cancelled_for_thread.load(Ordering::SeqCst) {
                                rt.handle_proxifyre_crash(watch_gen);
                            }
                        }
                    }
                } else {
                    loop {
                        let wait = unsafe { WaitForSingleObject(cancel_for_thread.0, 500) };
                        if cancelled_for_thread.load(Ordering::SeqCst) || wait == WAIT_OBJECT_0 {
                            return;
                        }
                        if !proxifyre_mgr::query_status(None).running {
                            if let Ok(mut rt) = runtime.lock() {
                                if !cancelled_for_thread.load(Ordering::SeqCst) {
                                    rt.handle_proxifyre_crash(watch_gen);
                                }
                            }
                            return;
                        }
                    }
                }
            });

        if let Err(e) = spawn_res {
            warn!("Failed to spawn ProxiFyre crash watchdog thread: {e}");
            self.cancel();
        }
    }
}

impl Drop for ProxiFyreCrashWatcher {
    fn drop(&mut self) {
        self.cancel();
    }
}

struct ClientCrashWatcher {
    watched_pid: Option<u32>,
    watched_gen: u64,
    cancelled: Option<Arc<AtomicBool>>,
    cancel_event: Option<Arc<SendHandleGuard>>,
}

impl ClientCrashWatcher {
    fn new() -> Self {
        Self {
            watched_pid: None,
            watched_gen: 0,
            cancelled: None,
            cancel_event: None,
        }
    }

    fn cancel(&mut self) {
        // Set `cancelled` BEFORE signaling `cancel_event` so simultaneous process exit + cancel
        // (`WaitForMultipleObjects` returning index 0) never fires a false crash teardown.
        if let Some(flag) = self.cancelled.take() {
            flag.store(true, Ordering::SeqCst);
        }
        if let Some(ev) = self.cancel_event.take() {
            let _ = unsafe { SetEvent(ev.0) };
        }
        self.watched_pid = None;
    }

    fn ensure_watching(&mut self, pid: u32, watch_gen: u64, runtime: Arc<Mutex<ServiceRuntime>>) {
        if pid == 0 {
            return;
        }
        if self.watched_pid == Some(pid)
            && self.watched_gen == watch_gen
            && self.cancel_event.is_some()
        {
            return;
        }
        self.cancel();

        let proc_handle = match unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) } {
            Ok(h) if !h.is_invalid() && !h.0.is_null() => h,
            Err(e) => {
                warn!("Could not open client PID {pid} for crash watchdog: {e}");
                return;
            }
            _ => return,
        };
        let proc_guard = SendHandleGuard(proc_handle);

        let cancel_ev = match unsafe { CreateEventW(None, true, false, PCWSTR::null()) } {
            Ok(h) if !h.is_invalid() && !h.0.is_null() => h,
            Err(e) => {
                warn!("CreateEventW(crash watchdog) failed: {e}");
                return;
            }
            _ => return,
        };
        let cancel_arc = Arc::new(SendHandleGuard(cancel_ev));
        let cancel_for_thread = Arc::clone(&cancel_arc);
        let cancelled_arc = Arc::new(AtomicBool::new(false));
        let cancelled_for_thread = Arc::clone(&cancelled_arc);

        self.watched_pid = Some(pid);
        self.watched_gen = watch_gen;
        self.cancelled = Some(cancelled_arc);
        self.cancel_event = Some(cancel_arc);

        let spawn_res = std::thread::Builder::new()
            .name(format!("lark-client-watch-{pid}"))
            .spawn(move || {
                let proc_guard = proc_guard;
                let cancel_for_thread = cancel_for_thread;
                let handles = [proc_guard.0, cancel_for_thread.0];
                let res = unsafe { WaitForMultipleObjects(&handles, false, INFINITE) };
                if cancelled_for_thread.load(Ordering::SeqCst) {
                    return;
                }
                if res == WAIT_OBJECT_0 {
                    if let Ok(mut rt) = runtime.lock() {
                        if !cancelled_for_thread.load(Ordering::SeqCst) {
                            rt.handle_client_crash(pid, watch_gen);
                        }
                    }
                }
            });

        if let Err(e) = spawn_res {
            warn!("Failed to spawn client crash watchdog thread: {e}");
            self.cancel();
        }
    }
}

impl Drop for ClientCrashWatcher {
    fn drop(&mut self) {
        self.cancel();
    }
}

fn run_service_loop(
    stop_event: HANDLE,
    mut on_pipe_ready: impl FnMut() -> Result<(), String>,
    mut on_stopping: impl FnMut(),
) -> Result<(), String> {
    run_startup_crash_recovery();

    let allowed_sid = read_helper_reg_string(REG_VAL_CALLER_SID);
    let allowed_exe = read_helper_reg_string(REG_VAL_CALLER_EXE);
    let pipe_guard = create_secured_named_pipe(allowed_sid.as_deref())?;

    // Report SCM `Running` ONLY AFTER crash recovery finished and the Named Pipe exists.
    on_pipe_ready()?;

    let runtime = Arc::new(Mutex::new(ServiceRuntime::new()));
    let mut crash_watcher = ClientCrashWatcher::new();

    let res = run_pipe_server_with_handle(
        pipe_guard,
        stop_event,
        allowed_exe.as_deref(),
        |client_pid, req| {
            // Execute slow external/stateless I/O (`HealthCheck`, `SetNrptPolicy`, `SetUdpOffload`,
            // `ProxiFyreService` stop/start) OUTSIDE `runtime.lock()` so `ProxiFyreCrashWatcher`
            // and `ClientCrashWatcher` can acquire `runtime.lock()` immediately to engage fail-closed WFP.
            let resp = match req {
                ServiceRequest::HealthCheck { proxifyre_exe_path } => {
                    let pf = proxifyre_mgr::query_status(proxifyre_exe_path.as_deref());
                    let active_nrpt_count = nrpt::count_managed_rules();
                    let firewall_profile_disabled = wfp::is_any_active_firewall_profile_disabled();
                    let wfp_dynamic_active = runtime
                        .lock()
                        .map(|rt| rt.wfp.is_dynamic_active())
                        .unwrap_or(false);
                    ServiceResponse::Health(ServiceHealthPayload {
                        service_version: SERVICE_VERSION.to_string(),
                        proxifyre_installed: pf.installed,
                        proxifyre_running: pf.running,
                        proxifyre_version: pf.version,
                        proxifyre_start_type: pf.start_type,
                        ndisrd_running: pf.ndisrd_running,
                        wfp_dynamic_active,
                        active_nrpt_count,
                        firewall_profile_disabled,
                    })
                }

                ServiceRequest::SetNrptPolicy(nrpt_req) => match nrpt::apply_policy(nrpt_req) {
                    Ok(msg) => {
                        let active_now = nrpt::count_managed_rules() > 0;
                        if let Ok(mut rt) = runtime.lock() {
                            rt.nrpt_active = active_now;
                        }
                        ServiceResponse::Ok { message: msg }
                    }
                    Err(e) => ServiceResponse::Error {
                        code: "NRPT_POLICY_FAILED".to_string(),
                        message: e,
                    },
                },

                ServiceRequest::SetUdpOffload { enabled } => {
                    if !*enabled {
                        snapshot_original_udp_offload_if_absent();
                    }
                    match apply_udp_offload_setting(*enabled) {
                        Ok(msg) => {
                            if let Ok(mut rt) = runtime.lock() {
                                rt.udp_offload_disabled = !*enabled;
                            }
                            ServiceResponse::Ok { message: msg }
                        }
                        Err(e) => ServiceResponse::Error {
                            code: "UDP_OFFLOAD_FAILED".to_string(),
                            message: e,
                        },
                    }
                }

                ServiceRequest::ApplyInterceptorConfig(apply_req) => {
                    let pre = match runtime.lock() {
                        Ok(mut rt) => {
                            rt.cancel_proxifyre_watch();
                            let will_be_active = apply_req.start_service
                                && apply_req.proxies.iter().any(|p| !p.app_names.is_empty());
                            if will_be_active && !apply_req.proxifyre_exe_path.trim().is_empty() {
                                if let Err(e) = rt.wfp.ensure_proxifyre_inbound_allow(
                                    &apply_req.proxifyre_exe_path,
                                    &apply_req.virtual_interface_aliases,
                                ) {
                                    Err(ServiceResponse::Error {
                                        code: "FIREWALL_PROXIFYRE_ALLOW_FAILED".to_string(),
                                        message: e,
                                    })
                                } else {
                                    rt.last_proxifyre_exe =
                                        Some(apply_req.proxifyre_exe_path.clone());
                                    if !apply_req.block_inbound_interfaces.is_empty() {
                                        if let Err(e) = rt.wfp.set_interface_inbound_block(
                                            &apply_req.block_inbound_interfaces,
                                            true,
                                        ) {
                                            warn!(
                                                "Best-effort interface inbound block warning during interceptor apply: {e}"
                                            );
                                        }
                                    }
                                    Ok((
                                        apply_req.start_service && !rt.udp_offload_disabled,
                                        rt.watch_gen,
                                    ))
                                }
                            } else {
                                if !will_be_active {
                                    rt.wfp.remove_proxifyre_inbound_rules();
                                }
                                if !apply_req.block_inbound_interfaces.is_empty() {
                                    if let Err(e) = rt.wfp.set_interface_inbound_block(
                                        &apply_req.block_inbound_interfaces,
                                        true,
                                    ) {
                                        warn!(
                                            "Best-effort interface inbound block warning during interceptor apply: {e}"
                                        );
                                    }
                                }
                                Ok((
                                    apply_req.start_service && !rt.udp_offload_disabled,
                                    rt.watch_gen,
                                ))
                            }
                        }
                        Err(_) => Err(ServiceResponse::Error {
                            code: "INTERNAL_LOCK_POISONED".to_string(),
                            message: "Service runtime state mutex poisoned".to_string(),
                        }),
                    };

                    match pre {
                        Err(err_resp) => err_resp,
                        Ok((need_udp_disable, pre_watch_gen)) => {
                            let mut disabled_udp_now = false;
                            if need_udp_disable {
                                snapshot_original_udp_offload_if_absent();
                                match apply_udp_offload_setting(false) {
                                    Ok(msg) => {
                                        info!("{msg}");
                                        disabled_udp_now = true;
                                    }
                                    Err(e) => warn!("Auto-disable UDP offload warning: {e}"),
                                }
                            }

                            let apply_res = proxifyre_mgr::apply_config(apply_req);
                            match runtime.lock() {
                                Ok(mut rt) => {
                                    if disabled_udp_now {
                                        rt.udp_offload_disabled = true;
                                    }
                                    // Guard against client dying while `apply_config` ran outside lock.
                                    if rt.watch_gen != pre_watch_gen {
                                        warn!(
                                            "Client crashed while ApplyInterceptorConfig was in flight; stopping ProxiFyreService fail-closed"
                                        );
                                        let cfg_path = apply_req.proxifyre_config_path.trim();
                                        let cfg_opt =
                                            (!cfg_path.is_empty()).then_some(cfg_path);
                                        let _ = proxifyre_mgr::stop_service(cfg_opt);
                                        rt.interceptor_active = false;
                                        rt.wfp.remove_proxifyre_inbound_rules();
                                        ServiceResponse::Error {
                                            code: "CLIENT_EXITED".to_string(),
                                            message:
                                                "Client exited during interceptor reload"
                                                    .to_string(),
                                        }
                                    } else {
                                        match apply_res {
                                            Ok(msg) => {
                                                let active = apply_req.start_service
                                                    && apply_req
                                                        .proxies
                                                        .iter()
                                                        .any(|p| !p.app_names.is_empty());
                                                rt.interceptor_active = active;
                                                let cfg_path =
                                                    apply_req.proxifyre_config_path.trim();
                                                if !cfg_path.is_empty() {
                                                    rt.last_proxifyre_cfg =
                                                        Some(cfg_path.to_string());
                                                    let _ = write_helper_reg_string(
                                                        REG_VAL_LAST_PROXIFYRE_CFG,
                                                        cfg_path,
                                                    );
                                                }
                                                if let Some(dirty_path) =
                                                    read_helper_reg_string(REG_VAL_LAST_DIRTY_PATH)
                                                {
                                                    let cfg_path_owned =
                                                        apply_req.proxifyre_config_path.clone();
                                                    let _ =
                                                        update_dirty_state(&dirty_path, |st| {
                                                            st.interceptor_active = active;
                                                            st.proxifyre_config_path =
                                                                Some(cfg_path_owned);
                                                        });
                                                }
                                                ServiceResponse::Ok { message: msg }
                                            }
                                            Err(e) => {
                                                rt.interceptor_active = false;
                                                rt.wfp.remove_proxifyre_inbound_rules();
                                                ServiceResponse::Error {
                                                    code: "INTERCEPTOR_APPLY_FAILED".to_string(),
                                                    message: e,
                                                }
                                            }
                                        }
                                    }
                                }
                                Err(_) => ServiceResponse::Error {
                                    code: "INTERNAL_LOCK_POISONED".to_string(),
                                    message: "Service runtime state mutex poisoned".to_string(),
                                },
                            }
                        }
                    }
                }

                ServiceRequest::StopInterceptor {
                    proxifyre_config_path,
                } => {
                    if let Ok(mut rt) = runtime.lock() {
                        rt.cancel_proxifyre_watch();
                        rt.wfp.remove_proxifyre_inbound_rules();
                    }
                    match proxifyre_mgr::stop_service(proxifyre_config_path.as_deref()) {
                        Ok(msg) => {
                            if let Ok(mut rt) = runtime.lock() {
                                rt.interceptor_active = false;
                            }
                            if let Some(dirty_path) =
                                read_helper_reg_string(REG_VAL_LAST_DIRTY_PATH)
                            {
                                let _ = update_dirty_state(&dirty_path, |st| {
                                    st.interceptor_active = false;
                                });
                            }
                            ServiceResponse::Ok { message: msg }
                        }
                        Err(e) => ServiceResponse::Error {
                            code: "INTERCEPTOR_STOP_FAILED".to_string(),
                            message: e,
                        },
                    }
                }

                other => match runtime.lock() {
                    Ok(mut rt) => rt.dispatch(other),
                    Err(_) => ServiceResponse::Error {
                        code: "INTERNAL_LOCK_POISONED".to_string(),
                        message: "Service runtime state mutex poisoned".to_string(),
                    },
                },
            };

            let (should_watch, watch_gen) = match runtime.lock() {
                Ok(mut rt) => {
                    let active = rt.has_active_session();
                    if active {
                        if rt.owner_pid != Some(client_pid) {
                            rt.owner_pid = Some(client_pid);
                            rt.watch_gen = rt.watch_gen.wrapping_add(1);
                        }
                    } else {
                        rt.owner_pid = None;
                        rt.watch_gen = rt.watch_gen.wrapping_add(1);
                    }
                    let gen = rt.watch_gen;
                    rt.ensure_proxifyre_watching(Arc::clone(&runtime));
                    (active, gen)
                }
                Err(_) => (false, 0),
            };
            if should_watch {
                crash_watcher.ensure_watching(client_pid, watch_gen, Arc::clone(&runtime));
            } else {
                crash_watcher.cancel();
            }
            resp
        },
    );

    // Stop watching client before shutting down service cleanly.
    crash_watcher.cancel();

    // Report SCM `StopPending` BEFORE graceful teardown (ProxiFyre stop + WFP + NRPT cleanup).
    on_stopping();

    // Graceful teardown (including `ServiceControl::Shutdown`):
    // 1. Cancel ProxiFyre crash watch & re-engage any released persistent Kill-Switch rules FIRST.
    // 2. Stop ProxiFyreService & clear NRPT WHILE dynamic WFP filters are STILL active so
    //    Kill-Switch apps have zero fail-open window during teardown.
    // 3. Release dynamic WFP filters and temporary ProxiFyre/interface inbound firewall rules LAST.
    let last_cfg = if let Ok(mut rt) = runtime.lock() {
        rt.cancel_proxifyre_watch();
        if rt.persistent_ks_released && !rt.last_persistent_ks_targets.is_empty() {
            match WfpManager::reengage_persistent_ks_rules_static(&rt.last_persistent_ks_targets) {
                Ok(_) => {
                    rt.persistent_ks_released = false;
                    write_persisted_ks_state(&PersistedKsRecoveryState {
                        persistent_ks_released: false,
                        persistent_ks_targets: rt.last_persistent_ks_targets.clone(),
                    });
                }
                Err(e) => warn!("Service teardown persistent Kill-Switch re-engage warning: {e}"),
            }
        }
        rt.last_proxifyre_cfg
            .clone()
            .or_else(|| read_helper_reg_string(REG_VAL_LAST_PROXIFYRE_CFG))
    } else {
        let persisted = read_persisted_ks_state();
        if persisted.persistent_ks_released && !persisted.persistent_ks_targets.is_empty() {
            if WfpManager::reengage_persistent_ks_rules_static(&persisted.persistent_ks_targets)
                .is_ok()
            {
                write_persisted_ks_state(&PersistedKsRecoveryState {
                    persistent_ks_released: false,
                    persistent_ks_targets: persisted.persistent_ks_targets,
                });
            }
        }
        read_helper_reg_string(REG_VAL_LAST_PROXIFYRE_CFG)
    };

    let _ = proxifyre_mgr::stop_service(last_cfg.as_deref());
    if nrpt::count_managed_rules() > 0 {
        let _ = nrpt::clear_managed_rules();
        nrpt::flush_dns_cache();
    }

    if let Ok(mut rt) = runtime.lock() {
        rt.interceptor_active = false;
        rt.nrpt_active = false;
        rt.wfp.clear_dynamic_filters();
        rt.wfp.remove_proxifyre_inbound_rules();
        rt.wfp.clear_all_interface_inbound_blocks();
    } else {
        WfpManager::cleanup_proxifyre_inbound_rules_static();
        WfpManager::cleanup_inbound_block_rules_static();
    }

    res
}

define_windows_service!(ffi_service_main, service_main);

fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run_windows_service() {
        error!("LarkHelperService fatal error: {e}");
    }
}

fn run_windows_service() -> Result<(), String> {
    let stop_event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
        .map_err(|e| format!("CreateEventW(stop_event) failed: {e}"))?;
    let stop_guard = HandleGuard(stop_event);

    let stop_event_raw = stop_guard.0 .0 as usize;

    let status_handle =
        service_control_handler::register(SERVICE_NAME, move |control_event| match control_event {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let h = HANDLE(stop_event_raw as *mut c_void);
                let _ = unsafe { SetEvent(h) };
                ServiceControlHandlerResult::NoError
            }
            _ => ServiceControlHandlerResult::NotImplemented,
        })
        .map_err(|e| format!("Failed to register SCM control handler: {e}"))?;

    // Report StartPending while running startup crash recovery and creating the Named Pipe.
    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StartPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 1,
        wait_hint: Duration::from_secs(15),
        process_id: None,
    });

    let loop_result = run_service_loop(
        stop_guard.0,
        || {
            status_handle
                .set_service_status(ServiceStatus {
                    service_type: ServiceType::OWN_PROCESS,
                    current_state: ServiceState::Running,
                    controls_accepted: ServiceControlAccept::STOP
                        | ServiceControlAccept::SHUTDOWN,
                    exit_code: ServiceExitCode::Win32(0),
                    checkpoint: 0,
                    wait_hint: Duration::default(),
                    process_id: None,
                })
                .map_err(|e| format!("Failed to report Running status to SCM: {e}"))
        },
        || {
            let _ = status_handle.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: ServiceState::StopPending,
                controls_accepted: ServiceControlAccept::empty(),
                exit_code: ServiceExitCode::Win32(0),
                checkpoint: 1,
                wait_hint: Duration::from_secs(15),
                process_id: None,
            });
        },
    );

    let exit_code = if loop_result.is_ok() {
        ServiceExitCode::Win32(0)
    } else {
        ServiceExitCode::ServiceSpecific(1)
    };

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code,
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    loop_result
}

fn normalize_path_for_cmp(path: &std::path::Path) -> String {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim().trim_matches('"');
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    stripped.replace('/', r"\").to_lowercase()
}

/// Strictly validates `--replace-target <PATH>` so an elevated install can ONLY overwrite
/// `lark-service.exe` inside the exact same directory as the currently running staged binary.
fn validate_replace_target(
    current_exe: &std::path::Path,
    raw_target: &str,
) -> Result<std::path::PathBuf, String> {
    let trimmed = raw_target.trim().trim_matches('"');
    let target = std::path::PathBuf::from(trimmed);
    if !target.is_absolute() {
        return Err(format!("--replace-target must be an absolute path: '{trimmed}'"));
    }
    if target
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "--replace-target must not contain parent traversal: '{trimmed}'"
        ));
    }
    let file_ok = target
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("lark-service.exe"));
    if !file_ok {
        return Err(format!(
            "--replace-target must point to lark-service.exe: '{trimmed}'"
        ));
    }
    let Some(cur_dir) = current_exe.parent() else {
        return Err("Current executable has no parent directory".to_string());
    };
    let Some(tgt_dir) = target.parent() else {
        return Err(format!("--replace-target has no parent directory: '{trimmed}'"));
    };
    if normalize_path_for_cmp(cur_dir) != normalize_path_for_cmp(tgt_dir) {
        return Err(format!(
            "--replace-target must be in the same directory as '{}'",
            current_exe.display()
        ));
    }
    Ok(target)
}

fn copy_staged_binary_with_retry(
    src: &std::path::Path,
    dst: &std::path::Path,
) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut last_err = None;
    while Instant::now() < deadline {
        match std::fs::copy(src, dst) {
            Ok(_) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(150));
            }
        }
    }
    Err(format!(
        "Failed to replace '{}' from '{}': {}",
        dst.display(),
        src.display(),
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "timeout".to_string())
    ))
}

fn resolve_program_data_root() -> PathBuf {
    if let Ok(raw) = std::env::var("ProgramData") {
        let trimmed = raw.trim().trim_matches('"').trim();
        if !trimmed.is_empty() {
            let candidate = PathBuf::from(trimmed);
            let valid = candidate.is_absolute()
                && !candidate
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
                && candidate.is_dir()
                && reject_reparse_points_in_ancestors(&candidate).is_ok();
            if valid {
                return candidate;
            }
        }
    }
    PathBuf::from(r"C:\ProgramData")
}

/// Resolve `(ProgramData\Lark, ProgramData\Lark\Helper, ProgramData\Lark\Helper\lark-service.exe)`
/// and verify none of the existing segments or ancestors has `FILE_ATTRIBUTE_REPARSE_POINT`.
fn resolve_protected_helper_paths() -> Result<(PathBuf, PathBuf, PathBuf), String> {
    let root = resolve_program_data_root();
    let lark_dir = root.join("Lark");
    let helper_dir = lark_dir.join("Helper");
    let helper_exe = helper_dir.join("lark-service.exe");

    reject_reparse_points_in_ancestors(&helper_exe)?;
    for segment in [&lark_dir, &helper_dir, &helper_exe] {
        if path_has_reparse_point(segment)? {
            return Err(format!(
                "Refusing protected helper path '{}' because it is a reparse point",
                segment.display()
            ));
        }
    }
    Ok((lark_dir, helper_dir, helper_exe))
}

fn enable_process_privilege_best_effort(priv_name: &str) {
    let mut token = HANDLE::default();
    let opened = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
    };
    if opened.is_err() || token.is_invalid() || token.0.is_null() {
        return;
    }
    let _token_guard = HandleGuard(token);

    let priv_w = to_wide_null(priv_name);
    let mut luid = LUID::default();
    if unsafe { LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(priv_w.as_ptr()), &mut luid) }
        .is_err()
    {
        return;
    }

    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    let _ = unsafe { AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None) };
}

fn generate_random_hex_128() -> Result<String, String> {
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
    let mut bytes = [0u8; 16];
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(format!(
            "BCryptGenRandom failed: NTSTATUS 0x{:08X}",
            status as u32
        ));
    }
    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn move_file_replace_with_retry(src: &Path, dst: &Path) -> Result<(), String> {
    let src_str = src
        .to_str()
        .ok_or_else(|| format!("Staged binary path is not valid UTF-8: '{}'", src.display()))?;
    let dst_str = dst
        .to_str()
        .ok_or_else(|| format!("Target binary path is not valid UTF-8: '{}'", dst.display()))?;
    let src_wide = to_wide_null(src_str.strip_prefix(r"\\?\").unwrap_or(src_str));
    let dst_wide = to_wide_null(dst_str.strip_prefix(r"\\?\").unwrap_or(dst_str));

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match unsafe {
            MoveFileExW(
                PCWSTR(src_wide.as_ptr()),
                PCWSTR(dst_wide.as_ptr()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        } {
            Ok(()) => return Ok(()),
            Err(e) => {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "Failed to atomically move '{}' to '{}': {e}",
                        src.display(),
                        dst.display()
                    ));
                }
                std::thread::sleep(Duration::from_millis(150));
            }
        }
    }
}

/// Apply NTFS owner/group (`O:BAG:BA`) and protected DACL
/// `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)` to `path` using
/// `ConvertStringSecurityDescriptorToSecurityDescriptorW` + `SetNamedSecurityInfoW`.
fn apply_protected_helper_dacl(path: &Path) -> Result<(), String> {
    if path_has_reparse_point(path)? {
        return Err(format!(
            "Refusing to apply DACL to reparse point '{}'",
            path.display()
        ));
    }

    enable_process_privilege_best_effort("SeTakeOwnershipPrivilege");
    enable_process_privilege_best_effort("SeRestorePrivilege");

    let sddl_wide = to_wide_null(PROTECTED_HELPER_SDDL);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_wide.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
    }
    .map_err(|e| format!("ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {e}"))?;
    let _sd_guard = LocalMemGuard(HLOCAL(sd.0));

    let mut p_owner = PSID::default();
    let mut owner_defaulted = BOOL(0);
    unsafe { GetSecurityDescriptorOwner(sd, &mut p_owner, &mut owner_defaulted) }
        .map_err(|e| format!("GetSecurityDescriptorOwner failed: {e}"))?;
    if p_owner.0.is_null() {
        return Err("Parsed helper SDDL did not produce a valid owner SID".to_string());
    }

    let mut p_group = PSID::default();
    let mut group_defaulted = BOOL(0);
    unsafe { GetSecurityDescriptorGroup(sd, &mut p_group, &mut group_defaulted) }
        .map_err(|e| format!("GetSecurityDescriptorGroup failed: {e}"))?;
    if p_group.0.is_null() {
        return Err("Parsed helper SDDL did not produce a valid group SID".to_string());
    }

    let mut dacl_present = BOOL(0);
    let mut p_dacl: *mut ACL = std::ptr::null_mut();
    let mut dacl_defaulted = BOOL(0);
    unsafe {
        GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut p_dacl, &mut dacl_defaulted)
    }
    .map_err(|e| format!("GetSecurityDescriptorDacl failed: {e}"))?;
    if !dacl_present.as_bool() || p_dacl.is_null() {
        return Err("Parsed helper SDDL did not produce a valid non-null DACL".to_string());
    }

    let path_str = path
        .to_str()
        .ok_or_else(|| format!("Protected helper path is not valid UTF-8: '{}'", path.display()))?;
    let clean_path = path_str.strip_prefix(r"\\?\").unwrap_or(path_str);
    let path_wide = to_wide_null(clean_path);

    let full_info = OWNER_SECURITY_INFORMATION
        | GROUP_SECURITY_INFORMATION
        | DACL_SECURITY_INFORMATION
        | PROTECTED_DACL_SECURITY_INFORMATION;

    let mut status = unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(path_wide.as_ptr()),
            SE_FILE_OBJECT,
            full_info,
            p_owner,
            p_group,
            Some(p_dacl.cast_const()),
            None,
        )
    };
    if status != ERROR_SUCCESS {
        let owner_status = unsafe {
            SetNamedSecurityInfoW(
                PCWSTR(path_wide.as_ptr()),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                p_owner,
                None,
                None,
                None,
            )
        };
        if owner_status == ERROR_SUCCESS {
            status = unsafe {
                SetNamedSecurityInfoW(
                    PCWSTR(path_wide.as_ptr()),
                    SE_FILE_OBJECT,
                    full_info,
                    p_owner,
                    p_group,
                    Some(p_dacl.cast_const()),
                    None,
                )
            };
        }
    }
    if status != ERROR_SUCCESS {
        return Err(format!(
            "SetNamedSecurityInfoW('{}') failed: {:?}",
            path.display(),
            status
        ));
    }
    Ok(())
}

fn stage_protected_helper_binary(src_exe: &Path) -> Result<PathBuf, String> {
    let (lark_dir, helper_dir, protected_exe) = resolve_protected_helper_paths()?;

    if !lark_dir.exists() {
        std::fs::create_dir_all(&lark_dir)
            .map_err(|e| format!("Failed to create '{}': {e}", lark_dir.display()))?;
    }
    if path_has_reparse_point(&lark_dir)? {
        return Err(format!(
            "Refusing reparse point directory '{}'",
            lark_dir.display()
        ));
    }
    apply_protected_helper_dacl(&lark_dir)?;

    if !helper_dir.exists() {
        std::fs::create_dir_all(&helper_dir)
            .map_err(|e| format!("Failed to create '{}': {e}", helper_dir.display()))?;
    }
    if path_has_reparse_point(&helper_dir)? {
        return Err(format!(
            "Refusing reparse point directory '{}'",
            helper_dir.display()
        ));
    }
    apply_protected_helper_dacl(&helper_dir)?;

    reject_reparse_points_in_ancestors(&protected_exe)?;
    if normalize_path_for_cmp(src_exe) != normalize_path_for_cmp(&protected_exe) {
        use std::io::Write as _;
        use std::os::windows::fs::OpenOptionsExt;

        let binary_bytes = std::fs::read(src_exe)
            .map_err(|e| format!("Failed to read source binary '{}': {e}", src_exe.display()))?;
        let rand_hex = generate_random_hex_128()?;
        let tmp_exe = helper_dir.join(format!(".lark-service.{rand_hex}.tmp"));

        let mut tmp_file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
            .open(&tmp_exe)
            .map_err(|e| {
                format!(
                    "Failed to create staged temp binary '{}': {e}",
                    tmp_exe.display()
                )
            })?;

        if let Err(e) = tmp_file.write_all(&binary_bytes).and_then(|()| tmp_file.flush()) {
            drop(tmp_file);
            let _ = std::fs::remove_file(&tmp_exe);
            return Err(format!(
                "Failed to write staged temp binary '{}': {e}",
                tmp_exe.display()
            ));
        }
        drop(tmp_file);

        if path_has_reparse_point(&protected_exe)? {
            let _ = std::fs::remove_file(&tmp_exe);
            return Err(format!(
                "Refusing reparse point binary '{}'",
                protected_exe.display()
            ));
        }

        if let Err(e) = move_file_replace_with_retry(&tmp_exe, &protected_exe) {
            let _ = std::fs::remove_file(&tmp_exe);
            return Err(e);
        }

        info!(
            "Installed hardened service binary '{}' from '{}'",
            protected_exe.display(),
            src_exe.display()
        );
    }

    if path_has_reparse_point(&protected_exe)? {
        return Err(format!(
            "Refusing reparse point binary '{}'",
            protected_exe.display()
        ));
    }
    apply_protected_helper_dacl(&protected_exe)?;
    Ok(protected_exe)
}

fn validate_install_caller_args(
    caller_sid: Option<&str>,
    caller_exe: Option<&str>,
) -> Result<(String, String), String> {
    let sid = caller_sid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing required --caller-sid <SID> for --install".to_string())?;
    if !is_valid_sid_string(sid) {
        return Err(format!("Invalid --caller-sid format: '{sid}'"));
    }

    let clean_exe = caller_exe
        .map(|e| e.trim().trim_matches('"').trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing required --caller-exe <PATH> for --install".to_string())?;

    Ok((sid.to_string(), clean_exe.to_string()))
}

fn cmd_install(
    caller_sid: Option<&str>,
    caller_exe: Option<&str>,
    replace_target: Option<&str>,
) -> Result<(), String> {
    // Require BOTH --caller-sid and --caller-exe BEFORE opening SCM or writing to HKLM.
    let (sid, clean_exe) = validate_install_caller_args(caller_sid, caller_exe)?;

    let exe_path =
        std::env::current_exe().map_err(|e| format!("Failed to resolve current_exe: {e}"))?;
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
    .map_err(|e| format!("Failed to open ServiceManager (are you elevated?): {e}"))?;

    write_helper_reg_string(REG_VAL_CALLER_SID, &sid)?;
    info!("Saved AllowedCallerSid in HKLM\\SOFTWARE\\Lark\\Helper");

    write_helper_reg_string(REG_VAL_CALLER_EXE, &clean_exe)?;
    info!("Saved AllowedCallerExe in HKLM\\SOFTWARE\\Lark\\Helper");

    // Ensure ProxiFyreService is NEVER left on Automatic start so reboots cannot break internet.
    match proxifyre_mgr::ensure_manual_start_type() {
        Ok(true) => info!("Verified ProxiFyreService start type is Manual"),
        Ok(false) => info!("ProxiFyreService not installed yet; skipping start-type check"),
        Err(e) => warn!("Warning setting ProxiFyreService to Manual: {e}"),
    }

    // Stop any existing LarkHelperService BEFORE overwriting `lark-service.exe` (both portable
    // staging target and `C:\ProgramData\Lark\Helper\lark-service.exe`) so Windows releases locks.
    let existing_service = manager
        .open_service(
            SERVICE_NAME,
            ServiceAccess::QUERY_STATUS
                | ServiceAccess::CHANGE_CONFIG
                | ServiceAccess::START
                | ServiceAccess::STOP,
        )
        .ok();

    if let Some(ref existing) = existing_service {
        let stop_deadline = Instant::now() + Duration::from_secs(25);
        let mut stopped = false;
        while Instant::now() < stop_deadline {
            match existing.query_status() {
                Ok(st) if st.current_state == ServiceState::Stopped => {
                    stopped = true;
                    break;
                }
                Ok(st) if st.current_state == ServiceState::Running => {
                    let _ = existing.stop();
                }
                Ok(_) => {
                    // StartPending or StopPending — wait for state transition.
                }
                Err(_) => break,
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        if !stopped {
            if let Ok(st) = existing.query_status() {
                if st.current_state != ServiceState::Stopped {
                    return Err(format!(
                        "Timed out stopping existing {SERVICE_NAME} before reinstall (state: {:?})",
                        st.current_state
                    ));
                }
            }
        }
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
        // Depend strictly on Base Filtering Engine (`BFE`) so WFP is ready on boot,
        // without depending on `MpsSvc` (so users with Windows Firewall disabled can still run).
        dependencies: vec![ServiceDependency::Service(OsString::from("BFE"))],
        account_name: None, // LocalSystem
        account_password: None,
    };

    let service = match existing_service {
        Some(existing) => match existing.change_config(&service_info) {
            Ok(()) => {
                let _ = existing.set_description(
                    "Lark privileged network helper for per-app interception, dynamic Kill-Switch, and crash-safe DNS recovery",
                );
                existing
            }
            Err(e) => {
                // Handle ERROR_SERVICE_MARKED_FOR_DELETE (1072): drop handle, wait for SCM to finish removal, then create fresh.
                drop(existing);
                let wait_deadline = Instant::now() + Duration::from_secs(10);
                let mut created_fresh = None;
                while Instant::now() < wait_deadline {
                    if let Ok(created) = manager.create_service(
                        &service_info,
                        ServiceAccess::QUERY_STATUS
                            | ServiceAccess::START
                            | ServiceAccess::CHANGE_CONFIG,
                    ) {
                        let _ = created.set_description(
                            "Lark privileged network helper for per-app interception, dynamic Kill-Switch, and crash-safe DNS recovery",
                        );
                        created_fresh = Some(created);
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                created_fresh.ok_or_else(|| {
                    format!("Failed to update or recreate {SERVICE_NAME} config: {e}")
                })?
            }
        },
        None => {
            let created = manager
                .create_service(
                    &service_info,
                    ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::CHANGE_CONFIG,
                )
                .map_err(|e| format!("Failed to create {SERVICE_NAME}: {e}"))?;
            let _ = created.set_description(
                "Lark privileged network helper for per-app interception, dynamic Kill-Switch, and crash-safe DNS recovery",
            );
            created
        }
    };

    // Configure automatic SCM crash recovery (restart on unexpected termination: 1s / 5s / 15s)
    // so dynamic WFP Kill-Switch + crash recovery stay resilient even if the helper process crashes.
    let failure_actions = ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86_400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(1),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(5),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(15),
            },
        ]),
    };
    if let Err(e) = service.update_failure_actions(failure_actions) {
        warn!("Could not configure SCM crash-recovery failure actions for {SERVICE_NAME}: {e}");
    }

    service
        .start::<&str>(&[])
        .map_err(|e| format!("Failed to start {SERVICE_NAME}: {e}"))?;

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut saw_start_pending = false;
    loop {
        let status = service
            .query_status()
            .map_err(|e| format!("Failed to query {SERVICE_NAME} status: {e}"))?;
        let state = status.current_state;
        if state == ServiceState::Running {
            info!("{SERVICE_NAME} installed and running");
            return Ok(());
        }
        if state == ServiceState::StartPending {
            saw_start_pending = true;
        } else if saw_start_pending && state == ServiceState::Stopped {
            return Err(format!(
                "{SERVICE_NAME} aborted during startup (exit_code={:?})",
                status.exit_code
            ));
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "Timed out waiting for {SERVICE_NAME} to start (current state: {:?})",
                state
            ));
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

fn cmd_uninstall() -> Result<(), String> {
    // 1. Stop and delete LarkHelperService FIRST so a running service will not race cleanup,
    // while ALWAYS proceeding to idempotent system cleanup even if SCM stop/delete times out.
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("Failed to open ServiceManager: {e}"))?;

    let mut scm_error: Option<String> = None;

    match manager.open_service(
        SERVICE_NAME,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    ) {
        Ok(service) => {
            let stop_deadline = Instant::now() + Duration::from_secs(20);
            while Instant::now() < stop_deadline {
                match service.query_status() {
                    Ok(st) if st.current_state == ServiceState::Stopped => break,
                    Ok(st) if st.current_state == ServiceState::Running => {
                        let _ = service.stop();
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
                std::thread::sleep(Duration::from_millis(150));
            }

            match service.delete() {
                Ok(()) => {}
                // 1072 = ERROR_SERVICE_MARKED_FOR_DELETE (already queued for deletion).
                Err(windows_service::Error::Winapi(ref io_err))
                    if io_err.raw_os_error() == Some(1072) => {}
                Err(e) => {
                    let msg = format!("Failed to delete {SERVICE_NAME}: {e}");
                    warn!("{msg}");
                    scm_error = Some(msg);
                }
            }
            drop(service);

            // Wait until SCM fully removes the service entry so the UI immediately observes
            // `installed = false` and an immediate reinstall never hits ERROR_SERVICE_MARKED_FOR_DELETE.
            let delete_deadline = Instant::now() + Duration::from_secs(12);
            let mut removed = false;
            while Instant::now() < delete_deadline {
                if manager
                    .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS)
                    .is_err()
                {
                    removed = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(150));
            }
            if !removed && scm_error.is_none() {
                let msg = format!(
                    "{SERVICE_NAME} was marked for deletion but remained present in SCM after 12s (close Services MMC or reboot)"
                );
                warn!("{msg}");
                scm_error = Some(msg);
            }
        }
        Err(windows_service::Error::Winapi(ref io_err)) if io_err.raw_os_error() == Some(1060) => {
            info!("{SERVICE_NAME} is not installed; continuing cleanup");
        }
        Err(windows_service::Error::Winapi(ref io_err)) if io_err.raw_os_error() == Some(5) => {
            return Err(format!(
                "Failed to open {SERVICE_NAME} for uninstall (elevation required): {io_err}"
            ));
        }
        Err(e) => {
            let msg = format!("Failed to open {SERVICE_NAME} for uninstall: {e}");
            warn!("{msg}; continuing best-effort cleanup");
            scm_error = Some(msg);
        }
    }

    // 2. ALWAYS run full idempotent reset of managed system state (ProxiFyre, Firewall, NRPT, URO/USO).
    let dirty_path = read_helper_reg_string(REG_VAL_LAST_DIRTY_PATH);
    let dirty_state = dirty_path.as_deref().and_then(read_dirty_state);
    let cfg_path = resolve_last_proxifyre_cfg_path(dirty_state.as_ref());

    if let Err(e) = proxifyre_mgr::stop_service(cfg_path.as_deref()) {
        warn!("Uninstall warning stopping ProxiFyreService: {e}");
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

    restore_original_udp_offload_state(false);

    if let Some(path) = dirty_path {
        let _ = update_dirty_state(&path, |st| {
            st.nrpt_active = false;
            st.interceptor_active = false;
        });
    }

    // 3. Best-effort removal of `C:\ProgramData\Lark\Helper\lark-service.exe` and empty directories.
    if let Ok((lark_dir, helper_dir, protected_exe)) = resolve_protected_helper_paths() {
        let is_self = std::env::current_exe()
            .ok()
            .is_some_and(|cur| normalize_path_for_cmp(&cur) == normalize_path_for_cmp(&protected_exe));
        if !is_self {
            let rm_deadline = Instant::now() + Duration::from_secs(5);
            loop {
                match std::fs::remove_file(&protected_exe) {
                    Ok(()) => break,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                    Err(e) => {
                        if Instant::now() >= rm_deadline {
                            warn!(
                                "Uninstall warning removing '{}': {e}",
                                protected_exe.display()
                            );
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(150));
                    }
                }
            }
            let _ = std::fs::remove_dir(&helper_dir);
            let _ = std::fs::remove_dir(&lark_dir);
        }
    }

    // 4. Delete `HKLM\SOFTWARE\Lark` tree at the very end.
    delete_lark_registry_tree();

    if let Some(err) = scm_error {
        return Err(err);
    }

    info!("{SERVICE_NAME} uninstalled cleanly");
    Ok(())
}

fn cmd_console() -> Result<(), String> {
    let stop_event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
        .map_err(|e| format!("CreateEventW(console stop_event) failed: {e}"))?;
    let stop_guard = HandleGuard(stop_event);

    CONSOLE_STOP_EVENT.store(stop_guard.0 .0, Ordering::SeqCst);
    unsafe {
        SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }
    let _ctrl_guard = ConsoleCtrlGuard;

    info!("Running {SERVICE_NAME} in foreground console mode (Ctrl+C to stop)");
    run_service_loop(stop_guard.0, || Ok(()), || {})
}

#[cfg(feature = "test-hooks")]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct MockKillSwitchEvent {
    block_active: bool,
    targets_count: usize,
    transient_targets_count: usize,
    #[serde(default)]
    transient_paths: Vec<String>,
}

#[cfg(feature = "test-hooks")]
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct MockServiceState {
    #[serde(default = "default_true")]
    installed: bool,
    #[serde(default = "default_true")]
    running: bool,
    #[serde(default = "default_true")]
    proxifyre_installed: bool,
    #[serde(default)]
    proxifyre_running: bool,
    #[serde(default = "default_pf_version")]
    proxifyre_version: Option<String>,
    #[serde(default = "default_pf_start_type")]
    proxifyre_start_type: Option<String>,
    #[serde(default = "default_true")]
    ndisrd_running: bool,
    #[serde(default)]
    wfp_dynamic_active: bool,
    #[serde(default)]
    active_nrpt_count: usize,
    #[serde(default)]
    udp_offload_disabled: bool,
    #[serde(default)]
    recorded_requests: Vec<String>,
    #[serde(default)]
    ks_events: Vec<MockKillSwitchEvent>,
}

#[cfg(feature = "test-hooks")]
fn default_true() -> bool {
    true
}

#[cfg(feature = "test-hooks")]
fn default_pf_version() -> Option<String> {
    Some("2.9.0".to_string())
}

#[cfg(feature = "test-hooks")]
fn default_pf_start_type() -> Option<String> {
    Some("Manual".to_string())
}

#[cfg(feature = "test-hooks")]
impl Default for MockServiceState {
    fn default() -> Self {
        Self {
            installed: true,
            running: true,
            proxifyre_installed: true,
            proxifyre_running: false,
            proxifyre_version: default_pf_version(),
            proxifyre_start_type: default_pf_start_type(),
            ndisrd_running: true,
            wfp_dynamic_active: false,
            active_nrpt_count: 0,
            udp_offload_disabled: false,
            recorded_requests: Vec::new(),
            ks_events: Vec::new(),
        }
    }
}

#[cfg(feature = "test-hooks")]
fn read_mock_state(path: &std::path::Path) -> MockServiceState {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<MockServiceState>(&raw).ok())
        .unwrap_or_default()
}

#[cfg(feature = "test-hooks")]
fn write_mock_state(path: &std::path::Path, state: &MockServiceState) {
    if let Ok(json) = serde_json::to_string_pretty(state) {
        let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
        if std::fs::write(&tmp, json).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }
}

/// Dry-run isolated Named Pipe test server exercising the real Win32 overlapped pipe loop
/// and `lark-ipc` framing without touching Windows SCM, ProxiFyre, WFP, NRPT, or `netsh`.
#[cfg(feature = "test-hooks")]
fn cmd_test_pipe(
    pipe_name: &str,
    state_path: &str,
    caller_exe: Option<&str>,
) -> Result<(), String> {
    let stop_event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
        .map_err(|e| format!("CreateEventW(test stop_event) failed: {e}"))?;
    let stop_guard = HandleGuard(stop_event);

    CONSOLE_STOP_EVENT.store(stop_guard.0 .0, Ordering::SeqCst);
    unsafe {
        SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
    }
    let _ctrl_guard = ConsoleCtrlGuard;

    let state_file = std::path::PathBuf::from(state_path);
    if !state_file.exists() {
        write_mock_state(&state_file, &MockServiceState::default());
    }

    let pipe_guard = create_test_named_pipe(pipe_name)?;
    info!(
        "Running isolated dry-run test pipe '{pipe_name}' (state='{}')",
        state_file.display()
    );

    run_pipe_server_with_handle(pipe_guard, stop_guard.0, caller_exe, |_client_pid, req| {
        let mut st = read_mock_state(&state_file);
        if !st.installed || !st.running {
            return ServiceResponse::Error {
                code: "TEST_SERVICE_STOPPED".to_string(),
                message: "Isolated test service is currently stopped".to_string(),
            };
        }

        let resp = match req {
            ServiceRequest::HealthCheck { .. } => {
                st.recorded_requests.push("HealthCheck".to_string());
                ServiceResponse::Health(ServiceHealthPayload {
                    service_version: SERVICE_VERSION.to_string(),
                    proxifyre_installed: st.proxifyre_installed,
                    proxifyre_running: st.proxifyre_running,
                    proxifyre_version: st.proxifyre_version.clone(),
                    proxifyre_start_type: st.proxifyre_start_type.clone(),
                    ndisrd_running: st.ndisrd_running,
                    wfp_dynamic_active: st.wfp_dynamic_active,
                    active_nrpt_count: st.active_nrpt_count,
                    firewall_profile_disabled: false,
                })
            }
            ServiceRequest::ApplyInterceptorConfig(apply_req) => {
                st.recorded_requests
                    .push("ApplyInterceptorConfig".to_string());
                st.proxifyre_running = apply_req.start_service
                    && apply_req.proxies.iter().any(|p| !p.app_names.is_empty());
                if apply_req.start_service {
                    st.udp_offload_disabled = true;
                }
                ServiceResponse::Ok {
                    message: "Dry-run interceptor config applied".to_string(),
                }
            }
            ServiceRequest::StopInterceptor { .. } => {
                st.recorded_requests.push("StopInterceptor".to_string());
                st.proxifyre_running = false;
                ServiceResponse::Ok {
                    message: "Dry-run interceptor stopped".to_string(),
                }
            }
            ServiceRequest::SetKillSwitchState(ks) => {
                st.recorded_requests.push("SetKillSwitchState".to_string());
                st.wfp_dynamic_active = ks.block_active;
                let transient_paths: Vec<String> = ks
                    .transient_targets
                    .iter()
                    .flat_map(|t| t.executable_paths.iter().cloned())
                    .collect();
                st.ks_events.push(MockKillSwitchEvent {
                    block_active: ks.block_active,
                    targets_count: ks.targets.len(),
                    transient_targets_count: ks.transient_targets.len(),
                    transient_paths,
                });
                ServiceResponse::Ok {
                    message: "Dry-run kill-switch updated".to_string(),
                }
            }
            ServiceRequest::SetNrptPolicy(nrpt_req) => {
                st.recorded_requests.push("SetNrptPolicy".to_string());
                st.active_nrpt_count = if nrpt_req.enabled {
                    nrpt_req.rules.len()
                } else {
                    0
                };
                ServiceResponse::Ok {
                    message: "Dry-run NRPT updated".to_string(),
                }
            }
            ServiceRequest::SetInterfaceInboundBlock(_) => {
                st.recorded_requests
                    .push("SetInterfaceInboundBlock".to_string());
                ServiceResponse::Ok {
                    message: "Dry-run interface inbound block updated".to_string(),
                }
            }
            ServiceRequest::SetUdpOffload { enabled } => {
                st.recorded_requests.push("SetUdpOffload".to_string());
                st.udp_offload_disabled = !*enabled;
                ServiceResponse::Ok {
                    message: "Dry-run UDP offload updated".to_string(),
                }
            }
            ServiceRequest::ResetAllClean { .. } => {
                st.recorded_requests.push("ResetAllClean".to_string());
                st.proxifyre_running = false;
                st.wfp_dynamic_active = false;
                st.active_nrpt_count = 0;
                ServiceResponse::Ok {
                    message: "Dry-run clean reset completed".to_string(),
                }
            }
        };

        write_mock_state(&state_file, &st);
        resp
    })
}

fn init_logging() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_ansi(false)
        .try_init();
}

fn main() {
    init_logging();

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        if let Err(e) = service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
            error!("Failed to start Windows Service dispatcher: {e}");
            std::process::exit(1);
        }
        return;
    }

    let result = match args[0].as_str() {
        "--install" => {
            let mut caller_sid: Option<String> = None;
            let mut caller_exe: Option<String> = None;
            let mut replace_target: Option<String> = None;
            let mut idx = 1usize;
            let mut parse_err: Option<String> = None;

            while idx < args.len() {
                match args[idx].as_str() {
                    "--caller-sid" => {
                        if let Some(val) = args.get(idx + 1) {
                            caller_sid = Some(val.clone());
                            idx += 2;
                        } else {
                            parse_err = Some("Missing value for --caller-sid".to_string());
                            break;
                        }
                    }
                    "--caller-exe" => {
                        if let Some(val) = args.get(idx + 1) {
                            caller_exe = Some(val.clone());
                            idx += 2;
                        } else {
                            parse_err = Some("Missing value for --caller-exe".to_string());
                            break;
                        }
                    }
                    "--replace-target" => {
                        if let Some(val) = args.get(idx + 1) {
                            replace_target = Some(val.clone());
                            idx += 2;
                        } else {
                            parse_err = Some("Missing value for --replace-target".to_string());
                            break;
                        }
                    }
                    other => {
                        parse_err = Some(format!("Unknown --install option: '{other}'"));
                        break;
                    }
                }
            }

            match parse_err {
                Some(e) => Err(e),
                None => cmd_install(
                    caller_sid.as_deref(),
                    caller_exe.as_deref(),
                    replace_target.as_deref(),
                ),
            }
        }
        "--uninstall" => cmd_uninstall(),
        "--console" => cmd_console(),
        #[cfg(feature = "test-hooks")]
        "--test-pipe" => {
            let Some(pipe_name) = args.get(1).cloned() else {
                eprintln!("Error: Missing pipe name after --test-pipe");
                std::process::exit(1);
            };
            let mut state_path: Option<String> = None;
            let mut caller_exe: Option<String> = None;
            let mut idx = 2usize;
            let mut parse_err: Option<String> = None;
            while idx < args.len() {
                match args[idx].as_str() {
                    "--test-state" => {
                        if let Some(val) = args.get(idx + 1) {
                            state_path = Some(val.clone());
                            idx += 2;
                        } else {
                            parse_err = Some("Missing value for --test-state".to_string());
                            break;
                        }
                    }
                    "--caller-exe" => {
                        if let Some(val) = args.get(idx + 1) {
                            caller_exe = Some(val.clone());
                            idx += 2;
                        } else {
                            parse_err = Some("Missing value for --caller-exe".to_string());
                            break;
                        }
                    }
                    other => {
                        parse_err = Some(format!("Unknown --test-pipe option: '{other}'"));
                        break;
                    }
                }
            }
            match (parse_err, state_path) {
                (Some(e), _) => Err(e),
                (None, None) => Err("Missing required --test-state <path> for --test-pipe".to_string()),
                (None, Some(st)) => cmd_test_pipe(&pipe_name, &st, caller_exe.as_deref()),
            }
        }
        other => {
            #[cfg(feature = "test-hooks")]
            let usage = "lark-service [--install --caller-sid <SID> --caller-exe <PATH> | --uninstall | --console | --test-pipe <NAME> --test-state <PATH>]";
            #[cfg(not(feature = "test-hooks"))]
            let usage = "lark-service [--install --caller-sid <SID> --caller-exe <PATH> | --uninstall | --console]";
            Err(format!("Unknown argument '{other}'. Usage: {usage}"))
        }
    };

    if let Err(e) = result {
        error!("{e}");
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn validates_replace_target_strictly_within_same_directory() {
        let cur = Path::new(r"C:\Tools\Lark\lark-service.new.exe");
        assert!(validate_replace_target(cur, r"C:\Tools\Lark\lark-service.exe").is_ok());
        assert!(validate_replace_target(cur, r"\\?\C:\Tools\Lark\lark-service.exe").is_ok());
        assert!(validate_replace_target(cur, r"C:\Windows\System32\lark-service.exe").is_err());
        assert!(validate_replace_target(cur, r"C:\Tools\Lark\other.exe").is_err());
        assert!(validate_replace_target(cur, r"C:\Tools\Lark\..\Lark\lark-service.exe").is_err());
        assert!(validate_replace_target(cur, r"lark-service.exe").is_err());
    }

    #[test]
    fn install_requires_both_valid_caller_sid_and_non_empty_caller_exe() {
        assert!(validate_install_caller_args(None, Some(r"C:\Lark\lark.exe")).is_err());
        assert!(validate_install_caller_args(Some("S-1-5-21-100-200-300-1001"), None).is_err());
        assert!(validate_install_caller_args(Some("S-1-5-21-100-200-300-1001"), Some("  \"\" ")).is_err());
        assert!(validate_install_caller_args(Some("not-a-sid"), Some(r"C:\Lark\lark.exe")).is_err());

        let (sid, exe) = validate_install_caller_args(
            Some("S-1-5-21-100-200-300-1001"),
            Some(r#" "C:\Tools\Lark\lark.exe" "#),
        )
        .expect("valid --caller-sid and --caller-exe must pass");
        assert_eq!(sid, "S-1-5-21-100-200-300-1001");
        assert_eq!(exe, r"C:\Tools\Lark\lark.exe");
    }

    #[test]
    fn parses_udp_offload_snapshot_across_default_and_disabled_states() {
        let default_snap = parse_udp_offload_dump_and_show("pushd interface udp\npopd\n", "");
        assert_eq!(default_snap.uro, Some(true));
        assert_eq!(default_snap.uso, Some(true));

        let custom_snap = parse_udp_offload_dump_and_show(
            "pushd interface udp\nset global uro=disabled\npopd\n",
            "Send Offload State : enabled\n",
        );
        assert_eq!(custom_snap.uro, Some(false));
        assert_eq!(custom_snap.uso, Some(true));
    }

    #[test]
    fn stale_watcher_generation_never_tears_down_new_client_session() {
        let mut rt = ServiceRuntime::new();
        rt.interceptor_active = true;
        rt.owner_pid = Some(2222);
        rt.watch_gen = 5;

        // Stale crash notification from old PID 1111 or old generation 4 must be ignored.
        rt.handle_client_crash(1111, 5);
        assert!(rt.interceptor_active);
        rt.handle_client_crash(2222, 4);
        assert!(rt.interceptor_active);
    }

    #[test]
    fn protected_helper_sddl_contains_valid_owner_group_and_dacl() {
        let sddl_wide = to_wide_null(PROTECTED_HELPER_SDDL);
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl_wide.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .expect("PROTECTED_HELPER_SDDL must parse cleanly");
        let _sd_guard = LocalMemGuard(HLOCAL(sd.0));

        let mut p_owner = PSID::default();
        let mut owner_defaulted = BOOL(0);
        unsafe { GetSecurityDescriptorOwner(sd, &mut p_owner, &mut owner_defaulted) }
            .expect("GetSecurityDescriptorOwner must succeed");
        assert!(!p_owner.0.is_null());

        let mut p_group = PSID::default();
        let mut group_defaulted = BOOL(0);
        unsafe { GetSecurityDescriptorGroup(sd, &mut p_group, &mut group_defaulted) }
            .expect("GetSecurityDescriptorGroup must succeed");
        assert!(!p_group.0.is_null());

        let mut dacl_present = BOOL(0);
        let mut p_dacl: *mut ACL = std::ptr::null_mut();
        let mut dacl_defaulted = BOOL(0);
        unsafe { GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut p_dacl, &mut dacl_defaulted) }
            .expect("GetSecurityDescriptorDacl must succeed");
        assert!(dacl_present.as_bool() && !p_dacl.is_null());

        let hex = generate_random_hex_128().expect("BCryptGenRandom must produce 128-bit hex");
        assert_eq!(hex.len(), 32);
    }
}
