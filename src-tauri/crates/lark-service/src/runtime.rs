//! Privileged runtime state owned by `lark-service`.
//! Tracks active WFP/firewall, NRPT, UDP offload, ProxiFyre, and client-session state behind
//! private fields so all fail-closed ordering and crash-recovery invariants stay centralized here.

use std::sync::{Arc, Mutex};

use lark_ipc::{
    InterceptorApplyRequest, KillSwitchStateRequest, KillSwitchTarget, ServiceResponse, PROXIFYRE_SERVICE_NAME,
};
use tracing::{error, warn};

use crate::constants::{
    ERR_CLIENT_EXITED, ERR_FIREWALL_PROXIFYRE_ALLOW_FAILED, ERR_INTERCEPTOR_APPLY_FAILED, ERR_INTERFACE_BLOCK_FAILED,
    ERR_KILL_SWITCH_FAILED, ERR_RESET_PARTIAL_ERROR,
};
use crate::error::ServiceResult;
use crate::nrpt;
use crate::proxifyre_manager;
use crate::recovery::{
    read_persisted_kill_switch_state, reengage_persistent_kill_switch_and_persist, write_persisted_kill_switch_state,
    PersistedKillSwitchRecoveryState,
};
use crate::registry::{
    delete_helper_reg_value, read_helper_reg_string, write_helper_reg_string, REG_VAL_LAST_DIRTY_PATH,
    REG_VAL_LAST_PROXIFYRE_CONFIG, REG_VAL_PERSISTENT_KILL_SWITCH_STATE,
};
use crate::secure_fs::update_dirty_state;
use crate::udp_offload::{restore_original_udp_offload_state, UdpOffloadRestoreMode};
use crate::watchers::ProxiFyreCrashWatcher;
use crate::wfp::WfpManager;

/// Preparation snapshot returned by [`ServiceRuntime::prepare_interceptor_apply`] before
/// slow external I/O runs outside the runtime mutex.
pub(crate) struct InterceptorApplyPrep {
    pub(crate) need_udp_disable: bool,
    pub(crate) pre_watch_generation: u64,
}

/// Active client process and generation token watched by `ClientCrashWatcher`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ActiveClientWatch {
    pub(crate) pid: u32,
    pub(crate) generation: u64,
}

#[derive(Debug, Default)]
struct ClientSession {
    owner_pid: Option<u32>,
    watch_generation: u64,
}

impl ClientSession {
    fn sync(&mut self, active: bool, client_pid: u32) {
        if active && self.owner_pid != Some(client_pid) {
            self.owner_pid = Some(client_pid);
            self.watch_generation = self.watch_generation.wrapping_add(1);
        } else if !active {
            self.owner_pid = None;
            self.watch_generation = self.watch_generation.wrapping_add(1);
        }
    }

    fn matches(&self, client_pid: u32, expected_generation: u64) -> bool {
        self.owner_pid == Some(client_pid) && self.watch_generation == expected_generation
    }

    fn clear_and_bump(&mut self) {
        self.owner_pid = None;
        self.watch_generation = self.watch_generation.wrapping_add(1);
    }
}

/// Core state owned by the privileged service runtime.
pub(crate) struct ServiceRuntime {
    wfp: WfpManager,
    udp_offload_disabled: bool,
    interceptor_active: bool,
    nrpt_active: bool,
    persistent_kill_switch_released: bool,
    last_proxifyre_config: Option<String>,
    last_persistent_kill_switch_targets: Vec<KillSwitchTarget>,
    last_session_kill_switch_targets: Vec<KillSwitchTarget>,
    last_blocked_loopback_ports: Vec<u16>,
    client_session: ClientSession,
    proxifyre_watch_generation: u64,
    proxifyre_watcher: ProxiFyreCrashWatcher,
}

impl ServiceRuntime {
    pub(crate) fn new() -> Self {
        Self::from_persisted_state(read_persisted_kill_switch_state())
    }

    #[cfg(test)]
    pub(crate) fn new_for_test() -> Self {
        Self::from_persisted_state(PersistedKillSwitchRecoveryState::default())
    }

    fn from_persisted_state(persisted: PersistedKillSwitchRecoveryState) -> Self {
        Self {
            wfp: WfpManager::new(),
            udp_offload_disabled: false,
            interceptor_active: false,
            nrpt_active: false,
            persistent_kill_switch_released: persisted.persistent_kill_switch_released,
            last_proxifyre_config: None,
            last_persistent_kill_switch_targets: persisted.persistent_kill_switch_targets,
            last_session_kill_switch_targets: Vec::new(),
            last_blocked_loopback_ports: Vec::new(),
            client_session: ClientSession::default(),
            proxifyre_watch_generation: 0,
            proxifyre_watcher: ProxiFyreCrashWatcher::new(),
        }
    }

    pub(crate) fn has_active_session(&self) -> bool {
        self.interceptor_active
            || self.nrpt_active
            || self.persistent_kill_switch_released
            || self.wfp.is_dynamic_active()
    }

    pub(crate) fn is_dynamic_wfp_active(&self) -> bool {
        self.wfp.is_dynamic_active()
    }

    pub(crate) fn set_nrpt_active(&mut self, active: bool) {
        self.nrpt_active = active;
    }

    pub(crate) fn set_udp_offload_disabled(&mut self, disabled: bool) {
        self.udp_offload_disabled = disabled;
    }

    pub(crate) fn prepare_interceptor_apply(
        &mut self,
        apply_req: &InterceptorApplyRequest,
    ) -> Result<InterceptorApplyPrep, ServiceResponse> {
        self.cancel_proxifyre_watch();
        let will_be_active = apply_req.start_service && apply_req.proxies.iter().any(|p| !p.app_names.is_empty());
        if !will_be_active {
            self.wfp.remove_proxifyre_inbound_rules();
        } else if !apply_req.proxifyre_exe_path.trim().is_empty() {
            self.wfp
                .ensure_proxifyre_inbound_allow(&apply_req.proxifyre_exe_path, &apply_req.virtual_interface_aliases)
                .map_err(|e| ServiceResponse::Error {
                    code: ERR_FIREWALL_PROXIFYRE_ALLOW_FAILED.to_string(),
                    message: e.to_string(),
                })?;
        }

        if !apply_req.block_inbound_interfaces.is_empty() {
            if let Err(e) = self
                .wfp
                .set_interface_inbound_block(&apply_req.block_inbound_interfaces, true)
            {
                warn!("Best-effort interface inbound block warning during interceptor apply: {e}");
            }
        }

        Ok(InterceptorApplyPrep {
            need_udp_disable: apply_req.start_service && !self.udp_offload_disabled,
            pre_watch_generation: self.client_session.watch_generation,
        })
    }

    pub(crate) fn complete_interceptor_apply(
        &mut self,
        pre_watch_generation: u64,
        disabled_udp_now: bool,
        apply_req: &InterceptorApplyRequest,
        apply_res: ServiceResult<String>,
    ) -> ServiceResponse {
        if disabled_udp_now {
            self.udp_offload_disabled = true;
        }

        // Guard against client dying while `apply_config` ran outside lock.
        if self.client_session.watch_generation != pre_watch_generation {
            warn!(
                "Client crashed while ApplyInterceptorConfig was in flight; stopping {PROXIFYRE_SERVICE_NAME} fail-closed"
            );
            let config_path = apply_req.proxifyre_config_path.trim();
            let config_opt = (!config_path.is_empty()).then_some(config_path);
            if let Err(e) = proxifyre_manager::stop_service(config_opt) {
                warn!("Failed to stop {PROXIFYRE_SERVICE_NAME} after client exit during apply: {e}");
            }
            self.interceptor_active = false;
            self.wfp.remove_proxifyre_inbound_rules();
            return ServiceResponse::Error {
                code: ERR_CLIENT_EXITED.to_string(),
                message: "Client exited during interceptor reload".to_string(),
            };
        }

        match apply_res {
            Ok(msg) => {
                let active = apply_req.start_service && apply_req.proxies.iter().any(|p| !p.app_names.is_empty());
                self.interceptor_active = active;
                let config_path = apply_req.proxifyre_config_path.trim();
                if !config_path.is_empty() {
                    self.last_proxifyre_config = Some(config_path.to_string());
                    if let Err(e) = write_helper_reg_string(REG_VAL_LAST_PROXIFYRE_CONFIG, config_path) {
                        warn!("Failed to persist LastProxifyreConfigPath in HKLM: {e}");
                    }
                }
                let config_path_owned = apply_req.proxifyre_config_path.clone();
                update_last_dirty_state(|st| {
                    st.interceptor_active = active;
                    st.proxifyre_config_path = Some(config_path_owned);
                });
                ServiceResponse::Ok { message: msg }
            }
            Err(e) => {
                self.interceptor_active = false;
                self.wfp.remove_proxifyre_inbound_rules();
                ServiceResponse::Error {
                    code: ERR_INTERCEPTOR_APPLY_FAILED.to_string(),
                    message: e.to_string(),
                }
            }
        }
    }

    pub(crate) fn begin_stop_interceptor(&mut self) {
        self.cancel_proxifyre_watch();
        self.wfp.remove_proxifyre_inbound_rules();
    }

    pub(crate) fn mark_interceptor_stopped(&mut self) {
        self.interceptor_active = false;
    }

    pub(crate) fn sync_client_session(
        &mut self,
        client_pid: u32,
        runtime: Arc<Mutex<ServiceRuntime>>,
    ) -> Option<ActiveClientWatch> {
        let active = self.has_active_session();
        self.client_session.sync(active, client_pid);
        self.ensure_proxifyre_watching(runtime);
        active.then_some(ActiveClientWatch {
            pid: client_pid,
            generation: self.client_session.watch_generation,
        })
    }

    /// First teardown step: stop watching ProxiFyre and re-engage persistent Kill-Switch rules
    /// before ProxiFyre and NRPT are stopped outside the lock.
    pub(crate) fn prepare_teardown(&mut self) -> Option<String> {
        self.cancel_proxifyre_watch();
        if self.persistent_kill_switch_released
            && reengage_persistent_kill_switch_and_persist(
                &self.last_persistent_kill_switch_targets,
                "Service teardown",
            )
        {
            self.persistent_kill_switch_released = false;
        }
        self.last_proxifyre_config
            .clone()
            .or_else(|| read_helper_reg_string(REG_VAL_LAST_PROXIFYRE_CONFIG))
    }

    /// Final teardown step executed after ProxiFyre and NRPT have been stopped while dynamic
    /// WFP filters remained active.
    pub(crate) fn finish_teardown(&mut self) {
        self.interceptor_active = false;
        self.nrpt_active = false;
        self.wfp.clear_dynamic_filters();
        self.wfp.remove_proxifyre_inbound_rules();
        self.wfp.clear_all_interface_inbound_blocks();
    }

    /// Invoked immediately if `ProxiFyreService` / `ProxiFyre.exe` exits unexpectedly while
    /// `interceptor_active == true`, engaging dynamic WFP blocks for
    /// `last_session_kill_switch_targets`.
    pub(crate) fn handle_proxifyre_crash(&mut self, expected_proxifyre_generation: u64) {
        if !self.interceptor_active || self.proxifyre_watch_generation != expected_proxifyre_generation {
            return;
        }
        self.proxifyre_watch_generation = self.proxifyre_watch_generation.wrapping_add(1);
        self.interceptor_active = false;

        error!(
            "{PROXIFYRE_SERVICE_NAME} exited unexpectedly while interceptor_active=true; engaging fail-closed Kill-Switch"
        );

        let targets = self.emergency_kill_switch_targets();
        if !targets.is_empty() {
            self.engage_emergency_kill_switch(targets, "ProxiFyre crash recovery");
        }

        update_last_dirty_state(|st| {
            st.interceptor_active = false;
        });
    }

    /// Invoked automatically by the client crash watchdog if `lark.exe` terminates unexpectedly
    /// while `ProxiFyreService`, managed NRPT rules, or released persistent Kill-Switch rules are active.
    pub(crate) fn handle_client_crash(&mut self, crashed_pid: u32, expected_watch_generation: u64) {
        if !self.client_session.matches(crashed_pid, expected_watch_generation) || !self.has_active_session() {
            return;
        }
        self.client_session.clear_and_bump();
        self.cancel_proxifyre_watch();

        warn!(
            "Client process PID {crashed_pid} terminated unexpectedly while session was active; running fail-closed crash cleanup"
        );

        // Engage dynamic WFP Kill-Switch blocks BEFORE stopping ProxiFyreService.
        let crash_targets = self.emergency_kill_switch_targets();
        if !crash_targets.is_empty() {
            self.engage_emergency_kill_switch(crash_targets, "Crash cleanup");
        } else {
            self.wfp.clear_dynamic_filters();
        }

        let config_path = self
            .last_proxifyre_config
            .clone()
            .or_else(|| read_helper_reg_string(REG_VAL_LAST_PROXIFYRE_CONFIG));
        if let Err(e) = proxifyre_manager::stop_service(config_path.as_deref()) {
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

        update_last_dirty_state(|st| {
            st.interceptor_active = false;
            st.nrpt_active = false;
        });
    }

    pub(crate) fn set_kill_switch_state(&mut self, kill_switch_req: &KillSwitchStateRequest) -> ServiceResponse {
        let next_persistent: Vec<KillSwitchTarget> = kill_switch_req
            .targets
            .iter()
            .filter(|t| t.persistent)
            .cloned()
            .collect();

        let prev_released = self.persistent_kill_switch_released;
        let prev_persistent = self.last_persistent_kill_switch_targets.clone();
        let prev_session = self.last_session_kill_switch_targets.clone();
        let prev_blocked_ports = self.last_blocked_loopback_ports.clone();

        if !kill_switch_req.block_active {
            // Persist `persistentKsReleased = true` to HKLM BEFORE removing persistent
            // firewall rules so unexpected power loss / BSOD re-engages them on boot.
            let released = !next_persistent.is_empty();
            write_persisted_kill_switch_state(&PersistedKillSwitchRecoveryState {
                persistent_kill_switch_released: released,
                persistent_kill_switch_targets: next_persistent.clone(),
            });
            self.last_persistent_kill_switch_targets = next_persistent.clone();
            self.persistent_kill_switch_released = released;
            self.last_session_kill_switch_targets = kill_switch_req.targets.clone();
            self.last_blocked_loopback_ports = kill_switch_req.blocked_loopback_ports.clone();
        }

        match self.wfp.set_kill_switch_state(kill_switch_req) {
            Ok(msg) => {
                if kill_switch_req.block_active {
                    self.last_persistent_kill_switch_targets = next_persistent;
                    self.persistent_kill_switch_released = false;
                    self.last_session_kill_switch_targets = kill_switch_req.targets.clone();
                    self.last_blocked_loopback_ports = kill_switch_req.blocked_loopback_ports.clone();
                    write_persisted_kill_switch_state(&PersistedKillSwitchRecoveryState {
                        persistent_kill_switch_released: false,
                        persistent_kill_switch_targets: self.last_persistent_kill_switch_targets.clone(),
                    });
                }
                ServiceResponse::Ok { message: msg }
            }
            Err(e) => {
                if !kill_switch_req.block_active {
                    // Fail-closed rollback: persistent firewall rules were NOT removed.
                    self.persistent_kill_switch_released = prev_released;
                    self.last_persistent_kill_switch_targets = prev_persistent.clone();
                    self.last_session_kill_switch_targets = prev_session;
                    self.last_blocked_loopback_ports = prev_blocked_ports;
                    write_persisted_kill_switch_state(&PersistedKillSwitchRecoveryState {
                        persistent_kill_switch_released: prev_released,
                        persistent_kill_switch_targets: prev_persistent,
                    });
                }
                ServiceResponse::Error {
                    code: ERR_KILL_SWITCH_FAILED.to_string(),
                    message: e.to_string(),
                }
            }
        }
    }

    pub(crate) fn set_interface_inbound_block(&mut self, aliases: &[String], enabled: bool) -> ServiceResponse {
        match self.wfp.set_interface_inbound_block(aliases, enabled) {
            Ok(msg) => ServiceResponse::Ok { message: msg },
            Err(e) => ServiceResponse::Error {
                code: ERR_INTERFACE_BLOCK_FAILED.to_string(),
                message: e.to_string(),
            },
        }
    }

    pub(crate) fn reset_all_clean(
        &mut self,
        proxifyre_config_path: Option<&str>,
        dirty_state_path: Option<&str>,
    ) -> ServiceResponse {
        let mut errors = Vec::new();
        self.cancel_proxifyre_watch();
        self.interceptor_active = false;
        self.nrpt_active = false;
        self.persistent_kill_switch_released = false;
        self.last_persistent_kill_switch_targets.clear();
        self.last_session_kill_switch_targets.clear();
        delete_helper_reg_value(REG_VAL_PERSISTENT_KILL_SWITCH_STATE);

        if let Err(e) = proxifyre_manager::stop_service(proxifyre_config_path) {
            errors.push(format!("proxifyre: {e}"));
        }
        if let Err(e) = self.wfp.cleanup_all() {
            errors.push(format!("wfp/firewall: {e}"));
        }
        if let Err(e) = nrpt::clear_managed_rules() {
            errors.push(format!("nrpt: {e}"));
        }
        nrpt::flush_dns_cache();

        let restore_mode = if self.udp_offload_disabled {
            UdpOffloadRestoreMode::RestoreIfDisabledInMemory
        } else {
            UdpOffloadRestoreMode::CheckPersistedOnly
        };
        restore_original_udp_offload_state(restore_mode);
        self.udp_offload_disabled = false;

        let target_dirty = dirty_state_path
            .map(str::to_string)
            .or_else(|| read_helper_reg_string(REG_VAL_LAST_DIRTY_PATH));
        if let Some(path) = target_dirty {
            if let Err(e) = update_dirty_state(&path, |st| {
                st.nrpt_active = false;
                st.interceptor_active = false;
            }) {
                warn!("ResetAllClean failed to update dirty-state.json: {e}");
            }
        }

        if errors.is_empty() {
            ServiceResponse::Ok {
                message: "Full clean reset completed".to_string(),
            }
        } else {
            ServiceResponse::Error {
                code: ERR_RESET_PARTIAL_ERROR.to_string(),
                message: errors.join("; "),
            }
        }
    }

    fn cancel_proxifyre_watch(&mut self) {
        self.proxifyre_watch_generation = self.proxifyre_watch_generation.wrapping_add(1);
        self.proxifyre_watcher.cancel();
    }

    fn ensure_proxifyre_watching(&mut self, runtime: Arc<Mutex<ServiceRuntime>>) {
        if self.interceptor_active {
            let watch_generation = self.proxifyre_watch_generation;
            self.proxifyre_watcher.ensure_watching(watch_generation, runtime);
        } else {
            self.proxifyre_watcher.cancel();
        }
    }

    fn emergency_kill_switch_targets(&self) -> Vec<KillSwitchTarget> {
        if !self.last_session_kill_switch_targets.is_empty() {
            self.last_session_kill_switch_targets.clone()
        } else {
            self.last_persistent_kill_switch_targets.clone()
        }
    }

    fn engage_emergency_kill_switch(&mut self, targets: Vec<KillSwitchTarget>, context: &str) {
        let kill_switch_req = KillSwitchStateRequest {
            block_active: true,
            targets,
            transient_targets: Vec::new(),
            block_inbound_interfaces: Vec::new(),
            blocked_loopback_ports: self.last_blocked_loopback_ports.clone(),
        };
        if let Err(e) = self.wfp.set_kill_switch_state(&kill_switch_req) {
            warn!("{context} Kill-Switch warning: {e}");
            if self.persistent_kill_switch_released
                && reengage_persistent_kill_switch_and_persist(&self.last_persistent_kill_switch_targets, context)
            {
                self.persistent_kill_switch_released = false;
            }
            return;
        }
        self.persistent_kill_switch_released = false;
        write_persisted_kill_switch_state(&PersistedKillSwitchRecoveryState {
            persistent_kill_switch_released: false,
            persistent_kill_switch_targets: self.last_persistent_kill_switch_targets.clone(),
        });
    }
}

pub(crate) fn update_last_dirty_state(mutate: impl FnOnce(&mut lark_ipc::DirtyState)) {
    let Some(dirty_path) = read_helper_reg_string(REG_VAL_LAST_DIRTY_PATH) else {
        return;
    };
    if let Err(e) = update_dirty_state(&dirty_path, mutate) {
        warn!("Failed to update dirty-state.json at '{dirty_path}': {e}");
    }
}
