//! Crash-recovery persistence and startup cleanup for `lark-service`.
//! Re-engages released persistent Kill-Switch rules fail-closed and clears orphaned
//! firewall rules, NRPT entries, and ProxiFyre state on service startup.

use lark_ipc::{DirtyState, KillSwitchTarget, NRPT_MANAGED_TAG};
use tracing::{info, warn};

use crate::nrpt;
use crate::proxifyre_manager;
use crate::registry::{
    delete_helper_reg_value, read_helper_reg_string, write_helper_reg_string, REG_VAL_LAST_DIRTY_PATH,
    REG_VAL_LAST_PROXIFYRE_CONFIG, REG_VAL_PERSISTENT_KILL_SWITCH_STATE,
};
use crate::secure_fs::{read_dirty_state, update_dirty_state};
use crate::wfp::WfpManager;

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct PersistedKillSwitchRecoveryState {
    #[serde(rename = "persistentKsReleased")]
    pub(crate) persistent_kill_switch_released: bool,
    #[serde(rename = "persistentKsTargets")]
    pub(crate) persistent_kill_switch_targets: Vec<KillSwitchTarget>,
}

pub(crate) fn read_persisted_kill_switch_state() -> PersistedKillSwitchRecoveryState {
    read_helper_reg_string(REG_VAL_PERSISTENT_KILL_SWITCH_STATE)
        .and_then(|raw| serde_json::from_str::<PersistedKillSwitchRecoveryState>(&raw).ok())
        .unwrap_or_default()
}

pub(crate) fn write_persisted_kill_switch_state(state: &PersistedKillSwitchRecoveryState) {
    if !state.persistent_kill_switch_released && state.persistent_kill_switch_targets.is_empty() {
        delete_helper_reg_value(REG_VAL_PERSISTENT_KILL_SWITCH_STATE);
        return;
    }
    match serde_json::to_string(state) {
        Ok(json) => {
            if let Err(e) = write_helper_reg_string(REG_VAL_PERSISTENT_KILL_SWITCH_STATE, &json) {
                warn!("Failed to persist PersistentKillSwitchState in HKLM: {e}");
            }
        }
        Err(e) => warn!("Failed to serialize PersistentKillSwitchState: {e}"),
    }
}

/// Re-engages persistent Windows Firewall Kill-Switch rules for `targets` and clears
/// `persistentKsReleased` in HKLM on success. Returns `true` if rules were re-engaged.
pub(crate) fn reengage_persistent_kill_switch_and_persist(targets: &[KillSwitchTarget], context: &str) -> bool {
    if targets.is_empty() {
        return false;
    }
    match WfpManager::reengage_persistent_kill_switch_rules_static(targets) {
        Ok(_) => {
            write_persisted_kill_switch_state(&PersistedKillSwitchRecoveryState {
                persistent_kill_switch_released: false,
                persistent_kill_switch_targets: targets.to_vec(),
            });
            true
        }
        Err(e) => {
            warn!("{context} persistent Kill-Switch re-engage warning: {e}");
            false
        }
    }
}

pub(crate) fn resolve_last_proxifyre_config_path(dirty_state: Option<&DirtyState>) -> Option<String> {
    dirty_state
        .and_then(|d| d.proxifyre_config_path.clone())
        .or_else(|| read_helper_reg_string(REG_VAL_LAST_PROXIFYRE_CONFIG))
}

/// Crash-recovery cleanup executed every time `lark-service` starts (including on Windows boot).
pub(crate) fn run_startup_crash_recovery() {
    let persisted_kill_switch = read_persisted_kill_switch_state();
    if persisted_kill_switch.persistent_kill_switch_released
        && !persisted_kill_switch.persistent_kill_switch_targets.is_empty()
    {
        info!(
            "Startup recovery: re-engaging {} released persistent Kill-Switch target(s) fail-closed",
            persisted_kill_switch.persistent_kill_switch_targets.len()
        );
        reengage_persistent_kill_switch_and_persist(
            &persisted_kill_switch.persistent_kill_switch_targets,
            "Startup recovery",
        );
    }

    let removed_inbound = WfpManager::cleanup_inbound_block_rules_static();
    if removed_inbound > 0 {
        info!("Startup recovery: removed {removed_inbound} orphaned Lark-Managed-InboundBlock-* rule(s)");
    }
    let removed_proxifyre = WfpManager::cleanup_proxifyre_inbound_rules_static();
    if removed_proxifyre > 0 {
        info!("Startup recovery: removed {removed_proxifyre} orphaned Lark-Managed-ProxiFyre-* rule(s)");
    }

    let dirty_path = read_helper_reg_string(REG_VAL_LAST_DIRTY_PATH);
    let dirty_state = dirty_path.as_deref().and_then(read_dirty_state);

    let orphaned_nrpt = nrpt::count_managed_rules();
    let dirty_nrpt_flag = dirty_state.as_ref().is_some_and(|d| d.nrpt_active);
    if orphaned_nrpt > 0 || dirty_nrpt_flag {
        info!(
            "Startup recovery: clearing {orphaned_nrpt} orphaned {NRPT_MANAGED_TAG} rule(s) (dirty_flag={dirty_nrpt_flag})"
        );
        match nrpt::clear_managed_rules() {
            Ok(_) => nrpt::flush_dns_cache(),
            Err(e) => warn!("Startup recovery NRPT cleanup warning: {e}"),
        }
    }

    let config_path = resolve_last_proxifyre_config_path(dirty_state.as_ref());
    if let Err(e) = proxifyre_manager::stop_service(config_path.as_deref()) {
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
