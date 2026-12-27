//! Atomic WFP transaction execution for swapping dynamic Kill-Switch filter sets.
//! Reopens stale engine sessions once and keeps previous filters intact if a commit fails.

use std::collections::HashSet;
use std::path::Path;

use lark_ipc::KillSwitchTarget;
use tracing::warn;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmFilterDeleteById0, FwpmTransactionAbort0, FwpmTransactionBegin0, FwpmTransactionCommit0,
};

use crate::error::{ServiceError, ServiceResult};
use crate::secure_fs::strip_extended_prefix;

use super::ffi::is_stale_engine_error;
use super::firewall_rules::derive_package_sid_string;
use super::kill_switch_filters::DynamicBlockMode;
use super::target_paths::resolve_effective_target_executables;
use super::WfpManager;

pub(super) struct DynamicFilterBatch {
    /// All committed WFP filter IDs, including loopback permits and dynamic block filters.
    pub(super) filter_ids: Vec<u64>,
    /// Number of non-permit block filters installed for the requested targets.
    pub(super) block_count: usize,
}

struct KillSwitchTransactionState {
    seen_dynamic: HashSet<String>,
    seen_packages: HashSet<String>,
    new_ids: Vec<u64>,
}

impl KillSwitchTransactionState {
    fn new() -> Self {
        Self {
            seen_dynamic: HashSet::new(),
            seen_packages: HashSet::new(),
            new_ids: Vec::new(),
        }
    }
}

impl WfpManager {
    pub(super) fn apply_dynamic_filters(
        &mut self,
        kill_switch_targets: &[KillSwitchTarget],
        transient_targets: &[KillSwitchTarget],
        mode: DynamicBlockMode,
        blocked_loopback_ports: &[u16],
    ) -> ServiceResult<DynamicFilterBatch> {
        match self.run_dynamic_transaction(kill_switch_targets, transient_targets, mode, blocked_loopback_ports) {
            Ok(res) => Ok(res),
            Err(ServiceError::WfpTransaction { code, detail }) if is_stale_engine_error(code) => {
                warn!("WFP engine session became stale ({detail}); reopening dynamic WFP session");
                self.reset_stale_engine();
                self.run_dynamic_transaction(kill_switch_targets, transient_targets, mode, blocked_loopback_ports)
            }
            Err(e) => Err(e),
        }
    }

    fn run_dynamic_transaction(
        &mut self,
        kill_switch_targets: &[KillSwitchTarget],
        transient_targets: &[KillSwitchTarget],
        mode: DynamicBlockMode,
        blocked_loopback_ports: &[u16],
    ) -> ServiceResult<DynamicFilterBatch> {
        let engine = self.ensure_engine()?;
        // SAFETY: `engine` is an open dynamic WFP engine handle owned by `self`.
        let tx_rc = unsafe { FwpmTransactionBegin0(engine, 0) };
        if tx_rc != 0 {
            return Err(ServiceError::WfpTransaction {
                code: tx_rc,
                detail: format!("FwpmTransactionBegin0 failed: 0x{tx_rc:08X}"),
            });
        }

        let old_ids = self.active_filter_ids.clone();
        // Only real KS targets get `blocked_loopback_ports`; transient reload shields do not.
        let tagged_targets: Vec<(&KillSwitchTarget, &[u16])> = kill_switch_targets
            .iter()
            .map(|t| (t, blocked_loopback_ports))
            .chain(transient_targets.iter().map(|t| (t, &[][..])))
            .collect();

        let build_res = self.populate_dynamic_transaction(engine, &old_ids, &tagged_targets, mode);
        match build_res {
            Ok(batch) => {
                // SAFETY: `engine` has an active WFP transaction begun above.
                let commit_rc = unsafe { FwpmTransactionCommit0(engine) };
                if commit_rc != 0 {
                    // SAFETY: Commit failed; abort cleans up uncommitted state.
                    unsafe {
                        let _ = FwpmTransactionAbort0(engine);
                    }
                    return Err(ServiceError::WfpTransaction {
                        code: commit_rc,
                        detail: format!("FwpmTransactionCommit0 failed: 0x{commit_rc:08X}"),
                    });
                }
                Ok(batch)
            }
            Err(e) => {
                // SAFETY: Abort preserves prior committed filters on failure.
                unsafe {
                    let _ = FwpmTransactionAbort0(engine);
                }
                Err(e)
            }
        }
    }

    fn populate_dynamic_transaction(
        &mut self,
        engine: windows::Win32::Foundation::HANDLE,
        old_ids: &[u64],
        tagged_targets: &[(&KillSwitchTarget, &[u16])],
        mode: DynamicBlockMode,
    ) -> ServiceResult<DynamicFilterBatch> {
        for &old_id in old_ids {
            // SAFETY: `engine` is open inside an active WFP transaction.
            let rc = unsafe { FwpmFilterDeleteById0(engine, old_id) };
            if rc != 0 {
                warn!("FwpmFilterDeleteById0({old_id}) inside tx returned 0x{rc:08X}");
            }
        }

        let mut permit_ids = Vec::new();
        // Permit both outbound and inbound loopback in both modes because ConnectedLeakGuard
        // also blocks inbound private/LAN/multicast layers.
        self.add_dynamic_loopback_permits(&mut permit_ids)?;

        let mut tx_state = KillSwitchTransactionState::new();
        let mut block_count = 0usize;
        for &(target, target_blocked_ports) in tagged_targets {
            block_count += self.install_target_dynamic_filters(target, mode, target_blocked_ports, &mut tx_state)?;
        }

        if block_count == 0 {
            if mode == DynamicBlockMode::FullNonLoopback {
                return Err(ServiceError::Wfp(
                    "Kill-Switch could not install any WFP block filters for the requested target(s)".to_string(),
                ));
            }
            for pid in permit_ids {
                // SAFETY: `engine` is open inside an active WFP transaction and `pid` was just added.
                let _ = unsafe { FwpmFilterDeleteById0(engine, pid) };
            }
            return Ok(DynamicFilterBatch {
                filter_ids: Vec::new(),
                block_count: 0,
            });
        }

        permit_ids.append(&mut tx_state.new_ids);
        Ok(DynamicFilterBatch {
            filter_ids: permit_ids,
            block_count,
        })
    }

    fn install_target_dynamic_filters(
        &mut self,
        target: &KillSwitchTarget,
        mode: DynamicBlockMode,
        target_blocked_ports: &[u16],
        tx_state: &mut KillSwitchTransactionState,
    ) -> ServiceResult<usize> {
        let effective_exes = resolve_effective_target_executables(target);
        let mut target_filters = 0usize;

        for exe in &effective_exes {
            let trimmed = strip_extended_prefix(exe.trim());
            if trimmed.is_empty() {
                continue;
            }
            if tx_state.seen_dynamic.insert(trimmed.to_lowercase()) {
                target_filters += self.add_dynamic_app_block(
                    trimmed,
                    &target.app_id,
                    mode,
                    target_blocked_ports,
                    &mut tx_state.new_ids,
                )?;
            } else if Path::new(trimmed).exists() {
                target_filters += 1;
            }
        }

        if let Some(ref pfn) = target.package_family_name {
            let pfn_trimmed = pfn.trim();
            if !pfn_trimmed.is_empty() {
                if tx_state.seen_packages.insert(pfn_trimmed.to_ascii_lowercase()) {
                    target_filters += self.add_dynamic_package_block(
                        pfn_trimmed,
                        &target.app_id,
                        mode,
                        target_blocked_ports,
                        &mut tx_state.new_ids,
                    )?;
                } else if derive_package_sid_string(pfn_trimmed).is_some() {
                    target_filters += 1;
                }
            }
        }

        if target_filters == 0 {
            let label = match mode {
                DynamicBlockMode::FullNonLoopback => "Kill-Switch target",
                DynamicBlockMode::ConnectedLeakGuard => "Connected Kill-Switch guard target",
            };
            warn!(
                "{label} '{}' produced 0 WFP filters (executables={}, pfn={:?}); continuing with remaining targets",
                target.app_id,
                effective_exes.len(),
                target.package_family_name
            );
        }

        Ok(target_filters)
    }
}
