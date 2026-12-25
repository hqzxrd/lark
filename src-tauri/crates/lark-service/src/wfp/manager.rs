//! Top-level `WfpManager` state container and `SetKillSwitchState` validation/dispatch.
//! Coordinates dynamic WFP filter transactions and persistent Windows Firewall rules
//! while keeping release transitions fail-closed.

use std::collections::{BTreeMap, HashSet};

use lark_ipc::{KillSwitchStateRequest, FIREWALL_RULE_PREFIX};
use tracing::{info, warn};

use crate::error::{ServiceError, ServiceResult};

use super::constants::{
    MAX_BLOCKED_LOOPBACK_PORTS, MAX_INTERFACE_ALIASES, MAX_KILL_SWITCH_EXES_PER_TARGET, MAX_KILL_SWITCH_TARGETS,
    MAX_PACKAGE_FAMILY_LEN, PERSISTENT_KILL_SWITCH_PREFIX,
};
use super::ffi::WfpEngineHandle;
use super::firewall_rules::{delete_firewall_rules_with_prefix, reconcile_persistent_kill_switch_rules};
use super::kill_switch_filters::DynamicBlockMode;

/// Manages Lark's dynamic WFP session for runtime Kill-Switch outbound/inbound blocks,
/// connected-state port-53 DNS leak guards, and `Lark-Managed-*` Windows Firewall rules.
pub struct WfpManager {
    pub(super) engine: Option<WfpEngineHandle>,
    pub(super) active_filter_ids: Vec<u64>,
    pub(super) proxifyre_inbound_wfp_ids: Vec<u64>,
    pub(super) interface_inbound_wfp_ids: BTreeMap<String, Vec<u64>>,
    /// True ONLY when full Kill-Switch (`block_active == true`) is engaged.
    pub(super) full_block_active: bool,
    pub(super) active_inbound_blocks: HashSet<String>,
}

impl WfpManager {
    pub fn new() -> Self {
        Self {
            engine: None,
            active_filter_ids: Vec::new(),
            proxifyre_inbound_wfp_ids: Vec::new(),
            interface_inbound_wfp_ids: BTreeMap::new(),
            full_block_active: false,
            active_inbound_blocks: HashSet::new(),
        }
    }

    pub fn is_dynamic_active(&self) -> bool {
        self.full_block_active && !self.active_filter_ids.is_empty()
    }

    /// Handle `ServiceRequest::SetKillSwitchState`.
    pub fn set_kill_switch_state(&mut self, req: &KillSwitchStateRequest) -> ServiceResult<String> {
        let blocked_ports = validate_kill_switch_request(req)?;

        if !req.block_inbound_interfaces.is_empty() {
            if let Err(err) = self.set_interface_inbound_block(&req.block_inbound_interfaces, true) {
                warn!("Best-effort interface inbound block warning during Kill-Switch update: {err}");
            }
        }

        if !req.block_active {
            return self.release_kill_switch_blocks(req, &blocked_ports);
        }

        if req.targets.is_empty() && req.transient_targets.is_empty() {
            self.clear_dynamic_filters();
            delete_firewall_rules_with_prefix(PERSISTENT_KILL_SWITCH_PREFIX);
            return Ok("Kill-Switch engaged (no targets)".to_string());
        }

        let (new_ids, dynamic_count) = self.apply_dynamic_kill_switch_transaction_with_retry(
            &req.targets,
            &req.transient_targets,
            DynamicBlockMode::FullNonLoopback,
            &blocked_ports,
        )?;
        self.active_filter_ids = new_ids;
        self.full_block_active = true;

        let persistent_count = reconcile_persistent_kill_switch_rules(&req.targets, dynamic_count)?;
        info!(
            "Kill-Switch engaged: {dynamic_count} dynamic WFP filter(s), {persistent_count} persistent firewall rule(s)"
        );
        Ok(format!(
            "Kill-Switch engaged (dynamic_filters={dynamic_count}, persistent_rules={persistent_count})"
        ))
    }

    /// Close the dynamic WFP session and remove ALL `Lark-Managed-*` Windows Firewall rules.
    pub fn cleanup_all(&mut self) -> ServiceResult<String> {
        self.clear_dynamic_filters();
        self.clear_proxifyre_inbound_wfp_filters();
        self.clear_interface_inbound_wfp_filters(None);
        self.engine = None;
        self.active_inbound_blocks.clear();

        let removed = delete_firewall_rules_with_prefix(FIREWALL_RULE_PREFIX);
        info!("Cleaned up dynamic WFP session and {removed} {FIREWALL_RULE_PREFIX}* firewall rule(s)");
        Ok(format!(
            "Cleaned up WFP session and removed {removed} managed firewall rule(s)"
        ))
    }

    /// Static cleanup helper used during `--uninstall` when no service runtime is active.
    pub fn cleanup_managed_firewall_rules_static() -> usize {
        delete_firewall_rules_with_prefix(FIREWALL_RULE_PREFIX)
    }

    fn release_kill_switch_blocks(
        &mut self,
        req: &KillSwitchStateRequest,
        blocked_ports: &[u16],
    ) -> ServiceResult<String> {
        if req.targets.is_empty() {
            self.clear_dynamic_filters();
        } else {
            let (new_ids, guard_count) = self
                .apply_dynamic_kill_switch_transaction_with_retry(
                    &req.targets,
                    &[],
                    DynamicBlockMode::ConnectedLeakGuard,
                    blocked_ports,
                )
                .map_err(|e| {
                    ServiceError::Wfp(format!(
                        "Failed to install connected-state Kill-Switch leak guard (preserving fail-closed blocks): {e}"
                    ))
                })?;
            self.active_filter_ids = new_ids;
            self.full_block_active = false;
            if guard_count > 0 {
                info!(
                    "Installed {guard_count} connected-state DNS53 + private/LAN/multicast Kill-Switch WFP filter(s)"
                );
            }
        }
        delete_firewall_rules_with_prefix(PERSISTENT_KILL_SWITCH_PREFIX);
        info!("Kill-Switch outbound blocks released (VPN + interceptor healthy)");
        Ok("Kill-Switch outbound blocks released".to_string())
    }
}

impl Default for WfpManager {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn validate_kill_switch_request(req: &KillSwitchStateRequest) -> ServiceResult<Vec<u16>> {
    if req.targets.len() > MAX_KILL_SWITCH_TARGETS {
        return Err(ServiceError::Validation(format!(
            "Too many Kill-Switch targets ({} > {MAX_KILL_SWITCH_TARGETS})",
            req.targets.len()
        )));
    }
    if req.transient_targets.len() > MAX_KILL_SWITCH_TARGETS {
        return Err(ServiceError::Validation(format!(
            "Too many transient Kill-Switch targets ({} > {MAX_KILL_SWITCH_TARGETS})",
            req.transient_targets.len()
        )));
    }
    if req.block_inbound_interfaces.len() > MAX_INTERFACE_ALIASES {
        return Err(ServiceError::Validation(format!(
            "Too many block_inbound_interfaces ({} > {MAX_INTERFACE_ALIASES})",
            req.block_inbound_interfaces.len()
        )));
    }
    if req.blocked_loopback_ports.len() > MAX_BLOCKED_LOOPBACK_PORTS {
        return Err(ServiceError::Validation(format!(
            "Too many blocked_loopback_ports ({} > {MAX_BLOCKED_LOOPBACK_PORTS})",
            req.blocked_loopback_ports.len()
        )));
    }
    for target in req.targets.iter().chain(req.transient_targets.iter()) {
        if target.executable_paths.len() > MAX_KILL_SWITCH_EXES_PER_TARGET {
            return Err(ServiceError::Validation(format!(
                "Kill-Switch target '{}' has too many executable paths ({} > {MAX_KILL_SWITCH_EXES_PER_TARGET})",
                target.app_id,
                target.executable_paths.len()
            )));
        }
        if let Some(ref pfn) = target.package_family_name {
            let trimmed = pfn.trim();
            if trimmed.len() > MAX_PACKAGE_FAMILY_LEN || trimmed.chars().any(|c| c.is_control()) {
                return Err(ServiceError::Validation(format!(
                    "Invalid package_family_name: '{trimmed}'"
                )));
            }
        }
    }

    let mut ports = Vec::with_capacity(req.blocked_loopback_ports.len());
    for &port in &req.blocked_loopback_ports {
        if port == 0 {
            return Err(ServiceError::Validation(
                "blocked_loopback_ports must not contain port 0".to_string(),
            ));
        }
        ports.push(port);
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}
