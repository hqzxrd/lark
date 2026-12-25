//! ProxiFyre scoped Inbound Allow rules and dynamic per-interface inbound isolation.
//! Keeps `Lark-Managed-ProxiFyre-TCP/UDP-In` in Windows Firewall and uses the dedicated
//! `LARK_WFP_INBOUND_SUBLAYER_GUID` sublayer for ephemeral WFP inbound blocks.

use std::collections::HashSet;
use std::path::Path;

use tracing::{info, warn};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_FILTER_CONDITION0,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0,
    FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_UINT64, FWP_V4_ADDR_AND_MASK, FWP_V6_ADDR_AND_MASK,
};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    NET_FW_IP_PROTOCOL_TCP, NET_FW_IP_PROTOCOL_UDP, NET_FW_RULE_DIR_IN,
};

use crate::error::{ServiceError, ServiceResult};
use crate::proxifyre_manager;
use crate::secure_fs::{reject_reparse_points_in_ancestors, strip_extended_prefix};

use super::constants::{
    BlockedV4Subnet, BlockedV6Subnet, CONNECTED_KILL_SWITCH_BLOCKED_V4_SUBNETS,
    CONNECTED_KILL_SWITCH_BLOCKED_V6_SUBNETS, INBOUND_BLOCK_PREFIX, LARK_WFP_INBOUND_SUBLAYER_GUID,
    MAX_INTERFACE_ALIASES, PROXIFYRE_ALLOWED_INBOUND_REMOTES, PROXIFYRE_BLOCKED_LAN_REMOTES,
    PROXIFYRE_LAN_BLOCK_IN_RULE, PROXIFYRE_RULE_PREFIX, PROXIFYRE_TCP_IN_RULE, PROXIFYRE_UDP_IN_RULE,
    PROXIFYRE_VIRTUAL_IF_BLOCK_PREFIX, WFP_WEIGHT_KILL_SWITCH_BLOCK,
};
use super::engine::{v4_remote_addr_condition, v6_remote_addr_condition, WfpBlockFilterSpec};
use super::ffi::{interface_alias_to_luid, WfpAppIdBlob};
use super::firewall_com::FwComSession;
use super::firewall_rules::{delete_firewall_rules_with_prefix, find_firewall_rules_with_prefix};
use super::target_paths::{sanitize_rule_token, validate_executable_path, validate_interface_alias};
use super::WfpManager;

const PROXIFYRE_EXE_NAME: &str = "ProxiFyre.exe";

impl WfpManager {
    /// Guarantee strictly scoped `Inbound Allow` + `LAN/Virtual-Interface Block` rules for
    /// `ProxiFyre.exe` while interception is active.
    pub fn ensure_proxifyre_inbound_allow(
        &mut self,
        exe_path: &str,
        virtual_interfaces: &[String],
    ) -> ServiceResult<()> {
        let Some(trimmed) = resolve_validated_proxifyre_exe(exe_path)? else {
            return Ok(());
        };
        let valid_virtual_interfaces = collect_valid_virtual_interfaces(virtual_interfaces);

        apply_proxifyre_firewall_rules(&trimmed, &valid_virtual_interfaces)?;

        let wfp_inbound_count = match self.apply_proxifyre_inbound_wfp_blocks(&trimmed, &valid_virtual_interfaces) {
            Ok(n) => n,
            Err(e) => {
                warn!("Best-effort kernel WFP ProxiFyre inbound isolation warning: {e}");
                0
            }
        };
        info!(
            "Ensured hardened ProxiFyre firewall rules for '{trimmed}' (virtual_if_blocks={}, wfp_inbound_filters={wfp_inbound_count})",
            valid_virtual_interfaces.len()
        );
        Ok(())
    }

    /// Remove all `Lark-Managed-ProxiFyre-*` rules when interception stops.
    pub fn remove_proxifyre_inbound_rules(&mut self) -> usize {
        self.clear_proxifyre_inbound_wfp_filters();
        delete_firewall_rules_with_prefix(PROXIFYRE_RULE_PREFIX)
    }

    pub fn cleanup_proxifyre_inbound_rules_static() -> usize {
        delete_firewall_rules_with_prefix(PROXIFYRE_RULE_PREFIX)
    }

    /// Create or remove `Lark-Managed-InboundBlock-<alias>` rules blocking inbound exposure.
    pub fn set_interface_inbound_block(&mut self, aliases: &[String], enabled: bool) -> ServiceResult<String> {
        if aliases.len() > MAX_INTERFACE_ALIASES {
            return Err(ServiceError::Validation(format!(
                "Too many interface_aliases ({} > {MAX_INTERFACE_ALIASES})",
                aliases.len()
            )));
        }
        if aliases.is_empty() {
            return Ok(format!(
                "Updated interface inbound block rules (enabled={enabled}, count=0)"
            ));
        }

        let existing_rules: HashSet<String> = if enabled {
            find_firewall_rules_with_prefix(INBOUND_BLOCK_PREFIX)
                .into_iter()
                .collect()
        } else {
            HashSet::new()
        };
        let mut session_opt: Option<FwComSession> = None;
        let mut updated = 0usize;

        for raw_alias in aliases {
            let alias = validate_interface_alias(raw_alias)?;
            let rule_name = format!("{INBOUND_BLOCK_PREFIX}{alias}");

            if enabled && self.is_interface_inbound_already_active(&alias, &rule_name, &existing_rules) {
                updated += 1;
                continue;
            }
            let session = match session_opt {
                Some(ref s) => s,
                None => session_opt.insert(FwComSession::open()?),
            };
            session.remove_all_by_exact_name(&rule_name);
            if enabled {
                session.add_interface_inbound_block_rule(&rule_name, &alias)?;
                if let Err(e) = self.apply_interface_inbound_wfp_block(&alias) {
                    warn!("Best-effort kernel WFP interface inbound block warning on '{alias}': {e}");
                }
                self.active_inbound_blocks.insert(rule_name);
            } else {
                self.clear_interface_inbound_wfp_filters(Some(&alias.to_lowercase()));
                self.active_inbound_blocks.remove(&rule_name);
            }
            updated += 1;
        }

        Ok(format!(
            "Updated interface inbound block rules (enabled={enabled}, count={updated})"
        ))
    }

    /// Remove all `Lark-Managed-InboundBlock-*` firewall rules cleanly.
    pub fn clear_all_interface_inbound_blocks(&mut self) -> usize {
        self.clear_interface_inbound_wfp_filters(None);
        self.active_inbound_blocks.clear();
        delete_firewall_rules_with_prefix(INBOUND_BLOCK_PREFIX)
    }

    pub fn cleanup_inbound_block_rules_static() -> usize {
        delete_firewall_rules_with_prefix(INBOUND_BLOCK_PREFIX)
    }

    pub(super) fn clear_proxifyre_inbound_wfp_filters(&mut self) {
        if let Some(ref engine) = self.engine {
            Self::delete_wfp_filter_ids(engine.0, &mut self.proxifyre_inbound_wfp_ids);
        } else {
            self.proxifyre_inbound_wfp_ids.clear();
        }
    }

    pub(super) fn clear_interface_inbound_wfp_filters(&mut self, alias_lower: Option<&str>) {
        if let Some(key) = alias_lower {
            if let Some(mut ids) = self.interface_inbound_wfp_ids.remove(key) {
                if let Some(ref engine) = self.engine {
                    Self::delete_wfp_filter_ids(engine.0, &mut ids);
                }
            }
            return;
        }
        let drained: Vec<(String, Vec<u64>)> = std::mem::take(&mut self.interface_inbound_wfp_ids)
            .into_iter()
            .collect();
        if let Some(ref engine) = self.engine {
            for (_, mut ids) in drained {
                Self::delete_wfp_filter_ids(engine.0, &mut ids);
            }
        }
    }

    fn is_interface_inbound_already_active(
        &self,
        alias: &str,
        rule_name: &str,
        existing_rules: &HashSet<String>,
    ) -> bool {
        self.active_inbound_blocks.contains(rule_name)
            && existing_rules.contains(rule_name)
            && self.interface_inbound_wfp_ids.contains_key(&alias.to_lowercase())
    }

    fn apply_proxifyre_inbound_wfp_blocks(
        &mut self,
        exe_path: &str,
        virtual_interfaces: &[String],
    ) -> ServiceResult<usize> {
        self.clear_proxifyre_inbound_wfp_filters();
        let clean_path = strip_extended_prefix(exe_path);
        if !Path::new(clean_path).exists() {
            return Ok(0);
        }
        let engine = self.ensure_engine()?;
        let app_blob = WfpAppIdBlob::from_path(clean_path)?;
        let app_cond = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_blob.0 },
            },
        };

        let mut added_ids = Vec::new();
        match install_proxifyre_inbound_filters(engine, app_cond, virtual_interfaces, &mut added_ids) {
            Ok(()) => {
                let count = added_ids.len();
                self.proxifyre_inbound_wfp_ids = added_ids;
                Ok(count)
            }
            Err(e) => {
                Self::delete_wfp_filter_ids(engine, &mut added_ids);
                Err(e)
            }
        }
    }

    fn apply_interface_inbound_wfp_block(&mut self, alias: &str) -> ServiceResult<usize> {
        let key = alias.to_lowercase();
        self.clear_interface_inbound_wfp_filters(Some(&key));
        let Some(mut luid) = interface_alias_to_luid(alias) else {
            return Ok(0);
        };
        let engine = self.ensure_engine()?;
        let mut added_ids = Vec::new();
        let build_res = (|| -> ServiceResult<()> {
            for (layer_key, tag) in [
                (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, "V4"),
                (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "V6"),
            ] {
                let mut conditions = [local_interface_condition(&mut luid)];
                let name = format!("Lark Interface Inbound Block {tag} ({alias})");
                let err_context = format!("Interface Inbound {tag} '{alias}'");
                let spec = WfpBlockFilterSpec {
                    layer_key,
                    sublayer_key: LARK_WFP_INBOUND_SUBLAYER_GUID,
                    weight: WFP_WEIGHT_KILL_SWITCH_BLOCK,
                    name: &name,
                    description: "Kernel-level inbound block on protected virtual interface",
                    err_context: &err_context,
                };
                WfpManager::add_block_filter(engine, &spec, &mut conditions, &mut added_ids)?;
            }
            Ok(())
        })();

        match build_res {
            Ok(()) => {
                let count = added_ids.len();
                self.interface_inbound_wfp_ids.insert(key, added_ids);
                Ok(count)
            }
            Err(e) => {
                Self::delete_wfp_filter_ids(engine, &mut added_ids);
                Err(e)
            }
        }
    }
}

fn local_interface_condition(luid: &mut u64) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint64: luid },
        },
    }
}

fn resolve_validated_proxifyre_exe(exe_path: &str) -> ServiceResult<Option<String>> {
    let scm_exe = proxifyre_manager::resolve_scm_proxifyre_exe().and_then(|p| p.to_str().map(str::to_string));
    let candidate = scm_exe.as_deref().unwrap_or(exe_path);
    let trimmed = strip_extended_prefix(candidate.trim());
    if trimmed.is_empty() {
        return Ok(None);
    }
    validate_executable_path(trimmed)?;
    reject_reparse_points_in_ancestors(Path::new(trimmed))?;
    let file_ok = Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case(PROXIFYRE_EXE_NAME));
    if !file_ok {
        return Err(ServiceError::Validation(format!(
            "Refusing to create ProxiFyre inbound allow rule for unexpected binary '{trimmed}'"
        )));
    }
    Ok(Some(trimmed.to_string()))
}

fn collect_valid_virtual_interfaces(virtual_interfaces: &[String]) -> Vec<String> {
    let mut valid = Vec::new();
    let mut seen = HashSet::new();
    for raw_alias in virtual_interfaces {
        if let Ok(clean) = validate_interface_alias(raw_alias) {
            if seen.insert(clean.to_lowercase()) {
                valid.push(clean);
            }
        }
    }
    valid.sort();
    valid
}

fn apply_proxifyre_firewall_rules(trimmed: &str, valid_virtual_interfaces: &[String]) -> ServiceResult<()> {
    let session = FwComSession::open()?;
    for name in find_firewall_rules_with_prefix(PROXIFYRE_RULE_PREFIX) {
        let _ = session.remove_rule(&name);
    }
    session.add_program_kill_switch_block_rule(
        PROXIFYRE_LAN_BLOCK_IN_RULE,
        trimmed,
        NET_FW_RULE_DIR_IN,
        PROXIFYRE_BLOCKED_LAN_REMOTES,
    )?;
    for (idx, alias) in valid_virtual_interfaces.iter().enumerate() {
        let rule_name = format!(
            "{PROXIFYRE_VIRTUAL_IF_BLOCK_PREFIX}{idx}-{}",
            sanitize_rule_token(alias)
        );
        if let Err(e) = session.add_program_interface_inbound_block_rule(&rule_name, trimmed, alias) {
            warn!("Best-effort ProxiFyre virtual-interface block warning on '{alias}': {e}");
        }
    }
    session.add_program_allow_rule(
        PROXIFYRE_TCP_IN_RULE,
        trimmed,
        NET_FW_IP_PROTOCOL_TCP.0,
        PROXIFYRE_ALLOWED_INBOUND_REMOTES,
    )?;
    session.add_program_allow_rule(
        PROXIFYRE_UDP_IN_RULE,
        trimmed,
        NET_FW_IP_PROTOCOL_UDP.0,
        PROXIFYRE_ALLOWED_INBOUND_REMOTES,
    )
}

fn install_proxifyre_inbound_filters(
    engine: HANDLE,
    app_cond: FWPM_FILTER_CONDITION0,
    virtual_interfaces: &[String],
    added_ids: &mut Vec<u64>,
) -> ServiceResult<()> {
    add_proxifyre_v4_inbound_filters(engine, app_cond, added_ids)?;
    add_proxifyre_v6_inbound_filters(engine, app_cond, added_ids)?;
    add_proxifyre_virtual_if_inbound_filters(engine, app_cond, virtual_interfaces, added_ids)
}

fn add_proxifyre_v4_inbound_filters(
    engine: HANDLE,
    app_cond: FWPM_FILTER_CONDITION0,
    added_ids: &mut Vec<u64>,
) -> ServiceResult<()> {
    for &BlockedV4Subnet { addr, mask, label } in CONNECTED_KILL_SWITCH_BLOCKED_V4_SUBNETS {
        let mut v4_subnet = FWP_V4_ADDR_AND_MASK { addr, mask };
        let mut conditions = [app_cond, v4_remote_addr_condition(&mut v4_subnet)];
        let name = format!("Lark ProxiFyre Inbound Block V4 {label}");
        let err_context = format!("ProxiFyre In V4 {label}");
        let spec = WfpBlockFilterSpec {
            layer_key: FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            sublayer_key: LARK_WFP_INBOUND_SUBLAYER_GUID,
            weight: WFP_WEIGHT_KILL_SWITCH_BLOCK,
            name: &name,
            description: "Kernel-level inbound LAN/CGNAT/multicast isolation for ProxiFyre.exe",
            err_context: &err_context,
        };
        WfpManager::add_block_filter(engine, &spec, &mut conditions, added_ids)?;
    }
    Ok(())
}

fn add_proxifyre_v6_inbound_filters(
    engine: HANDLE,
    app_cond: FWPM_FILTER_CONDITION0,
    added_ids: &mut Vec<u64>,
) -> ServiceResult<()> {
    for &BlockedV6Subnet {
        addr,
        prefix_len,
        label,
    } in CONNECTED_KILL_SWITCH_BLOCKED_V6_SUBNETS
    {
        let mut v6_subnet = FWP_V6_ADDR_AND_MASK {
            addr,
            prefixLength: prefix_len,
        };
        let mut conditions = [app_cond, v6_remote_addr_condition(&mut v6_subnet)];
        let name = format!("Lark ProxiFyre Inbound Block V6 {label}");
        let err_context = format!("ProxiFyre In V6 {label}");
        let spec = WfpBlockFilterSpec {
            layer_key: FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            sublayer_key: LARK_WFP_INBOUND_SUBLAYER_GUID,
            weight: WFP_WEIGHT_KILL_SWITCH_BLOCK,
            name: &name,
            description: "Kernel-level inbound IPv6 ULA/link-local/multicast isolation for ProxiFyre.exe",
            err_context: &err_context,
        };
        WfpManager::add_block_filter(engine, &spec, &mut conditions, added_ids)?;
    }
    Ok(())
}

fn add_proxifyre_virtual_if_inbound_filters(
    engine: HANDLE,
    app_cond: FWPM_FILTER_CONDITION0,
    virtual_interfaces: &[String],
    added_ids: &mut Vec<u64>,
) -> ServiceResult<()> {
    for alias in virtual_interfaces {
        let Some(mut luid) = interface_alias_to_luid(alias) else {
            continue;
        };
        for (layer_key, tag) in [
            (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, "V4"),
            (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "V6"),
        ] {
            let mut conditions = [app_cond, local_interface_condition(&mut luid)];
            let name = format!("Lark ProxiFyre VirtIf Block {tag} ({alias})");
            let err_context = format!("ProxiFyre VirtIf {tag} '{alias}'");
            let spec = WfpBlockFilterSpec {
                layer_key,
                sublayer_key: LARK_WFP_INBOUND_SUBLAYER_GUID,
                weight: WFP_WEIGHT_KILL_SWITCH_BLOCK,
                name: &name,
                description: "Kernel-level virtual-interface inbound block for ProxiFyre.exe",
                err_context: &err_context,
            };
            WfpManager::add_block_filter(engine, &spec, &mut conditions, added_ids)?;
        }
    }
    Ok(())
}
