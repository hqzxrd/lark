//! Dynamic WFP Kill-Switch filter builders for full-block and connected leak-guard modes.
//! Leaves loopback permitted at higher weight (except listed blocked loopback ports) and
//! isolates direct port-53 DNS and private/LAN/multicast subnets while connected.

use std::path::Path;

use tracing::warn;
use windows::core::{GUID, PCWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_ALE_PACKAGE_ID, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_FILTER_CONDITION0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0,
    FWP_MATCH_EQUAL, FWP_SID, FWP_UINT16, FWP_V4_ADDR_AND_MASK, FWP_V6_ADDR_AND_MASK,
};
use windows::Win32::Security::SID;

use crate::error::ServiceResult;
use crate::registry::to_wide_null;
use crate::secure_fs::strip_extended_prefix;

use super::constants::{
    BlockedV4Subnet, BlockedV6Subnet, CONNECTED_KILL_SWITCH_BLOCKED_V4_SUBNETS,
    CONNECTED_KILL_SWITCH_BLOCKED_V6_SUBNETS, DNS_PORT, LARK_WFP_SUBLAYER_GUID, LOOPBACK_V4_ADDR, LOOPBACK_V4_MASK,
    LOOPBACK_V6_ADDR, LOOPBACK_V6_PREFIX_LEN, WFP_WEIGHT_KILL_SWITCH_LOOPBACK_PORT_BLOCK,
};
use super::engine::{v4_remote_addr_condition, v6_remote_addr_condition, WfpBlockFilterSpec};
use super::ffi::{AppContainerSidGuard, DeriveAppContainerSidFromAppContainerName, WfpAppIdBlob};
use super::target_paths::validate_executable_path;
use super::WfpManager;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DynamicBlockMode {
    /// Blocks all non-loopback outbound and inbound traffic (VPN offline / transitioning / degraded).
    FullNonLoopback,
    /// Blocks direct port-53 DNS and all non-loopback private/LAN/corporate/CGNAT/link-local/
    /// multicast/broadcast traffic while allowing public internet traffic to pass down to ProxiFyre.
    ConnectedLeakGuard,
}

struct DynamicFilterIdentity<'a> {
    condition: FWPM_FILTER_CONDITION0,
    app_id_label: &'a str,
    target_desc: &'a str,
}

impl WfpManager {
    pub(super) fn add_dynamic_app_block(
        &mut self,
        exe_path: &str,
        app_id_label: &str,
        mode: DynamicBlockMode,
        blocked_loopback_ports: &[u16],
        out_ids: &mut Vec<u64>,
    ) -> ServiceResult<usize> {
        let clean_path = strip_extended_prefix(exe_path);
        validate_executable_path(clean_path)?;
        if !Path::new(clean_path).exists() {
            warn!("Skipping WFP Kill-Switch filter for missing executable: {clean_path}");
            return Ok(0);
        }

        let engine = self.ensure_engine()?;
        let app_blob = match WfpAppIdBlob::from_path(clean_path) {
            Ok(blob) => blob,
            Err(err) => {
                warn!("{err}");
                return Ok(0);
            }
        };

        let identity = DynamicFilterIdentity {
            condition: FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_BYTE_BLOB_TYPE,
                    Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_blob.0 },
                },
            },
            app_id_label,
            target_desc: clean_path,
        };
        add_dynamic_filters_for_identity(engine, &identity, mode, blocked_loopback_ports, out_ids)
    }

    pub(super) fn add_dynamic_package_block(
        &mut self,
        package_family_name: &str,
        app_id_label: &str,
        mode: DynamicBlockMode,
        blocked_loopback_ports: &[u16],
        out_ids: &mut Vec<u64>,
    ) -> ServiceResult<usize> {
        let pfn = package_family_name.trim();
        if pfn.is_empty() {
            return Ok(0);
        }
        let engine = self.ensure_engine()?;
        let pfn_w = to_wide_null(pfn);
        let mut sid_ptr: *mut SID = std::ptr::null_mut();
        // SAFETY: `pfn_w` is null-terminated UTF-16 and `sid_ptr` is immediately wrapped in RAII.
        let hr = unsafe { DeriveAppContainerSidFromAppContainerName(PCWSTR(pfn_w.as_ptr()), &mut sid_ptr) };
        if hr < 0 || sid_ptr.is_null() {
            warn!("DeriveAppContainerSidFromAppContainerName('{pfn}') failed: 0x{hr:08X}");
            return Ok(0);
        }
        let sid_guard = AppContainerSidGuard(sid_ptr);
        let msix_label = format!("MSIX {app_id_label}");

        let identity = DynamicFilterIdentity {
            condition: FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_PACKAGE_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_SID,
                    Anonymous: FWP_CONDITION_VALUE0_0 { sid: sid_guard.0 },
                },
            },
            app_id_label: &msix_label,
            target_desc: pfn,
        };
        add_dynamic_filters_for_identity(engine, &identity, mode, blocked_loopback_ports, out_ids)
    }
}

fn add_dynamic_filters_for_identity(
    engine: HANDLE,
    identity: &DynamicFilterIdentity<'_>,
    mode: DynamicBlockMode,
    blocked_loopback_ports: &[u16],
    out_ids: &mut Vec<u64>,
) -> ServiceResult<usize> {
    let mut added = add_loopback_port_blocks(engine, identity, blocked_loopback_ports, out_ids)?;

    match mode {
        DynamicBlockMode::FullNonLoopback => {
            added += add_full_non_loopback_filters(engine, identity, out_ids)?;
        }
        DynamicBlockMode::ConnectedLeakGuard => {
            added += add_connected_leak_guard_filters(engine, identity, out_ids)?;
        }
    }

    Ok(added)
}

fn add_full_non_loopback_filters(
    engine: HANDLE,
    identity: &DynamicFilterIdentity<'_>,
    out_ids: &mut Vec<u64>,
) -> ServiceResult<usize> {
    let layers: &[(GUID, &str)] = &[
        (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "Out V4"),
        (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "Out V6"),
        (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, "In V4"),
        (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "In V6"),
    ];
    for &(layer_key, suffix) in layers {
        let name = format!("Lark Kill-Switch {suffix} ({})", identity.app_id_label);
        let err_context = format!("{suffix} for '{}'", identity.target_desc);
        let spec = WfpBlockFilterSpec::kill_switch_block(
            layer_key,
            &name,
            "Dynamic Lark WFP Kill-Switch filter (loopback permitted at higher weight)",
            &err_context,
        );
        let mut conditions = [identity.condition];
        WfpManager::add_block_filter(engine, &spec, &mut conditions, out_ids)?;
    }
    Ok(layers.len())
}

/// Block KS app from connecting directly to listed local loopback ports at weight 14 > permit 12.
fn add_loopback_port_blocks(
    engine: HANDLE,
    identity: &DynamicFilterIdentity<'_>,
    blocked_loopback_ports: &[u16],
    out_ids: &mut Vec<u64>,
) -> ServiceResult<usize> {
    let mut added = 0usize;
    for &port in blocked_loopback_ports {
        if port == 0 {
            continue;
        }
        let mut v4_loopback = FWP_V4_ADDR_AND_MASK {
            addr: LOOPBACK_V4_ADDR,
            mask: LOOPBACK_V4_MASK,
        };
        add_single_loopback_port_block(
            engine,
            identity,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            "V4",
            port,
            v4_remote_addr_condition(&mut v4_loopback),
            out_ids,
        )?;
        let mut v6_loopback = FWP_V6_ADDR_AND_MASK {
            addr: LOOPBACK_V6_ADDR,
            prefixLength: LOOPBACK_V6_PREFIX_LEN,
        };
        add_single_loopback_port_block(
            engine,
            identity,
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            "V6",
            port,
            v6_remote_addr_condition(&mut v6_loopback),
            out_ids,
        )?;
        added += 2;
    }
    Ok(added)
}

fn add_single_loopback_port_block(
    engine: HANDLE,
    identity: &DynamicFilterIdentity<'_>,
    layer_key: GUID,
    family: &str,
    port: u16,
    addr_condition: FWPM_FILTER_CONDITION0,
    out_ids: &mut Vec<u64>,
) -> ServiceResult<()> {
    let mut conditions = [identity.condition, addr_condition, port_equal_condition(port)];
    let name = format!(
        "Lark Kill-Switch Loopback Port {port} {family} ({})",
        identity.app_id_label
    );
    let err_context = format!("Loopback port {port} {family} for '{}'", identity.target_desc);
    let spec = WfpBlockFilterSpec {
        layer_key,
        sublayer_key: LARK_WFP_SUBLAYER_GUID,
        weight: WFP_WEIGHT_KILL_SWITCH_LOOPBACK_PORT_BLOCK,
        name: &name,
        description: "Block Kill-Switch app from connecting to non-strict local loopback proxy port",
        err_context: &err_context,
    };
    WfpManager::add_block_filter(engine, &spec, &mut conditions, out_ids)
}

fn add_connected_leak_guard_filters(
    engine: HANDLE,
    identity: &DynamicFilterIdentity<'_>,
    out_ids: &mut Vec<u64>,
) -> ServiceResult<usize> {
    let mut added = 0usize;
    added += add_dns53_block_filters(engine, identity, out_ids)?;
    added += add_blocked_v4_subnet_filters(engine, identity, out_ids)?;
    added += add_blocked_v6_subnet_filters(engine, identity, out_ids)?;
    Ok(added)
}

fn add_dns53_block_filters(
    engine: HANDLE,
    identity: &DynamicFilterIdentity<'_>,
    out_ids: &mut Vec<u64>,
) -> ServiceResult<usize> {
    let layers = [
        (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "DNS53 Out V4"),
        (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "DNS53 Out V6"),
    ];
    for (layer_key, suffix) in layers {
        let mut conditions = [identity.condition, port_equal_condition(DNS_PORT)];
        let name = format!("Lark Kill-Switch {suffix} ({})", identity.app_id_label);
        let err_context = format!("{suffix} for '{}'", identity.target_desc);
        let spec = WfpBlockFilterSpec::kill_switch_block(
            layer_key,
            &name,
            "Connected-state port-53 DNS leak guard for Kill-Switch app",
            &err_context,
        );
        WfpManager::add_block_filter(engine, &spec, &mut conditions, out_ids)?;
    }
    Ok(layers.len())
}

fn add_blocked_v4_subnet_filters(
    engine: HANDLE,
    identity: &DynamicFilterIdentity<'_>,
    out_ids: &mut Vec<u64>,
) -> ServiceResult<usize> {
    let mut added = 0usize;
    for &BlockedV4Subnet { addr, mask, label } in CONNECTED_KILL_SWITCH_BLOCKED_V4_SUBNETS {
        for (layer_key, dir_label) in [
            (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "LAN Out V4"),
            (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, "LAN In V4"),
        ] {
            let mut v4_subnet = FWP_V4_ADDR_AND_MASK { addr, mask };
            let mut conditions = [identity.condition, v4_remote_addr_condition(&mut v4_subnet)];
            let name = format!("Lark Kill-Switch {dir_label} {label} ({})", identity.app_id_label);
            let err_context = format!("{dir_label} {label} for '{}'", identity.target_desc);
            let spec = WfpBlockFilterSpec::kill_switch_block(
                layer_key,
                &name,
                "Connected-state private/LAN/multicast isolation for Kill-Switch app",
                &err_context,
            );
            WfpManager::add_block_filter(engine, &spec, &mut conditions, out_ids)?;
            added += 1;
        }
    }
    Ok(added)
}

fn add_blocked_v6_subnet_filters(
    engine: HANDLE,
    identity: &DynamicFilterIdentity<'_>,
    out_ids: &mut Vec<u64>,
) -> ServiceResult<usize> {
    let mut added = 0usize;
    for &BlockedV6Subnet {
        addr,
        prefix_len,
        label,
    } in CONNECTED_KILL_SWITCH_BLOCKED_V6_SUBNETS
    {
        for (layer_key, dir_label) in [
            (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "LAN Out V6"),
            (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "LAN In V6"),
        ] {
            let mut v6_subnet = FWP_V6_ADDR_AND_MASK {
                addr,
                prefixLength: prefix_len,
            };
            let mut conditions = [identity.condition, v6_remote_addr_condition(&mut v6_subnet)];
            let name = format!("Lark Kill-Switch {dir_label} {label} ({})", identity.app_id_label);
            let err_context = format!("{dir_label} {label} for '{}'", identity.target_desc);
            let spec = WfpBlockFilterSpec::kill_switch_block(
                layer_key,
                &name,
                "Connected-state IPv6 private/link-local/multicast isolation for Kill-Switch app",
                &err_context,
            );
            WfpManager::add_block_filter(engine, &spec, &mut conditions, out_ids)?;
            added += 1;
        }
    }
    Ok(added)
}

fn port_equal_condition(port: u16) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_UINT16,
            Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
        },
    }
}
