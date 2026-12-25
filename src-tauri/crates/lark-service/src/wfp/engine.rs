//! Dynamic WFP engine lifecycle, sublayer registration, and filter condition builders.
//! Opens `FWPM_SESSION_FLAG_DYNAMIC` sessions so kernel filters auto-clear if the service crashes.

use tracing::{info, warn};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmSubLayerAdd0, FWPM_ACTION0, FWPM_CONDITION_IP_REMOTE_ADDRESS,
    FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    FWPM_SESSION0, FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_ACTION_TYPE,
    FWP_BYTE_BLOB, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_UINT8, FWP_V4_ADDR_AND_MASK,
    FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0,
};

use crate::error::{ServiceError, ServiceResult};
use crate::registry::to_wide_null;

use super::constants::{
    LARK_WFP_INBOUND_SUBLAYER_GUID, LARK_WFP_SUBLAYER_GUID, LOOPBACK_V4_ADDR, LOOPBACK_V4_MASK, LOOPBACK_V6_ADDR,
    LOOPBACK_V6_PREFIX_LEN, WFP_WEIGHT_KILL_SWITCH_BLOCK, WFP_WEIGHT_LOOPBACK_PERMIT,
};
use super::ffi::{FwpmEngineOpen0, WfpEngineHandle};
use super::WfpManager;

const RPC_C_AUTHN_WINNT: u32 = 10;
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;

pub(super) struct WfpBlockFilterSpec<'a> {
    pub(super) layer_key: GUID,
    pub(super) sublayer_key: GUID,
    pub(super) weight: u8,
    pub(super) name: &'a str,
    pub(super) description: &'a str,
    pub(super) err_context: &'a str,
}

impl WfpBlockFilterSpec<'_> {
    pub(super) fn kill_switch_block<'a>(
        layer_key: GUID,
        name: &'a str,
        description: &'a str,
        err_context: &'a str,
    ) -> WfpBlockFilterSpec<'a> {
        WfpBlockFilterSpec {
            layer_key,
            sublayer_key: LARK_WFP_SUBLAYER_GUID,
            weight: WFP_WEIGHT_KILL_SWITCH_BLOCK,
            name,
            description,
            err_context,
        }
    }
}

impl WfpManager {
    /// Lazily open the dynamic WFP session (`FWPM_SESSION_FLAG_DYNAMIC`) and register
    /// Lark's two separate dynamic sublayers.
    pub(super) fn ensure_engine(&mut self) -> ServiceResult<HANDLE> {
        if let Some(ref handle) = self.engine {
            return Ok(handle.0);
        }

        let mut name_w = to_wide_null("Lark Dynamic Kill-Switch Session");
        let mut desc_w = to_wide_null("Ephemeral WFP session auto-cleaned by Windows kernel on service exit");

        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name_w.as_mut_ptr()),
                description: PWSTR(desc_w.as_mut_ptr()),
            },
            ..Default::default()
        };

        let mut engine_handle = HANDLE::default();
        // SAFETY: `session` and its display UTF-16 buffers live across the synchronous call.
        let rc = unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                std::ptr::null(),
                &session,
                &mut engine_handle,
            )
        };
        if rc != 0 {
            return Err(ServiceError::Wfp(format!(
                "FwpmEngineOpen0(DYNAMIC) failed: 0x{rc:08X}"
            )));
        }
        let guard = WfpEngineHandle(engine_handle);

        add_sublayer(
            guard.0,
            &WfpSublayerSpec {
                sublayer_key: LARK_WFP_SUBLAYER_GUID,
                weight: u16::MAX,
                name: "Lark Kill-Switch Sublayer",
                description: "Dynamic outbound block sublayer for Lark Kill-Switch",
                err_prefix: "FwpmSubLayerAdd0 failed",
            },
        )?;
        add_sublayer(
            guard.0,
            &WfpSublayerSpec {
                sublayer_key: LARK_WFP_INBOUND_SUBLAYER_GUID,
                weight: u16::MAX - 1,
                name: "Lark Inbound Isolation Sublayer",
                description: "Dynamic kernel-level inbound isolation for ProxiFyre and protected virtual interfaces",
                err_prefix: "FwpmSubLayerAdd0(inbound) failed",
            },
        )?;

        let raw = guard.0;
        self.engine = Some(guard);
        info!("Opened dynamic WFP session for Kill-Switch and inbound isolation");
        Ok(raw)
    }

    pub(super) fn reset_stale_engine(&mut self) {
        self.engine = None;
        self.active_filter_ids.clear();
        self.proxifyre_inbound_wfp_ids.clear();
        self.interface_inbound_wfp_ids.clear();
        self.full_block_active = false;
    }

    pub(super) fn delete_wfp_filter_ids(engine: HANDLE, ids: &mut Vec<u64>) {
        for filter_id in ids.drain(..) {
            // SAFETY: `engine` is an open WFP engine handle and `filter_id` was created on it.
            let rc = unsafe { FwpmFilterDeleteById0(engine, filter_id) };
            if rc != 0 {
                warn!("FwpmFilterDeleteById0({filter_id}) returned 0x{rc:08X}");
            }
        }
    }

    /// Remove all active dynamic WFP filters while keeping the dynamic session alive.
    pub fn clear_dynamic_filters(&mut self) {
        self.full_block_active = false;
        if let Some(ref engine) = self.engine {
            Self::delete_wfp_filter_ids(engine.0, &mut self.active_filter_ids);
        } else {
            self.active_filter_ids.clear();
        }
    }

    pub(super) fn add_block_filter(
        engine: HANDLE,
        spec: &WfpBlockFilterSpec<'_>,
        conditions: &mut [FWPM_FILTER_CONDITION0],
        out_ids: &mut Vec<u64>,
    ) -> ServiceResult<()> {
        register_wfp_filter(
            engine,
            &WfpFilterRegistration {
                layer_key: spec.layer_key,
                sublayer_key: spec.sublayer_key,
                weight: spec.weight,
                action_type: FWP_ACTION_BLOCK,
                name: spec.name,
                description: spec.description,
                err_context: spec.err_context,
            },
            conditions,
            out_ids,
        )
    }

    /// Install higher-priority (`weight = 12`) loopback PERMIT filters (`127.0.0.0/8`, `::1/128`)
    /// for both outbound and inbound layers.
    pub(super) fn add_dynamic_loopback_permits(&mut self, out_ids: &mut Vec<u64>) -> ServiceResult<()> {
        let engine = self.ensure_engine()?;

        let v4_layers = [
            (
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                "Lark Kill-Switch Allow IPv4 Loopback Out",
            ),
            (
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                "Lark Kill-Switch Allow IPv4 Loopback In",
            ),
        ];
        let v6_layers = [
            (
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                "Lark Kill-Switch Allow IPv6 Loopback Out",
            ),
            (
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                "Lark Kill-Switch Allow IPv6 Loopback In",
            ),
        ];

        for (layer_key, label) in v4_layers {
            let mut v4_loopback = FWP_V4_ADDR_AND_MASK {
                addr: LOOPBACK_V4_ADDR,
                mask: LOOPBACK_V4_MASK,
            };
            let mut cond = [v4_remote_addr_condition(&mut v4_loopback)];
            add_loopback_permit_filter(
                engine,
                layer_key,
                label,
                "Permit 127.0.0.0/8 inside Lark Kill-Switch sublayer",
                &mut cond,
                out_ids,
            )?;
        }

        for (layer_key, label) in v6_layers {
            let mut v6_loopback = FWP_V6_ADDR_AND_MASK {
                addr: LOOPBACK_V6_ADDR,
                prefixLength: LOOPBACK_V6_PREFIX_LEN,
            };
            let mut cond = [v6_remote_addr_condition(&mut v6_loopback)];
            add_loopback_permit_filter(
                engine,
                layer_key,
                label,
                "Permit ::1/128 inside Lark Kill-Switch sublayer",
                &mut cond,
                out_ids,
            )?;
        }

        Ok(())
    }
}

struct WfpSublayerSpec<'a> {
    sublayer_key: GUID,
    weight: u16,
    name: &'a str,
    description: &'a str,
    err_prefix: &'a str,
}

struct WfpFilterRegistration<'a> {
    layer_key: GUID,
    sublayer_key: GUID,
    weight: u8,
    action_type: FWP_ACTION_TYPE,
    name: &'a str,
    description: &'a str,
    err_context: &'a str,
}

fn add_sublayer(engine: HANDLE, spec: &WfpSublayerSpec<'_>) -> ServiceResult<()> {
    let mut name_w = to_wide_null(spec.name);
    let mut desc_w = to_wide_null(spec.description);
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: spec.sublayer_key,
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name_w.as_mut_ptr()),
            description: PWSTR(desc_w.as_mut_ptr()),
        },
        flags: 0,
        providerKey: std::ptr::null_mut(),
        providerData: FWP_BYTE_BLOB::default(),
        weight: spec.weight,
    };
    // SAFETY: `engine` is open and `sublayer` plus its UTF-16 buffers stay live for the call.
    let rc = unsafe { FwpmSubLayerAdd0(engine, &sublayer, None) };
    if rc != 0 && rc != FWP_E_ALREADY_EXISTS {
        return Err(ServiceError::Wfp(format!("{}: 0x{rc:08X}", spec.err_prefix)));
    }
    Ok(())
}

fn add_loopback_permit_filter(
    engine: HANDLE,
    layer_key: GUID,
    label: &str,
    description: &str,
    conditions: &mut [FWPM_FILTER_CONDITION0],
    out_ids: &mut Vec<u64>,
) -> ServiceResult<()> {
    register_wfp_filter(
        engine,
        &WfpFilterRegistration {
            layer_key,
            sublayer_key: LARK_WFP_SUBLAYER_GUID,
            weight: WFP_WEIGHT_LOOPBACK_PERMIT,
            action_type: FWP_ACTION_PERMIT,
            name: label,
            description,
            err_context: label,
        },
        conditions,
        out_ids,
    )
}

fn register_wfp_filter(
    engine: HANDLE,
    reg: &WfpFilterRegistration<'_>,
    conditions: &mut [FWPM_FILTER_CONDITION0],
    out_ids: &mut Vec<u64>,
) -> ServiceResult<()> {
    let mut name_w = to_wide_null(reg.name);
    let mut desc_w = to_wide_null(reg.description);
    let filter = FWPM_FILTER0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name_w.as_mut_ptr()),
            description: PWSTR(desc_w.as_mut_ptr()),
        },
        layerKey: reg.layer_key,
        subLayerKey: reg.sublayer_key,
        weight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 { uint8: reg.weight },
        },
        numFilterConditions: conditions.len() as u32,
        filterCondition: conditions.as_mut_ptr(),
        action: FWPM_ACTION0 {
            r#type: reg.action_type,
            ..Default::default()
        },
        ..Default::default()
    };

    let mut filter_id: u64 = 0;
    // SAFETY: `engine` is open and `filter` references stack-live UTF-16 buffers and `conditions`.
    let rc = unsafe { FwpmFilterAdd0(engine, &filter, None, Some(&mut filter_id)) };
    if rc != 0 {
        return Err(ServiceError::Wfp(format!(
            "FwpmFilterAdd0({}) failed: 0x{rc:08X}",
            reg.err_context
        )));
    }
    out_ids.push(filter_id);
    Ok(())
}

pub(super) fn v4_remote_addr_condition(subnet: &mut FWP_V4_ADDR_AND_MASK) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_V4_ADDR_MASK,
            Anonymous: FWP_CONDITION_VALUE0_0 { v4AddrMask: subnet },
        },
    }
}

pub(super) fn v6_remote_addr_condition(subnet: &mut FWP_V6_ADDR_AND_MASK) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: FWP_V6_ADDR_MASK,
            Anonymous: FWP_CONDITION_VALUE0_0 { v6AddrMask: subnet },
        },
    }
}
