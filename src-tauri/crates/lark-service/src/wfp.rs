use std::collections::HashSet;
use std::ffi::c_void;
use std::path::Path;
use std::process::Command;

use lark_ipc::{KillSwitchStateRequest, KillSwitchTarget, FIREWALL_RULE_PREFIX};
use tracing::{info, warn};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    LocalFree, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HANDLE, HLOCAL,
};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0,
    FwpmTransactionCommit0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_ALE_PACKAGE_ID,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION0,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB,
    FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_SID,
    FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
    FWP_VALUE0, FWP_VALUE0_0,
};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{PSID, SID};
use windows::Win32::System::Registry::{RegEnumValueW, KEY_READ, REG_SZ};

// `FwpmEngineOpen0` is gated behind `Win32_System_Rpc` in `windows = "0.58"` solely for the
// optional `authIdentity` parameter (always NULL for local BFE sessions). Bind directly to
// `fwpuclnt` with the exact Win32 ABI so no extra Cargo feature is required.
#[link(name = "fwpuclnt")]
extern "system" {
    fn FwpmEngineOpen0(
        server_name: PCWSTR,
        authn_service: u32,
        auth_identity: *const c_void,
        session: *const FWPM_SESSION0,
        engine_handle: *mut HANDLE,
    ) -> u32;
}

#[link(name = "userenv")]
extern "system" {
    fn DeriveAppContainerSidFromAppContainerName(
        psz_app_container_name: PCWSTR,
        ppsid_app_container_sid: *mut *mut SID,
    ) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn FreeSid(p_sid: *mut c_void) -> *mut c_void;
}

#[cfg(windows)]
use std::os::windows::process::CommandExt;

use crate::nrpt::{open_hklm, to_wide_null};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const RPC_C_AUTHN_WINNT: u32 = 10;
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
const FWP_E_SESSION_ABORTED: u32 = 0x8032_001D;
const RPC_S_SERVER_UNAVAILABLE: u32 = 0x0000_06BA;
const ERROR_INVALID_HANDLE_CODE: u32 = 6;

fn is_stale_engine_error(rc: u32) -> bool {
    matches!(
        rc,
        FWP_E_SESSION_ABORTED | RPC_S_SERVER_UNAVAILABLE | ERROR_INVALID_HANDLE_CODE
    )
}

/// RAII guard for AppContainer `SID` allocated by `DeriveAppContainerSidFromAppContainerName`.
struct AppContainerSidGuard(*mut SID);

impl Drop for AppContainerSidGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = FreeSid(self.0.cast::<c_void>());
            }
        }
    }
}

const FIREWALL_RULES_REG_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";

const PROXIFYRE_TCP_IN_RULE: &str = "Lark-Managed-ProxiFyre-TCP-In";
const PROXIFYRE_UDP_IN_RULE: &str = "Lark-Managed-ProxiFyre-UDP-In";
const PERSISTENT_KS_PREFIX: &str = "Lark-Managed-KS-";
const INBOUND_BLOCK_PREFIX: &str = "Lark-Managed-InboundBlock-";

/// Fixed sublayer GUID owned by Lark's dynamic WFP session.
/// Because the WFP engine session is opened with `FWPM_SESSION_FLAG_DYNAMIC`, the Windows
/// kernel automatically removes this sublayer and every filter inside it when the service
/// exits, crashes, or the OS reboots.
const LARK_WFP_SUBLAYER_GUID: GUID = GUID::from_u128(0x8e4c_7a21_5b39_4d12_a91f_3c6e_2b74_9f01);

/// Non-loopback IPv4 ranges for persistent Windows Firewall rules (`127.0.0.0/8` excluded).
const NON_LOOPBACK_V4_RANGES: &str = "0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255";
/// Non-loopback IPv6 ranges for persistent Windows Firewall rules (`::1/128` excluded).
const NON_LOOPBACK_V6_RANGES: &str = "::/128,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";

/// RAII wrapper for a dynamic WFP engine handle (`FwpmEngineClose0` on drop).
struct WfpEngineHandle(HANDLE);

// SAFETY: WFP engine handles are thread-safe kernel handles and are exclusively mutated
// behind a `Mutex<WfpManager>` in the service runtime.
unsafe impl Send for WfpEngineHandle {}

impl Drop for WfpEngineHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = FwpmEngineClose0(self.0);
            }
        }
    }
}

/// RAII guard for WFP-allocated `FWP_BYTE_BLOB` returned by `FwpmGetAppIdFromFileName0`.
struct WfpAppIdBlob(*mut FWP_BYTE_BLOB);

impl Drop for WfpAppIdBlob {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let mut ptr = self.0.cast::<c_void>();
            unsafe {
                FwpmFreeMemory0(&mut ptr);
            }
        }
    }
}

/// Manages Lark's dynamic WFP session for runtime Kill-Switch outbound blocks and
/// `Lark-Managed-*` Windows Firewall rules (ProxiFyre inbound allow, virtual interface
/// inbound blocks, and opt-in persistent Kill-Switch rules).
pub struct WfpManager {
    engine: Option<WfpEngineHandle>,
    active_filter_ids: Vec<u64>,
    last_proxifyre_exe: Option<String>,
    active_inbound_blocks: HashSet<String>,
}

impl WfpManager {
    pub fn new() -> Self {
        Self {
            engine: None,
            active_filter_ids: Vec::new(),
            last_proxifyre_exe: None,
            active_inbound_blocks: HashSet::new(),
        }
    }

    pub fn is_dynamic_active(&self) -> bool {
        !self.active_filter_ids.is_empty()
    }

    /// Lazily open the dynamic WFP session (`FWPM_SESSION_FLAG_DYNAMIC`) and register
    /// Lark's dynamic sublayer.
    fn ensure_engine(&mut self) -> Result<HANDLE, String> {
        if let Some(ref handle) = self.engine {
            return Ok(handle.0);
        }

        let mut name_w = to_wide_null("Lark Dynamic Kill-Switch Session");
        let mut desc_w =
            to_wide_null("Ephemeral WFP session auto-cleaned by Windows kernel on service exit");

        let mut session = FWPM_SESSION0::default();
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        session.displayData = FWPM_DISPLAY_DATA0 {
            name: PWSTR(name_w.as_mut_ptr()),
            description: PWSTR(desc_w.as_mut_ptr()),
        };

        let mut engine_handle = HANDLE::default();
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
            return Err(format!("FwpmEngineOpen0(DYNAMIC) failed: 0x{rc:08X}"));
        }

        let guard = WfpEngineHandle(engine_handle);

        let mut sub_name_w = to_wide_null("Lark Kill-Switch Sublayer");
        let mut sub_desc_w = to_wide_null("Dynamic outbound block sublayer for Lark Kill-Switch");
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: LARK_WFP_SUBLAYER_GUID,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(sub_name_w.as_mut_ptr()),
                description: PWSTR(sub_desc_w.as_mut_ptr()),
            },
            flags: 0,
            providerKey: std::ptr::null_mut(),
            providerData: FWP_BYTE_BLOB::default(),
            weight: u16::MAX,
        };

        let sub_rc = unsafe { FwpmSubLayerAdd0(guard.0, &sublayer, None) };
        if sub_rc != 0 && sub_rc != FWP_E_ALREADY_EXISTS {
            return Err(format!("FwpmSubLayerAdd0 failed: 0x{sub_rc:08X}"));
        }

        let raw = guard.0;
        self.engine = Some(guard);
        info!("Opened dynamic WFP session for Kill-Switch");
        Ok(raw)
    }

    /// Remove all active dynamic WFP filters while keeping the dynamic session alive.
    pub fn clear_dynamic_filters(&mut self) {
        if let Some(ref engine) = self.engine {
            for filter_id in self.active_filter_ids.drain(..) {
                let rc = unsafe { FwpmFilterDeleteById0(engine.0, filter_id) };
                if rc != 0 {
                    warn!("FwpmFilterDeleteById0({filter_id}) returned 0x{rc:08X}");
                }
            }
        } else {
            self.active_filter_ids.clear();
        }
    }

    /// Install higher-priority (`weight = 15`) loopback PERMIT filters (`127.0.0.0/8` on V4
    /// and `::1/128` on V6) inside Lark's dedicated sublayer using `FWP_MATCH_EQUAL`.
    ///
    /// Using higher-weight `PERMIT (FWP_MATCH_EQUAL loopback)` + lower-weight `BLOCK (ALE_APP_ID)`
    /// avoids `FWP_E_INVALID_MATCH_TYPE` on `FWP_MATCH_NOT_EQUAL` with address masks across
    /// Windows versions, and does not override other sublayers (no `CLEAR_ACTION_RIGHT`).
    fn add_dynamic_loopback_permits(&mut self, out_ids: &mut Vec<u64>) -> Result<(), String> {
        let engine = self.ensure_engine()?;

        // IPv4 loopback 127.0.0.0/8 (WFP FWP_V4_ADDR_AND_MASK uses HOST byte order).
        let mut v4_loopback = FWP_V4_ADDR_AND_MASK {
            addr: 0x7F00_0000,
            mask: 0xFF00_0000,
        };
        let mut v4_cond = [FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V4_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v4AddrMask: &mut v4_loopback,
                },
            },
        }];

        let mut v4_name = to_wide_null("Lark Kill-Switch Allow IPv4 Loopback");
        let mut v4_desc = to_wide_null("Permit 127.0.0.0/8 inside Lark Kill-Switch sublayer");
        let v4_filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(v4_name.as_mut_ptr()),
                description: PWSTR(v4_desc.as_mut_ptr()),
            },
            layerKey: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            subLayerKey: LARK_WFP_SUBLAYER_GUID,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: 15 },
            },
            numFilterConditions: v4_cond.len() as u32,
            filterCondition: v4_cond.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_PERMIT,
                ..Default::default()
            },
            ..Default::default()
        };

        let mut v4_id: u64 = 0;
        let rc_v4 = unsafe { FwpmFilterAdd0(engine, &v4_filter, None, Some(&mut v4_id)) };
        if rc_v4 != 0 {
            return Err(format!(
                "FwpmFilterAdd0(V4 loopback permit) failed: 0x{rc_v4:08X}"
            ));
        }
        out_ids.push(v4_id);

        // IPv6 loopback ::1/128 (network byte order).
        let mut v6_loopback = FWP_V6_ADDR_AND_MASK {
            addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            prefixLength: 128,
        };
        let mut v6_cond = [FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V6_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v6AddrMask: &mut v6_loopback,
                },
            },
        }];

        let mut v6_name = to_wide_null("Lark Kill-Switch Allow IPv6 Loopback");
        let mut v6_desc = to_wide_null("Permit ::1/128 inside Lark Kill-Switch sublayer");
        let v6_filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(v6_name.as_mut_ptr()),
                description: PWSTR(v6_desc.as_mut_ptr()),
            },
            layerKey: FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            subLayerKey: LARK_WFP_SUBLAYER_GUID,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: 15 },
            },
            numFilterConditions: v6_cond.len() as u32,
            filterCondition: v6_cond.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_PERMIT,
                ..Default::default()
            },
            ..Default::default()
        };

        let mut v6_id: u64 = 0;
        let rc_v6 = unsafe { FwpmFilterAdd0(engine, &v6_filter, None, Some(&mut v6_id)) };
        if rc_v6 != 0 {
            return Err(format!(
                "FwpmFilterAdd0(V6 loopback permit) failed: 0x{rc_v6:08X}"
            ));
        }
        out_ids.push(v6_id);

        Ok(())
    }

    fn add_dynamic_app_block(
        &mut self,
        exe_path: &str,
        app_id_label: &str,
        out_ids: &mut Vec<u64>,
    ) -> Result<usize, String> {
        let clean_path = strip_extended_prefix(exe_path);
        if !Path::new(clean_path).exists() {
            warn!("Skipping WFP Kill-Switch filter for missing executable: {clean_path}");
            return Ok(0);
        }

        let engine = self.ensure_engine()?;

        let wide_path = to_wide_null(clean_path);
        let mut raw_blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        let rc = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wide_path.as_ptr()), &mut raw_blob) };
        if rc != 0 || raw_blob.is_null() {
            warn!("FwpmGetAppIdFromFileName0 failed for '{clean_path}': 0x{rc:08X}");
            return Ok(0);
        }
        let app_blob = WfpAppIdBlob(raw_blob);

        let mut added = 0usize;

        // 1. IPv4 Outbound Block on FWPM_LAYER_ALE_AUTH_CONNECT_V4 (weight 10 < loopback permit weight 15)
        let mut v4_conditions = [FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    byteBlob: app_blob.0,
                },
            },
        }];

        let mut v4_name = to_wide_null(&format!("Lark Kill-Switch IPv4 ({app_id_label})"));
        let mut v4_desc = to_wide_null("Dynamic outbound IPv4 Kill-Switch filter (loopback permitted at higher weight)");
        let v4_filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(v4_name.as_mut_ptr()),
                description: PWSTR(v4_desc.as_mut_ptr()),
            },
            layerKey: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            subLayerKey: LARK_WFP_SUBLAYER_GUID,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: 10 },
            },
            numFilterConditions: v4_conditions.len() as u32,
            filterCondition: v4_conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                ..Default::default()
            },
            ..Default::default()
        };

        let mut v4_filter_id: u64 = 0;
        let rc_v4 = unsafe { FwpmFilterAdd0(engine, &v4_filter, None, Some(&mut v4_filter_id)) };
        if rc_v4 != 0 {
            return Err(format!(
                "FwpmFilterAdd0(V4) failed for '{exe_path}': 0x{rc_v4:08X}"
            ));
        }
        out_ids.push(v4_filter_id);
        added += 1;

        // 2. IPv6 Outbound Block on FWPM_LAYER_ALE_AUTH_CONNECT_V6 (weight 10 < loopback permit weight 15)
        let mut v6_conditions = [FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    byteBlob: app_blob.0,
                },
            },
        }];

        let mut v6_name = to_wide_null(&format!("Lark Kill-Switch IPv6 ({app_id_label})"));
        let mut v6_desc = to_wide_null("Dynamic outbound IPv6 Kill-Switch filter (::1 permitted at higher weight)");
        let v6_filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(v6_name.as_mut_ptr()),
                description: PWSTR(v6_desc.as_mut_ptr()),
            },
            layerKey: FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            subLayerKey: LARK_WFP_SUBLAYER_GUID,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: 10 },
            },
            numFilterConditions: v6_conditions.len() as u32,
            filterCondition: v6_conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                ..Default::default()
            },
            ..Default::default()
        };

        let mut v6_filter_id: u64 = 0;
        let rc_v6 = unsafe { FwpmFilterAdd0(engine, &v6_filter, None, Some(&mut v6_filter_id)) };
        if rc_v6 != 0 {
            return Err(format!(
                "FwpmFilterAdd0(V6) failed for '{exe_path}': 0x{rc_v6:08X}"
            ));
        }
        out_ids.push(v6_filter_id);
        added += 1;

        Ok(added)
    }

    /// Add dynamic WFP IPv4/IPv6 outbound block filters by MSIX Package Family Name using
    /// `DeriveAppContainerSidFromAppContainerName` + `FWPM_CONDITION_ALE_PACKAGE_ID`.
    fn add_dynamic_package_block(
        &mut self,
        package_family_name: &str,
        app_id_label: &str,
        out_ids: &mut Vec<u64>,
    ) -> Result<usize, String> {
        let pfn = package_family_name.trim();
        if pfn.is_empty() {
            return Ok(0);
        }
        let engine = self.ensure_engine()?;
        let pfn_w = to_wide_null(pfn);
        let mut sid_ptr: *mut SID = std::ptr::null_mut();
        let hr = unsafe {
            DeriveAppContainerSidFromAppContainerName(PCWSTR(pfn_w.as_ptr()), &mut sid_ptr)
        };
        if hr < 0 || sid_ptr.is_null() {
            warn!("DeriveAppContainerSidFromAppContainerName('{pfn}') failed: 0x{hr:08X}");
            return Ok(0);
        }
        let sid_guard = AppContainerSidGuard(sid_ptr);

        let mut added = 0usize;
        for (layer_key, suffix) in [
            (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "IPv4"),
            (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "IPv6"),
        ] {
            let mut conditions = [FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_PACKAGE_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_SID,
                    Anonymous: FWP_CONDITION_VALUE0_0 { sid: sid_guard.0 },
                },
            }];
            let mut name_w = to_wide_null(&format!("Lark Kill-Switch MSIX {suffix} ({app_id_label})"));
            let mut desc_w = to_wide_null("Dynamic outbound MSIX package Kill-Switch filter");
            let filter = FWPM_FILTER0 {
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(name_w.as_mut_ptr()),
                    description: PWSTR(desc_w.as_mut_ptr()),
                },
                layerKey: layer_key,
                subLayerKey: LARK_WFP_SUBLAYER_GUID,
                weight: FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 { uint8: 10 },
                },
                numFilterConditions: conditions.len() as u32,
                filterCondition: conditions.as_mut_ptr(),
                action: FWPM_ACTION0 {
                    r#type: FWP_ACTION_BLOCK,
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut filter_id: u64 = 0;
            let rc = unsafe { FwpmFilterAdd0(engine, &filter, None, Some(&mut filter_id)) };
            if rc != 0 {
                return Err(format!(
                    "FwpmFilterAdd0(MSIX {suffix}) failed for '{pfn}': 0x{rc:08X}"
                ));
            }
            out_ids.push(filter_id);
            added += 1;
        }
        Ok(added)
    }

    /// Guarantee program-scoped `Inbound Allow` rules (TCP & UDP) for `ProxiFyre.exe` so
    /// Windows Defender Firewall never blocks redirected local wildcard listener packets
    /// (`FWPM_LAYER_ALE_AUTH_RECV_ACCEPT`) when firewall profiles are enabled.
    pub fn ensure_proxifyre_inbound_allow(&mut self, exe_path: &str) -> Result<(), String> {
        // Prefer the authoritative ProxiFyreService executable path from SCM so an unprivileged
        // IPC caller cannot request Inbound Allow firewall rules for arbitrary executables.
        let scm_exe = crate::proxifyre_mgr::resolve_scm_proxifyre_exe()
            .and_then(|p| p.to_str().map(str::to_string));
        let candidate = scm_exe.as_deref().unwrap_or(exe_path);
        let trimmed = strip_extended_prefix(candidate.trim());
        if trimmed.is_empty() {
            return Ok(());
        }
        validate_safe_path(trimmed)?;
        let file_ok = Path::new(trimmed)
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("ProxiFyre.exe"));
        if !file_ok {
            return Err(format!(
                "Refusing to create ProxiFyre inbound allow rule for unexpected binary '{trimmed}'"
            ));
        }

        if self
            .last_proxifyre_exe
            .as_deref()
            .is_some_and(|prev| prev.eq_ignore_ascii_case(trimmed))
        {
            // Verify rules still exist; if they do, skip redundant netsh calls.
            let existing = find_firewall_rules_with_prefix("Lark-Managed-ProxiFyre-");
            if existing.iter().any(|r| r == PROXIFYRE_TCP_IN_RULE)
                && existing.iter().any(|r| r == PROXIFYRE_UDP_IN_RULE)
            {
                return Ok(());
            }
        }

        delete_firewall_rule_by_name(PROXIFYRE_TCP_IN_RULE);
        delete_firewall_rule_by_name(PROXIFYRE_UDP_IN_RULE);

        run_netsh(&[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={PROXIFYRE_TCP_IN_RULE}"),
            "dir=in",
            "action=allow",
            &format!("program={trimmed}"),
            "protocol=tcp",
            "profile=any",
            "enable=yes",
        ])?;

        run_netsh(&[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={PROXIFYRE_UDP_IN_RULE}"),
            "dir=in",
            "action=allow",
            &format!("program={trimmed}"),
            "protocol=udp",
            "profile=any",
            "enable=yes",
        ])?;

        self.last_proxifyre_exe = Some(trimmed.to_string());
        info!("Ensured ProxiFyre TCP/UDP Inbound Allow firewall rules for '{trimmed}'");
        Ok(())
    }

    /// Create or remove `Lark-Managed-InboundBlock-<alias>` rules blocking inbound exposure
    /// on listed virtual network interfaces.
    pub fn set_interface_inbound_block(
        &mut self,
        aliases: &[String],
        enabled: bool,
    ) -> Result<String, String> {
        let mut updated = 0usize;
        let existing_rules: HashSet<String> = if enabled {
            find_firewall_rules_with_prefix(INBOUND_BLOCK_PREFIX)
                .into_iter()
                .collect()
        } else {
            HashSet::new()
        };

        for raw_alias in aliases {
            let alias = validate_interface_alias(raw_alias)?;
            let rule_name = format!("{INBOUND_BLOCK_PREFIX}{alias}");

            if enabled {
                if self.active_inbound_blocks.contains(&rule_name)
                    && existing_rules.contains(&rule_name)
                {
                    updated += 1;
                    continue;
                }
                delete_firewall_rule_by_name(&rule_name);
                add_interface_inbound_block_rule(&rule_name, &alias)?;
                self.active_inbound_blocks.insert(rule_name);
            } else {
                delete_firewall_rule_by_name(&rule_name);
                self.active_inbound_blocks.remove(&rule_name);
            }
            updated += 1;
        }

        Ok(format!(
            "Updated interface inbound block rules (enabled={enabled}, count={updated})"
        ))
    }

    /// Handle `ServiceRequest::SetKillSwitchState`.
    ///
    /// IMPORTANT — Windows 11 outbound stack order (WFP executes BEFORE NDIS LWF):
    ///   App `connect()` -> `tcpip.sys` -> [1. WFP `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6`]
    ///   -> [2. NDIS LWF `ndisrd.sys` / `ProxiFyre`] -> NIC.
    ///
    /// Because WFP evaluates outbound filters *before* `tcpip.sys` generates any packets
    /// for `ndisrd.sys`, ANY active outbound block rule (dynamic WFP or persistent
    /// `Lark-Managed-KS-*` Windows Firewall rule) would immediately reject sockets with
    /// `WSAEACCES` and starve `ProxiFyre` of packets!
    ///
    /// Therefore:
    /// - FIRST: always guarantee `ProxiFyre.exe` Inbound Allow rules (TCP/UDP) and any
    ///   interface inbound block rules so `ProxiFyre` is never blocked by Windows Firewall.
    /// - When `req.block_active == true` (VPN offline, degraded, switching, or shutdown
    ///   with persistent targets): install dynamic WFP `FWP_ACTION_BLOCK` filters for all
    ///   targets AND persistent `Lark-Managed-KS-*` rules ONLY for targets with
    ///   `persistent == true`.
    /// - When `req.block_active == false` (VPN + interceptor confirmed healthy): tear down
    ///   ALL dynamic WFP filters AND ALL persistent `Lark-Managed-KS-*` outbound block
    ///   rules so `ProxiFyre` at NDIS LWF receives packets cleanly. Persistent rules are
    ///   re-applied automatically on clean disconnect, degradation, or Lark shutdown.
    pub fn set_kill_switch_state(&mut self, req: &KillSwitchStateRequest) -> Result<String, String> {
        // Step 1: Always ensure ProxiFyre Inbound Allow & virtual-interface Inbound Block rules first.
        if let Some(ref exe) = req.proxifyre_exe_path {
            if !exe.trim().is_empty() {
                self.ensure_proxifyre_inbound_allow(exe)?;
            }
        }
        if !req.block_inbound_interfaces.is_empty() {
            if let Err(err) =
                self.set_interface_inbound_block(&req.block_inbound_interfaces, true)
            {
                warn!("Best-effort interface inbound block warning during Kill-Switch update: {err}");
            }
        }

        if !req.block_active {
            self.clear_dynamic_filters();
            delete_firewall_rules_with_prefix(PERSISTENT_KS_PREFIX);
            info!("Kill-Switch outbound blocks released (VPN + interceptor healthy)");
            return Ok("Kill-Switch outbound blocks released".to_string());
        }

        if req.targets.is_empty() {
            self.clear_dynamic_filters();
            delete_firewall_rules_with_prefix(PERSISTENT_KS_PREFIX);
            return Ok("Kill-Switch engaged (no targets)".to_string());
        }

        // Step 2: Atomically replace dynamic WFP filters inside a WFP transaction (retrying once
        // if BFE restarted and invalidated our cached dynamic session handle). Existing blocks stay
        // enforced if the transaction aborts — never fail-open!
        let (new_ids, dynamic_count) = match self.apply_dynamic_kill_switch_tx(&req.targets) {
            Ok(res) => res,
            Err((rc, first_err)) if is_stale_engine_error(rc) => {
                warn!("WFP engine session became stale ({first_err}); reopening dynamic WFP session");
                self.engine = None;
                self.active_filter_ids.clear();
                self.apply_dynamic_kill_switch_tx(&req.targets)
                    .map_err(|(_, e)| e)?
            }
            Err((_, e)) => return Err(e),
        };
        self.active_filter_ids = new_ids;

        // Step 3: Reconcile opt-in persistent Windows Firewall rules (`Lark-Managed-KS-*`).
        // Only remove old persistent rules after dynamic WFP filters are already active.
        delete_firewall_rules_with_prefix(PERSISTENT_KS_PREFIX);
        let mut persistent_count = 0usize;
        for target in &req.targets {
            if target.persistent {
                persistent_count += add_persistent_ks_rules(target)?;
            }
        }

        info!(
            "Kill-Switch engaged: {dynamic_count} dynamic WFP filter(s), {persistent_count} persistent firewall rule(s)"
        );
        Ok(format!(
            "Kill-Switch engaged (dynamic_filters={dynamic_count}, persistent_rules={persistent_count})"
        ))
    }

    fn apply_dynamic_kill_switch_tx(
        &mut self,
        targets: &[KillSwitchTarget],
    ) -> Result<(Vec<u64>, usize), (u32, String)> {
        let engine = self.ensure_engine().map_err(|e| (0u32, e))?;
        let tx_rc = unsafe { FwpmTransactionBegin0(engine, 0) };
        if tx_rc != 0 {
            return Err((
                tx_rc,
                format!("FwpmTransactionBegin0 failed: 0x{tx_rc:08X}"),
            ));
        }

        let old_ids = self.active_filter_ids.clone();
        let mut new_ids: Vec<u64> = Vec::new();
        let mut dynamic_count = 0usize;
        let mut seen_dynamic = HashSet::new();
        let mut seen_packages = HashSet::new();

        let build_res: Result<(), String> = (|| {
            for old_id in &old_ids {
                let rc = unsafe { FwpmFilterDeleteById0(engine, *old_id) };
                if rc != 0 {
                    warn!("FwpmFilterDeleteById0({old_id}) inside tx returned 0x{rc:08X}");
                }
            }

            self.add_dynamic_loopback_permits(&mut new_ids)?;

            for target in targets {
                let mut target_filters = 0usize;
                for exe in &target.executable_paths {
                    let trimmed = strip_extended_prefix(exe.trim());
                    if trimmed.is_empty() {
                        continue;
                    }
                    let lower = trimmed.to_lowercase();
                    if seen_dynamic.insert(lower) {
                        target_filters +=
                            self.add_dynamic_app_block(trimmed, &target.app_id, &mut new_ids)?;
                    }
                }
                if let Some(ref pfn) = target.package_family_name {
                    let pfn_trimmed = pfn.trim();
                    if !pfn_trimmed.is_empty()
                        && seen_packages.insert(pfn_trimmed.to_ascii_lowercase())
                    {
                        target_filters += self.add_dynamic_package_block(
                            pfn_trimmed,
                            &target.app_id,
                            &mut new_ids,
                        )?;
                    }
                }
                if target_filters == 0 {
                    warn!(
                        "Kill-Switch target '{}' produced 0 WFP filters (executables={}, pfn={:?})",
                        target.app_id,
                        target.executable_paths.len(),
                        target.package_family_name
                    );
                }
                dynamic_count += target_filters;
            }

            if dynamic_count == 0 {
                return Err(
                    "Kill-Switch could not install any WFP block filters for the requested target(s)"
                        .to_string(),
                );
            }
            Ok(())
        })();

        match build_res {
            Ok(()) => {
                let commit_rc = unsafe { FwpmTransactionCommit0(engine) };
                if commit_rc != 0 {
                    unsafe {
                        let _ = FwpmTransactionAbort0(engine);
                    }
                    return Err((
                        commit_rc,
                        format!("FwpmTransactionCommit0 failed: 0x{commit_rc:08X}"),
                    ));
                }
                Ok((new_ids, dynamic_count))
            }
            Err(e) => {
                unsafe {
                    let _ = FwpmTransactionAbort0(engine);
                }
                Err((0u32, e))
            }
        }
    }

    /// Close the dynamic WFP session (deleting all dynamic filters) and remove ALL
    /// `Lark-Managed-*` Windows Firewall rules cleanly.
    pub fn cleanup_all(&mut self) -> Result<String, String> {
        self.clear_dynamic_filters();
        self.engine = None;
        self.last_proxifyre_exe = None;
        self.active_inbound_blocks.clear();

        let removed = delete_firewall_rules_with_prefix(FIREWALL_RULE_PREFIX);
        info!("Cleaned up dynamic WFP session and {removed} Lark-Managed-* firewall rule(s)");
        Ok(format!(
            "Cleaned up WFP session and removed {removed} managed firewall rule(s)"
        ))
    }

    /// Static cleanup helper used during `--uninstall` when no service runtime is active.
    pub fn cleanup_managed_firewall_rules_static() -> usize {
        delete_firewall_rules_with_prefix(FIREWALL_RULE_PREFIX)
    }
}

impl Default for WfpManager {
    fn default() -> Self {
        Self::new()
    }
}

fn strip_extended_prefix(path: &str) -> &str {
    path.strip_prefix(r"\\?\").unwrap_or(path)
}

fn validate_safe_path(path: &str) -> Result<(), String> {
    if path.is_empty()
        || path.len() > 32767
        || path.contains('\0')
        || path.contains('\r')
        || path.contains('\n')
        || path.contains('"')
    {
        return Err(format!("Unsafe executable path rejected: '{path}'"));
    }
    Ok(())
}

fn validate_interface_alias(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(format!("Invalid interface alias length: '{trimmed}'"));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.' | '(' | ')' | '#'))
    {
        return Err(format!(
            "Invalid characters in interface alias: '{trimmed}'"
        ));
    }
    Ok(trimmed.to_string())
}

fn sanitize_rule_token(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    if cleaned.is_empty() {
        "app".to_string()
    } else {
        cleaned
    }
}

fn run_netsh(args: &[&str]) -> Result<(), String> {
    let out = Command::new("netsh")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to launch netsh: {e}"))?;

    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        Err(format!(
            "netsh exited with {:?}: {} {}",
            out.status.code(),
            stdout.trim(),
            stderr.trim()
        ))
    }
}

fn delete_firewall_rule_by_name(rule_name: &str) {
    let _ = Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={rule_name}"),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

/// Add an interface-scoped Inbound Block rule via PowerShell `New-NetFirewallRule`
/// passing all dynamic values strictly via environment variables (zero string interpolation).
fn add_interface_inbound_block_rule(rule_name: &str, alias: &str) -> Result<(), String> {
    const PS_SCRIPT: &str = "Remove-NetFirewallRule -Name $env:LARK_RULE_NAME -ErrorAction SilentlyContinue; New-NetFirewallRule -Name $env:LARK_RULE_NAME -DisplayName $env:LARK_RULE_NAME -Direction Inbound -Action Block -InterfaceAlias $env:LARK_IF_ALIAS -Profile Any -Enabled True | Out-Null";

    let out = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            PS_SCRIPT,
        ])
        .env("LARK_RULE_NAME", rule_name)
        .env("LARK_IF_ALIAS", alias)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to invoke PowerShell for interface firewall rule: {e}"))?;

    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        warn!(
            "Interface inbound block rule '{rule_name}' for '{alias}' returned {:?}: {}",
            out.status.code(),
            stderr.trim()
        );
        Err(format!(
            "Failed to create interface inbound block rule for '{alias}': {}",
            stderr.trim()
        ))
    }
}

fn derive_package_sid_string(package_family_name: &str) -> Option<String> {
    let pfn = package_family_name.trim();
    if pfn.is_empty() {
        return None;
    }
    let pfn_w = to_wide_null(pfn);
    let mut sid_ptr: *mut SID = std::ptr::null_mut();
    let hr = unsafe {
        DeriveAppContainerSidFromAppContainerName(PCWSTR(pfn_w.as_ptr()), &mut sid_ptr)
    };
    if hr < 0 || sid_ptr.is_null() {
        warn!("DeriveAppContainerSidFromAppContainerName('{pfn}') failed: 0x{hr:08X}");
        return None;
    }
    let sid_guard = AppContainerSidGuard(sid_ptr);
    let mut str_sid = PWSTR::null();
    if unsafe { ConvertSidToStringSidW(PSID(sid_guard.0.cast::<c_void>()), &mut str_sid) }.is_err()
        || str_sid.is_null()
    {
        warn!("ConvertSidToStringSidW('{pfn}') failed");
        return None;
    }
    let result = unsafe { str_sid.to_string() }.ok();
    unsafe {
        let _ = LocalFree(HLOCAL(str_sid.0.cast::<c_void>()));
    }
    result
}

fn add_persistent_msix_ks_rule(
    rule_name: &str,
    package_sid: &str,
    remote_ranges_csv: &str,
) -> Result<(), String> {
    const PS_SCRIPT: &str = "Remove-NetFirewallRule -Name $env:LARK_RULE_NAME -ErrorAction SilentlyContinue; $addrs = $env:LARK_REMOTE_ADDRS.Split(','); New-NetFirewallRule -Name $env:LARK_RULE_NAME -DisplayName $env:LARK_RULE_NAME -Direction Outbound -Action Block -Package $env:LARK_PKG_SID -RemoteAddress $addrs -Profile Any -Enabled True | Out-Null";

    let out = Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            PS_SCRIPT,
        ])
        .env("LARK_RULE_NAME", rule_name)
        .env("LARK_PKG_SID", package_sid)
        .env("LARK_REMOTE_ADDRS", remote_ranges_csv)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to invoke PowerShell for MSIX persistent KS rule: {e}"))?;

    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        Err(format!(
            "Failed to create persistent MSIX Kill-Switch rule '{rule_name}': {}",
            stderr.trim()
        ))
    }
}

fn add_persistent_ks_rules(target: &KillSwitchTarget) -> Result<usize, String> {
    let token = sanitize_rule_token(&target.app_id);
    let mut added = 0usize;

    for (idx, raw_exe) in target.executable_paths.iter().enumerate() {
        let exe = strip_extended_prefix(raw_exe.trim());
        if exe.is_empty() || !Path::new(exe).exists() {
            continue;
        }
        validate_safe_path(exe)?;

        let rule_v4 = format!("{PERSISTENT_KS_PREFIX}{token}-{idx}-V4");
        let rule_v6 = format!("{PERSISTENT_KS_PREFIX}{token}-{idx}-V6");

        run_netsh(&[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={rule_v4}"),
            "dir=out",
            "action=block",
            &format!("program={exe}"),
            &format!("remoteip={NON_LOOPBACK_V4_RANGES}"),
            "profile=any",
            "enable=yes",
        ])?;
        added += 1;

        run_netsh(&[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={rule_v6}"),
            "dir=out",
            "action=block",
            &format!("program={exe}"),
            &format!("remoteip={NON_LOOPBACK_V6_RANGES}"),
            "profile=any",
            "enable=yes",
        ])?;
        added += 1;
    }

    if let Some(ref pfn) = target.package_family_name {
        if let Some(pkg_sid) = derive_package_sid_string(pfn) {
            let rule_v4 = format!("{PERSISTENT_KS_PREFIX}{token}-MSIX-V4");
            let rule_v6 = format!("{PERSISTENT_KS_PREFIX}{token}-MSIX-V6");
            add_persistent_msix_ks_rule(&rule_v4, &pkg_sid, NON_LOOPBACK_V4_RANGES)?;
            added += 1;
            add_persistent_msix_ks_rule(&rule_v6, &pkg_sid, NON_LOOPBACK_V6_RANGES)?;
            added += 1;
        }
    }

    Ok(added)
}

/// Locale-independent discovery of Windows Defender Firewall rule names starting with `prefix`
/// by inspecting the read-only FirewallRules registry store.
fn find_firewall_rules_with_prefix(prefix: &str) -> Vec<String> {
    let Ok(key) = open_hklm(FIREWALL_RULES_REG_SUBKEY, KEY_READ) else {
        return Vec::new();
    };

    let mut matched = HashSet::new();
    let mut index: u32 = 0;
    let mut name_buf = vec![0u16; 260];
    let mut data_buf = vec![0u8; 4096];

    loop {
        let mut name_len = name_buf.len() as u32;
        let mut value_type: u32 = 0;
        let mut data_len = data_buf.len() as u32;

        let mut status = unsafe {
            RegEnumValueW(
                key.0,
                index,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                Some(&mut value_type),
                Some(data_buf.as_mut_ptr()),
                Some(&mut data_len),
            )
        };

        if status == ERROR_MORE_DATA && data_len > data_buf.len() as u32 && data_len <= 256 * 1024 {
            data_buf.resize(data_len as usize, 0);
            name_len = name_buf.len() as u32;
            status = unsafe {
                RegEnumValueW(
                    key.0,
                    index,
                    PWSTR(name_buf.as_mut_ptr()),
                    &mut name_len,
                    None,
                    Some(&mut value_type),
                    Some(data_buf.as_mut_ptr()),
                    Some(&mut data_len),
                )
            };
        }

        if status == ERROR_NO_MORE_ITEMS {
            break;
        }
        index = index.saturating_add(1);

        if status != ERROR_SUCCESS || value_type != REG_SZ.0 || data_len < 2 {
            continue;
        }

        let u16_count = (data_len as usize) / 2;
        let wide: Vec<u16> = data_buf[..u16_count * 2]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let nul_pos = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
        let rule_str = String::from_utf16_lossy(&wide[..nul_pos]);

        for segment in rule_str.split('|') {
            if let Some(rule_name) = segment.strip_prefix("Name=") {
                if rule_name.starts_with(prefix) {
                    matched.insert(rule_name.to_string());
                }
            }
        }
    }

    matched.into_iter().collect()
}

fn delete_firewall_rules_with_prefix(prefix: &str) -> usize {
    let rules = find_firewall_rules_with_prefix(prefix);
    for rule_name in &rules {
        delete_firewall_rule_by_name(rule_name);
    }
    rules.len()
}
