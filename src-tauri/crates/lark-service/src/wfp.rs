use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::path::{Path, PathBuf};

use lark_ipc::{KillSwitchStateRequest, KillSwitchTarget, FIREWALL_RULE_PREFIX};
use tracing::{info, warn};
use windows::core::{Interface, BSTR, GUID, PCWSTR, PWSTR, VARIANT};
use windows::Win32::Foundation::{
    LocalFree, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HANDLE, HLOCAL,
    RPC_E_CHANGED_MODE, S_FALSE, S_OK, VARIANT_TRUE,
};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0,
    FwpmTransactionCommit0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_ALE_PACKAGE_ID,
    FWPM_CONDITION_IP_LOCAL_INTERFACE, FWPM_CONDITION_IP_REMOTE_ADDRESS,
    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_SESSION0,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB,
    FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_SID,
    FWP_UINT16, FWP_UINT64, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK,
    FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0,
};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRule3, INetFwRules, NetFwPolicy2, NetFwRule,
    NET_FW_ACTION_ALLOW, NET_FW_ACTION_BLOCK, NET_FW_IP_PROTOCOL_ANY, NET_FW_IP_PROTOCOL_TCP,
    NET_FW_IP_PROTOCOL_UDP, NET_FW_PROFILE2_ALL, NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE,
    NET_FW_PROFILE2_PUBLIC, NET_FW_RULE_DIRECTION, NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT,
};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{PSID, SID};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
};
use windows::Win32::System::Ole::{SafeArrayCreateVector, SafeArrayDestroy, SafeArrayPutElement};
use windows::Win32::System::Registry::{RegEnumValueW, KEY_READ, REG_SZ};
use windows::Win32::System::Variant::{VT_ARRAY, VT_VARIANT};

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

#[link(name = "iphlpapi")]
extern "system" {
    fn ConvertInterfaceAliasToLuid(interface_alias: PCWSTR, interface_luid: *mut u64) -> u32;
}

use crate::nrpt::{open_hklm, path_has_reparse_point, to_wide_null};

const RPC_C_AUTHN_WINNT: u32 = 10;
const WINDOWS_APPS_MAX_DEPTH: usize = 8;
const WINDOWS_APPS_MAX_EXES: usize = 256;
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

const PROXIFYRE_RULE_PREFIX: &str = "Lark-Managed-ProxiFyre-";
const PROXIFYRE_TCP_IN_RULE: &str = "Lark-Managed-ProxiFyre-TCP-In";
const PROXIFYRE_UDP_IN_RULE: &str = "Lark-Managed-ProxiFyre-UDP-In";
const PROXIFYRE_LAN_BLOCK_IN_RULE: &str = "Lark-Managed-ProxiFyre-LAN-Block-In";
const PROXIFYRE_VIRT_IF_BLOCK_PREFIX: &str = "Lark-Managed-ProxiFyre-VirtIf-Block-";
const PERSISTENT_KS_PREFIX: &str = "Lark-Managed-KS-";
const INBOUND_BLOCK_PREFIX: &str = "Lark-Managed-InboundBlock-";

/// Remote IP ranges explicitly BLOCKED from connecting inbound to `ProxiFyre.exe`'s wildcard
/// listeners (`0.0.0.0:61160..` / `[::]:61161..`). Because `ProxiFyre` runs with `bypass_lan: true`,
/// redirected connections to internet targets carry the spoofed public destination IP as
/// `RemoteAddress` (plus `127.0.0.1` loopback control sockets), whereas any neighbor on a
/// public Wi-Fi (`LocalSubnet`), home/office RFC1918 LAN, Link-Local, CGNAT/Tailscale, or IPv6 ULA
/// falls into these blocked ranges and is rejected by Windows Firewall.
const PROXIFYRE_BLOCKED_LAN_REMOTES: &str = "LocalSubnet,0.0.0.0-0.255.255.255,10.0.0.0-10.255.255.255,100.64.0.0-100.127.255.255,169.254.0.0-169.254.255.255,172.16.0.0-172.31.255.255,192.168.0.0-192.168.255.255,224.0.0.0-255.255.255.255,fc00::/7,fe80::/10,ff00::/8";

/// Strictly scoped `RemoteAddresses` permitted on `ProxiFyre.exe` TCP/UDP Inbound Allow rules:
/// only loopback (`127.0.0.0/8`, `::1/128`) and public unicast IPv4/IPv6 ranges (excluding all
/// RFC1918, CGNAT, Link-Local, ULA, and Multicast ranges).
const PROXIFYRE_ALLOWED_INBOUND_REMOTES: &str = "1.0.0.0-9.255.255.255,11.0.0.0-100.63.255.255,100.128.0.0-169.253.255.255,169.255.0.0-172.15.255.255,172.32.0.0-192.167.255.255,192.169.0.0-223.255.255.255,::1/128,2000::/3";

/// Fixed sublayer GUID owned by Lark's dynamic WFP session for Kill-Switch filters.
/// Because the WFP engine session is opened with `FWPM_SESSION_FLAG_DYNAMIC`, the Windows
/// kernel automatically removes this sublayer and every filter inside it when the service
/// exits, crashes, or the OS reboots.
const LARK_WFP_SUBLAYER_GUID: GUID = GUID::from_u128(0x8e4c_7a21_5b39_4d12_a91f_3c6e_2b74_9f01);

/// Dedicated second dynamic WFP sublayer GUID for ephemeral inbound-isolation hardening
/// (`ProxiFyre.exe` LAN/virtual-interface inbound blocks and per-interface inbound blocks).
/// Kept strictly separate from `LARK_WFP_SUBLAYER_GUID` so kernel BFE enforces inbound isolation
/// even when Windows Defender Firewall profiles are disabled, without affecting Kill-Switch sublayer state.
const LARK_WFP_INBOUND_SUBLAYER_GUID: GUID =
    GUID::from_u128(0x9f5d_8b32_6c4a_4e23_b02e_4d7f_3c85_a012);

/// WFP filter weights (strictly within FWP_UINT8 range `0..=15`):
/// - `10`: General Kill-Switch BLOCK (non-loopback / ConnectedLeakGuard DNS53 & LAN subnets)
/// - `12`: Loopback PERMIT (`127.0.0.0/8`, `::1/128`)
/// - `14`: Kill-Switch loopback standard-port BLOCK (overrides loopback PERMIT for `standard_port` only)
const WFP_WEIGHT_KS_BLOCK: u8 = 10;
const WFP_WEIGHT_LOOPBACK_PERMIT: u8 = 12;
const WFP_WEIGHT_KS_LOOPBACK_PORT_BLOCK: u8 = 14;

/// Non-loopback IPv4 ranges for persistent Windows Firewall rules (`127.0.0.0/8` excluded).
const NON_LOOPBACK_V4_RANGES: &str = "0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255";
/// Non-loopback IPv6 ranges for persistent Windows Firewall rules (`::1/128` excluded).
const NON_LOOPBACK_V6_RANGES: &str = "::/128,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";

/// Non-loopback IPv4 private / corporate RFC1918, CGNAT, link-local, 0/8, multicast and broadcast
/// subnets blocked for Kill-Switch apps even while VPN is connected (`ProxiFyre` runs with global
/// `bypassLan: true`). Addresses and masks are in HOST byte order for WFP `FWP_V4_ADDR_AND_MASK`.
const CONNECTED_KS_BLOCKED_V4_SUBNETS: &[(u32, u32, &str)] = &[
    (0x0000_0000, 0xFF00_0000, "0.0.0.0/8"),
    (0x0A00_0000, 0xFF00_0000, "10.0.0.0/8"),
    (0x6440_0000, 0xFFC0_0000, "100.64.0.0/10"),
    (0xA9FE_0000, 0xFFFF_0000, "169.254.0.0/16"),
    (0xAC10_0000, 0xFFF0_0000, "172.16.0.0/12"),
    (0xC0A8_0000, 0xFFFF_0000, "192.168.0.0/16"),
    (0xE000_0000, 0xE000_0000, "224.0.0.0/3"),
];

/// Non-loopback IPv6 unspecified, ULA (`fc00::/7`), link-local (`fe80::/10`), and multicast
/// (`ff00::/8`) subnets blocked for Kill-Switch apps while VPN is connected.
/// Addresses are in network byte order for WFP `FWP_V6_ADDR_AND_MASK`.
const CONNECTED_KS_BLOCKED_V6_SUBNETS: &[([u8; 16], u8, &str)] = &[
    ([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 128, "::/128"),
    ([0xFC, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 7, "fc00::/7"),
    ([0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 10, "fe80::/10"),
    ([0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 8, "ff00::/8"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DynamicBlockMode {
    /// Blocks all non-loopback outbound and inbound traffic (VPN offline / transitioning / degraded).
    FullNonLoopback,
    /// Connected Kill-Switch guard: blocks direct port-53 DNS and all non-loopback private/LAN/
    /// corporate/CGNAT/link-local/multicast/broadcast traffic while allowing public internet traffic
    /// to pass down to `ProxiFyre` at NDIS LWF.
    ConnectedLeakGuard,
}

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

/// Manages Lark's dynamic WFP session for runtime Kill-Switch outbound/inbound blocks,
/// connected-state port-53 DNS leak guards, and `Lark-Managed-*` Windows Firewall rules
/// via in-process Win32 COM (`INetFwPolicy2` / `INetFwRule3`).
pub struct WfpManager {
    engine: Option<WfpEngineHandle>,
    active_filter_ids: Vec<u64>,
    proxifyre_inbound_wfp_ids: Vec<u64>,
    interface_inbound_wfp_ids: HashMap<String, Vec<u64>>,
    /// True ONLY when full Kill-Switch (`block_active == true`) is engaged; kept `false` when
    /// only connected-state port-53 DNS leak-guard filters are installed.
    full_block_active: bool,
    last_proxifyre_exe: Option<String>,
    active_inbound_blocks: HashSet<String>,
}

impl WfpManager {
    pub fn new() -> Self {
        Self {
            engine: None,
            active_filter_ids: Vec::new(),
            proxifyre_inbound_wfp_ids: Vec::new(),
            interface_inbound_wfp_ids: HashMap::new(),
            full_block_active: false,
            last_proxifyre_exe: None,
            active_inbound_blocks: HashSet::new(),
        }
    }

    pub fn is_dynamic_active(&self) -> bool {
        self.full_block_active && !self.active_filter_ids.is_empty()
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

        let mut in_sub_name_w = to_wide_null("Lark Inbound Isolation Sublayer");
        let mut in_sub_desc_w = to_wide_null(
            "Dynamic kernel-level inbound isolation for ProxiFyre and protected virtual interfaces",
        );
        let in_sublayer = FWPM_SUBLAYER0 {
            subLayerKey: LARK_WFP_INBOUND_SUBLAYER_GUID,
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(in_sub_name_w.as_mut_ptr()),
                description: PWSTR(in_sub_desc_w.as_mut_ptr()),
            },
            flags: 0,
            providerKey: std::ptr::null_mut(),
            providerData: FWP_BYTE_BLOB::default(),
            weight: u16::MAX - 1,
        };
        let in_sub_rc = unsafe { FwpmSubLayerAdd0(guard.0, &in_sublayer, None) };
        if in_sub_rc != 0 && in_sub_rc != FWP_E_ALREADY_EXISTS {
            return Err(format!(
                "FwpmSubLayerAdd0(inbound) failed: 0x{in_sub_rc:08X}"
            ));
        }

        let raw = guard.0;
        self.engine = Some(guard);
        info!("Opened dynamic WFP session for Kill-Switch and inbound isolation");
        Ok(raw)
    }

    fn reset_stale_engine(&mut self) {
        self.engine = None;
        self.active_filter_ids.clear();
        self.proxifyre_inbound_wfp_ids.clear();
        self.interface_inbound_wfp_ids.clear();
        self.full_block_active = false;
    }

    fn delete_wfp_filter_ids(engine: HANDLE, ids: &mut Vec<u64>) {
        for filter_id in ids.drain(..) {
            let rc = unsafe { FwpmFilterDeleteById0(engine, filter_id) };
            if rc != 0 {
                warn!("FwpmFilterDeleteById0({filter_id}) returned 0x{rc:08X}");
            }
        }
    }

    fn clear_proxifyre_inbound_wfp_filters(&mut self) {
        if let Some(ref engine) = self.engine {
            Self::delete_wfp_filter_ids(engine.0, &mut self.proxifyre_inbound_wfp_ids);
        } else {
            self.proxifyre_inbound_wfp_ids.clear();
        }
    }

    fn clear_interface_inbound_wfp_filters(&mut self, alias_lower: Option<&str>) {
        if let Some(key) = alias_lower {
            if let Some(mut ids) = self.interface_inbound_wfp_ids.remove(key) {
                if let Some(ref engine) = self.engine {
                    Self::delete_wfp_filter_ids(engine.0, &mut ids);
                }
            }
        } else {
            let drained: Vec<(String, Vec<u64>)> = self.interface_inbound_wfp_ids.drain().collect();
            if let Some(ref engine) = self.engine {
                for (_, mut ids) in drained {
                    Self::delete_wfp_filter_ids(engine.0, &mut ids);
                }
            }
        }
    }

    /// Mirrors `ProxiFyre.exe` LAN/private/CGNAT/ULA/multicast and virtual-interface inbound blocks
    /// into kernel BFE (`LARK_WFP_INBOUND_SUBLAYER_GUID`) so inbound isolation holds even when
    /// Windows Defender Firewall profiles are disabled.
    fn apply_proxifyre_inbound_wfp_blocks(
        &mut self,
        exe_path: &str,
        virtual_interfaces: &[String],
    ) -> Result<usize, String> {
        self.clear_proxifyre_inbound_wfp_filters();
        let clean_path = strip_extended_prefix(exe_path);
        if !Path::new(clean_path).exists() {
            return Ok(0);
        }
        let engine = self.ensure_engine()?;

        let wide_path = to_wide_null(clean_path);
        let mut raw_blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        let rc = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wide_path.as_ptr()), &mut raw_blob) };
        if rc != 0 || raw_blob.is_null() {
            return Err(format!(
                "FwpmGetAppIdFromFileName0('{clean_path}') failed: 0x{rc:08X}"
            ));
        }
        let app_blob = WfpAppIdBlob(raw_blob);
        let app_cond = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    byteBlob: app_blob.0,
                },
            },
        };

        let mut added_ids = Vec::new();
        let build_res: Result<(), String> = (|| {
            for &(addr, mask, cidr_label) in CONNECTED_KS_BLOCKED_V4_SUBNETS {
                let mut v4_subnet = FWP_V4_ADDR_AND_MASK { addr, mask };
                let mut conditions = [
                    app_cond,
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V4_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                v4AddrMask: &mut v4_subnet,
                            },
                        },
                    },
                ];
                Self::add_single_wfp_block_filter_in_sublayer(
                    engine,
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                    LARK_WFP_INBOUND_SUBLAYER_GUID,
                    WFP_WEIGHT_KS_BLOCK,
                    &format!("Lark ProxiFyre Inbound Block V4 {cidr_label}"),
                    "Kernel-level inbound LAN/CGNAT/multicast isolation for ProxiFyre.exe",
                    &mut conditions,
                    &format!("ProxiFyre In V4 {cidr_label}"),
                    &mut added_ids,
                )?;
            }

            for &(addr, prefix_len, cidr_label) in CONNECTED_KS_BLOCKED_V6_SUBNETS {
                let mut v6_subnet = FWP_V6_ADDR_AND_MASK {
                    addr,
                    prefixLength: prefix_len,
                };
                let mut conditions = [
                    app_cond,
                    FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_V6_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                v6AddrMask: &mut v6_subnet,
                            },
                        },
                    },
                ];
                Self::add_single_wfp_block_filter_in_sublayer(
                    engine,
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                    LARK_WFP_INBOUND_SUBLAYER_GUID,
                    WFP_WEIGHT_KS_BLOCK,
                    &format!("Lark ProxiFyre Inbound Block V6 {cidr_label}"),
                    "Kernel-level inbound IPv6 ULA/link-local/multicast isolation for ProxiFyre.exe",
                    &mut conditions,
                    &format!("ProxiFyre In V6 {cidr_label}"),
                    &mut added_ids,
                )?;
            }

            for alias in virtual_interfaces {
                let Some(mut luid) = interface_alias_to_luid(alias) else {
                    continue;
                };
                for &(layer_key, tag) in &[
                    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, "V4"),
                    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "V6"),
                ] {
                    let mut conditions = [
                        app_cond,
                        FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_UINT64,
                                Anonymous: FWP_CONDITION_VALUE0_0 { uint64: &mut luid },
                            },
                        },
                    ];
                    Self::add_single_wfp_block_filter_in_sublayer(
                        engine,
                        layer_key,
                        LARK_WFP_INBOUND_SUBLAYER_GUID,
                        WFP_WEIGHT_KS_BLOCK,
                        &format!("Lark ProxiFyre VirtIf Block {tag} ({alias})"),
                        "Kernel-level virtual-interface inbound block for ProxiFyre.exe",
                        &mut conditions,
                        &format!("ProxiFyre VirtIf {tag} '{alias}'"),
                        &mut added_ids,
                    )?;
                }
            }
            Ok(())
        })();

        match build_res {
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

    /// Mirrors `Lark-Managed-InboundBlock-<alias>` (per-interface inbound protection)
    /// into kernel BFE (`LARK_WFP_INBOUND_SUBLAYER_GUID`) via `FWPM_CONDITION_IP_LOCAL_INTERFACE`.
    fn apply_interface_inbound_wfp_block(&mut self, alias: &str) -> Result<usize, String> {
        let key = alias.to_lowercase();
        self.clear_interface_inbound_wfp_filters(Some(&key));
        let Some(mut luid) = interface_alias_to_luid(alias) else {
            return Ok(0);
        };
        let engine = self.ensure_engine()?;
        let mut added_ids = Vec::new();
        let build_res: Result<(), String> = (|| {
            for &(layer_key, tag) in &[
                (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, "V4"),
                (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "V6"),
            ] {
                let mut conditions = [FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_INTERFACE,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint64: &mut luid },
                    },
                }];
                Self::add_single_wfp_block_filter_in_sublayer(
                    engine,
                    layer_key,
                    LARK_WFP_INBOUND_SUBLAYER_GUID,
                    WFP_WEIGHT_KS_BLOCK,
                    &format!("Lark Interface Inbound Block {tag} ({alias})"),
                    "Kernel-level inbound block on protected virtual interface",
                    &mut conditions,
                    &format!("Interface Inbound {tag} '{alias}'"),
                    &mut added_ids,
                )?;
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

    /// Remove all active dynamic WFP filters while keeping the dynamic session alive.
    pub fn clear_dynamic_filters(&mut self) {
        self.full_block_active = false;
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
    /// When `include_inbound` is true (full Kill-Switch active), installs matching loopback
    /// PERMITs on both `ALE_AUTH_CONNECT_V4/V6` and `ALE_AUTH_RECV_ACCEPT_V4/V6`.
    fn add_dynamic_loopback_permits(
        &mut self,
        include_inbound: bool,
        out_ids: &mut Vec<u64>,
    ) -> Result<(), String> {
        let engine = self.ensure_engine()?;

        let mut v4_layers = vec![(
            FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            "Lark Kill-Switch Allow IPv4 Loopback Out",
        )];
        let mut v6_layers = vec![(
            FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            "Lark Kill-Switch Allow IPv6 Loopback Out",
        )];
        if include_inbound {
            v4_layers.push((
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                "Lark Kill-Switch Allow IPv4 Loopback In",
            ));
            v6_layers.push((
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                "Lark Kill-Switch Allow IPv6 Loopback In",
            ));
        }

        // IPv4 loopback 127.0.0.0/8 (WFP FWP_V4_ADDR_AND_MASK uses HOST byte order).
        for (layer_key, label) in v4_layers {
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

            let mut v4_name = to_wide_null(label);
            let mut v4_desc = to_wide_null("Permit 127.0.0.0/8 inside Lark Kill-Switch sublayer");
            let v4_filter = FWPM_FILTER0 {
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(v4_name.as_mut_ptr()),
                    description: PWSTR(v4_desc.as_mut_ptr()),
                },
                layerKey: layer_key,
                subLayerKey: LARK_WFP_SUBLAYER_GUID,
                weight: FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 {
                        uint8: WFP_WEIGHT_LOOPBACK_PERMIT,
                    },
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
                    "FwpmFilterAdd0({label}) failed: 0x{rc_v4:08X}"
                ));
            }
            out_ids.push(v4_id);
        }

        // IPv6 loopback ::1/128 (network byte order).
        for (layer_key, label) in v6_layers {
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

            let mut v6_name = to_wide_null(label);
            let mut v6_desc = to_wide_null("Permit ::1/128 inside Lark Kill-Switch sublayer");
            let v6_filter = FWPM_FILTER0 {
                displayData: FWPM_DISPLAY_DATA0 {
                    name: PWSTR(v6_name.as_mut_ptr()),
                    description: PWSTR(v6_desc.as_mut_ptr()),
                },
                layerKey: layer_key,
                subLayerKey: LARK_WFP_SUBLAYER_GUID,
                weight: FWP_VALUE0 {
                    r#type: FWP_UINT8,
                    Anonymous: FWP_VALUE0_0 {
                        uint8: WFP_WEIGHT_LOOPBACK_PERMIT,
                    },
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
                    "FwpmFilterAdd0({label}) failed: 0x{rc_v6:08X}"
                ));
            }
            out_ids.push(v6_id);
        }

        Ok(())
    }

    fn add_dynamic_app_block(
        &mut self,
        exe_path: &str,
        app_id_label: &str,
        mode: DynamicBlockMode,
        blocked_loopback_ports: &[u16],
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

        let app_cond = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    byteBlob: app_blob.0,
                },
            },
        };

        self.add_dynamic_filters_for_identity(
            engine,
            app_cond,
            app_id_label,
            clean_path,
            mode,
            blocked_loopback_ports,
            out_ids,
        )
    }

    /// Add dynamic WFP IPv4/IPv6 block filters by MSIX Package Family Name using
    /// `DeriveAppContainerSidFromAppContainerName` + `FWPM_CONDITION_ALE_PACKAGE_ID`.
    fn add_dynamic_package_block(
        &mut self,
        package_family_name: &str,
        app_id_label: &str,
        mode: DynamicBlockMode,
        blocked_loopback_ports: &[u16],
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

        let pkg_cond = FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_PACKAGE_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_SID,
                Anonymous: FWP_CONDITION_VALUE0_0 { sid: sid_guard.0 },
            },
        };

        self.add_dynamic_filters_for_identity(
            engine,
            pkg_cond,
            &format!("MSIX {app_id_label}"),
            pfn,
            mode,
            blocked_loopback_ports,
            out_ids,
        )
    }

    fn add_single_wfp_block_filter(
        engine: HANDLE,
        layer_key: GUID,
        name: &str,
        description: &str,
        conditions: &mut [FWPM_FILTER_CONDITION0],
        err_context: &str,
        out_ids: &mut Vec<u64>,
    ) -> Result<(), String> {
        Self::add_single_wfp_block_filter_in_sublayer(
            engine,
            layer_key,
            LARK_WFP_SUBLAYER_GUID,
            WFP_WEIGHT_KS_BLOCK,
            name,
            description,
            conditions,
            err_context,
            out_ids,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn add_single_wfp_block_filter_in_sublayer(
        engine: HANDLE,
        layer_key: GUID,
        sublayer_key: GUID,
        weight: u8,
        name: &str,
        description: &str,
        conditions: &mut [FWPM_FILTER_CONDITION0],
        err_context: &str,
        out_ids: &mut Vec<u64>,
    ) -> Result<(), String> {
        let mut name_w = to_wide_null(name);
        let mut desc_w = to_wide_null(description);
        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: PWSTR(name_w.as_mut_ptr()),
                description: PWSTR(desc_w.as_mut_ptr()),
            },
            layerKey: layer_key,
            subLayerKey: sublayer_key,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: weight },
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
            return Err(format!("FwpmFilterAdd0({err_context}) failed: 0x{rc:08X}"));
        }
        out_ids.push(filter_id);
        Ok(())
    }

    fn add_dynamic_filters_for_identity(
        &self,
        engine: HANDLE,
        identity_cond: FWPM_FILTER_CONDITION0,
        app_id_label: &str,
        target_desc: &str,
        mode: DynamicBlockMode,
        blocked_loopback_ports: &[u16],
        out_ids: &mut Vec<u64>,
    ) -> Result<usize, String> {
        let mut added = 0usize;

        // Block KS app from connecting directly to listed local loopback ports (e.g. `vpn-standard`
        // 10808) at weight 14 > loopback PERMIT weight 12 so KS apps cannot bypass `vpn-strict`.
        for &port in blocked_loopback_ports {
            if port == 0 {
                continue;
            }
            let mut v4_loopback = FWP_V4_ADDR_AND_MASK {
                addr: 0x7F00_0000,
                mask: 0xFF00_0000,
            };
            let mut v4_conds = [
                identity_cond,
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V4_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v4AddrMask: &mut v4_loopback,
                        },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                    },
                },
            ];
            Self::add_single_wfp_block_filter_in_sublayer(
                engine,
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                LARK_WFP_SUBLAYER_GUID,
                WFP_WEIGHT_KS_LOOPBACK_PORT_BLOCK,
                &format!("Lark Kill-Switch Loopback Port {port} V4 ({app_id_label})"),
                "Block Kill-Switch app from connecting to non-strict local loopback proxy port",
                &mut v4_conds,
                &format!("Loopback port {port} V4 for '{target_desc}'"),
                out_ids,
            )?;
            added += 1;

            let mut v6_loopback = FWP_V6_ADDR_AND_MASK {
                addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                prefixLength: 128,
            };
            let mut v6_conds = [
                identity_cond,
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V6_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            v6AddrMask: &mut v6_loopback,
                        },
                    },
                },
                FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                    },
                },
            ];
            Self::add_single_wfp_block_filter_in_sublayer(
                engine,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                LARK_WFP_SUBLAYER_GUID,
                WFP_WEIGHT_KS_LOOPBACK_PORT_BLOCK,
                &format!("Lark Kill-Switch Loopback Port {port} V6 ({app_id_label})"),
                "Block Kill-Switch app from connecting to non-strict local loopback proxy port",
                &mut v6_conds,
                &format!("Loopback port {port} V6 for '{target_desc}'"),
                out_ids,
            )?;
            added += 1;
        }

        match mode {
            DynamicBlockMode::FullNonLoopback => {
                let layers: &[(GUID, &str)] = &[
                    (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "Out V4"),
                    (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "Out V6"),
                    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, "In V4"),
                    (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "In V6"),
                ];
                for &(layer_key, suffix) in layers {
                    let mut conditions = [identity_cond];
                    Self::add_single_wfp_block_filter(
                        engine,
                        layer_key,
                        &format!("Lark Kill-Switch {suffix} ({app_id_label})"),
                        "Dynamic Lark WFP Kill-Switch filter (loopback permitted at higher weight)",
                        &mut conditions,
                        &format!("{suffix} for '{target_desc}'"),
                        out_ids,
                    )?;
                    added += 1;
                }
            }
            DynamicBlockMode::ConnectedLeakGuard => {
                // 1. Block direct non-loopback port-53 DNS sockets so apps cannot bypass ProxiFyre.
                for &(layer_key, suffix) in &[
                    (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "DNS53 Out V4"),
                    (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "DNS53 Out V6"),
                ] {
                    let mut conditions = [
                        identity_cond,
                        FWPM_FILTER_CONDITION0 {
                            fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                            matchType: FWP_MATCH_EQUAL,
                            conditionValue: FWP_CONDITION_VALUE0 {
                                r#type: FWP_UINT16,
                                Anonymous: FWP_CONDITION_VALUE0_0 { uint16: 53 },
                            },
                        },
                    ];
                    Self::add_single_wfp_block_filter(
                        engine,
                        layer_key,
                        &format!("Lark Kill-Switch {suffix} ({app_id_label})"),
                        "Connected-state port-53 DNS leak guard for Kill-Switch app",
                        &mut conditions,
                        &format!("{suffix} for '{target_desc}'"),
                        out_ids,
                    )?;
                    added += 1;
                }

                // 2. Block non-loopback private/corporate/LAN/CGNAT/link-local/multicast IPv4 subnets
                //    (ProxiFyre bypasses LAN globally, so WFP enforces strict Kill-Switch isolation).
                for &(addr, mask, cidr_label) in CONNECTED_KS_BLOCKED_V4_SUBNETS {
                    for &(layer_key, dir_label) in &[
                        (FWPM_LAYER_ALE_AUTH_CONNECT_V4, "LAN Out V4"),
                        (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, "LAN In V4"),
                    ] {
                        let mut v4_subnet = FWP_V4_ADDR_AND_MASK { addr, mask };
                        let mut conditions = [
                            identity_cond,
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_V4_ADDR_MASK,
                                    Anonymous: FWP_CONDITION_VALUE0_0 {
                                        v4AddrMask: &mut v4_subnet,
                                    },
                                },
                            },
                        ];
                        Self::add_single_wfp_block_filter(
                            engine,
                            layer_key,
                            &format!("Lark Kill-Switch {dir_label} {cidr_label} ({app_id_label})"),
                            "Connected-state private/LAN/multicast isolation for Kill-Switch app",
                            &mut conditions,
                            &format!("{dir_label} {cidr_label} for '{target_desc}'"),
                            out_ids,
                        )?;
                        added += 1;
                    }
                }

                // 3. Block non-loopback unspecified/ULA/link-local/multicast IPv6 subnets.
                for &(addr, prefix_len, cidr_label) in CONNECTED_KS_BLOCKED_V6_SUBNETS {
                    for &(layer_key, dir_label) in &[
                        (FWPM_LAYER_ALE_AUTH_CONNECT_V6, "LAN Out V6"),
                        (FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, "LAN In V6"),
                    ] {
                        let mut v6_subnet = FWP_V6_ADDR_AND_MASK {
                            addr,
                            prefixLength: prefix_len,
                        };
                        let mut conditions = [
                            identity_cond,
                            FWPM_FILTER_CONDITION0 {
                                fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                                matchType: FWP_MATCH_EQUAL,
                                conditionValue: FWP_CONDITION_VALUE0 {
                                    r#type: FWP_V6_ADDR_MASK,
                                    Anonymous: FWP_CONDITION_VALUE0_0 {
                                        v6AddrMask: &mut v6_subnet,
                                    },
                                },
                            },
                        ];
                        Self::add_single_wfp_block_filter(
                            engine,
                            layer_key,
                            &format!("Lark Kill-Switch {dir_label} {cidr_label} ({app_id_label})"),
                            "Connected-state IPv6 private/link-local/multicast isolation for Kill-Switch app",
                            &mut conditions,
                            &format!("{dir_label} {cidr_label} for '{target_desc}'"),
                            out_ids,
                        )?;
                        added += 1;
                    }
                }
            }
        }

        Ok(added)
    }

    /// Guarantee strictly scoped `Inbound Allow` + `LAN/Virtual-Interface Block` rules for
    /// `ProxiFyre.exe` while interception is active so Windows Firewall allows local NDIS
    /// packet redirection without exposing `ProxiFyre.exe`'s `0.0.0.0` / `[::]` wildcard ports
    /// to café Wi-Fi neighbors (`LocalSubnet` / RFC1918 / Link-Local / CGNAT) or virtual VPN peers.
    pub fn ensure_proxifyre_inbound_allow(
        &mut self,
        exe_path: &str,
        virtual_interfaces: &[String],
    ) -> Result<(), String> {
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

        let mut valid_virt_ifs = Vec::new();
        let mut seen_virt = HashSet::new();
        for raw_alias in virtual_interfaces {
            if let Ok(clean) = validate_interface_alias(raw_alias) {
                if seen_virt.insert(clean.to_lowercase()) {
                    valid_virt_ifs.push(clean);
                }
            }
        }
        valid_virt_ifs.sort();

        let session = FwComSession::open()?;
        for name in find_firewall_rules_with_prefix(PROXIFYRE_RULE_PREFIX) {
            let _ = session.remove_rule(&name);
        }

        // 1. Explicit Inbound BLOCK for LocalSubnet + private/CGNAT/link-local/ULA/multicast
        //    (in Windows Firewall, BLOCK always overrides ALLOW).
        session.add_program_ks_block_rule(
            PROXIFYRE_LAN_BLOCK_IN_RULE,
            trimmed,
            NET_FW_RULE_DIR_IN,
            PROXIFYRE_BLOCKED_LAN_REMOTES,
        )?;

        // 2. Program-scoped Inbound BLOCK on every active virtual/VPN adapter so corporate or
        //    third-party VPN peers (even on public split-tunnel IPs) cannot probe ProxiFyre.exe,
        //    without blocking WSL2/Docker/Tailscale traffic for any other application.
        for (idx, alias) in valid_virt_ifs.iter().enumerate() {
            let rule_name = format!(
                "{PROXIFYRE_VIRT_IF_BLOCK_PREFIX}{idx}-{}",
                sanitize_rule_token(alias)
            );
            if let Err(e) =
                session.add_program_interface_inbound_block_rule(&rule_name, trimmed, alias)
            {
                warn!("Best-effort ProxiFyre virtual-interface block warning on '{alias}': {e}");
            }
        }

        // 3. Narrowed TCP & UDP Inbound ALLOW restricted strictly to loopback + public unicast IPs.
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
        )?;

        self.last_proxifyre_exe = Some(trimmed.to_string());
        let wfp_inbound_count = match self.apply_proxifyre_inbound_wfp_blocks(trimmed, &valid_virt_ifs)
        {
            Ok(n) => n,
            Err(e) => {
                warn!("Best-effort kernel WFP ProxiFyre inbound isolation warning: {e}");
                0
            }
        };
        info!(
            "Ensured hardened ProxiFyre firewall rules for '{trimmed}' (virtual_if_blocks={}, wfp_inbound_filters={wfp_inbound_count})",
            valid_virt_ifs.len()
        );
        Ok(())
    }

    /// Remove all `Lark-Managed-ProxiFyre-*` rules when interception stops so zero firewall
    /// allow rules linger while VPN is disconnected.
    pub fn remove_proxifyre_inbound_rules(&mut self) -> usize {
        self.clear_proxifyre_inbound_wfp_filters();
        self.last_proxifyre_exe = None;
        delete_firewall_rules_with_prefix(PROXIFYRE_RULE_PREFIX)
    }

    pub fn cleanup_proxifyre_inbound_rules_static() -> usize {
        delete_firewall_rules_with_prefix(PROXIFYRE_RULE_PREFIX)
    }

    /// Create or remove `Lark-Managed-InboundBlock-<alias>` rules blocking inbound exposure
    /// on listed virtual network interfaces.
    pub fn set_interface_inbound_block(
        &mut self,
        aliases: &[String],
        enabled: bool,
    ) -> Result<String, String> {
        if aliases.is_empty() {
            return Ok(format!(
                "Updated interface inbound block rules (enabled={enabled}, count=0)"
            ));
        }

        let mut updated = 0usize;
        let existing_rules: HashSet<String> = if enabled {
            find_firewall_rules_with_prefix(INBOUND_BLOCK_PREFIX)
                .into_iter()
                .collect()
        } else {
            HashSet::new()
        };

        let mut session_opt: Option<FwComSession> = None;

        for raw_alias in aliases {
            let alias = validate_interface_alias(raw_alias)?;
            let rule_name = format!("{INBOUND_BLOCK_PREFIX}{alias}");

            if enabled {
                if self.active_inbound_blocks.contains(&rule_name)
                    && existing_rules.contains(&rule_name)
                    && self
                        .interface_inbound_wfp_ids
                        .contains_key(&alias.to_lowercase())
                {
                    updated += 1;
                    continue;
                }
                let session = match session_opt {
                    Some(ref s) => s,
                    None => session_opt.insert(FwComSession::open()?),
                };
                session.remove_all_by_exact_name(&rule_name);
                session.add_interface_inbound_block_rule(&rule_name, &alias)?;
                if let Err(e) = self.apply_interface_inbound_wfp_block(&alias) {
                    warn!("Best-effort kernel WFP interface inbound block warning on '{alias}': {e}");
                }
                self.active_inbound_blocks.insert(rule_name);
            } else {
                let session = match session_opt {
                    Some(ref s) => s,
                    None => session_opt.insert(FwComSession::open()?),
                };
                session.remove_all_by_exact_name(&rule_name);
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

    /// Re-engage persistent Windows Firewall Kill-Switch rules during startup crash recovery,
    /// service shutdown, or emergency client-crash recovery.
    pub fn reengage_persistent_ks_rules_static(
        targets: &[KillSwitchTarget],
    ) -> Result<usize, String> {
        let persistent_targets: Vec<&KillSwitchTarget> =
            targets.iter().filter(|t| t.persistent).collect();
        if persistent_targets.is_empty() {
            return Ok(0);
        }

        let session = FwComSession::open()?;
        let existing = find_firewall_rules_with_prefix(PERSISTENT_KS_PREFIX);
        for name in &existing {
            let _ = session.remove_rule(name);
        }

        let mut added = 0usize;
        let mut errors = Vec::new();
        for target in persistent_targets {
            match add_persistent_ks_rules(&session, target) {
                Ok(n) => added += n,
                Err(e) => {
                    warn!(
                        "Persistent Kill-Switch target '{}' warning during re-engage: {e}; continuing with remaining targets",
                        target.app_id
                    );
                    errors.push(e);
                }
            }
        }
        if added == 0 && !errors.is_empty() {
            return Err(errors.join("; "));
        }
        info!("Re-engaged {added} persistent Kill-Switch firewall rule(s)");
        Ok(added)
    }

    /// Handle `ServiceRequest::SetKillSwitchState`.
    pub fn set_kill_switch_state(&mut self, req: &KillSwitchStateRequest) -> Result<String, String> {
        // ProxiFyre Inbound Allow + LAN/virtual-interface rules are managed strictly by
        // `ApplyInterceptorConfig` / `StopInterceptor` (never re-created with an empty
        // virtual-interface list during disconnected Kill-Switch reconciliation).
        if !req.block_inbound_interfaces.is_empty() {
            if let Err(err) =
                self.set_interface_inbound_block(&req.block_inbound_interfaces, true)
            {
                warn!("Best-effort interface inbound block warning during Kill-Switch update: {err}");
            }
        }

        if !req.block_active {
            if req.targets.is_empty() {
                self.clear_dynamic_filters();
            } else {
                // Connected state with Kill-Switch targets: atomically replace full blocks with
                // connected-state leak guards (non-loopback remote port 53 + all non-loopback
                // private/corporate/LAN/CGNAT/link-local/multicast/broadcast subnets) so apps
                // cannot bypass ProxiFyre (`dns.mode = "Direct"`, `bypassLan = true`).
                let (new_ids, guard_count) = match self.apply_dynamic_kill_switch_tx(
                    &req.targets,
                    &[],
                    DynamicBlockMode::ConnectedLeakGuard,
                    &req.blocked_loopback_ports,
                ) {
                    Ok(res) => res,
                    Err((rc, first_err)) if is_stale_engine_error(rc) => {
                        warn!("WFP engine session became stale ({first_err}); reopening dynamic WFP session");
                        self.reset_stale_engine();
                        self.apply_dynamic_kill_switch_tx(
                            &req.targets,
                            &[],
                            DynamicBlockMode::ConnectedLeakGuard,
                            &req.blocked_loopback_ports,
                        )
                        .map_err(|(_, e)| e)?
                    }
                    Err((_, e)) => {
                        // Fail-closed: `apply_dynamic_kill_switch_tx` aborted its WFP transaction,
                        // so existing `FullNonLoopback` filters and persistent firewall rules remain
                        // intact. Never clear filters or return `Ok` on a leak-guard error.
                        return Err(format!(
                            "Failed to install connected-state Kill-Switch leak guard (preserving fail-closed blocks): {e}"
                        ));
                    }
                };
                self.active_filter_ids = new_ids;
                self.full_block_active = false;
                if guard_count > 0 {
                    info!(
                        "Installed {guard_count} connected-state DNS53 + private/LAN/multicast Kill-Switch WFP filter(s)"
                    );
                }
            }
            delete_firewall_rules_with_prefix(PERSISTENT_KS_PREFIX);
            info!("Kill-Switch outbound blocks released (VPN + interceptor healthy)");
            return Ok("Kill-Switch outbound blocks released".to_string());
        }

        if req.targets.is_empty() && req.transient_targets.is_empty() {
            self.clear_dynamic_filters();
            delete_firewall_rules_with_prefix(PERSISTENT_KS_PREFIX);
            return Ok("Kill-Switch engaged (no targets)".to_string());
        }

        // Step 2: Atomically replace dynamic WFP filters inside a WFP transaction (retrying once
        // if BFE restarted and invalidated our cached dynamic session handle). Existing blocks stay
        // enforced if the transaction aborts — never fail-open!
        let (new_ids, dynamic_count) = match self.apply_dynamic_kill_switch_tx(
            &req.targets,
            &req.transient_targets,
            DynamicBlockMode::FullNonLoopback,
            &req.blocked_loopback_ports,
        ) {
            Ok(res) => res,
            Err((rc, first_err)) if is_stale_engine_error(rc) => {
                warn!("WFP engine session became stale ({first_err}); reopening dynamic WFP session");
                self.reset_stale_engine();
                self.apply_dynamic_kill_switch_tx(
                    &req.targets,
                    &req.transient_targets,
                    DynamicBlockMode::FullNonLoopback,
                    &req.blocked_loopback_ports,
                )
                .map_err(|(_, e)| e)?
            }
            Err((_, e)) => return Err(e),
        };
        self.active_filter_ids = new_ids;
        self.full_block_active = true;

        // Step 3: Reconcile opt-in persistent Windows Firewall rules (`Lark-Managed-KS-*`)
        // via in-process COM `INetFwPolicy2` / `INetFwRule3`.
        let mut persistent_count = 0usize;
        let mut persistent_errors = Vec::new();
        let has_persistent = req.targets.iter().any(|t| t.persistent);
        if has_persistent {
            let session = FwComSession::open()?;
            for name in find_firewall_rules_with_prefix(PERSISTENT_KS_PREFIX) {
                let _ = session.remove_rule(&name);
            }
            for target in &req.targets {
                if target.persistent {
                    match add_persistent_ks_rules(&session, target) {
                        Ok(n) => persistent_count += n,
                        Err(e) => {
                            warn!(
                                "Persistent Kill-Switch target '{}' warning: {e}; continuing with remaining targets",
                                target.app_id
                            );
                            persistent_errors.push(e);
                        }
                    }
                }
            }
        } else {
            delete_firewall_rules_with_prefix(PERSISTENT_KS_PREFIX);
        }

        if has_persistent && persistent_count == 0 && !persistent_errors.is_empty() {
            return Err(format!(
                "Kill-Switch installed {dynamic_count} dynamic WFP filter(s), but 0 persistent firewall rules: {}",
                persistent_errors.join("; ")
            ));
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
        ks_targets: &[KillSwitchTarget],
        transient_targets: &[KillSwitchTarget],
        mode: DynamicBlockMode,
        blocked_loopback_ports: &[u16],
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

        // Only real KS targets get `blocked_loopback_ports` (e.g. `vpn-standard` 10808);
        // transient reload-shielded non-KS apps are allowed to use `standard_port`.
        let tagged_targets: Vec<(&KillSwitchTarget, &[u16])> = ks_targets
            .iter()
            .map(|t| (t, blocked_loopback_ports))
            .chain(transient_targets.iter().map(|t| (t, &[][..])))
            .collect();

        let build_res: Result<(), String> = (|| {
            for old_id in &old_ids {
                let rc = unsafe { FwpmFilterDeleteById0(engine, *old_id) };
                if rc != 0 {
                    warn!("FwpmFilterDeleteById0({old_id}) inside tx returned 0x{rc:08X}");
                }
            }

            let mut permit_ids = Vec::new();
            // Permit both outbound and inbound loopback in both modes because ConnectedLeakGuard
            // also blocks inbound private/LAN/multicast layers.
            self.add_dynamic_loopback_permits(true, &mut permit_ids)?;

            for (target, target_blocked_ports) in tagged_targets {
                let effective_exes = resolve_effective_target_executables(target);
                let mut target_filters = 0usize;
                for exe in &effective_exes {
                    let trimmed = strip_extended_prefix(exe.trim());
                    if trimmed.is_empty() {
                        continue;
                    }
                    let lower = trimmed.to_lowercase();
                    if seen_dynamic.insert(lower) {
                        target_filters += self.add_dynamic_app_block(
                            trimmed,
                            &target.app_id,
                            mode,
                            target_blocked_ports,
                            &mut new_ids,
                        )?;
                    } else if Path::new(trimmed).exists() {
                        // Already covered by an identical executable filter in this transaction.
                        target_filters += 1;
                    }
                }
                if let Some(ref pfn) = target.package_family_name {
                    let pfn_trimmed = pfn.trim();
                    if !pfn_trimmed.is_empty() {
                        if seen_packages.insert(pfn_trimmed.to_ascii_lowercase()) {
                            target_filters += self.add_dynamic_package_block(
                                pfn_trimmed,
                                &target.app_id,
                                mode,
                                target_blocked_ports,
                                &mut new_ids,
                            )?;
                        } else if derive_package_sid_string(pfn_trimmed).is_some() {
                            target_filters += 1;
                        }
                    }
                }
                if target_filters == 0 {
                    match mode {
                        DynamicBlockMode::FullNonLoopback => {
                            warn!(
                                "Kill-Switch target '{}' produced 0 WFP filters (executables={}, pfn={:?}); continuing with remaining targets",
                                target.app_id,
                                effective_exes.len(),
                                target.package_family_name
                            );
                        }
                        DynamicBlockMode::ConnectedLeakGuard => {
                            warn!(
                                "Connected Kill-Switch guard target '{}' produced 0 WFP filters (executables={}, pfn={:?})",
                                target.app_id,
                                effective_exes.len(),
                                target.package_family_name
                            );
                        }
                    }
                }
                dynamic_count += target_filters;
            }

            if dynamic_count == 0 {
                if mode == DynamicBlockMode::FullNonLoopback {
                    return Err(
                        "Kill-Switch could not install any WFP block filters for the requested target(s)"
                            .to_string(),
                    );
                }
                // No connected-state guard filters needed; remove temporary loopback permits in tx.
                for pid in permit_ids {
                    let _ = unsafe { FwpmFilterDeleteById0(engine, pid) };
                }
            } else {
                let mut combined = permit_ids;
                combined.append(&mut new_ids);
                new_ids = combined;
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
        self.clear_proxifyre_inbound_wfp_filters();
        self.clear_interface_inbound_wfp_filters(None);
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

fn interface_alias_to_luid(alias: &str) -> Option<u64> {
    let trimmed = alias.trim();
    if trimmed.is_empty() {
        return None;
    }
    let wide = to_wide_null(trimmed);
    let mut luid: u64 = 0;
    let rc = unsafe { ConvertInterfaceAliasToLuid(PCWSTR(wide.as_ptr()), &mut luid) };
    if rc == 0 && luid != 0 {
        Some(luid)
    } else {
        None
    }
}

/// Checks via `INetFwPolicy2` whether Windows Defender Firewall is disabled on any currently
/// active network profile (Domain / Private / Public). Used to warn users when persistent
/// Windows Firewall Kill-Switch rules cannot enforce while Lark is closed.
pub fn is_any_active_firewall_profile_disabled() -> bool {
    let Ok(session) = FwComSession::open() else {
        return false;
    };
    let current_mask = match unsafe { session._policy.CurrentProfileTypes() } {
        Ok(mask) => mask,
        Err(_) => return false,
    };
    let profiles = [
        NET_FW_PROFILE2_DOMAIN,
        NET_FW_PROFILE2_PRIVATE,
        NET_FW_PROFILE2_PUBLIC,
    ];
    for profile in profiles {
        if (current_mask & profile.0) != 0 {
            match unsafe { session._policy.get_FirewallEnabled(profile) } {
                Ok(enabled) if enabled != VARIANT_TRUE => return true,
                _ => {}
            }
        }
    }
    false
}

fn strip_extended_prefix(path: &str) -> &str {
    let trimmed = path.trim().trim_matches('"').trim();
    trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed)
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

/// Enumerate concrete `.exe` binaries inside `C:\Program Files\WindowsApps\<pfn_prefix>_*_<pfn_pub>`
/// running as `SYSTEM`, so Desktop Bridge (`runFullTrust`) MSIX apps ALWAYS receive `ALE_APP_ID`
/// blocks even when non-elevated `lark.exe` lacked permissions to read `WindowsApps`.
fn enumerate_windows_apps_executables_for_pfn(pfn: &str) -> Vec<String> {
    let trimmed = pfn.trim();
    let Some((pfn_prefix, pfn_pub)) = trimmed.rsplit_once('_') else {
        return Vec::new();
    };
    if pfn_prefix.is_empty()
        || pfn_pub.is_empty()
        || !pfn_prefix
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        || !pfn_pub.chars().all(|c| c.is_ascii_alphanumeric())
    {
        return Vec::new();
    }

    let mut roots = vec![PathBuf::from(r"C:\Program Files\WindowsApps")];
    if let Ok(pf) = std::env::var("ProgramFiles") {
        let candidate = PathBuf::from(pf.trim()).join("WindowsApps");
        if !roots
            .iter()
            .any(|r| r.to_string_lossy().eq_ignore_ascii_case(&candidate.to_string_lossy()))
        {
            roots.push(candidate);
        }
    }

    let expected_prefix = format!("{}_", pfn_prefix.to_ascii_lowercase());
    let expected_suffix = format!("_{}", pfn_pub.to_ascii_lowercase());
    let mut discovered = Vec::new();

    for root in roots {
        if !root.exists() || path_has_reparse_point(&root).unwrap_or(true) {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            if discovered.len() >= WINDOWS_APPS_MAX_EXES {
                break;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_dir() || ft.is_symlink() {
                continue;
            }
            let folder_name = entry.file_name();
            let Some(name_str) = folder_name.to_str() else {
                continue;
            };
            let lower_name = name_str.to_ascii_lowercase();
            if !lower_name.starts_with(&expected_prefix)
                || !lower_name.ends_with(&expected_suffix)
            {
                continue;
            }
            let pkg_dir = entry.path();
            if path_has_reparse_point(&pkg_dir).unwrap_or(true) {
                continue;
            }
            collect_exes_bfs(
                &pkg_dir,
                WINDOWS_APPS_MAX_DEPTH,
                WINDOWS_APPS_MAX_EXES,
                &mut discovered,
            );
        }
    }

    discovered
}

fn collect_exes_bfs(
    root: &Path,
    max_depth: usize,
    max_total: usize,
    out: &mut Vec<String>,
) {
    let mut queue = VecDeque::new();
    queue.push_back((root.to_path_buf(), 0usize));

    while let Some((dir, depth)) = queue.pop_front() {
        if out.len() >= max_total {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut subdirs = Vec::new();
        for entry in entries.flatten() {
            if out.len() >= max_total {
                break;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if path_has_reparse_point(&path).unwrap_or(true) {
                continue;
            }
            if ft.is_file() {
                let is_exe = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("exe"));
                if is_exe {
                    if let Some(s) = path.to_str() {
                        out.push(s.to_string());
                    }
                }
            } else if ft.is_dir() && depth < max_depth {
                subdirs.push(path);
            }
        }
        for sub in subdirs {
            queue.push_back((sub, depth + 1));
        }
    }
}

fn resolve_effective_target_executables(target: &KillSwitchTarget) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for raw in &target.executable_paths {
        let clean = strip_extended_prefix(raw);
        if !clean.is_empty() && seen.insert(clean.to_lowercase()) {
            out.push(clean.to_string());
        }
    }

    if let Some(ref pfn) = target.package_family_name {
        for discovered in enumerate_windows_apps_executables_for_pfn(pfn) {
            let clean = strip_extended_prefix(&discovered);
            if !clean.is_empty() && seen.insert(clean.to_lowercase()) {
                out.push(clean.to_string());
            }
        }
    }

    out
}

/// RAII COM initialization guard (`CoUninitialize` only when `S_OK` or `S_FALSE`).
struct ComGuard {
    should_uninit: bool,
}

impl ComGuard {
    fn init() -> Result<Self, String> {
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr == S_OK || hr == S_FALSE {
            Ok(Self {
                should_uninit: true,
            })
        } else if hr == RPC_E_CHANGED_MODE {
            Ok(Self {
                should_uninit: false,
            })
        } else {
            Err(format!("CoInitializeEx failed: 0x{:08X}", hr.0 as u32))
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe {
                CoUninitialize();
            }
        }
    }
}

/// In-process Windows Firewall COM session (`INetFwPolicy2` / `INetFwRules`).
/// Field order ensures `rules` and `_policy` drop (`Release()`) BEFORE `_com` calls `CoUninitialize()`.
struct FwComSession {
    rules: INetFwRules,
    _policy: INetFwPolicy2,
    _com: ComGuard,
}

impl FwComSession {
    fn open() -> Result<Self, String> {
        let com = ComGuard::init()?;
        let policy: INetFwPolicy2 =
            unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }
                .map_err(|e| format!("CoCreateInstance(NetFwPolicy2) failed: {e}"))?;
        let rules = unsafe { policy.Rules() }
            .map_err(|e| format!("INetFwPolicy2::Rules() failed: {e}"))?;
        Ok(Self {
            rules,
            _policy: policy,
            _com: com,
        })
    }

    fn remove_rule(&self, rule_name: &str) -> bool {
        const HRESULT_FILE_NOT_FOUND: u32 = 0x8007_0002;
        const HRESULT_NOT_FOUND: u32 = 0x8007_0490;
        let name_bstr = BSTR::from(rule_name);
        match unsafe { self.rules.Remove(&name_bstr) } {
            Ok(()) => true,
            Err(e) => {
                let code = e.code().0 as u32;
                if code != HRESULT_FILE_NOT_FOUND && code != HRESULT_NOT_FOUND {
                    warn!("INetFwRules::Remove('{rule_name}') failed: {e}");
                }
                false
            }
        }
    }

    fn remove_all_by_exact_name(&self, rule_name: &str) {
        let count = find_firewall_rules_with_prefix(rule_name)
            .into_iter()
            .filter(|n| n == rule_name)
            .count();
        for _ in 0..count.max(1) {
            let _ = self.remove_rule(rule_name);
        }
    }

    fn add_program_allow_rule(
        &self,
        rule_name: &str,
        program_path: &str,
        protocol: i32,
        remote_ranges: &str,
    ) -> Result<(), String> {
        let rule: INetFwRule = unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| format!("CoCreateInstance(NetFwRule) failed: {e}"))?;
        let name_bstr = BSTR::from(rule_name);
        let app_bstr = BSTR::from(program_path);
        let remote_bstr = BSTR::from(remote_ranges);
        unsafe {
            rule.SetName(&name_bstr)
                .map_err(|e| format!("INetFwRule::SetName('{rule_name}') failed: {e}"))?;
            rule.SetApplicationName(&app_bstr).map_err(|e| {
                format!("INetFwRule::SetApplicationName('{program_path}') failed: {e}")
            })?;
            rule.SetProtocol(protocol)
                .map_err(|e| format!("INetFwRule::SetProtocol failed: {e}"))?;
            rule.SetDirection(NET_FW_RULE_DIR_IN)
                .map_err(|e| format!("INetFwRule::SetDirection failed: {e}"))?;
            rule.SetAction(NET_FW_ACTION_ALLOW)
                .map_err(|e| format!("INetFwRule::SetAction failed: {e}"))?;
            rule.SetRemoteAddresses(&remote_bstr)
                .map_err(|e| format!("INetFwRule::SetRemoteAddresses failed: {e}"))?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)
                .map_err(|e| format!("INetFwRule::SetProfiles failed: {e}"))?;
            rule.SetEnabled(VARIANT_TRUE)
                .map_err(|e| format!("INetFwRule::SetEnabled failed: {e}"))?;
            self.rules
                .Add(&rule)
                .map_err(|e| format!("INetFwRules::Add('{rule_name}') failed: {e}"))?;
        }
        Ok(())
    }

    fn add_program_interface_inbound_block_rule(
        &self,
        rule_name: &str,
        program_path: &str,
        alias: &str,
    ) -> Result<(), String> {
        let rule: INetFwRule = unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| format!("CoCreateInstance(NetFwRule) failed: {e}"))?;

        let psa = unsafe { SafeArrayCreateVector(VT_VARIANT, 0, 1) };
        if psa.is_null() {
            return Err("SafeArrayCreateVector(VT_VARIANT) returned null".to_string());
        }

        let elem_var = VARIANT::from(BSTR::from(alias));
        let index: i32 = 0;
        let put_res = unsafe {
            SafeArrayPutElement(
                psa,
                &index,
                (&elem_var as *const VARIANT).cast::<c_void>(),
            )
        };
        drop(elem_var);
        if let Err(e) = put_res {
            let _ = unsafe { SafeArrayDestroy(psa) };
            return Err(format!(
                "SafeArrayPutElement(interface='{alias}') failed: {e}"
            ));
        }

        let mut raw_array_var = *VARIANT::default().as_raw();
        raw_array_var.Anonymous.Anonymous.vt = VT_ARRAY.0 | VT_VARIANT.0;
        raw_array_var.Anonymous.Anonymous.Anonymous.parray = psa.cast();
        let array_var = unsafe { VARIANT::from_raw(raw_array_var) };

        let name_bstr = BSTR::from(rule_name);
        let app_bstr = BSTR::from(program_path);
        let cfg_res = (|| -> Result<(), String> {
            unsafe {
                rule.SetName(&name_bstr)
                    .map_err(|e| format!("INetFwRule::SetName('{rule_name}') failed: {e}"))?;
                rule.SetApplicationName(&app_bstr).map_err(|e| {
                    format!("INetFwRule::SetApplicationName('{program_path}') failed: {e}")
                })?;
                rule.SetProtocol(NET_FW_IP_PROTOCOL_ANY.0)
                    .map_err(|e| format!("INetFwRule::SetProtocol failed: {e}"))?;
                rule.SetDirection(NET_FW_RULE_DIR_IN)
                    .map_err(|e| format!("INetFwRule::SetDirection failed: {e}"))?;
                rule.SetAction(NET_FW_ACTION_BLOCK)
                    .map_err(|e| format!("INetFwRule::SetAction failed: {e}"))?;
                rule.SetInterfaces(&array_var).map_err(|e| {
                    format!("INetFwRule::SetInterfaces('{alias}') failed: {e}")
                })?;
                rule.SetProfiles(NET_FW_PROFILE2_ALL.0)
                    .map_err(|e| format!("INetFwRule::SetProfiles failed: {e}"))?;
                rule.SetEnabled(VARIANT_TRUE)
                    .map_err(|e| format!("INetFwRule::SetEnabled failed: {e}"))?;
                self.rules
                    .Add(&rule)
                    .map_err(|e| format!("INetFwRules::Add('{rule_name}') failed: {e}"))?;
            }
            Ok(())
        })();

        drop(array_var);
        cfg_res
    }

    fn add_program_ks_block_rule(
        &self,
        rule_name: &str,
        program_path: &str,
        direction: NET_FW_RULE_DIRECTION,
        remote_ranges: &str,
    ) -> Result<(), String> {
        let rule: INetFwRule = unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| format!("CoCreateInstance(NetFwRule) failed: {e}"))?;
        let name_bstr = BSTR::from(rule_name);
        let app_bstr = BSTR::from(program_path);
        let remote_bstr = BSTR::from(remote_ranges);
        unsafe {
            rule.SetName(&name_bstr)
                .map_err(|e| format!("INetFwRule::SetName('{rule_name}') failed: {e}"))?;
            rule.SetApplicationName(&app_bstr).map_err(|e| {
                format!("INetFwRule::SetApplicationName('{program_path}') failed: {e}")
            })?;
            rule.SetProtocol(NET_FW_IP_PROTOCOL_ANY.0)
                .map_err(|e| format!("INetFwRule::SetProtocol failed: {e}"))?;
            rule.SetDirection(direction)
                .map_err(|e| format!("INetFwRule::SetDirection failed: {e}"))?;
            rule.SetAction(NET_FW_ACTION_BLOCK)
                .map_err(|e| format!("INetFwRule::SetAction failed: {e}"))?;
            rule.SetRemoteAddresses(&remote_bstr)
                .map_err(|e| format!("INetFwRule::SetRemoteAddresses failed: {e}"))?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)
                .map_err(|e| format!("INetFwRule::SetProfiles failed: {e}"))?;
            rule.SetEnabled(VARIANT_TRUE)
                .map_err(|e| format!("INetFwRule::SetEnabled failed: {e}"))?;
            self.rules
                .Add(&rule)
                .map_err(|e| format!("INetFwRules::Add('{rule_name}') failed: {e}"))?;
        }
        Ok(())
    }

    fn add_msix_ks_block_rule(
        &self,
        rule_name: &str,
        package_sid: &str,
        direction: NET_FW_RULE_DIRECTION,
        remote_ranges: &str,
    ) -> Result<(), String> {
        let rule: INetFwRule = unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| format!("CoCreateInstance(NetFwRule) failed: {e}"))?;
        let rule3: INetFwRule3 = rule
            .cast::<INetFwRule3>()
            .map_err(|e| format!("INetFwRule::cast::<INetFwRule3>() failed: {e}"))?;
        let name_bstr = BSTR::from(rule_name);
        let sid_bstr = BSTR::from(package_sid);
        let remote_bstr = BSTR::from(remote_ranges);
        unsafe {
            rule3
                .SetName(&name_bstr)
                .map_err(|e| format!("INetFwRule3::SetName('{rule_name}') failed: {e}"))?;
            rule3
                .SetLocalAppPackageId(&sid_bstr)
                .map_err(|e| format!("INetFwRule3::SetLocalAppPackageId('{package_sid}') failed: {e}"))?;
            rule3
                .SetProtocol(NET_FW_IP_PROTOCOL_ANY.0)
                .map_err(|e| format!("INetFwRule3::SetProtocol failed: {e}"))?;
            rule3
                .SetDirection(direction)
                .map_err(|e| format!("INetFwRule3::SetDirection failed: {e}"))?;
            rule3
                .SetAction(NET_FW_ACTION_BLOCK)
                .map_err(|e| format!("INetFwRule3::SetAction failed: {e}"))?;
            rule3
                .SetRemoteAddresses(&remote_bstr)
                .map_err(|e| format!("INetFwRule3::SetRemoteAddresses failed: {e}"))?;
            rule3
                .SetProfiles(NET_FW_PROFILE2_ALL.0)
                .map_err(|e| format!("INetFwRule3::SetProfiles failed: {e}"))?;
            rule3
                .SetEnabled(VARIANT_TRUE)
                .map_err(|e| format!("INetFwRule3::SetEnabled failed: {e}"))?;
            self.rules
                .Add(&rule)
                .map_err(|e| format!("INetFwRules::Add('{rule_name}') failed: {e}"))?;
        }
        Ok(())
    }

    fn add_interface_inbound_block_rule(
        &self,
        rule_name: &str,
        alias: &str,
    ) -> Result<(), String> {
        let rule: INetFwRule = unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER) }
            .map_err(|e| format!("CoCreateInstance(NetFwRule) failed: {e}"))?;

        let psa = unsafe { SafeArrayCreateVector(VT_VARIANT, 0, 1) };
        if psa.is_null() {
            return Err("SafeArrayCreateVector(VT_VARIANT) returned null".to_string());
        }

        let elem_var = VARIANT::from(BSTR::from(alias));

        let index: i32 = 0;
        let put_res = unsafe {
            SafeArrayPutElement(
                psa,
                &index,
                (&elem_var as *const VARIANT).cast::<c_void>(),
            )
        };
        drop(elem_var);
        if let Err(e) = put_res {
            let _ = unsafe { SafeArrayDestroy(psa) };
            return Err(format!(
                "SafeArrayPutElement(interface='{alias}') failed: {e}"
            ));
        }

        let mut raw_array_var = *VARIANT::default().as_raw();
        raw_array_var.Anonymous.Anonymous.vt = VT_ARRAY.0 | VT_VARIANT.0;
        raw_array_var.Anonymous.Anonymous.Anonymous.parray = psa.cast();
        let array_var = unsafe { VARIANT::from_raw(raw_array_var) };

        let name_bstr = BSTR::from(rule_name);
        let cfg_res = (|| -> Result<(), String> {
            unsafe {
                rule.SetName(&name_bstr)
                    .map_err(|e| format!("INetFwRule::SetName('{rule_name}') failed: {e}"))?;
                rule.SetProtocol(NET_FW_IP_PROTOCOL_ANY.0)
                    .map_err(|e| format!("INetFwRule::SetProtocol failed: {e}"))?;
                rule.SetDirection(NET_FW_RULE_DIR_IN)
                    .map_err(|e| format!("INetFwRule::SetDirection failed: {e}"))?;
                rule.SetAction(NET_FW_ACTION_BLOCK)
                    .map_err(|e| format!("INetFwRule::SetAction failed: {e}"))?;
                rule.SetInterfaces(&array_var).map_err(|e| {
                    format!("INetFwRule::SetInterfaces('{alias}') failed: {e}")
                })?;
                rule.SetProfiles(NET_FW_PROFILE2_ALL.0)
                    .map_err(|e| format!("INetFwRule::SetProfiles failed: {e}"))?;
                rule.SetEnabled(VARIANT_TRUE)
                    .map_err(|e| format!("INetFwRule::SetEnabled failed: {e}"))?;
                self.rules
                    .Add(&rule)
                    .map_err(|e| format!("INetFwRules::Add('{rule_name}') failed: {e}"))?;
            }
            Ok(())
        })();

        // Dropping `array_var` invokes `VariantClear`, destroying `psa` safely.
        drop(array_var);
        cfg_res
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

fn add_persistent_ks_rules(
    session: &FwComSession,
    target: &KillSwitchTarget,
) -> Result<usize, String> {
    let token = sanitize_rule_token(&target.app_id);
    let effective_exes = resolve_effective_target_executables(target);
    let mut added = 0usize;

    for (idx, raw_exe) in effective_exes.iter().enumerate() {
        let exe = strip_extended_prefix(raw_exe.trim());
        if exe.is_empty() || !Path::new(exe).exists() {
            continue;
        }
        validate_safe_path(exe)?;

        let rule_v4 = format!("{PERSISTENT_KS_PREFIX}{token}-{idx}-V4");
        let rule_v6 = format!("{PERSISTENT_KS_PREFIX}{token}-{idx}-V6");
        let rule_in_v4 = format!("{PERSISTENT_KS_PREFIX}{token}-{idx}-In-V4");
        let rule_in_v6 = format!("{PERSISTENT_KS_PREFIX}{token}-{idx}-In-V6");

        session.add_program_ks_block_rule(
            &rule_v4,
            exe,
            NET_FW_RULE_DIR_OUT,
            NON_LOOPBACK_V4_RANGES,
        )?;
        added += 1;

        session.add_program_ks_block_rule(
            &rule_v6,
            exe,
            NET_FW_RULE_DIR_OUT,
            NON_LOOPBACK_V6_RANGES,
        )?;
        added += 1;

        session.add_program_ks_block_rule(
            &rule_in_v4,
            exe,
            NET_FW_RULE_DIR_IN,
            NON_LOOPBACK_V4_RANGES,
        )?;
        added += 1;

        session.add_program_ks_block_rule(
            &rule_in_v6,
            exe,
            NET_FW_RULE_DIR_IN,
            NON_LOOPBACK_V6_RANGES,
        )?;
        added += 1;
    }

    if let Some(ref pfn) = target.package_family_name {
        if let Some(pkg_sid) = derive_package_sid_string(pfn) {
            let rule_v4 = format!("{PERSISTENT_KS_PREFIX}{token}-MSIX-V4");
            let rule_v6 = format!("{PERSISTENT_KS_PREFIX}{token}-MSIX-V6");
            let rule_in_v4 = format!("{PERSISTENT_KS_PREFIX}{token}-MSIX-In-V4");
            let rule_in_v6 = format!("{PERSISTENT_KS_PREFIX}{token}-MSIX-In-V6");

            session.add_msix_ks_block_rule(
                &rule_v4,
                &pkg_sid,
                NET_FW_RULE_DIR_OUT,
                NON_LOOPBACK_V4_RANGES,
            )?;
            added += 1;
            session.add_msix_ks_block_rule(
                &rule_v6,
                &pkg_sid,
                NET_FW_RULE_DIR_OUT,
                NON_LOOPBACK_V6_RANGES,
            )?;
            added += 1;
            session.add_msix_ks_block_rule(
                &rule_in_v4,
                &pkg_sid,
                NET_FW_RULE_DIR_IN,
                NON_LOOPBACK_V4_RANGES,
            )?;
            added += 1;
            session.add_msix_ks_block_rule(
                &rule_in_v6,
                &pkg_sid,
                NET_FW_RULE_DIR_IN,
                NON_LOOPBACK_V6_RANGES,
            )?;
            added += 1;
        }
    }

    if added == 0 {
        return Err(format!(
            "Persistent Kill-Switch target '{}' produced 0 firewall rules (no valid executable or AppContainer SID)",
            target.app_id
        ));
    }

    Ok(added)
}

/// Locale-independent discovery of Windows Defender Firewall rule names starting with `prefix`
/// by inspecting the read-only FirewallRules registry store.
fn find_firewall_rules_with_prefix(prefix: &str) -> Vec<String> {
    let Ok(key) = open_hklm(FIREWALL_RULES_REG_SUBKEY, KEY_READ) else {
        return Vec::new();
    };

    let mut matched = Vec::new();
    let mut index: u32 = 0;
    // Max Win32 registry value name length is 16,383 UTF-16 chars (+1 NUL = 16,384).
    let mut name_buf = vec![0u16; 16_384];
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
                    matched.push(rule_name.to_string());
                    break;
                }
            }
        }
    }

    matched
}

fn delete_firewall_rules_with_prefix(prefix: &str) -> usize {
    let rules = find_firewall_rules_with_prefix(prefix);
    if rules.is_empty() {
        return 0;
    }
    match FwComSession::open() {
        Ok(session) => {
            let mut removed = 0usize;
            for rule_name in &rules {
                if session.remove_rule(rule_name) {
                    removed += 1;
                }
            }
            removed
        }
        Err(e) => {
            warn!("Failed to open COM firewall policy session for rule cleanup ('{prefix}'): {e}");
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_valid_appcontainer_sid_for_msix_pfn() {
        let sid = derive_package_sid_string("Microsoft.WindowsCalculator_8wekyb3d8bbwe");
        assert!(
            sid.as_deref().is_some_and(|s| s.starts_with("S-1-15-2-")),
            "expected AppContainer SID S-1-15-2-..., got: {sid:?}"
        );
    }

    #[test]
    fn com_firewall_session_opens_cleanly_and_strips_extended_prefixes() {
        assert_eq!(
            strip_extended_prefix(r#" "\\?\C:\Program Files\App\app.exe" "#),
            r"C:\Program Files\App\app.exe"
        );
        // Opening INetFwPolicy2 for read/inspection works even non-elevated.
        let session = FwComSession::open();
        assert!(session.is_ok(), "FwComSession::open failed: {:?}", session.err());
        let _ = is_any_active_firewall_profile_disabled();
        assert!(WFP_WEIGHT_KS_BLOCK < WFP_WEIGHT_LOOPBACK_PERMIT);
        assert!(WFP_WEIGHT_LOOPBACK_PERMIT < WFP_WEIGHT_KS_LOOPBACK_PORT_BLOCK);
        assert!(WFP_WEIGHT_KS_LOOPBACK_PORT_BLOCK <= 15);
        assert_ne!(LARK_WFP_SUBLAYER_GUID, LARK_WFP_INBOUND_SUBLAYER_GUID);
        assert!(
            interface_alias_to_luid("Loopback Pseudo-Interface 1").is_some(),
            "ConvertInterfaceAliasToLuid should resolve Windows loopback interface"
        );
    }

    #[test]
    fn proxifyre_inbound_remote_allowlist_excludes_all_private_lan_cgnat_and_link_local_ips() {
        use std::net::Ipv4Addr;

        let allowed_v4_ranges: Vec<(u32, u32)> = PROXIFYRE_ALLOWED_INBOUND_REMOTES
            .split(',')
            .filter_map(|part| {
                let (lo, hi) = part.split_once('-')?;
                let a = u32::from(lo.parse::<Ipv4Addr>().ok()?);
                let b = u32::from(hi.parse::<Ipv4Addr>().ok()?);
                assert!(a <= b, "inverted IPv4 range: {part}");
                Some((a, b))
            })
            .collect();
        assert_eq!(allowed_v4_ranges.len(), 6);

        let is_allowed_v4 = |ip: Ipv4Addr| -> bool {
            let n = u32::from(ip);
            allowed_v4_ranges.iter().any(|&(lo, hi)| n >= lo && n <= hi)
        };

        // Loopback + public internet target IPs (used by ProxiFyre socket redirection) MUST be allowed:
        for allowed_ip in [
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(77, 88, 8, 8),
            Ipv4Addr::new(140, 82, 121, 4),
            Ipv4Addr::new(223, 255, 255, 254),
        ] {
            assert!(is_allowed_v4(allowed_ip), "expected {allowed_ip} to be allowed");
        }

        // All RFC1918 LAN, CGNAT/Tailscale, Link-Local, 0.0.0.0/8, and Multicast/Broadcast MUST be excluded:
        for blocked_ip in [
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 255, 255, 254),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(100, 100, 100, 100),
            Ipv4Addr::new(169, 254, 1, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(172, 31, 255, 254),
            Ipv4Addr::new(192, 168, 0, 1),
            Ipv4Addr::new(192, 168, 1, 100),
            Ipv4Addr::new(224, 0, 0, 251),
            Ipv4Addr::new(255, 255, 255, 255),
        ] {
            assert!(
                !is_allowed_v4(blocked_ip),
                "private/LAN/CGNAT/multicast IP {blocked_ip} must NOT be in PROXIFYRE_ALLOWED_INBOUND_REMOTES"
            );
        }
        assert!(PROXIFYRE_BLOCKED_LAN_REMOTES.contains("LocalSubnet"));
    }

    #[test]
    fn connected_kill_switch_blocked_subnets_cover_private_lan_cgnat_multicast_and_exclude_loopback_and_public() {
        use std::net::{Ipv4Addr, Ipv6Addr};

        let is_v4_blocked = |ip: Ipv4Addr| -> bool {
            let n = u32::from(ip);
            CONNECTED_KS_BLOCKED_V4_SUBNETS
                .iter()
                .any(|&(addr, mask, _)| (n & mask) == addr)
        };

        // Private RFC1918, CGNAT, link-local, 0/8, multicast and broadcast MUST be blocked:
        for ip in [
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 10, 0, 53),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(100, 127, 255, 254),
            Ipv4Addr::new(169, 254, 1, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(172, 31, 255, 254),
            Ipv4Addr::new(192, 168, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(224, 0, 0, 251), // mDNS
            Ipv4Addr::new(239, 255, 255, 250), // SSDP
            Ipv4Addr::new(255, 255, 255, 255),
        ] {
            assert!(is_v4_blocked(ip), "expected IPv4 {ip} to be blocked in connected Kill-Switch");
        }

        // Loopback and public internet IPs MUST NOT be blocked by the LAN subnet table:
        for ip in [
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(127, 0, 0, 53),
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(198, 51, 100, 7),
            Ipv4Addr::new(100, 63, 255, 255),
            Ipv4Addr::new(100, 128, 0, 1),
            Ipv4Addr::new(172, 15, 255, 255),
            Ipv4Addr::new(172, 32, 0, 1),
            Ipv4Addr::new(223, 255, 255, 254),
        ] {
            assert!(!is_v4_blocked(ip), "expected IPv4 {ip} to remain permitted");
        }

        let is_v6_blocked = |ip: Ipv6Addr| -> bool {
            let n = u128::from(ip);
            CONNECTED_KS_BLOCKED_V6_SUBNETS.iter().any(|&(bytes, prefix_len, _)| {
                let net = u128::from_be_bytes(bytes);
                let mask = if prefix_len == 0 {
                    0u128
                } else if prefix_len >= 128 {
                    !0u128
                } else {
                    !0u128 << (128 - u32::from(prefix_len))
                };
                (n & mask) == (net & mask)
            })
        };

        for ip6 in [
            Ipv6Addr::UNSPECIFIED,
            "fc00::1".parse::<Ipv6Addr>().unwrap(),
            "fd12:3456:789a::1".parse::<Ipv6Addr>().unwrap(),
            "fe80::1".parse::<Ipv6Addr>().unwrap(),
            "ff02::fb".parse::<Ipv6Addr>().unwrap(),
        ] {
            assert!(is_v6_blocked(ip6), "expected IPv6 {ip6} to be blocked");
        }
        for ip6 in [
            Ipv6Addr::LOCALHOST,
            "2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap(),
            "2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap(),
        ] {
            assert!(!is_v6_blocked(ip6), "expected IPv6 {ip6} to remain permitted");
        }
    }
}
