//! Minimal raw Win32 FFI bindings and RAII guards for WFP, AppContainer SIDs, and interface LUIDs.
//! Wraps engine handles, `FWP_BYTE_BLOB` app IDs, and derived SIDs with deterministic `Drop` cleanup.

use std::ffi::c_void;

use windows::core::PCWSTR;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0, FWPM_SESSION0, FWP_BYTE_BLOB,
};
use windows::Win32::Security::SID;

use crate::error::{ServiceError, ServiceResult};
use crate::registry::to_wide_null;

// `FwpmEngineOpen0` is gated behind `Win32_System_Rpc` in `windows = "0.58"` solely for the
// optional `authIdentity` parameter (always NULL for local BFE sessions).
#[link(name = "fwpuclnt")]
extern "system" {
    pub(super) fn FwpmEngineOpen0(
        server_name: PCWSTR,
        authn_service: u32,
        auth_identity: *const c_void,
        session: *const FWPM_SESSION0,
        engine_handle: *mut HANDLE,
    ) -> u32;
}

#[link(name = "userenv")]
extern "system" {
    pub(super) fn DeriveAppContainerSidFromAppContainerName(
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

const FWP_E_SESSION_ABORTED: u32 = 0x8032_001D;
const RPC_S_SERVER_UNAVAILABLE: u32 = 0x0000_06BA;
const ERROR_INVALID_HANDLE_CODE: u32 = 6;

pub(super) fn is_stale_engine_error(rc: u32) -> bool {
    matches!(
        rc,
        FWP_E_SESSION_ABORTED | RPC_S_SERVER_UNAVAILABLE | ERROR_INVALID_HANDLE_CODE
    )
}

/// RAII guard for AppContainer `SID` allocated by `DeriveAppContainerSidFromAppContainerName`.
pub(super) struct AppContainerSidGuard(pub(super) *mut SID);

impl Drop for AppContainerSidGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `DeriveAppContainerSidFromAppContainerName`.
            unsafe {
                let _ = FreeSid(self.0.cast::<c_void>());
            }
        }
    }
}

/// RAII wrapper for a dynamic WFP engine handle (`FwpmEngineClose0` on drop).
pub(super) struct WfpEngineHandle(pub(super) HANDLE);

// SAFETY: WFP engine handles are thread-safe kernel handles exclusively mutated behind a `Mutex`.
unsafe impl Send for WfpEngineHandle {}

impl Drop for WfpEngineHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            // SAFETY: `self.0` is an owned WFP engine handle opened by `FwpmEngineOpen0`.
            unsafe {
                let _ = FwpmEngineClose0(self.0);
            }
        }
    }
}

/// RAII guard for WFP-allocated `FWP_BYTE_BLOB` returned by `FwpmGetAppIdFromFileName0`.
pub(super) struct WfpAppIdBlob(pub(super) *mut FWP_BYTE_BLOB);

impl WfpAppIdBlob {
    pub(super) fn from_path(clean_path: &str) -> ServiceResult<Self> {
        let wide_path = to_wide_null(clean_path);
        let mut raw_blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        // SAFETY: `wide_path` is null-terminated UTF-16 and `raw_blob` is immediately wrapped in RAII.
        let rc = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wide_path.as_ptr()), &mut raw_blob) };
        if rc != 0 || raw_blob.is_null() {
            return Err(ServiceError::Wfp(format!(
                "FwpmGetAppIdFromFileName0('{clean_path}') failed: 0x{rc:08X}"
            )));
        }
        Ok(Self(raw_blob))
    }
}

impl Drop for WfpAppIdBlob {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let mut ptr = self.0.cast::<c_void>();
            // SAFETY: `self.0` was allocated by `FwpmGetAppIdFromFileName0`.
            unsafe {
                FwpmFreeMemory0(&mut ptr);
            }
        }
    }
}

pub(crate) fn interface_alias_to_luid(alias: &str) -> Option<u64> {
    let trimmed = alias.trim();
    if trimmed.is_empty() {
        return None;
    }
    let wide = to_wide_null(trimmed);
    let mut luid: u64 = 0;
    // SAFETY: `wide` is null-terminated UTF-16 valid for the call and `&mut luid` is writable.
    let rc = unsafe { ConvertInterfaceAliasToLuid(PCWSTR(wide.as_ptr()), &mut luid) };
    (rc == 0 && luid != 0).then_some(luid)
}
