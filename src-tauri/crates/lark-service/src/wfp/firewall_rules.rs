//! Persistent `Lark-Managed-KS-*` Windows Firewall rule reconciliation and registry lookup.
//! Derives AppContainer package SIDs and manages non-loopback V4/V6 inbound and outbound blocks.

use std::ffi::c_void;
use std::path::Path;

use lark_ipc::KillSwitchTarget;
use tracing::{info, warn};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HLOCAL};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    NET_FW_RULE_DIRECTION, NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT,
};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{PSID, SID};
use windows::Win32::System::Registry::{RegEnumValueW, KEY_READ, REG_SZ};

use crate::error::{ServiceError, ServiceResult};
use crate::registry::{open_hklm, to_wide_null};
use crate::secure_fs::strip_extended_prefix;
use crate::win32_guards::LocalMemGuard;

use super::constants::{
    FIREWALL_RULES_REG_SUBKEY, FIREWALL_RULE_NAME_PREFIX, NON_LOOPBACK_V4_RANGES, NON_LOOPBACK_V6_RANGES,
    PERSISTENT_KILL_SWITCH_PREFIX,
};
use super::ffi::{AppContainerSidGuard, DeriveAppContainerSidFromAppContainerName};
use super::firewall_com::FwComSession;
use super::target_paths::{resolve_effective_target_executables, sanitize_rule_token, validate_executable_path};
use super::WfpManager;

const MAX_FIREWALL_RULE_NAME_BUF_LEN: usize = 16_384;
const INITIAL_FIREWALL_RULE_DATA_BUF_LEN: usize = 4096;
const MAX_FIREWALL_RULE_DATA_BUF_LEN: u32 = 256 * 1024;

struct KillSwitchRuleDimension {
    direction: NET_FW_RULE_DIRECTION,
    remote_ranges: &'static str,
    suffix: &'static str,
}

const KILL_SWITCH_RULE_DIMENSIONS: &[KillSwitchRuleDimension] = &[
    KillSwitchRuleDimension {
        direction: NET_FW_RULE_DIR_OUT,
        remote_ranges: NON_LOOPBACK_V4_RANGES,
        suffix: "V4",
    },
    KillSwitchRuleDimension {
        direction: NET_FW_RULE_DIR_OUT,
        remote_ranges: NON_LOOPBACK_V6_RANGES,
        suffix: "V6",
    },
    KillSwitchRuleDimension {
        direction: NET_FW_RULE_DIR_IN,
        remote_ranges: NON_LOOPBACK_V4_RANGES,
        suffix: "In-V4",
    },
    KillSwitchRuleDimension {
        direction: NET_FW_RULE_DIR_IN,
        remote_ranges: NON_LOOPBACK_V6_RANGES,
        suffix: "In-V6",
    },
];

struct PersistentApplyReport {
    added: usize,
    errors: Vec<String>,
}

impl WfpManager {
    /// Re-engage persistent Windows Firewall Kill-Switch rules during startup crash recovery,
    /// service shutdown, or emergency client-crash recovery.
    pub fn reengage_persistent_rules(targets: &[KillSwitchTarget]) -> ServiceResult<usize> {
        let persistent_targets: Vec<&KillSwitchTarget> = targets.iter().filter(|t| t.persistent).collect();
        if persistent_targets.is_empty() {
            return Ok(0);
        }

        let report = apply_persistent_targets(&persistent_targets)?;
        if report.added == 0 && !report.errors.is_empty() {
            return Err(ServiceError::Firewall(report.errors.join("; ")));
        }
        info!("Re-engaged {} persistent Kill-Switch firewall rule(s)", report.added);
        Ok(report.added)
    }
}

pub(crate) fn derive_package_sid_string(package_family_name: &str) -> Option<String> {
    let pfn = package_family_name.trim();
    if pfn.is_empty() {
        return None;
    }
    let pfn_w = to_wide_null(pfn);
    let mut sid_ptr: *mut SID = std::ptr::null_mut();
    // SAFETY: `pfn_w` is null-terminated UTF-16 and `sid_ptr` is immediately wrapped in RAII.
    let hr = unsafe { DeriveAppContainerSidFromAppContainerName(PCWSTR(pfn_w.as_ptr()), &mut sid_ptr) };
    if hr < 0 || sid_ptr.is_null() {
        warn!("DeriveAppContainerSidFromAppContainerName('{pfn}') failed: 0x{hr:08X}");
        return None;
    }
    let sid_guard = AppContainerSidGuard(sid_ptr);
    let mut str_sid = PWSTR::null();
    // SAFETY: `sid_guard.0` is a valid Win32 SID and `str_sid` is immediately wrapped in `LocalMemGuard`.
    if unsafe { ConvertSidToStringSidW(PSID(sid_guard.0.cast::<c_void>()), &mut str_sid) }.is_err() || str_sid.is_null()
    {
        warn!("ConvertSidToStringSidW('{pfn}') failed");
        return None;
    }
    let _str_sid_guard = LocalMemGuard(HLOCAL(str_sid.0.cast::<c_void>()));
    // SAFETY: `str_sid` is a valid null-terminated UTF-16 string kept alive by `_str_sid_guard`.
    unsafe { str_sid.to_string() }.ok()
}

pub(super) fn reconcile_persistent_kill_switch_rules(
    targets: &[KillSwitchTarget],
    dynamic_count: usize,
) -> ServiceResult<usize> {
    let persistent_targets: Vec<&KillSwitchTarget> = targets.iter().filter(|t| t.persistent).collect();
    if persistent_targets.is_empty() {
        delete_firewall_rules_with_prefix(PERSISTENT_KILL_SWITCH_PREFIX);
        return Ok(0);
    }

    let report = apply_persistent_targets(&persistent_targets)?;
    if report.added == 0 && !report.errors.is_empty() {
        return Err(ServiceError::Firewall(format!(
            "Kill-Switch installed {dynamic_count} dynamic WFP filter(s), but 0 persistent firewall rules: {}",
            report.errors.join("; ")
        )));
    }
    Ok(report.added)
}

/// Locale-independent discovery of Windows Defender Firewall rule names starting with `prefix`.
pub(super) fn find_firewall_rules_with_prefix(prefix: &str) -> Vec<String> {
    let Ok(key) = open_hklm(FIREWALL_RULES_REG_SUBKEY, KEY_READ) else {
        return Vec::new();
    };

    let mut matched = Vec::new();
    let mut index: u32 = 0;
    let mut name_buf = vec![0u16; MAX_FIREWALL_RULE_NAME_BUF_LEN];
    let mut data_buf = vec![0u8; INITIAL_FIREWALL_RULE_DATA_BUF_LEN];

    loop {
        match read_firewall_reg_entry(key.0, index, &mut name_buf, &mut data_buf) {
            RegEnumOutcome::End => break,
            RegEnumOutcome::Skip => {
                index = index.saturating_add(1);
                continue;
            }
            RegEnumOutcome::Entry(rule_str) => {
                index = index.saturating_add(1);
                if let Some(name) = extract_matching_rule_name(&rule_str, prefix) {
                    matched.push(name);
                }
            }
        }
    }

    matched
}

pub(super) fn delete_firewall_rules_with_prefix(prefix: &str) -> usize {
    let rules = find_firewall_rules_with_prefix(prefix);
    if rules.is_empty() {
        return 0;
    }
    match FwComSession::open() {
        Ok(session) => rules.iter().filter(|rule_name| session.remove_rule(rule_name)).count(),
        Err(e) => {
            warn!("Failed to open COM firewall policy session for rule cleanup ('{prefix}'): {e}");
            0
        }
    }
}

fn apply_persistent_targets(targets: &[&KillSwitchTarget]) -> ServiceResult<PersistentApplyReport> {
    let session = FwComSession::open()?;
    for name in find_firewall_rules_with_prefix(PERSISTENT_KILL_SWITCH_PREFIX) {
        let _ = session.remove_rule(&name);
    }

    let mut added = 0usize;
    let mut errors = Vec::new();
    for target in targets {
        match add_persistent_kill_switch_rules(&session, target) {
            Ok(n) => added += n,
            Err(e) => {
                warn!(
                    "Persistent Kill-Switch target '{}' warning: {e}; continuing with remaining targets",
                    target.app_id
                );
                errors.push(e.to_string());
            }
        }
    }
    Ok(PersistentApplyReport { added, errors })
}

fn add_persistent_kill_switch_rules(session: &FwComSession, target: &KillSwitchTarget) -> ServiceResult<usize> {
    let token = sanitize_rule_token(&target.app_id);
    let effective_exes = resolve_effective_target_executables(target);
    let mut added = 0usize;

    for (idx, raw_exe) in effective_exes.iter().enumerate() {
        let exe = strip_extended_prefix(raw_exe.trim());
        if exe.is_empty() || !Path::new(exe).exists() {
            continue;
        }
        validate_executable_path(exe)?;
        for dim in KILL_SWITCH_RULE_DIMENSIONS {
            let rule_name = format!("{PERSISTENT_KILL_SWITCH_PREFIX}{token}-{idx}-{}", dim.suffix);
            session.add_program_kill_switch_block_rule(&rule_name, exe, dim.direction, dim.remote_ranges)?;
            added += 1;
        }
    }

    if let Some(ref pfn) = target.package_family_name {
        if let Some(pkg_sid) = derive_package_sid_string(pfn) {
            for dim in KILL_SWITCH_RULE_DIMENSIONS {
                let rule_name = format!("{PERSISTENT_KILL_SWITCH_PREFIX}{token}-MSIX-{}", dim.suffix);
                session.add_msix_kill_switch_block_rule(&rule_name, &pkg_sid, dim.direction, dim.remote_ranges)?;
                added += 1;
            }
        }
    }

    if added == 0 {
        return Err(ServiceError::Firewall(format!(
            "Persistent Kill-Switch target '{}' produced 0 firewall rules (no valid executable or AppContainer SID)",
            target.app_id
        )));
    }

    Ok(added)
}

fn extract_matching_rule_name(rule_str: &str, prefix: &str) -> Option<String> {
    rule_str
        .split('|')
        .find_map(|segment| segment.strip_prefix(FIREWALL_RULE_NAME_PREFIX))
        .filter(|name| name.starts_with(prefix))
        .map(str::to_string)
}

enum RegEnumOutcome {
    Entry(String),
    Skip,
    End,
}

fn read_firewall_reg_entry(
    hkey: windows::Win32::System::Registry::HKEY,
    index: u32,
    name_buf: &mut [u16],
    data_buf: &mut Vec<u8>,
) -> RegEnumOutcome {
    let mut name_len = name_buf.len() as u32;
    let mut value_type: u32 = 0;
    let mut data_len = data_buf.len() as u32;

    // SAFETY: `hkey` is open and both buffers have the reported lengths.
    let mut status = unsafe {
        RegEnumValueW(
            hkey,
            index,
            PWSTR(name_buf.as_mut_ptr()),
            &mut name_len,
            None,
            Some(&mut value_type),
            Some(data_buf.as_mut_ptr()),
            Some(&mut data_len),
        )
    };

    if status == ERROR_MORE_DATA && data_len > data_buf.len() as u32 && data_len <= MAX_FIREWALL_RULE_DATA_BUF_LEN {
        data_buf.resize(data_len as usize, 0);
        name_len = name_buf.len() as u32;
        // SAFETY: `data_buf` was resized to `data_len` writable bytes.
        status = unsafe {
            RegEnumValueW(
                hkey,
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
        return RegEnumOutcome::End;
    }
    if status != ERROR_SUCCESS || value_type != REG_SZ.0 || data_len < 2 {
        return RegEnumOutcome::Skip;
    }

    let u16_count = (data_len as usize) / 2;
    let wide: Vec<u16> = data_buf[..u16_count * 2]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    let nul_pos = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    RegEnumOutcome::Entry(String::from_utf16_lossy(&wide[..nul_pos]))
}
