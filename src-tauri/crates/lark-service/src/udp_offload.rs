//! Windows UDP receive/send segment offload (`uro`/`uso`) management via `netsh`.
//! Persists original offload flags in HKLM before disabling them so shutdown and
//! uninstall can restore the host's prior configuration.

#[cfg(windows)]
use std::os::windows::process::CommandExt;

use tracing::{info, warn};

use crate::error::{ServiceError, ServiceResult};
use crate::registry::{
    delete_helper_reg_value, read_helper_reg_string, system32_exe_path, write_helper_reg_string, CREATE_NO_WINDOW,
    REG_VAL_ORIG_UDP_OFFLOAD,
};

const NETSH_EXE: &str = "netsh.exe";
const NETSH_UDP_DUMP_ARGS: &[&str] = &["int", "udp", "dump"];
const NETSH_UDP_SHOW_GLOBAL_ARGS: &[&str] = &["int", "udp", "show", "global"];
const NETSH_UDP_SET_GLOBAL_ARGS: &[&str] = &["int", "udp", "set", "global"];
const UDP_OFFLOAD_PARAMS: &[&str] = &["uro", "uso"];

// `netsh int udp dump` emits key=value tokens like `uro=disabled` / `uso=enabled`;
// `netsh int udp show global` emits localized/English lines containing
// "Receive Offload" / "Send Offload" (or "uro"/"uso") followed by "enabled"/"disabled".
const DUMP_URO_PREFIX: &str = "uro=";
const DUMP_USO_PREFIX: &str = "uso=";
const SHOW_RECEIVE_OFFLOAD_MARKER: &str = "receive offload";
const SHOW_SEND_OFFLOAD_MARKER: &str = "send offload";
const STATE_ENABLED: &str = "enabled";
const STATE_DISABLED: &str = "disabled";
const STATE_YES: &str = "yes";
const STATE_NO: &str = "no";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UdpOffloadTarget {
    Enabled,
    Disabled,
}

impl UdpOffloadTarget {
    pub(crate) fn from_enabled(enabled: bool) -> Self {
        if enabled {
            Self::Enabled
        } else {
            Self::Disabled
        }
    }

    fn as_netsh_value(self) -> &'static str {
        match self {
            Self::Enabled => STATE_ENABLED,
            Self::Disabled => STATE_DISABLED,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UdpOffloadRestoreMode {
    RestoreIfDisabledInMemory,
    CheckPersistedOnly,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UdpOffloadSnapshot {
    pub(crate) uro: Option<bool>,
    pub(crate) uso: Option<bool>,
}

pub(crate) fn parse_udp_offload_dump_and_show(dump_stdout: &str, show_stdout: &str) -> UdpOffloadSnapshot {
    let mut uro: Option<bool> = None;
    let mut uso: Option<bool> = None;

    for token in dump_stdout.split_whitespace() {
        let lower = token.trim().to_ascii_lowercase();
        if let Some(val) = lower.strip_prefix(DUMP_URO_PREFIX) {
            uro = parse_on_off_token(val).or(uro);
        } else if let Some(val) = lower.strip_prefix(DUMP_USO_PREFIX) {
            uso = parse_on_off_token(val).or(uso);
        }
    }

    for line in show_stdout.lines() {
        let lower = line.to_ascii_lowercase();
        if uro.is_none() && (lower.contains(SHOW_RECEIVE_OFFLOAD_MARKER) || lower.contains(UDP_OFFLOAD_PARAMS[0])) {
            uro = parse_line_state(&lower);
        }
        if uso.is_none() && (lower.contains(SHOW_SEND_OFFLOAD_MARKER) || lower.contains(UDP_OFFLOAD_PARAMS[1])) {
            uso = parse_line_state(&lower);
        }
    }

    // `netsh int udp dump` omits global settings left at their Windows factory default (`enabled`).
    UdpOffloadSnapshot {
        uro: Some(uro.unwrap_or(true)),
        uso: Some(uso.unwrap_or(true)),
    }
}

pub(crate) fn snapshot_original_udp_offload_if_absent() {
    if read_helper_reg_string(REG_VAL_ORIG_UDP_OFFLOAD).is_some() {
        return;
    }
    let netsh = system32_exe_path(NETSH_EXE);
    let dump_stdout = run_netsh_stdout(&netsh, NETSH_UDP_DUMP_ARGS);
    let show_stdout = run_netsh_stdout(&netsh, NETSH_UDP_SHOW_GLOBAL_ARGS);
    let snap = parse_udp_offload_dump_and_show(&dump_stdout, &show_stdout);
    if let Ok(json) = serde_json::to_string(&snap) {
        if let Err(e) = write_helper_reg_string(REG_VAL_ORIG_UDP_OFFLOAD, &json) {
            warn!("Could not persist OriginalUdpOffloadState in HKLM: {e}");
        }
    }
}

pub(crate) fn restore_original_udp_offload_state(mode: UdpOffloadRestoreMode) {
    let snap_opt = read_helper_reg_string(REG_VAL_ORIG_UDP_OFFLOAD)
        .and_then(|raw| serde_json::from_str::<UdpOffloadSnapshot>(&raw).ok());

    let Some(snap) = snap_opt else {
        if mode == UdpOffloadRestoreMode::RestoreIfDisabledInMemory {
            if let Err(e) = apply_udp_offload_setting(UdpOffloadTarget::Enabled) {
                warn!("Best-effort UDP offload restore warning: {e}");
            }
        }
        return;
    };

    let netsh = system32_exe_path(NETSH_EXE);
    let mut attempted_any = false;
    let mut restored_any = false;
    for (param, opt_val) in [(UDP_OFFLOAD_PARAMS[0], snap.uro), (UDP_OFFLOAD_PARAMS[1], snap.uso)] {
        let Some(enabled) = opt_val else {
            continue;
        };
        attempted_any = true;
        let state = UdpOffloadTarget::from_enabled(enabled).as_netsh_value();
        if let Some(err) = run_netsh_set_param(&netsh, param, state) {
            warn!("Failed to restore UDP offload {err}");
        } else {
            restored_any = true;
        }
    }

    // Match `apply_udp_offload_setting`: delete snapshot when at least one key restored
    // (older Win11 builds lack `uso`), so the HKLM snapshot is not permanently stranded.
    if !attempted_any || restored_any {
        delete_helper_reg_value(REG_VAL_ORIG_UDP_OFFLOAD);
        info!(
            "Restored original UDP offload state (uro={:?}, uso={:?})",
            snap.uro, snap.uso
        );
    }
}

pub(crate) fn apply_udp_offload_setting(target: UdpOffloadTarget) -> ServiceResult<String> {
    let state = target.as_netsh_value();
    let netsh = system32_exe_path(NETSH_EXE);
    let mut applied = Vec::new();
    let mut errors = Vec::new();

    // Run `uro` and `uso` separately so older Win11 builds without `uso` still update `uro`.
    for &param in UDP_OFFLOAD_PARAMS {
        if let Some(err) = run_netsh_set_param(&netsh, param, state) {
            errors.push(err);
        } else {
            applied.push(param);
        }
    }

    if !applied.is_empty() {
        return Ok(format!("UDP offload ({}) set to {state}", applied.join("/")));
    }
    Err(ServiceError::UdpOffload(format!(
        "netsh int udp set global failed: {}",
        errors.join("; ")
    )))
}

fn parse_on_off_token(val: &str) -> Option<bool> {
    if val.starts_with(STATE_DISABLED) || val == STATE_NO {
        Some(false)
    } else if val.starts_with(STATE_ENABLED) || val == STATE_YES {
        Some(true)
    } else {
        None
    }
}

fn parse_line_state(lower_line: &str) -> Option<bool> {
    if lower_line.contains(STATE_DISABLED) {
        Some(false)
    } else if lower_line.contains(STATE_ENABLED) {
        Some(true)
    } else {
        None
    }
}

fn run_netsh_set_param(netsh: &std::path::Path, param: &str, state: &str) -> Option<String> {
    match std::process::Command::new(netsh)
        .args(NETSH_UDP_SET_GLOBAL_ARGS)
        .arg(format!("{param}={state}"))
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) if out.status.success() => None,
        Ok(out) => Some(format!(
            "{param}={state} (exit {:?}): {} {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Err(e) => Some(format!("{param}={state}: {e}")),
    }
}

fn run_netsh_stdout(netsh: &std::path::Path, args: &[&str]) -> String {
    std::process::Command::new(netsh)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}
