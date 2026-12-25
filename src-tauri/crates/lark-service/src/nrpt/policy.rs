//! HKLM registry writer and cleanup logic for Lark-managed NRPT subkeys.
//! Writes generation-tagged subkeys before removing obsolete ones so `Dnscache`
//! never observes an unguarded DNS leak window, and touches only `Lark-NRPT-Managed` entries.

#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::process::Command;

use lark_ipc::{NrptPolicyRequest, NrptScope, NRPT_MANAGED_TAG, NRPT_ROOT_SUBKEY};
use tracing::{info, warn};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows::Win32::System::Registry::{
    RegDeleteTreeW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ, KEY_WRITE,
};

use crate::error::{ServiceError, ServiceResult};
use crate::registry::{
    create_hklm, enum_subkeys, open_hklm, read_reg_sz, system32_exe_path, to_wide_null, write_reg_dword,
    write_reg_multi_sz, write_reg_sz, RegKeyGuard, CREATE_NO_WINDOW,
};
use crate::secure_fs::update_dirty_state;

use super::planner::{
    compose_scoped_nrpt_plan_with_gen, lock_nrpt_cache, validate_nrpt_request, NrptRuleSpec, PlannedNrptSubkey,
};

const NRPT_REG_VAL_COMMENT: &str = "Comment";
const NRPT_REG_VAL_VERSION: &str = "Version";
const NRPT_REG_VAL_NAME: &str = "Name";
const NRPT_REG_VAL_GENERIC_DNS: &str = "GenericDNSServers";
const NRPT_REG_VAL_CONFIG_OPTIONS: &str = "ConfigOptions";
const NRPT_RULE_VERSION: u32 = 2;
const NRPT_CONFIG_GENERIC_DNS: u32 = 8;
const IPCONFIG_EXE: &str = "ipconfig.exe";
const IPCONFIG_FLUSHDNS_ARG: &str = "/flushdns";

/// Count currently active NRPT rules tagged with `Lark-NRPT-Managed`.
pub fn count_managed_rules() -> usize {
    list_managed_nrpt_subkeys().len()
}

/// Delete ONLY NRPT subkeys whose `Comment` starts with `Lark-NRPT-Managed`
/// and reset in-memory scoped NRPT state.
pub fn clear_managed_rules() -> ServiceResult<usize> {
    {
        let mut cache = lock_nrpt_cache();
        cache.module_rules.clear();
        cache.protected_dns_rules.clear();
    }
    let subkeys = list_managed_nrpt_subkeys();
    let removed = delete_named_nrpt_subkeys(&subkeys)?;
    if removed > 0 {
        info!("Removed {removed} Lark-managed NRPT rule(s)");
    }
    Ok(removed)
}

/// Apply or clear Lark-managed NRPT policy rules cleanly, writing new generation-tagged
/// subkeys BEFORE deleting obsolete ones so `Dnscache` never observes a DNS leak window.
pub fn apply_policy(req: &NrptPolicyRequest) -> ServiceResult<String> {
    let validated = validate_nrpt_request(req)?;
    let scope = validated.scope;
    let (prev_scope_rules, render_plan) = {
        let mut cache = lock_nrpt_cache();
        cache.generation = cache.generation.wrapping_add(1);
        let gen = cache.generation;
        let prev = std::mem::replace(cache.rules_mut(scope), validated.rules);
        let plan = compose_scoped_nrpt_plan_with_gen(&cache.module_rules, &cache.protected_dns_rules, Some(gen));
        (prev, plan)
    };

    let existing_before = list_managed_nrpt_subkeys();
    let created_names = stage_nrpt_plan(render_plan, scope, prev_scope_rules)?;

    let obsolete: Vec<String> = existing_before
        .into_iter()
        .filter(|old| !created_names.iter().any(|n| n.eq_ignore_ascii_case(old)))
        .collect();
    let cleared = delete_named_nrpt_subkeys(&obsolete)?;
    let created = created_names.len();

    flush_dns_cache();

    let active = created > 0;
    if !req.dirty_state_path.trim().is_empty() {
        if let Err(e) = update_dirty_state(&req.dirty_state_path, |st| {
            st.nrpt_active = active;
        }) {
            warn!("Failed to update dirty-state.json after NRPT change: {e}");
        }
    }

    Ok(format!("NRPT policy applied (cleared={cleared}, created={created})"))
}

/// Trigger Windows DNS client cache refresh cleanly with hidden window.
pub fn flush_dns_cache() {
    let ipconfig_exe = system32_exe_path(IPCONFIG_EXE);
    let result = Command::new(ipconfig_exe)
        .arg(IPCONFIG_FLUSHDNS_ARG)
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    match result {
        Ok(out) if out.status.success() => info!("Flushed Windows DNS cache"),
        Ok(out) => warn!(
            "{IPCONFIG_EXE} {IPCONFIG_FLUSHDNS_ARG} exited with status {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        ),
        Err(e) => warn!("Failed to invoke {IPCONFIG_EXE} {IPCONFIG_FLUSHDNS_ARG}: {e}"),
    }
}

fn stage_nrpt_plan(
    render_plan: Vec<PlannedNrptSubkey>,
    scope: NrptScope,
    prev_scope_rules: Vec<NrptRuleSpec>,
) -> ServiceResult<Vec<String>> {
    if render_plan.is_empty() {
        return Ok(Vec::new());
    }
    if let Err(e) = create_hklm(NRPT_ROOT_SUBKEY, KEY_ALL_ACCESS) {
        restore_scope_cache(scope, prev_scope_rules);
        return Err(e);
    }

    let mut created_names = Vec::with_capacity(render_plan.len());
    for item in render_plan {
        if let Err(e) = write_nrpt_rule_subkey(&item) {
            created_names.push(item.subkey_name);
            if let Err(rb_err) = delete_named_nrpt_subkeys(&created_names) {
                warn!("NRPT rollback warning deleting staged subkeys: {rb_err}");
            }
            restore_scope_cache(scope, prev_scope_rules);
            flush_dns_cache();
            return Err(e);
        }
        created_names.push(item.subkey_name);
    }
    Ok(created_names)
}

fn restore_scope_cache(scope: NrptScope, prev_scope_rules: Vec<NrptRuleSpec>) {
    let mut cache = lock_nrpt_cache();
    *cache.rules_mut(scope) = prev_scope_rules;
}

fn is_managed_nrpt_subkey(parent: HKEY, subkey_name: &str) -> bool {
    let wide = to_wide_null(subkey_name);
    let mut child = HKEY::default();
    // SAFETY: `parent` is a valid open registry handle and `wide` is null-terminated UTF-16.
    let status = unsafe { RegOpenKeyExW(parent, PCWSTR(wide.as_ptr()), 0, KEY_READ, &mut child) };
    if status != ERROR_SUCCESS {
        return false;
    }
    let guard = RegKeyGuard(child);
    read_reg_sz(guard.0, NRPT_REG_VAL_COMMENT)
        .map(|comment| comment.starts_with(NRPT_MANAGED_TAG))
        .unwrap_or(false)
}

fn list_managed_nrpt_subkeys() -> Vec<String> {
    let Ok(root) = open_hklm(NRPT_ROOT_SUBKEY, KEY_READ) else {
        return Vec::new();
    };
    enum_subkeys(root.0)
        .into_iter()
        .filter(|name| is_managed_nrpt_subkey(root.0, name))
        .collect()
}

fn open_nrpt_root_for_cleanup() -> ServiceResult<Option<RegKeyGuard>> {
    if let Ok(k) = open_hklm(NRPT_ROOT_SUBKEY, KEY_ALL_ACCESS) {
        return Ok(Some(k));
    }
    let wide = to_wide_null(NRPT_ROOT_SUBKEY);
    let mut tmp = HKEY::default();
    // SAFETY: `HKEY_LOCAL_MACHINE` is a predefined handle and `wide` is null-terminated UTF-16.
    let status = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(wide.as_ptr()), 0, KEY_READ, &mut tmp) };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status == ERROR_SUCCESS {
        let _guard = RegKeyGuard(tmp);
    }
    Err(ServiceError::Nrpt(format!(
        "Unable to open HKLM\\{NRPT_ROOT_SUBKEY} for cleanup (status: {:?})",
        status
    )))
}

fn delete_named_nrpt_subkeys(subkey_names: &[String]) -> ServiceResult<usize> {
    if subkey_names.is_empty() {
        return Ok(0);
    }
    let Some(root) = open_nrpt_root_for_cleanup()? else {
        return Ok(0);
    };

    let mut removed = 0usize;
    for subkey in subkey_names {
        let wide_sub = to_wide_null(subkey);
        // SAFETY: `root.0` is open with `KEY_ALL_ACCESS` and `wide_sub` is null-terminated UTF-16.
        let status = unsafe { RegDeleteTreeW(root.0, PCWSTR(wide_sub.as_ptr())) };
        if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
            removed += 1;
        } else {
            return Err(ServiceError::Nrpt(format!(
                "Failed to delete managed NRPT subkey '{subkey}': {:?}",
                status
            )));
        }
    }
    Ok(removed)
}

fn write_nrpt_rule_subkey(item: &PlannedNrptSubkey) -> ServiceResult<()> {
    let subkey = create_hklm(&item.registry_path, KEY_WRITE)?;
    // Write Name and GenericDNSServers BEFORE enabling ConfigOptions = 8 so Dnscache
    // never observes a half-populated NRPT rule (prevents Event ID 1023).
    write_reg_sz(subkey.0, NRPT_REG_VAL_COMMENT, item.comment_tag)?;
    write_reg_dword(subkey.0, NRPT_REG_VAL_VERSION, NRPT_RULE_VERSION)?;
    write_reg_multi_sz(subkey.0, NRPT_REG_VAL_NAME, &[item.namespace.as_str()])?;
    write_reg_sz(subkey.0, NRPT_REG_VAL_GENERIC_DNS, &item.dns_servers.join(";"))?;
    write_reg_dword(subkey.0, NRPT_REG_VAL_CONFIG_OPTIONS, NRPT_CONFIG_GENERIC_DNS)?;
    Ok(())
}
