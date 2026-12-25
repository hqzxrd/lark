//! Builds deduplicated `ProxiFyre` exclusion lists so core binaries and module-excluded
//! processes bypass per-app interception (using leading backslashes to prevent substring hits).

use std::path::{Path, PathBuf};

use crate::modules::ModuleHooksSnapshot;
use lark_core::models::AppSettings;

use super::resolve_proxifyre_exe_path;
use super::target_resolution::{
    dedup_case_insensitive, sanitize_target_path, translate_prefix_for_proxifyre, GlobCapability,
};

pub(crate) fn build_excludes_core(
    mihomo_path: Option<&str>,
    proxifyre_exe_path: &Path,
    interceptor_excludes: &[String],
    recursive_globs: bool,
    current_exe: Option<&Path>,
) -> Vec<String> {
    let mut excludes = vec![
        r"\mihomo.exe".to_string(),
        r"\lark-service.exe".to_string(),
        r"\ProxiFyre.exe".to_string(),
    ];

    let proxifyre_exe = sanitize_target_path(&proxifyre_exe_path.to_string_lossy());
    if !proxifyre_exe.is_empty() {
        excludes.push(proxifyre_exe);
    }

    if let Some(mihomo) = mihomo_path.map(str::trim) {
        if !mihomo.is_empty() {
            let clean_mihomo = sanitize_target_path(mihomo);
            if !clean_mihomo.is_empty() {
                excludes.push(clean_mihomo);
            }
        }
    }

    let mut resolved_lark_full_path = false;
    if let Some(cur_exe) = current_exe {
        if let Some(s) = cur_exe.to_str() {
            let clean_cur = sanitize_target_path(s);
            if !clean_cur.is_empty() {
                excludes.push(clean_cur);
                resolved_lark_full_path = true;
            }
        }
        if let Some(parent) = cur_exe.parent() {
            let helper = parent.join("lark-service.exe");
            if let Some(s) = helper.to_str() {
                let clean = sanitize_target_path(s);
                if !clean.is_empty() {
                    excludes.push(clean);
                }
            }
            let bundled_mihomo = parent.join("bin").join("mihomo.exe");
            if let Some(s) = bundled_mihomo.to_str() {
                let clean = sanitize_target_path(s);
                if !clean.is_empty() {
                    excludes.push(clean);
                }
            }
        }
    }
    if !resolved_lark_full_path {
        // Use leading backslash `\lark.exe` rather than bare `"lark.exe"` so unrelated
        // binaries like `skylark.exe` are never substring-excluded by ProxiFyre.
        excludes.push(r"\lark.exe".to_string());
    }

    let program_data = std::env::var("ProgramData")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\ProgramData".to_string());
    if let Some(protected_helper) = PathBuf::from(program_data.trim())
        .join("Lark")
        .join("Helper")
        .join("lark-service.exe")
        .to_str()
    {
        excludes.push(sanitize_target_path(protected_helper));
    }

    for item in interceptor_excludes {
        let trimmed = sanitize_target_path(item);
        if trimmed.is_empty() {
            continue;
        }
        if !recursive_globs && trimmed.contains("**") {
            let prefix = trimmed.split("**").next().unwrap_or(&trimmed);
            excludes.extend(translate_prefix_for_proxifyre(
                prefix,
                GlobCapability::ExplicitExeFallback,
            ));
        } else {
            excludes.push(trimmed);
        }
    }

    dedup_case_insensitive(excludes)
}

pub(super) fn build_excludes(
    settings: &AppSettings,
    module_hooks: &ModuleHooksSnapshot,
    recursive_globs: bool,
) -> Vec<String> {
    let cur = std::env::current_exe().ok();
    let proxifyre_exe = resolve_proxifyre_exe_path(settings);
    build_excludes_core(
        settings.mihomo_path.as_deref(),
        &proxifyre_exe,
        &module_hooks.interceptor_excludes,
        recursive_globs,
        cur.as_deref(),
    )
}
