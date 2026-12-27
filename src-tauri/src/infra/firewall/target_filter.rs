//! Kill-Switch executable resolution and mandatory safety exclusions.
//!
//! Guarantees Lark's own binaries, `mihomo`, `ProxiFyre`, and configured module excludes are
//! never turned into Kill-Switch block targets.

use std::path::Path;

use lark_ipc::KillSwitchTarget;

use crate::infra::interceptor::proxifyre::{resolve_target_executables, sanitize_target_path, wildcard_matches_path};
use lark_core::models::AppTarget;

const OWN_PROTECTED_BINARIES: &[&str] = &[
    "lark.exe",
    "mihomo.exe",
    "lark-service.exe",
    "lark-service.new.exe",
    "proxifyre.exe",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KillSwitchPersistence {
    SessionOnly,
    Persistent,
}

impl KillSwitchPersistence {
    pub(crate) const fn from_persistent(persistent: bool) -> Self {
        if persistent {
            Self::Persistent
        } else {
            Self::SessionOnly
        }
    }

    pub(crate) const fn is_persistent(self) -> bool {
        matches!(self, Self::Persistent)
    }
}

pub(crate) struct ResolvedSingleTarget {
    pub(crate) target: Option<KillSwitchTarget>,
    pub(crate) truncated: bool,
}

pub(crate) struct KillSwitchFilterContext<'a> {
    pub(crate) mihomo_path: Option<&'a str>,
    pub(crate) proxifyre_exe: Option<&'a Path>,
    pub(crate) interceptor_excludes: &'a [String],
}

impl KillSwitchFilterContext<'_> {
    pub(crate) fn is_excluded(&self, exe_path: &str) -> bool {
        let clean_exe = sanitize_target_path(exe_path).replace('/', r"\");
        if clean_exe.is_empty() {
            return true;
        }
        let lower_exe = clean_exe.to_lowercase();
        let lower_file_name = Path::new(&clean_exe)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_lowercase();

        if OWN_PROTECTED_BINARIES.iter().any(|own| lower_file_name == *own) {
            return true;
        }

        if let Ok(cur_exe) = std::env::current_exe() {
            if paths_match_normalized(&cur_exe.to_string_lossy(), &lower_exe) {
                return true;
            }
        }
        if let Some(mihomo) = self.mihomo_path.map(str::trim).filter(|s| !s.is_empty()) {
            if paths_match_normalized(mihomo, &lower_exe) {
                return true;
            }
        }
        if let Some(proxifyre_exe) = self.proxifyre_exe {
            if paths_match_normalized(&proxifyre_exe.to_string_lossy(), &lower_exe) {
                return true;
            }
        }

        self.interceptor_excludes
            .iter()
            .any(|raw| match_single_exclude_pattern(raw, &lower_exe, &lower_file_name))
    }
}

#[cfg(test)]
pub(crate) fn is_excluded_kill_switch_executable(
    exe_path: &str,
    mihomo_path: Option<&str>,
    proxifyre_exe: Option<&Path>,
    interceptor_excludes: &[String],
) -> bool {
    KillSwitchFilterContext {
        mihomo_path,
        proxifyre_exe,
        interceptor_excludes,
    }
    .is_excluded(exe_path)
}

pub(crate) fn resolve_single_kill_switch_target(
    app_id: &str,
    target: &AppTarget,
    persistence: KillSwitchPersistence,
    filter: &KillSwitchFilterContext<'_>,
) -> ResolvedSingleTarget {
    let resolved = resolve_target_executables(target);
    let truncated = resolved.truncated;
    let executable_paths: Vec<String> = resolved
        .paths
        .into_iter()
        .filter(|exe| !filter.is_excluded(exe))
        .collect();

    let package_family_name = match target {
        AppTarget::MsixPackageFamily {
            package_family_name, ..
        } => {
            let trimmed = package_family_name.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
        _ => None,
    };

    if executable_paths.is_empty() && package_family_name.is_none() {
        return ResolvedSingleTarget {
            target: None,
            truncated,
        };
    }

    ResolvedSingleTarget {
        target: Some(KillSwitchTarget {
            app_id: app_id.to_string(),
            executable_paths,
            package_family_name,
            persistent: persistence.is_persistent(),
        }),
        truncated,
    }
}

fn paths_match_normalized(candidate: &str, lower_exe: &str) -> bool {
    let clean = sanitize_target_path(candidate).replace('/', r"\");
    !clean.is_empty() && clean.to_lowercase() == lower_exe
}

fn match_single_exclude_pattern(raw_excl: &str, lower_exe: &str, lower_file_name: &str) -> bool {
    let pat = sanitize_target_path(raw_excl).replace('/', r"\");
    if pat.is_empty() {
        return false;
    }
    let lower_pat = pat.to_lowercase();

    if lower_pat.contains('*') || lower_pat.contains('?') {
        return wildcard_matches_path(&lower_pat, lower_exe);
    }
    if let Some(bare_after_slash) = lower_pat.strip_prefix('\\') {
        return (!bare_after_slash.contains('\\') && lower_file_name == bare_after_slash)
            || lower_exe.ends_with(&lower_pat);
    }
    if !lower_pat.contains('\\') {
        return lower_file_name == lower_pat;
    }
    if !Path::new(&lower_pat).is_absolute() {
        let mid_needle = format!(r"\{lower_pat}");
        if lower_pat.ends_with('\\') {
            return lower_exe.contains(&mid_needle);
        }
        return lower_exe.ends_with(&mid_needle) || lower_exe.contains(&format!(r"{mid_needle}\"));
    }
    if lower_pat.ends_with('\\') {
        return lower_exe.starts_with(&lower_pat);
    }
    lower_exe == lower_pat || lower_exe.starts_with(&format!(r"{lower_pat}\"))
}
