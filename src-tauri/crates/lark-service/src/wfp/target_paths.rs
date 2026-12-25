//! Validation and executable discovery helpers for WFP and Firewall targets.
//! Rejects unsafe path characters, parent traversal, and malformed interface aliases
//! while resolving packaged `WindowsApps` executables safely.

use std::collections::{HashSet, VecDeque};
use std::path::{Component, Path, PathBuf};

use lark_ipc::KillSwitchTarget;

use crate::error::{ServiceError, ServiceResult};
use crate::secure_fs::{path_has_reparse_point, strip_extended_prefix};

use super::constants::{MAX_INTERFACE_ALIAS_LEN, MAX_RULE_TOKEN_LEN};

const MAX_EXECUTABLE_PATH_LEN: usize = 32_767;
const WINDOWS_APPS_MAX_DEPTH: usize = 8;
const WINDOWS_APPS_MAX_EXES: usize = 256;

pub(crate) fn validate_safe_path(path: &str) -> ServiceResult<()> {
    if path.is_empty()
        || path.len() > MAX_EXECUTABLE_PATH_LEN
        || path.contains('\0')
        || path.contains('\r')
        || path.contains('\n')
        || path.contains('"')
    {
        return Err(ServiceError::Validation(format!(
            "Unsafe executable path rejected: '{path}'"
        )));
    }
    Ok(())
}

/// Validates an absolute executable path without parent traversal (intentionally allows
/// symlinked/junctioned user app installs such as Scoop/MSIX).
pub(crate) fn validate_executable_path(path: &str) -> ServiceResult<()> {
    validate_safe_path(path)?;
    let p = Path::new(path);
    if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ServiceError::Validation(format!(
            "Executable path must be absolute without parent traversal: '{path}'"
        )));
    }
    Ok(())
}

pub(crate) fn validate_interface_alias(raw: &str) -> ServiceResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_INTERFACE_ALIAS_LEN {
        return Err(ServiceError::Validation(format!(
            "Invalid interface alias length: '{trimmed}'"
        )));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.' | '(' | ')' | '#'))
    {
        return Err(ServiceError::Validation(format!(
            "Invalid characters in interface alias: '{trimmed}'"
        )));
    }
    Ok(trimmed.to_string())
}

pub(super) fn sanitize_rule_token(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(MAX_RULE_TOKEN_LEN)
        .collect();
    if cleaned.is_empty() {
        "app".to_string()
    } else {
        cleaned
    }
}

pub(super) fn resolve_effective_target_executables(target: &KillSwitchTarget) -> Vec<String> {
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

/// Enumerate concrete `.exe` binaries inside `C:\Program Files\WindowsApps\<pfn_prefix>_*_<pfn_pub>`
/// in deterministic sorted order.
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
    if let Ok(program_files) = std::env::var("ProgramFiles") {
        let candidate = PathBuf::from(program_files.trim()).join("WindowsApps");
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
        let mut package_dirs: Vec<PathBuf> = entries
            .flatten()
            .filter_map(|entry| {
                let ft = entry.file_type().ok()?;
                if !ft.is_dir() || ft.is_symlink() {
                    return None;
                }
                let name = entry.file_name();
                let lower = name.to_str()?.to_ascii_lowercase();
                (lower.starts_with(&expected_prefix) && lower.ends_with(&expected_suffix)).then(|| entry.path())
            })
            .collect();
        package_dirs.sort_by_key(|a| a.to_string_lossy().to_lowercase());

        for pkg_dir in package_dirs {
            if discovered.len() >= WINDOWS_APPS_MAX_EXES {
                break;
            }
            if path_has_reparse_point(&pkg_dir).unwrap_or(true) {
                continue;
            }
            collect_exes_bfs(&pkg_dir, WINDOWS_APPS_MAX_DEPTH, WINDOWS_APPS_MAX_EXES, &mut discovered);
        }
    }

    discovered
}

fn collect_exes_bfs(root: &Path, max_depth: usize, max_total: usize, out: &mut Vec<String>) {
    let mut queue = VecDeque::new();
    queue.push_back((root.to_path_buf(), 0usize));

    while let Some((dir, depth)) = queue.pop_front() {
        if out.len() >= max_total {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut items: Vec<_> = entries.flatten().collect();
        items.sort_by(|a, b| {
            a.file_name()
                .to_string_lossy()
                .to_lowercase()
                .cmp(&b.file_name().to_string_lossy().to_lowercase())
        });

        for entry in items {
            if out.len() >= max_total {
                break;
            }
            visit_dir_entry(entry, depth, max_depth, out, &mut queue);
        }
    }
}

fn visit_dir_entry(
    entry: std::fs::DirEntry,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<String>,
    queue: &mut VecDeque<(PathBuf, usize)>,
) {
    let Ok(ft) = entry.file_type() else {
        return;
    };
    if ft.is_symlink() {
        return;
    }
    let path = entry.path();
    if path_has_reparse_point(&path).unwrap_or(true) {
        return;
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
        queue.push_back((path, depth + 1));
    }
}
