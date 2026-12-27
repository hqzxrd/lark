//! Inspects whether an `ExactPath` rule can safely expand to a parent application folder.

use std::collections::HashSet;
use std::path::Path;

use crate::infra::interceptor::proxifyre::enumerate_executables_under;
use lark_core::models::AppFolderScopeInfo;

use super::target_normalization::{
    detect_local_programs_app_root, detect_program_files_app_root, detect_squirrel_root, detect_steam_game_root,
    is_denied_program_files_top_folder, is_internal_app_subfolder, parse_msix_family_from_path,
    GENERIC_UMBRELLA_FOLDERS,
};

/// Resolves a safe application folder for an arbitrary `ExactPath` executable so the UI can offer
/// a one-click "File <-> Folder" toggle without ever broadening into system or shared folders
/// (`Downloads`, `Desktop`, `System32`, drive roots, generic `apps`/`tools` umbrella folders).
pub fn resolve_safe_app_folder_for_exe(exe_path: &str) -> Option<String> {
    let normalized = exe_path.trim().trim_matches('"').replace('/', "\\");
    if normalized.is_empty() {
        return None;
    }
    if parse_msix_family_from_path(&normalized).is_some() {
        return None;
    }
    if let Some(root) = detect_squirrel_root(&normalized)
        .or_else(|| detect_local_programs_app_root(&normalized))
        .or_else(|| detect_steam_game_root(&normalized))
        .or_else(|| detect_program_files_app_root(&normalized))
    {
        return Some(root);
    }

    let path = Path::new(&normalized);
    let candidate = resolve_candidate_parent(path.parent()?);

    let folder_name = candidate.file_name()?.to_str()?.trim();
    if folder_name.is_empty() {
        return None;
    }
    let folder_lower = folder_name.to_ascii_lowercase();
    if GENERIC_UMBRELLA_FOLDERS.contains(&folder_lower.as_str()) || is_denied_program_files_top_folder(&folder_lower) {
        return None;
    }

    let candidate_str = candidate.to_string_lossy().replace('/', "\\");
    let lower_full = candidate_str.to_ascii_lowercase();
    // Never offer `%USERPROFILE%`, `C:\Windows*`, or drive root.
    if candidate_str.len() <= 3 || lower_full.contains("\\windows\\") || lower_full.ends_with("\\windows") {
        return None;
    }
    if let Ok(user_profile) = std::env::var("USERPROFILE") {
        let norm_profile = user_profile
            .trim()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if !norm_profile.is_empty() && lower_full.trim_end_matches('\\') == norm_profile {
            return None;
        }
    }

    Some(candidate_str.trim_end_matches('\\').to_string())
}

fn resolve_candidate_parent(parent: &Path) -> &Path {
    // Walk up one level if the executable sits inside a standard internal subfolder (`bin`, `Application`, etc.)
    // unless the grandparent is a generic umbrella folder or drive root.
    let Some(dir_name) = parent.file_name().and_then(|s| s.to_str()) else {
        return parent;
    };
    if !is_internal_app_subfolder(dir_name) {
        return parent;
    }
    let Some(grandparent) = parent.parent() else {
        return parent;
    };
    let Some(gp_name) = grandparent.file_name().and_then(|s| s.to_str()) else {
        return parent;
    };
    let gp_lower = gp_name.trim().to_ascii_lowercase();
    if gp_lower.is_empty()
        || GENERIC_UMBRELLA_FOLDERS.contains(&gp_lower.as_str())
        || is_denied_program_files_top_folder(&gp_lower)
    {
        return parent;
    }
    grandparent
}

fn is_uninstaller_exe_name(file_name_lower: &str) -> bool {
    file_name_lower.starts_with("unins")
        || file_name_lower.starts_with("uninstall")
        || file_name_lower.contains("uninstall")
}

/// Inspects an `ExactPath` rule on disk to determine its safe app folder and any sibling `.exe`
/// binaries inside that folder that are currently NOT covered by the single-file rule.
pub fn inspect_app_folder_scope(app_id: &str, exe_path: &str) -> Option<AppFolderScopeInfo> {
    let folder_path = resolve_safe_app_folder_for_exe(exe_path)?;
    let folder = Path::new(&folder_path);
    if !folder.is_dir() {
        return None;
    }

    let self_norm = exe_path
        .trim()
        .trim_matches('"')
        .replace('/', "\\")
        .to_ascii_lowercase();
    let discovered = enumerate_executables_under(folder, 4, 64).paths;

    let mut total_executables = 0usize;
    let mut sibling_names = Vec::new();
    let mut seen_sibling_names = HashSet::new();

    for cand in discovered {
        let cand_norm = cand.replace('/', "\\").to_ascii_lowercase();
        let file_name = Path::new(&cand)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .trim();
        let lower_name = file_name.to_ascii_lowercase();
        if lower_name.is_empty() || is_uninstaller_exe_name(&lower_name) {
            continue;
        }
        total_executables += 1;
        if cand_norm != self_norm && seen_sibling_names.insert(lower_name) {
            sibling_names.push(file_name.to_string());
        }
    }

    sibling_names.sort_by_key(|s| s.to_ascii_lowercase());
    sibling_names.truncate(12);

    Some(AppFolderScopeInfo {
        app_id: app_id.into(),
        folder_path,
        total_executables: total_executables.max(1),
        sibling_executables: sibling_names,
    })
}
