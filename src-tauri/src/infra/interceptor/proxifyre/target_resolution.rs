//! Translates `AppTarget` rules into bounded `ProxiFyre` app paths and executable lists.
//!
//! Caps recursive enumeration depth and per-target executable counts to keep IPC payloads safe.

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};

use tracing::warn;

use lark_core::models::AppTarget;

use super::msix_paths::resolve_msix_install_paths;

const MAX_COMPAT_ENUM_DEPTH: usize = 8;
pub(crate) const MAX_KILLSWITCH_ENUM_DEPTH: usize = 8;
pub(crate) const MAX_ENUM_EXES_PER_TARGET: usize = 256;

/// Indicates whether the installed `ProxiFyre` version supports recursive `**` folder globs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlobCapability {
    RecursiveGlobs,
    ExplicitExeFallback,
}

impl GlobCapability {
    pub const fn from_recursive_support(supported: bool) -> Self {
        if supported {
            Self::RecursiveGlobs
        } else {
            Self::ExplicitExeFallback
        }
    }
}

/// Expand `%VAR%` Windows environment variables in a path string without invoking a shell.
pub fn expand_windows_env_vars(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(start) = rest.find('%') {
        result.push_str(&rest[..start]);
        let after_start = &rest[start + 1..];
        if let Some(end) = after_start.find('%') {
            let var_name = &after_start[..end];
            if !var_name.is_empty() {
                if let Some(val) = lookup_env_case_insensitive(var_name) {
                    result.push_str(&val);
                } else {
                    result.push('%');
                    result.push_str(var_name);
                    result.push('%');
                }
                rest = &after_start[end + 1..];
                continue;
            }
        }
        result.push('%');
        rest = after_start;
    }

    result.push_str(rest);
    result.replace('/', r"\")
}

fn lookup_env_case_insensitive(name: &str) -> Option<String> {
    if let Ok(v) = std::env::var(name) {
        return Some(v);
    }
    for (k, v) in std::env::vars() {
        if k.eq_ignore_ascii_case(name) {
            return Some(v);
        }
    }
    None
}

/// Normalize user/system target input by stripping surrounding quotes and `\\?\` prefixes
/// before and after `%VAR%` environment expansion.
pub(crate) fn sanitize_target_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim();
    let no_prefix = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    let expanded = expand_windows_env_vars(no_prefix);
    let exp_trimmed = expanded.trim().trim_matches('"').trim();
    exp_trimmed.strip_prefix(r"\\?\").unwrap_or(exp_trimmed).to_string()
}

/// Breadth-first walk of `root` up to `max_depth` directory levels collecting concrete `.exe`
/// paths. BFS guarantees depth-0 / depth-1 primary executables are always captured before
/// deeply nested helper binaries even if a subdirectory has many `.exe` files.
pub fn enumerate_executables_under(root: &Path, max_depth: usize, max_results: usize) -> Vec<String> {
    enumerate_executables_under_detailed(root, max_depth, max_results).0
}

/// Detailed BFS enumeration returning `(executables, truncated)` where `truncated` is `true`
/// if either `max_results` or `max_depth` was exceeded while scanning `root`.
pub fn enumerate_executables_under_detailed(root: &Path, max_depth: usize, max_results: usize) -> (Vec<String>, bool) {
    let mut results = Vec::new();
    if !root.exists() {
        return (results, false);
    }

    if root.is_file() {
        if is_exe_path(root) {
            if let Some(clean) = path_to_clean_str(root) {
                results.push(clean);
            }
        }
        return (results, false);
    }

    let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
    queue.push_back((root.to_path_buf(), 0));
    let mut hit_max_results = false;
    let mut hit_max_depth = false;

    while let Some((dir, depth)) = queue.pop_front() {
        if results.len() >= max_results {
            hit_max_results = true;
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };

        let mut subdirs = Vec::new();
        for entry in entries.flatten() {
            if results.len() >= max_results {
                hit_max_results = true;
                break;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if ft.is_file() && is_exe_path(&path) {
                if let Some(clean) = path_to_clean_str(&path) {
                    results.push(clean);
                }
                continue;
            }
            if !ft.is_dir() {
                continue;
            }
            if depth < max_depth {
                subdirs.push(path);
            } else {
                hit_max_depth = true;
            }
        }

        if results.len() >= max_results && (!subdirs.is_empty() || !queue.is_empty()) {
            hit_max_results = true;
            break;
        }

        for subdir in subdirs {
            queue.push_back((subdir, depth + 1));
        }
    }

    if hit_max_results {
        warn!(
            "Executable enumeration under '{}' hit max_results cap ({max_results}); remaining executables were skipped",
            root.display()
        );
    }
    if hit_max_depth {
        warn!(
            "Executable enumeration under '{}' reached max_depth ({max_depth}); deeper subdirectories were skipped",
            root.display()
        );
    }

    (results, hit_max_results || hit_max_depth)
}

/// Extract the longest existing ancestor directory strictly before the first `*` or `?` wildcard.
fn wildcard_walk_root(pattern: &str) -> Option<String> {
    let norm = pattern.trim().replace('/', "\\");
    let first_wild = norm.find(['*', '?']).unwrap_or(norm.len());
    let prefix = &norm[..first_wild];
    let idx = prefix.rfind('\\')?;
    let root = &prefix[..idx];
    let clean = root.trim_end_matches('\\');
    if clean.is_empty() {
        None
    } else if clean.len() == 2 && clean.ends_with(':') {
        Some(format!("{clean}\\"))
    } else {
        Some(clean.to_string())
    }
}

/// Case-insensitive Windows path wildcard matcher supporting `*` (single segment), `**` (any depth),
/// and `?` (single non-separator character).
pub(crate) fn wildcard_matches_path(pattern: &str, candidate: &str) -> bool {
    let p: Vec<char> = pattern.trim().replace('/', "\\").to_lowercase().chars().collect();
    let s: Vec<char> = candidate.trim().replace('/', "\\").to_lowercase().chars().collect();

    fn dp(p: &[char], s: &[char], pi: usize, si: usize, memo: &mut [Vec<Option<bool>>]) -> bool {
        if let Some(cached) = memo[pi][si] {
            return cached;
        }
        let ans = if pi == p.len() {
            si == s.len()
        } else if p[pi] == '*' {
            let is_double = pi + 1 < p.len() && p[pi + 1] == '*';
            if is_double {
                // `**` matches 0+ chars including path separators; also collapse optional `\` after `**`.
                let skip_next = if pi + 2 < p.len() && p[pi + 2] == '\\' {
                    dp(p, s, pi + 3, si, memo)
                } else {
                    false
                };
                dp(p, s, pi + 2, si, memo) || skip_next || (si < s.len() && dp(p, s, pi, si + 1, memo))
            } else {
                // Single `*` matches 0+ non-separator chars.
                dp(p, s, pi + 1, si, memo) || (si < s.len() && s[si] != '\\' && dp(p, s, pi, si + 1, memo))
            }
        } else if si < s.len() && ((p[pi] == '?' && s[si] != '\\') || p[pi] == s[si]) {
            dp(p, s, pi + 1, si + 1, memo)
        } else {
            false
        };
        memo[pi][si] = Some(ans);
        ans
    }

    if p.len() > 512 || s.len() > 4096 {
        return false;
    }
    let mut memo = vec![vec![None; s.len() + 1]; p.len() + 1];
    dp(&p, &s, 0, 0, &mut memo)
}

fn path_to_clean_str(path: &Path) -> Option<String> {
    let s = path.to_str()?;
    Some(s.strip_prefix(r"\\?\").unwrap_or(s).to_string())
}

fn is_exe_path(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
}

pub(super) fn dedup_case_insensitive(items: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = trimmed.to_ascii_lowercase();
        if seen.insert(key) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn strip_trailing_glob(path: &str) -> &str {
    let mut s = path.trim();
    for suffix in [r"\**", r"/*", r"\*", "/**"] {
        if let Some(stripped) = s.strip_suffix(suffix) {
            s = stripped;
            break;
        }
    }
    s.trim_end_matches(['\\', '/'])
}

pub(super) fn translate_prefix_for_proxifyre(raw_prefix: &str, glob_capability: GlobCapability) -> Vec<String> {
    let expanded = sanitize_target_path(raw_prefix);
    let trimmed = strip_trailing_glob(&expanded);
    if trimmed.is_empty() {
        return Vec::new();
    }

    if glob_capability == GlobCapability::RecursiveGlobs {
        return vec![format!(r"{trimmed}\**")];
    }

    // Compatibility mode for ProxiFyre < 2.9.0 (e.g. 2.7.0) where `**` recursive globs are unsupported:
    // enumerate concrete `.exe` binaries up to MAX_COMPAT_ENUM_DEPTH, falling back to `prefix\` if unreadable/empty.
    let exes = enumerate_executables_under(Path::new(trimmed), MAX_COMPAT_ENUM_DEPTH, MAX_ENUM_EXES_PER_TARGET);
    if !exes.is_empty() {
        exes
    } else {
        vec![format!(r"{trimmed}\")]
    }
}

/// Translate an `AppTarget` into ProxiFyre `appNames` entries respecting installed ProxiFyre capabilities.
pub fn translate_target_to_app_names(target: &AppTarget, glob_capability: GlobCapability) -> Vec<String> {
    let raw = match target {
        AppTarget::ExactPath { path } => {
            let expanded = sanitize_target_path(path);
            if expanded.is_empty() {
                Vec::new()
            } else {
                vec![expanded]
            }
        }

        AppTarget::PathPrefix { prefix } => translate_prefix_for_proxifyre(prefix, glob_capability),

        AppTarget::WildcardPattern { pattern } => translate_wildcard_for_proxifyre(pattern, glob_capability),

        AppTarget::MsixPackageFamily {
            package_family_name,
            extra_data_prefixes,
        } => {
            let mut entries = Vec::new();
            for pkg_path in resolve_msix_install_paths(package_family_name) {
                entries.extend(translate_prefix_for_proxifyre(&pkg_path, glob_capability));
            }
            for extra in extra_data_prefixes {
                entries.extend(translate_prefix_for_proxifyre(extra, glob_capability));
            }
            entries
        }
    };

    dedup_case_insensitive(raw)
}

fn translate_wildcard_for_proxifyre(pattern: &str, glob_capability: GlobCapability) -> Vec<String> {
    let expanded = sanitize_target_path(pattern);
    if expanded.is_empty() {
        return Vec::new();
    }
    if glob_capability == GlobCapability::RecursiveGlobs || !expanded.contains("**") {
        return vec![expanded];
    }
    let Some(root) = wildcard_walk_root(&expanded) else {
        return Vec::new();
    };
    let exes: Vec<String> =
        enumerate_executables_under(Path::new(&root), MAX_COMPAT_ENUM_DEPTH, MAX_ENUM_EXES_PER_TARGET)
            .into_iter()
            .filter(|cand| wildcard_matches_path(&expanded, cand))
            .collect();
    if !exes.is_empty() {
        exes
    } else {
        vec![format!(r"{root}\")]
    }
}

/// Resolve an `AppTarget` into concrete `.exe` file paths on disk (used by WFP Kill-Switch,
/// which requires exact executable paths for `FwpmGetAppIdFromFileName0`).
pub fn resolve_target_executables(target: &AppTarget) -> Vec<String> {
    resolve_target_executables_detailed(target).0
}

/// Resolve an `AppTarget` into `(executable_paths, truncated)` so Kill-Switch health checks can
/// warn users whenever a broad folder rule hits the enumeration limit.
pub fn resolve_target_executables_detailed(target: &AppTarget) -> (Vec<String>, bool) {
    let mut truncated = false;
    let raw = match target {
        AppTarget::ExactPath { path } => {
            let expanded = sanitize_target_path(path);
            if expanded.is_empty() {
                Vec::new()
            } else {
                vec![expanded]
            }
        }

        AppTarget::PathPrefix { prefix } => {
            let expanded = sanitize_target_path(prefix);
            let base = strip_trailing_glob(&expanded);
            let (exes, trunc) = enumerate_executables_under_detailed(
                Path::new(base),
                MAX_KILLSWITCH_ENUM_DEPTH,
                MAX_ENUM_EXES_PER_TARGET,
            );
            truncated |= trunc;
            exes
        }

        AppTarget::WildcardPattern { pattern } => {
            let expanded = sanitize_target_path(pattern);
            let trimmed = expanded.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else if !trimmed.contains('*') && !trimmed.contains('?') {
                vec![trimmed.to_string()]
            } else if let Some(root) = wildcard_walk_root(trimmed) {
                let (exes, trunc) = enumerate_executables_under_detailed(
                    Path::new(&root),
                    MAX_KILLSWITCH_ENUM_DEPTH,
                    MAX_ENUM_EXES_PER_TARGET,
                );
                truncated |= trunc;
                exes.into_iter()
                    .filter(|cand| wildcard_matches_path(trimmed, cand))
                    .collect()
            } else {
                Vec::new()
            }
        }

        AppTarget::MsixPackageFamily {
            package_family_name,
            extra_data_prefixes,
        } => {
            let mut exes = Vec::new();
            for pkg_path in resolve_msix_install_paths(package_family_name) {
                let clean_pkg = sanitize_target_path(&pkg_path);
                if !clean_pkg.is_empty() {
                    let (found, trunc) = enumerate_executables_under_detailed(
                        Path::new(&clean_pkg),
                        MAX_KILLSWITCH_ENUM_DEPTH,
                        MAX_ENUM_EXES_PER_TARGET,
                    );
                    truncated |= trunc;
                    exes.extend(found);
                }
            }
            for extra in extra_data_prefixes {
                let expanded = sanitize_target_path(extra);
                let base = strip_trailing_glob(&expanded);
                if !base.is_empty() {
                    let (found, trunc) = enumerate_executables_under_detailed(
                        Path::new(base),
                        MAX_KILLSWITCH_ENUM_DEPTH,
                        MAX_ENUM_EXES_PER_TARGET,
                    );
                    truncated |= trunc;
                    exes.extend(found);
                }
            }
            exes
        }
    };

    (dedup_case_insensitive(raw), truncated)
}
