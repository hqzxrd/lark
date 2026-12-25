//! Path traversal guards, restricted system-directory checks, and writability probes for storage.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use thiserror::Error;

use lark_core::error::{AppError, AppResult};

use super::atomic_io::random_u64;

const PROTECTED_DIR_ENV_VARS: [&str; 5] = [
    "SystemRoot",
    "windir",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
];

const FALLBACK_PROTECTED_ROOTS: [&str; 3] = [r"C:\Windows", r"C:\Program Files", r"C:\Program Files (x86)"];

pub(super) fn validate_safe_id(id: &str, label: &str) -> AppResult<()> {
    if id.is_empty() || id.len() > 128 {
        return Err(AppError::Validation(format!(
            "Invalid {label}: must be 1..=128 characters"
        )));
    }
    if id.starts_with('.') || id.ends_with('.') || id.contains("..") {
        return Err(AppError::Validation(format!(
            "Invalid {label} '{id}': relative path segments are not allowed"
        )));
    }
    let valid = id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !valid {
        return Err(AppError::Validation(format!(
            "Invalid {label} '{id}': only ASCII letters, digits, '-', '_', '.' are allowed"
        )));
    }
    let stem = id.split('.').next().unwrap_or(id).to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return Err(AppError::Validation(format!(
            "Invalid {label} '{id}': Windows reserved device name is not allowed"
        )));
    }
    Ok(())
}

fn normalize_windows_prefix_path(raw: &str) -> Option<String> {
    let mut s = raw.trim().replace('/', "\\");
    let lower_head = s.to_ascii_lowercase();
    if lower_head.starts_with(r"\\?\unc\") {
        s = format!(r"\\{}", &s[8..]);
    } else if lower_head.starts_with(r"\\?\") || lower_head.starts_with(r"\??\") {
        s = s[4..].to_string();
    }

    let is_unc = s.starts_with(r"\\");
    let body = if is_unc { &s[2..] } else { s.as_str() };
    let min_root_parts = if is_unc { 2usize } else { 1usize };

    let mut parts: Vec<&str> = Vec::new();
    for seg in body.split('\\') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if parts.len() > min_root_parts {
                parts.pop();
            }
            continue;
        }
        parts.push(seg);
    }

    if parts.len() < min_root_parts {
        return None;
    }
    if !is_unc {
        let first = parts[0].as_bytes();
        let is_drive = first.len() == 2 && first[0].is_ascii_alphabetic() && first[1] == b':';
        if !is_drive {
            return None;
        }
    }

    let joined = parts.join("\\");
    let rebuilt = if is_unc { format!(r"\\{joined}") } else { joined };
    Some(rebuilt.to_lowercase())
}

fn is_within_protected_root(candidate_norm: &str, root_norm: &str) -> bool {
    if root_norm.is_empty() {
        return false;
    }
    candidate_norm == root_norm
        || candidate_norm
            .strip_prefix(root_norm)
            .is_some_and(|rest| rest.starts_with('\\'))
}

pub(crate) fn detect_restricted_location(path: &Path) -> Option<String> {
    let raw_lossy = path.to_string_lossy();
    let candidate_norm = normalize_windows_prefix_path(&raw_lossy).or_else(|| {
        let cwd = std::env::current_dir().ok()?;
        normalize_windows_prefix_path(&cwd.join(path).to_string_lossy())
    })?;

    let mut roots: Vec<String> = Vec::with_capacity(8);
    for env_key in PROTECTED_DIR_ENV_VARS {
        if let Some(val) = std::env::var_os(env_key) {
            if let Some(norm) = normalize_windows_prefix_path(&val.to_string_lossy()) {
                if !roots.contains(&norm) {
                    roots.push(norm);
                }
            }
        }
    }
    for fallback in FALLBACK_PROTECTED_ROOTS {
        if let Some(norm) = normalize_windows_prefix_path(fallback) {
            if !roots.contains(&norm) {
                roots.push(norm);
            }
        }
    }

    if roots.iter().any(|root| is_within_protected_root(&candidate_norm, root)) {
        return Some(format!(
            "Portable folder '{}' is inside a protected Windows system directory. Move Lark to a user-writable folder (for example C:\\Tools\\Lark) to avoid UAC VirtualStore split-brain.",
            path.display()
        ));
    }
    None
}

#[derive(Debug, Error)]
#[error("{0}")]
pub(super) struct WriteProbeError(pub(super) String);

pub(super) fn probe_directory_writable(dir: &Path) -> Result<(), WriteProbeError> {
    fs::create_dir_all(dir)
        .map_err(|err| WriteProbeError(format!("Cannot create portable directory '{}': {err}", dir.display())))?;

    let token = random_u64();
    let probe_path = dir.join(format!(".lark-write-probe-{}-{token:016x}.tmp", std::process::id()));

    let write_res = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new().create_new(true).write(true).open(&probe_path)?;
        file.write_all(b"lark-writable-probe")?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&probe_path);
        return Err(WriteProbeError(format!(
            "Directory '{}' is not writable without elevation: {err}",
            dir.display()
        )));
    }

    if let Err(err) = fs::remove_file(&probe_path) {
        return Err(WriteProbeError(format!(
            "Created write probe in '{}' but failed to remove it: {err}",
            dir.display()
        )));
    }

    Ok(())
}
