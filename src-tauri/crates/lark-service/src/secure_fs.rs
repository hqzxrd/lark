//! Security-hardened filesystem primitives for privileged writes and path checks.
//! Provides reparse-point rejection, CSPRNG temp-file creation, atomic commits,
//! path normalization, and `dirty-state.json` persistence.

use std::ffi::c_void;
use std::fmt::Write as _;
use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

use chrono::Utc;
use lark_ipc::DirtyState;
use tracing::warn;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{GetLastError, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND};
use windows::Win32::Storage::FileSystem::{
    GetFileAttributesW, MoveFileExW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
    INVALID_FILE_ATTRIBUTES, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
};

use crate::error::{ServiceError, ServiceResult};
use crate::registry::{to_wide_null, write_helper_reg_string, REG_VAL_LAST_DIRTY_PATH};

const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
const DIRTY_STATE_FILENAME: &str = "dirty-state.json";
const ATOMIC_COMMIT_MAX_ATTEMPTS: usize = 5;
const ATOMIC_COMMIT_RETRY_DELAY: Duration = Duration::from_millis(40);
const RANDOM_TOKEN_BYTES: usize = 16;

#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(h_algorithm: *mut c_void, pb_buffer: *mut u8, cb_buffer: u32, dw_flags: u32) -> i32;
}

/// Strips wrapping quotes/whitespace and the Win32 extended-length prefix (`\\?\`).
pub(crate) fn strip_extended_prefix(path: &str) -> &str {
    let trimmed = path.trim().trim_matches('"').trim();
    trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed)
}

/// Normalizes a Windows path string for case-insensitive equality comparisons.
pub(crate) fn normalize_windows_path(path: &str) -> String {
    strip_extended_prefix(path)
        .replace('/', r"\")
        .trim_end_matches('\\')
        .to_lowercase()
}

/// Normalizes a `Path` for case-insensitive equality comparisons.
pub(crate) fn normalize_path_for_cmp(path: &Path) -> String {
    let raw = path.to_string_lossy();
    normalize_windows_path(&raw)
}

/// Generates 128 bits of CSPRNG entropy encoded as 32 lowercase hex characters.
/// Fails closed if Windows CNG `BCryptGenRandom` returns a negative NTSTATUS.
pub(crate) fn generate_random_hex_128() -> ServiceResult<String> {
    let mut bytes = [0u8; RANDOM_TOKEN_BYTES];
    // SAFETY: `bytes` is a 16-byte writable buffer and null algorithm with
    // `BCRYPT_USE_SYSTEM_PREFERRED_RNG` is valid per CNG documentation.
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(ServiceError::Filesystem(format!(
            "BCryptGenRandom failed: NTSTATUS 0x{:08X}",
            status as u32
        )));
    }
    let mut hex = String::with_capacity(RANDOM_TOKEN_BYTES * 2);
    for b in bytes {
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Check whether `path` currently exists with `FILE_ATTRIBUTE_REPARSE_POINT` (NTFS junction,
/// symlink, mount point, or any custom reparse tag). Non-existent paths return `Ok(false)`.
pub(crate) fn path_has_reparse_point(path: &Path) -> ServiceResult<bool> {
    let raw = path.to_string_lossy();
    let check_str = if raw.len() == 2 && raw.as_bytes()[1] == b':' {
        format!(r"{raw}\")
    } else {
        raw.into_owned()
    };
    let wide = to_wide_null(&check_str);
    // SAFETY: `wide` is null-terminated UTF-16 valid for the duration of `GetFileAttributesW`.
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if attrs == INVALID_FILE_ATTRIBUTES {
        // SAFETY: `GetLastError` reads the calling thread's last Win32 error code immediately
        // after `GetFileAttributesW` returned `INVALID_FILE_ATTRIBUTES`.
        let err = unsafe { GetLastError() };
        if err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND {
            return Ok(false);
        }
        return Err(ServiceError::Filesystem(format!(
            "GetFileAttributesW('{}') failed: {:?}",
            path.display(),
            err
        )));
    }
    Ok((attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0)
}

/// Walk `target` and EVERY existing ancestor directory, rejecting any `FILE_ATTRIBUTE_REPARSE_POINT`.
pub(crate) fn reject_reparse_points_in_ancestors(target: &Path) -> ServiceResult<()> {
    for ancestor in target.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if path_has_reparse_point(ancestor)? {
            return Err(ServiceError::Filesystem(format!(
                "Refusing path '{}' because '{}' is a reparse point (junction/symlink)",
                target.display(),
                ancestor.display()
            )));
        }
    }
    Ok(())
}

/// Atomically write `bytes` to `target` using an unpredictable 128-bit temp file opened with
/// `create_new(true)` + `FILE_FLAG_OPEN_REPARSE_POINT`, verifying no ancestor is a reparse point
/// before and after directory creation and right before `MoveFileExW`.
pub(crate) fn write_file_atomic_secure(target: &Path, bytes: &[u8]) -> ServiceResult<()> {
    reject_reparse_points_in_ancestors(target)?;
    ensure_parent_dir(target)?;
    reject_reparse_points_in_ancestors(target)?;

    let file_name = target.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        ServiceError::Validation(format!(
            "Target path has no valid UTF-8 file name: '{}'",
            target.display()
        ))
    })?;
    let token = generate_random_hex_128()?;
    let tmp_path = target.with_file_name(format!(".{file_name}.tmp.{token}"));

    write_exclusive_temp_file(&tmp_path, bytes)?;
    commit_temp_file_atomic(&tmp_path, target)
}

pub(crate) fn read_dirty_state(path: &str) -> Option<DirtyState> {
    let trimmed = path.trim();
    validate_dirty_state_path(trimmed).ok()?;
    let data = std::fs::read_to_string(trimmed).ok()?;
    serde_json::from_str::<DirtyState>(data.trim_start_matches('\u{FEFF}')).ok()
}

pub(crate) fn validate_dirty_state_path(path: &str) -> ServiceResult<()> {
    let target = Path::new(path);
    if !target.is_absolute() {
        return Err(ServiceError::Validation(format!(
            "dirty_state_path must be absolute: '{path}'"
        )));
    }
    if target
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(ServiceError::Validation(format!(
            "dirty_state_path must not contain parent traversal: '{path}'"
        )));
    }
    let file_ok = target
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case(DIRTY_STATE_FILENAME));
    if !file_ok {
        return Err(ServiceError::Validation(format!(
            "dirty_state_path must point to {DIRTY_STATE_FILENAME}: '{path}'"
        )));
    }
    reject_reparse_points_in_ancestors(target)
}

pub(crate) fn update_dirty_state(path: &str, mutate: impl FnOnce(&mut DirtyState)) -> ServiceResult<()> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    validate_dirty_state_path(trimmed)?;

    let mut state = read_dirty_state(trimmed).unwrap_or_default();
    mutate(&mut state);
    state.updated_at = Some(Utc::now().to_rfc3339());

    let json = serde_json::to_string_pretty(&state)
        .map_err(|e| ServiceError::Filesystem(format!("Failed to serialize {DIRTY_STATE_FILENAME}: {e}")))?;
    write_file_atomic_secure(Path::new(trimmed), json.as_bytes())?;

    if let Err(e) = write_helper_reg_string(REG_VAL_LAST_DIRTY_PATH, trimmed) {
        warn!("Could not persist LastDirtyStatePath in HKLM: {e}");
    }
    Ok(())
}

fn ensure_parent_dir(target: &Path) -> ServiceResult<()> {
    let Some(parent) = target.parent() else {
        return Ok(());
    };
    if parent.as_os_str().is_empty() {
        return Ok(());
    }
    std::fs::create_dir_all(parent)
        .map_err(|e| ServiceError::Filesystem(format!("Failed to create parent directory '{}': {e}", parent.display())))
}

pub(crate) fn write_exclusive_temp_file(tmp_path: &Path, bytes: &[u8]) -> ServiceResult<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0)
        .open(tmp_path)
        .map_err(|e| {
            ServiceError::Filesystem(format!(
                "Failed to exclusively create temp file '{}': {e}",
                tmp_path.display()
            ))
        })?;
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(tmp_path);
        return Err(ServiceError::Filesystem(format!(
            "Failed to write/flush temp file '{}': {e}",
            tmp_path.display()
        )));
    }
    Ok(())
}

fn commit_temp_file_atomic(tmp_path: &Path, target: &Path) -> ServiceResult<()> {
    let tmp_str = tmp_path
        .to_str()
        .ok_or_else(|| ServiceError::Validation("Temp file path is not valid UTF-8".to_string()))?;
    let dst_str = target
        .to_str()
        .ok_or_else(|| ServiceError::Validation("Target file path is not valid UTF-8".to_string()))?;
    let tmp_w = to_wide_null(tmp_str);
    let dst_w = to_wide_null(dst_str);

    let mut last_err = None;
    for attempt in 0..ATOMIC_COMMIT_MAX_ATTEMPTS {
        if let Err(e) = reject_reparse_points_in_ancestors(target) {
            let _ = std::fs::remove_file(tmp_path);
            return Err(e);
        }
        // SAFETY: `tmp_w` and `dst_w` are null-terminated UTF-16 paths valid for the call.
        match unsafe {
            MoveFileExW(
                PCWSTR(tmp_w.as_ptr()),
                PCWSTR(dst_w.as_ptr()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        } {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if attempt + 1 < ATOMIC_COMMIT_MAX_ATTEMPTS {
                    std::thread::sleep(ATOMIC_COMMIT_RETRY_DELAY);
                }
            }
        }
    }

    let _ = std::fs::remove_file(tmp_path);
    Err(ServiceError::Filesystem(format!(
        "Failed to atomically commit '{}': {}",
        target.display(),
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".to_string())
    )))
}
