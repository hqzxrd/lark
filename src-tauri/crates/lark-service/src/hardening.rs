//! Protected helper installation directory hardening and binary staging.
//! Enforces strict `--replace-target` validation, reparse-point checks, and
//! SYSTEM/Administrators-only write ACLs under `ProgramData`.

use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use tracing::info;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{BOOL, ERROR_SUCCESS, HANDLE, HLOCAL, LUID, WIN32_ERROR};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, GetSecurityDescriptorDacl, GetSecurityDescriptorGroup, GetSecurityDescriptorOwner,
    LookupPrivilegeValueW, ACL, DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, LUID_AND_ATTRIBUTES,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::constants::{FILE_RETRY_INTERVAL, FILE_RETRY_TIMEOUT, FLAG_REPLACE_TARGET};
use crate::error::{ServiceError, ServiceResult};
use crate::registry::to_wide_null;
use crate::secure_fs::{
    generate_random_hex_128, normalize_path_for_cmp, path_has_reparse_point, reject_reparse_points_in_ancestors,
    strip_extended_prefix, write_exclusive_temp_file,
};
use crate::win32_guards::{HandleGuard, LocalMemGuard};

pub(crate) const PROTECTED_HELPER_SDDL: &str = "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)";
const DEFAULT_PROGRAM_DATA_ROOT: &str = r"C:\ProgramData";
const PROGRAM_DATA_ENV_VAR: &str = "ProgramData";
const HELPER_EXE_NAME: &str = "lark-service.exe";
const PRIV_TAKE_OWNERSHIP: &str = "SeTakeOwnershipPrivilege";
const PRIV_RESTORE: &str = "SeRestorePrivilege";

pub(crate) struct ProtectedHelperPaths {
    pub(crate) lark_dir: PathBuf,
    pub(crate) helper_dir: PathBuf,
    pub(crate) helper_exe: PathBuf,
}

/// Strictly validates `--replace-target <PATH>` so an elevated install can ONLY overwrite
/// `lark-service.exe` inside the exact same directory as the currently running staged binary.
pub(crate) fn validate_replace_target(current_exe: &Path, raw_target: &str) -> ServiceResult<PathBuf> {
    let trimmed = raw_target.trim().trim_matches('"');
    let target = PathBuf::from(trimmed);
    if !target.is_absolute() {
        return Err(ServiceError::Validation(format!(
            "{FLAG_REPLACE_TARGET} must be an absolute path: '{trimmed}'"
        )));
    }
    if target.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ServiceError::Validation(format!(
            "{FLAG_REPLACE_TARGET} must not contain parent traversal: '{trimmed}'"
        )));
    }
    let file_ok = target
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case(HELPER_EXE_NAME));
    if !file_ok {
        return Err(ServiceError::Validation(format!(
            "{FLAG_REPLACE_TARGET} must point to {HELPER_EXE_NAME}: '{trimmed}'"
        )));
    }
    let Some(cur_dir) = current_exe.parent() else {
        return Err(ServiceError::Validation(
            "Current executable has no parent directory".to_string(),
        ));
    };
    let Some(tgt_dir) = target.parent() else {
        return Err(ServiceError::Validation(format!(
            "{FLAG_REPLACE_TARGET} has no parent directory: '{trimmed}'"
        )));
    };
    if normalize_path_for_cmp(cur_dir) != normalize_path_for_cmp(tgt_dir) {
        return Err(ServiceError::Validation(format!(
            "{FLAG_REPLACE_TARGET} must be in the same directory as '{}'",
            current_exe.display()
        )));
    }
    Ok(target)
}

pub(crate) fn copy_staged_binary_with_retry(src: &Path, dst: &Path) -> ServiceResult<()> {
    let deadline = Instant::now() + FILE_RETRY_TIMEOUT;
    let mut last_err = None;
    while Instant::now() < deadline {
        match std::fs::copy(src, dst) {
            Ok(_) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                std::thread::sleep(FILE_RETRY_INTERVAL);
            }
        }
    }
    Err(ServiceError::Hardening(format!(
        "Failed to replace '{}' from '{}': {}",
        dst.display(),
        src.display(),
        last_err.map(|e| e.to_string()).unwrap_or_else(|| "timeout".to_string())
    )))
}

/// Resolve `ProgramData\Lark`, `ProgramData\Lark\Helper`, and
/// `ProgramData\Lark\Helper\lark-service.exe`, verifying none of the existing segments
/// or ancestors has `FILE_ATTRIBUTE_REPARSE_POINT`.
pub(crate) fn resolve_protected_helper_paths() -> ServiceResult<ProtectedHelperPaths> {
    let root = resolve_program_data_root();
    let lark_dir = root.join("Lark");
    let helper_dir = lark_dir.join("Helper");
    let helper_exe = helper_dir.join(HELPER_EXE_NAME);

    reject_reparse_points_in_ancestors(&helper_exe)?;
    for segment in [&lark_dir, &helper_dir, &helper_exe] {
        if path_has_reparse_point(segment)? {
            return Err(ServiceError::Hardening(format!(
                "Refusing protected helper path '{}' because it is a reparse point",
                segment.display()
            )));
        }
    }
    Ok(ProtectedHelperPaths {
        lark_dir,
        helper_dir,
        helper_exe,
    })
}

pub(crate) fn stage_protected_helper_binary(src_exe: &Path) -> ServiceResult<PathBuf> {
    let paths = resolve_protected_helper_paths()?;
    ensure_protected_dir(&paths.lark_dir)?;
    ensure_protected_dir(&paths.helper_dir)?;

    reject_reparse_points_in_ancestors(&paths.helper_exe)?;
    if normalize_path_for_cmp(src_exe) != normalize_path_for_cmp(&paths.helper_exe) {
        install_binary_into_protected_dir(src_exe, &paths.helper_dir, &paths.helper_exe)?;
    }

    if path_has_reparse_point(&paths.helper_exe)? {
        return Err(ServiceError::Hardening(format!(
            "Refusing reparse point binary '{}'",
            paths.helper_exe.display()
        )));
    }
    apply_protected_helper_dacl(&paths.helper_exe)?;
    Ok(paths.helper_exe)
}

fn ensure_protected_dir(dir: &Path) -> ServiceResult<()> {
    if !dir.exists() {
        std::fs::create_dir_all(dir)
            .map_err(|e| ServiceError::Hardening(format!("Failed to create '{}': {e}", dir.display())))?;
    }
    if path_has_reparse_point(dir)? {
        return Err(ServiceError::Hardening(format!(
            "Refusing reparse point directory '{}'",
            dir.display()
        )));
    }
    apply_protected_helper_dacl(dir)
}

fn install_binary_into_protected_dir(src_exe: &Path, helper_dir: &Path, protected_exe: &Path) -> ServiceResult<()> {
    let binary_bytes = std::fs::read(src_exe)
        .map_err(|e| ServiceError::Hardening(format!("Failed to read source binary '{}': {e}", src_exe.display())))?;
    let rand_hex = generate_random_hex_128()?;
    let tmp_exe = helper_dir.join(format!(".lark-service.{rand_hex}.tmp"));

    write_exclusive_temp_file(&tmp_exe, &binary_bytes).map_err(|e| ServiceError::Hardening(e.to_string()))?;

    if path_has_reparse_point(protected_exe)? {
        let _ = std::fs::remove_file(&tmp_exe);
        return Err(ServiceError::Hardening(format!(
            "Refusing reparse point binary '{}'",
            protected_exe.display()
        )));
    }

    if let Err(e) = move_file_replace_with_retry(&tmp_exe, protected_exe) {
        let _ = std::fs::remove_file(&tmp_exe);
        return Err(e);
    }

    info!(
        "Installed hardened service binary '{}' from '{}'",
        protected_exe.display(),
        src_exe.display()
    );
    Ok(())
}

fn resolve_program_data_root() -> PathBuf {
    let Ok(raw) = std::env::var(PROGRAM_DATA_ENV_VAR) else {
        return PathBuf::from(DEFAULT_PROGRAM_DATA_ROOT);
    };
    let trimmed = raw.trim().trim_matches('"').trim();
    if trimmed.is_empty() {
        return PathBuf::from(DEFAULT_PROGRAM_DATA_ROOT);
    }
    let candidate = PathBuf::from(trimmed);
    let is_valid = candidate.is_absolute()
        && !candidate.components().any(|c| matches!(c, Component::ParentDir))
        && candidate.is_dir()
        && reject_reparse_points_in_ancestors(&candidate).is_ok();
    if is_valid {
        candidate
    } else {
        PathBuf::from(DEFAULT_PROGRAM_DATA_ROOT)
    }
}

fn enable_process_privilege_best_effort(priv_name: &str) {
    let mut token = HANDLE::default();
    // SAFETY: `GetCurrentProcess()` returns the current process pseudo-handle and `&mut token`
    // receives an owned token handle immediately wrapped in `HandleGuard`.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) };
    if opened.is_err() || token.is_invalid() || token.0.is_null() {
        return;
    }
    let _token_guard = HandleGuard(token);

    let priv_w = to_wide_null(priv_name);
    let mut luid = LUID::default();
    // SAFETY: Null system name queries the local system, `priv_w` is null-terminated UTF-16.
    if unsafe { LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(priv_w.as_ptr()), &mut luid) }.is_err() {
        return;
    }

    let tp = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        Privileges: [LUID_AND_ATTRIBUTES {
            Luid: luid,
            Attributes: SE_PRIVILEGE_ENABLED,
        }],
    };
    // SAFETY: `token` is open with `TOKEN_ADJUST_PRIVILEGES` and `tp` holds 1 valid entry.
    let _ = unsafe { AdjustTokenPrivileges(token, false, Some(&tp), 0, None, None) };
}

fn move_file_replace_with_retry(src: &Path, dst: &Path) -> ServiceResult<()> {
    let src_str = src.to_str().ok_or_else(|| {
        ServiceError::Validation(format!("Staged binary path is not valid UTF-8: '{}'", src.display()))
    })?;
    let dst_str = dst.to_str().ok_or_else(|| {
        ServiceError::Validation(format!("Target binary path is not valid UTF-8: '{}'", dst.display()))
    })?;
    let src_wide = to_wide_null(strip_extended_prefix(src_str));
    let dst_wide = to_wide_null(strip_extended_prefix(dst_str));

    let deadline = Instant::now() + FILE_RETRY_TIMEOUT;
    loop {
        // SAFETY: `src_wide` and `dst_wide` are null-terminated UTF-16 paths valid for the call.
        match unsafe {
            MoveFileExW(
                PCWSTR(src_wide.as_ptr()),
                PCWSTR(dst_wide.as_ptr()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        } {
            Ok(()) => return Ok(()),
            Err(e) => {
                if Instant::now() >= deadline {
                    return Err(ServiceError::Hardening(format!(
                        "Failed to atomically move '{}' to '{}': {e}",
                        src.display(),
                        dst.display()
                    )));
                }
                std::thread::sleep(FILE_RETRY_INTERVAL);
            }
        }
    }
}

struct ParsedSddlParts {
    _sd_guard: LocalMemGuard,
    owner: PSID,
    group: PSID,
    dacl: *mut ACL,
}

fn parse_sddl_security_parts(sddl: &str) -> ServiceResult<ParsedSddlParts> {
    let sddl_wide = to_wide_null(sddl);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `sddl_wide` is null-terminated UTF-16 and `&mut sd` receives a `LocalAlloc`
    // security descriptor immediately wrapped in `LocalMemGuard`.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(sddl_wide.as_ptr()), SDDL_REVISION_1, &mut sd, None)
    }
    .map_err(|e| {
        ServiceError::Hardening(format!(
            "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {e}"
        ))
    })?;
    let sd_guard = LocalMemGuard(HLOCAL(sd.0));

    let mut owner = PSID::default();
    let mut owner_defaulted = BOOL(0);
    // SAFETY: `sd` is kept live by `sd_guard`; `owner` borrows into `sd`.
    unsafe { GetSecurityDescriptorOwner(sd, &mut owner, &mut owner_defaulted) }
        .map_err(|e| ServiceError::Hardening(format!("GetSecurityDescriptorOwner failed: {e}")))?;
    if owner.0.is_null() {
        return Err(ServiceError::Hardening(
            "Parsed helper SDDL did not produce a valid owner SID".to_string(),
        ));
    }

    let mut group = PSID::default();
    let mut group_defaulted = BOOL(0);
    // SAFETY: `sd` is kept live by `sd_guard`; `group` borrows into `sd`.
    unsafe { GetSecurityDescriptorGroup(sd, &mut group, &mut group_defaulted) }
        .map_err(|e| ServiceError::Hardening(format!("GetSecurityDescriptorGroup failed: {e}")))?;
    if group.0.is_null() {
        return Err(ServiceError::Hardening(
            "Parsed helper SDDL did not produce a valid group SID".to_string(),
        ));
    }

    let mut dacl_present = BOOL(0);
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut dacl_defaulted = BOOL(0);
    // SAFETY: `sd` is kept live by `sd_guard`; `dacl` borrows into `sd`.
    unsafe { GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted) }
        .map_err(|e| ServiceError::Hardening(format!("GetSecurityDescriptorDacl failed: {e}")))?;
    if !dacl_present.as_bool() || dacl.is_null() {
        return Err(ServiceError::Hardening(
            "Parsed helper SDDL did not produce a valid non-null DACL".to_string(),
        ));
    }

    Ok(ParsedSddlParts {
        _sd_guard: sd_guard,
        owner,
        group,
        dacl,
    })
}

fn set_full_security_info(path_wide: &[u16], parts: &ParsedSddlParts) -> WIN32_ERROR {
    let full_info = OWNER_SECURITY_INFORMATION
        | GROUP_SECURITY_INFORMATION
        | DACL_SECURITY_INFORMATION
        | PROTECTED_DACL_SECURITY_INFORMATION;
    // SAFETY: `path_wide` is null-terminated UTF-16 and `parts.{owner,group,dacl}` borrow into
    // `parts._sd_guard` which lives for the entire call.
    unsafe {
        SetNamedSecurityInfoW(
            PCWSTR(path_wide.as_ptr()),
            SE_FILE_OBJECT,
            full_info,
            parts.owner,
            parts.group,
            Some(parts.dacl.cast_const()),
            None,
        )
    }
}

fn apply_protected_helper_dacl(path: &Path) -> ServiceResult<()> {
    if path_has_reparse_point(path)? {
        return Err(ServiceError::Hardening(format!(
            "Refusing to apply DACL to reparse point '{}'",
            path.display()
        )));
    }

    enable_process_privilege_best_effort(PRIV_TAKE_OWNERSHIP);
    enable_process_privilege_best_effort(PRIV_RESTORE);

    let parts = parse_sddl_security_parts(PROTECTED_HELPER_SDDL)?;
    let path_str = path.to_str().ok_or_else(|| {
        ServiceError::Validation(format!(
            "Protected helper path is not valid UTF-8: '{}'",
            path.display()
        ))
    })?;
    let path_wide = to_wide_null(strip_extended_prefix(path_str));

    let mut status = set_full_security_info(&path_wide, &parts);
    if status != ERROR_SUCCESS {
        // SAFETY: `path_wide` and `parts.owner` remain valid while `parts._sd_guard` is live.
        let owner_status = unsafe {
            SetNamedSecurityInfoW(
                PCWSTR(path_wide.as_ptr()),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                parts.owner,
                None,
                None,
                None,
            )
        };
        if owner_status == ERROR_SUCCESS {
            status = set_full_security_info(&path_wide, &parts);
        }
    }
    if status != ERROR_SUCCESS {
        return Err(ServiceError::Hardening(format!(
            "SetNamedSecurityInfoW('{}') failed: {:?}",
            path.display(),
            status
        )));
    }
    Ok(())
}
