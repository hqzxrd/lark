//! Locates companion `lark-service` binaries and invokes elevated install/uninstall CLI commands.

use std::path::{Path, PathBuf};

use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

use crate::infra::win32::process_exec::{run_elevated_shell_execute, ElevatedExecOutcome, ElevatedExecSpec};
use crate::infra::win32::strings::strip_extended_prefix;
use lark_core::diagnostics::AppErrorPayload;
use lark_core::error::{AppError, AppResult};

const ELEVATED_WAIT_TIMEOUT_MS: u32 = 75_000;

pub(super) struct LocatedServiceBinaries {
    pub(super) current_exe: PathBuf,
    pub(super) target_service_exe: PathBuf,
    pub(super) staged_new_exe: Option<PathBuf>,
}

/// Locates `lark.exe`, the target `lark-service.exe`, and any staged `lark-service.new.exe`
/// waiting to replace a previously locked running service binary on the next install/reinstall.
pub(super) fn locate_service_binaries() -> AppResult<LocatedServiceBinaries> {
    let current_exe =
        std::env::current_exe().map_err(|e| AppError::Service(format!("Failed to locate current executable: {e}")))?;
    let exe_dir = current_exe
        .parent()
        .ok_or_else(|| AppError::Service("Current executable has no parent directory".to_string()))?;

    let target_service_exe = exe_dir.join("lark-service.exe");
    let staged = exe_dir.join("lark-service.new.exe");
    let staged_new_exe = staged.exists().then_some(staged);

    if target_service_exe.exists() || staged_new_exe.is_some() {
        return Ok(LocatedServiceBinaries {
            current_exe,
            target_service_exe,
            staged_new_exe,
        });
    }

    Err(AppError::NotFound(format!(
        "Privileged helper binary not found next to application: {}",
        target_service_exe.display()
    )))
}

pub(super) fn locate_service_binary() -> AppResult<PathBuf> {
    match locate_service_binaries() {
        Ok(bins) => {
            if bins.target_service_exe.exists() {
                return Ok(bins.target_service_exe);
            }
            if let Some(service_exe) = bins.staged_new_exe {
                return Ok(service_exe);
            }
        }
        Err(orig_err) => {
            let pd = std::env::var("ProgramData")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| r"C:\ProgramData".to_string());
            let protected = PathBuf::from(pd.trim())
                .join("Lark")
                .join("Helper")
                .join("lark-service.exe");
            if protected.exists() {
                return Ok(protected);
            }
            return Err(orig_err);
        }
    }

    Err(AppError::NotFound("Privileged helper binary not found".to_string()))
}

pub(super) fn run_elevated_service_cli(service_exe: &Path, args: &str) -> AppResult<()> {
    let raw_file_str = service_exe
        .to_str()
        .ok_or_else(|| AppError::Service("Service executable path is not valid UTF-8".into()))?;
    let clean_file = PathBuf::from(strip_extended_prefix(raw_file_str));
    let clean_dir = clean_file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf);

    let outcome = run_elevated_shell_execute(ElevatedExecSpec {
        file: &clean_file,
        params: Some(args),
        directory: clean_dir.as_deref(),
        show_cmd: SW_HIDE.0,
        timeout_ms: ELEVATED_WAIT_TIMEOUT_MS,
        terminate_on_timeout: false,
    })
    .map_err(|e| AppError::Service(format!("Failed to launch elevated lark-service.exe: {e}")))?;

    match outcome {
        ElevatedExecOutcome::Exited(0) => Ok(()),
        ElevatedExecOutcome::Exited(code) => Err(AppError::Service(format!(
            "Elevated lark-service.exe exited with error code {code}"
        ))),
        ElevatedExecOutcome::Cancelled => Err(AppError::Coded(AppErrorPayload::UacCancelled)),
        ElevatedExecOutcome::TimedOut { .. } => Err(AppError::Service(
            "Timed out waiting for elevated lark-service.exe operation to complete".to_string(),
        )),
    }
}
