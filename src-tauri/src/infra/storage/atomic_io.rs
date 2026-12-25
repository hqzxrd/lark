//! Crash-safe atomic file writes using random sibling temp files and fsync-before-rename.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use rand::RngCore;

use lark_core::error::{AppError, AppResult};

pub(crate) fn random_u64() -> u64 {
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    u64::from_ne_bytes(bytes)
}

pub(crate) fn write_bytes_atomic(target: &Path, bytes: &[u8]) -> AppResult<()> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            AppError::Storage(format!(
                "Failed to create parent directory '{}': {err}",
                parent.display()
            ))
        })?;
    }

    let file_name = target.file_name().and_then(|n| n.to_str()).unwrap_or("lark-file");
    let tmp_name = format!(
        ".{file_name}.{}.{nonce:016x}.tmp",
        std::process::id(),
        nonce = random_u64()
    );
    let tmp_path = target.with_file_name(tmp_name);

    let write_result = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new().create_new(true).write(true).open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(AppError::Storage(format!(
            "Failed to write temporary file '{}': {err}",
            tmp_path.display()
        )));
    }

    if let Err(err) = replace_file_atomic(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(AppError::Storage(format!(
            "Failed to atomically replace '{}' from '{}': {err}",
            target.display(),
            tmp_path.display()
        )));
    }

    Ok(())
}

#[cfg(windows)]
fn replace_file_atomic(tmp_path: &Path, target_path: &Path) -> std::io::Result<()> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};
    use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH};

    use crate::infra::win32::strings::path_to_wide_null;

    const MAX_REPLACE_ATTEMPTS: u32 = 5;
    const RETRY_BASE_DELAY_MS: u64 = 15;
    const HRESULT_WIN32_MASK: u32 = 0xFFFF_0000;
    const HRESULT_WIN32_FACILITY: u32 = 0x8007_0000;
    const HRESULT_CODE_MASK: u32 = 0xFFFF;

    let src_wide = path_to_wide_null(tmp_path);
    let dst_wide = path_to_wide_null(target_path);

    let flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
    let mut last_err = None;

    for attempt in 0..MAX_REPLACE_ATTEMPTS {
        // SAFETY: `src_wide` and `dst_wide` are valid NUL-terminated UTF-16 buffers that outlive
        // the Win32 `MoveFileExW` call.
        let res = unsafe { MoveFileExW(PCWSTR(src_wide.as_ptr()), PCWSTR(dst_wide.as_ptr()), flags) };
        match res {
            Ok(()) => return Ok(()),
            Err(win_err) => {
                let code = win_err.code().0 as u32;
                let win32_err = if (code & HRESULT_WIN32_MASK) == HRESULT_WIN32_FACILITY {
                    (code & HRESULT_CODE_MASK) as i32
                } else {
                    win_err.code().0
                };
                let io_err = std::io::Error::from_raw_os_error(win32_err);
                let raw = io_err.raw_os_error().unwrap_or_default() as u32;
                last_err = Some(io_err);
                // Retry briefly on transient AV / indexer lock.
                let is_retryable = raw == ERROR_ACCESS_DENIED.0 || raw == ERROR_SHARING_VIOLATION.0;
                if is_retryable && attempt + 1 < MAX_REPLACE_ATTEMPTS {
                    std::thread::sleep(std::time::Duration::from_millis(
                        RETRY_BASE_DELAY_MS * (attempt as u64 + 1),
                    ));
                    continue;
                }
                break;
            }
        }
    }

    Err(last_err.unwrap_or_else(|| std::io::Error::other("MoveFileExW failed")))
}

#[cfg(not(windows))]
fn replace_file_atomic(tmp_path: &Path, target_path: &Path) -> std::io::Result<()> {
    fs::rename(tmp_path, target_path)
}
