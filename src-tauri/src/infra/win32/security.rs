//! Queries the current process token user SID as a Win32 string SID (`S-1-5-...`).

use std::ffi::c_void;

use windows::core::PWSTR;
use windows::Win32::Foundation::{GetLastError, ERROR_INSUFFICIENT_BUFFER, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use lark_core::error::{AppError, AppResult};

use super::handles::{HandleGuard, LocalMemGuard};

/// Returns the string SID (e.g. `S-1-5-21-...`) of the current interactive process user.
pub(crate) fn current_user_sid_string() -> AppResult<String> {
    let mut token = HANDLE::default();
    // SAFETY: `GetCurrentProcess()` returns the current process pseudo-handle and `&mut token`
    // receives an owned token handle immediately wrapped in `HandleGuard`.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .map_err(|e| AppError::Service(format!("OpenProcessToken failed: {e}")))?;
    let token_guard = HandleGuard(token);

    let mut needed: u32 = 0;
    // SAFETY: `token_guard.0` is open with `TOKEN_QUERY`; passing `None` probes required byte length.
    let first = unsafe { GetTokenInformation(token_guard.0, TokenUser, None, 0, &mut needed) };
    if first.is_ok() || needed == 0 || needed > 64 * 1024 {
        return Err(AppError::Service(
            "Unexpected response from GetTokenInformation(TokenUser)".to_string(),
        ));
    }
    // SAFETY: Reading thread-local error immediately after `GetTokenInformation` failed.
    let last_err = unsafe { GetLastError() };
    if last_err != ERROR_INSUFFICIENT_BUFFER {
        return Err(AppError::Service(format!(
            "GetTokenInformation(TokenUser) probe failed: {last_err:?}"
        )));
    }

    // Allocate 8-byte aligned storage for `TOKEN_USER` (contains `PSID` pointer).
    let words = (needed as usize).div_ceil(std::mem::size_of::<u64>());
    let mut buf = vec![0u64; words];
    let buf_bytes = (buf.len() * std::mem::size_of::<u64>()) as u32;
    // SAFETY: `buf` is 8-byte aligned with `buf_bytes >= needed` writable bytes.
    unsafe {
        GetTokenInformation(
            token_guard.0,
            TokenUser,
            Some(buf.as_mut_ptr().cast::<c_void>()),
            buf_bytes,
            &mut needed,
        )
    }
    .map_err(|e| AppError::Service(format!("GetTokenInformation(TokenUser) failed: {e}")))?;

    if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
        return Err(AppError::Service(
            "GetTokenInformation(TokenUser) returned truncated buffer".to_string(),
        ));
    }

    // SAFETY: `GetTokenInformation(TokenUser)` succeeded and initialized `TOKEN_USER` inside 8-byte aligned `buf`.
    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };
    let mut sid_pwstr = PWSTR::null();
    // SAFETY: `token_user.User.Sid` points into live `buf`; `&mut sid_pwstr` receives a `LocalAlloc` string.
    unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_pwstr) }
        .map_err(|e| AppError::Service(format!("ConvertSidToStringSidW failed: {e}")))?;
    let _sid_guard = LocalMemGuard(HLOCAL(sid_pwstr.0.cast::<c_void>()));

    // SAFETY: `sid_pwstr` is a valid null-terminated UTF-16 string kept alive by `_sid_guard`.
    let sid =
        unsafe { sid_pwstr.to_string() }.map_err(|e| AppError::Service(format!("Invalid UTF-16 SID string: {e}")))?;
    if !sid.starts_with("S-1-") || !sid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(AppError::Service(format!(
            "Converted user SID has unexpected format: '{sid}'"
        )));
    }
    Ok(sid)
}
