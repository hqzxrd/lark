//! UTF-16 NUL-terminated encoding, extended-prefix stripping, and Win32 command-line quoting helpers.

use std::os::windows::ffi::OsStrExt;
use std::path::Path;

/// Encodes a UTF-8 string as NUL-terminated UTF-16 for Win32 `*W` APIs.
pub(crate) fn to_wide_null(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Encodes a `Path` losslessly as NUL-terminated UTF-16 for Win32 `*W` APIs.
pub(crate) fn path_to_wide_null(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

/// Strips a leading extended-length `\\?\` prefix when passing paths to Win32 shell/CLI tools.
pub(crate) fn strip_extended_prefix(path: &str) -> &str {
    path.strip_prefix(r"\\?\").unwrap_or(path)
}

/// Quotes a single Windows command-line argument following `CommandLineToArgvW` escaping rules.
pub(crate) fn quote_win32_arg(arg: &str) -> String {
    let clean = strip_extended_prefix(arg);
    let mut out = String::with_capacity(clean.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in clean.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}
