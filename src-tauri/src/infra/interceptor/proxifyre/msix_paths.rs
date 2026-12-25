//! Non-elevated MSIX `PackageFamilyName` install path resolution via Win32 Appx APIs.

use tracing::warn;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
use windows::Win32::Storage::Packaging::Appx::{GetPackagePathByFullName, GetPackagesByPackageFamily};

use crate::infra::win32::strings::to_wide_null;

/// Resolve installed MSIX package folder paths for a `PackageFamilyName` using
/// Win32 `GetPackagesByPackageFamily` + `GetPackagePathByFullName` (works non-elevated).
pub fn resolve_msix_install_paths(package_family_name: &str) -> Vec<String> {
    let pfn = package_family_name.trim();
    if pfn.is_empty() {
        return Vec::new();
    }

    let pfn_wide = to_wide_null(pfn);
    let mut count: u32 = 0;
    let mut buffer_len: u32 = 0;

    // SAFETY: `pfn_wide` is null-terminated UTF-16; passing `None` and null buffer probes only
    // the required `count` and UTF-16 `buffer_len`.
    let probe = unsafe {
        GetPackagesByPackageFamily(
            PCWSTR(pfn_wide.as_ptr()),
            &mut count,
            None,
            &mut buffer_len,
            PWSTR::null(),
        )
    };
    if probe != ERROR_INSUFFICIENT_BUFFER || count == 0 || buffer_len == 0 {
        return Vec::new();
    }

    let mut full_names: Vec<PWSTR> = vec![PWSTR::null(); count as usize];
    let mut name_buffer: Vec<u16> = vec![0u16; buffer_len as usize];

    // SAFETY: `full_names` and `name_buffer` are allocated to the exact sizes returned by the
    // probe call, and `pfn_wide` is null-terminated UTF-16 valid for the call.
    let fetch = unsafe {
        GetPackagesByPackageFamily(
            PCWSTR(pfn_wide.as_ptr()),
            &mut count,
            Some(full_names.as_mut_ptr()),
            &mut buffer_len,
            PWSTR(name_buffer.as_mut_ptr()),
        )
    };
    if fetch != ERROR_SUCCESS {
        warn!("GetPackagesByPackageFamily('{pfn}') failed with {:?}", fetch);
        return Vec::new();
    }

    let mut paths = Vec::new();
    for full_name in full_names.into_iter().take(count as usize) {
        if full_name.is_null() {
            continue;
        }
        let mut path_len: u32 = 0;
        // SAFETY: `full_name` points into `name_buffer` which stays alive for this loop; passing
        // a null output buffer queries only the required UTF-16 `path_len`.
        let p_probe = unsafe { GetPackagePathByFullName(PCWSTR(full_name.0), &mut path_len, PWSTR::null()) };
        if p_probe != ERROR_INSUFFICIENT_BUFFER || path_len == 0 {
            continue;
        }

        let mut path_buf = vec![0u16; path_len as usize];
        // SAFETY: `full_name` points into live `name_buffer` and `path_buf` has `path_len` writable `u16`s.
        let p_fetch =
            unsafe { GetPackagePathByFullName(PCWSTR(full_name.0), &mut path_len, PWSTR(path_buf.as_mut_ptr())) };
        if p_fetch == ERROR_SUCCESS {
            let nul_pos = path_buf.iter().position(|&c| c == 0).unwrap_or(path_buf.len());
            let resolved = String::from_utf16_lossy(&path_buf[..nul_pos]);
            if !resolved.is_empty() {
                paths.push(resolved);
            }
        }
    }

    paths
}
