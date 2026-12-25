//! Reads cached Win32 PE `FileDescription` / `ProductName` strings for display names.

use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};

use windows::core::PCWSTR;
use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};

use super::{evict_half_entries, file_name_stem};
use crate::infra::win32::strings::to_wide_null;
use crate::sync::MutexExt;

const FRIENDLY_NAME_CACHE_MAX_ENTRIES: usize = 1024;

#[derive(Clone, Hash, PartialEq, Eq)]
struct FriendlyNameCacheKey {
    lower_path: String,
    file_len: u64,
    modified_nanos: u128,
}

fn friendly_name_cache() -> &'static Mutex<HashMap<FriendlyNameCacheKey, Option<String>>> {
    static CACHE: OnceLock<Mutex<HashMap<FriendlyNameCacheKey, Option<String>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Reads `FileDescription` -> `ProductName` from Win32 version resources (backed by a
/// bounded cache keyed by lowercase path + file size + mtime), falling back to the filename stem.
pub(super) fn extract_friendly_name(path: &str, fallback_name: &str) -> String {
    if let Some(name) = query_version_resource_name_cached(path) {
        return name;
    }
    file_name_stem(path, fallback_name)
}

fn query_version_resource_name_cached(path: &str) -> Option<String> {
    let (file_len, modified_nanos) = match std::fs::metadata(path) {
        Ok(meta) => {
            let nanos = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            (meta.len(), nanos)
        }
        Err(_) => (0, 0),
    };
    let key = FriendlyNameCacheKey {
        lower_path: path.trim().to_ascii_lowercase(),
        file_len,
        modified_nanos,
    };

    {
        let guard = friendly_name_cache().lock_unpoisoned();
        if let Some(cached) = guard.get(&key) {
            return cached.clone();
        }
    }

    let resolved = query_version_resource_name(path);
    {
        let mut guard = friendly_name_cache().lock_unpoisoned();
        if guard.len() >= FRIENDLY_NAME_CACHE_MAX_ENTRIES && !guard.contains_key(&key) {
            evict_half_entries(&mut guard);
        }
        guard.insert(key, resolved.clone());
    }
    resolved
}

fn slice_within_block(block: &[u8], ptr: *const c_void, max_byte_len: usize) -> Option<&[u8]> {
    if ptr.is_null() || max_byte_len == 0 {
        return None;
    }
    let base = block.as_ptr() as usize;
    let target = ptr as usize;
    let offset = target.checked_sub(base)?;
    if offset >= block.len() {
        return None;
    }
    let end = offset.saturating_add(max_byte_len).min(block.len());
    block.get(offset..end)
}

fn query_version_resource_name(path: &str) -> Option<String> {
    const MAX_VERSION_INFO_BYTES: u32 = 16 * 1024 * 1024;
    let wide_path = to_wide_null(path);
    let mut handle_zero: u32 = 0;
    // SAFETY: `wide_path` is NUL-terminated UTF-16.
    let size = unsafe { GetFileVersionInfoSizeW(PCWSTR(wide_path.as_ptr()), Some(&mut handle_zero)) };
    if size == 0 || size > MAX_VERSION_INFO_BYTES {
        return None;
    }

    let mut data = vec![0u8; size as usize];
    // SAFETY: `data` has exact capacity `size` returned by `GetFileVersionInfoSizeW`.
    if unsafe { GetFileVersionInfoW(PCWSTR(wide_path.as_ptr()), 0, size, data.as_mut_ptr() as *mut c_void) }.is_err() {
        return None;
    }

    let mut translations: Vec<(u16, u16)> = Vec::new();
    let trans_query = to_wide_null(r"\VarFileInfo\Translation");
    let mut trans_ptr: *mut c_void = std::ptr::null_mut();
    let mut trans_len: u32 = 0;

    // SAFETY: `data` contains the version resource block and `trans_ptr` points inside `data`.
    let has_trans = unsafe {
        VerQueryValueW(
            data.as_ptr() as *const c_void,
            PCWSTR(trans_query.as_ptr()),
            &mut trans_ptr,
            &mut trans_len,
        )
        .as_bool()
    };
    if has_trans && trans_len >= 4 {
        if let Some(bytes) = slice_within_block(&data, trans_ptr, trans_len as usize) {
            for &chunk in bytes.as_chunks::<4>().0 {
                let lang = u16::from_ne_bytes([chunk[0], chunk[1]]);
                let codepage = u16::from_ne_bytes([chunk[2], chunk[3]]);
                translations.push((lang, codepage));
            }
        }
    }

    // Add standard US-English / Neutral Unicode fallback codepages.
    for fallback in [(0x0409u16, 0x04B0u16), (0x0409, 0x04E4), (0x0000, 0x04B0)] {
        if !translations.contains(&fallback) {
            translations.push(fallback);
        }
    }

    for field in ["FileDescription", "ProductName"] {
        for &(lang, codepage) in &translations {
            let subblock = format!(r"\StringFileInfo\{lang:04x}{codepage:04x}\{field}");
            if let Some(val) = query_ver_string(&data, &subblock) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    return Some(trimmed.to_string());
                }
            }
        }
    }

    None
}

fn query_ver_string(block: &[u8], subblock: &str) -> Option<String> {
    let sub_wide = to_wide_null(subblock);
    let mut val_ptr: *mut c_void = std::ptr::null_mut();
    let mut val_len: u32 = 0;

    // SAFETY: `block` is a valid version info buffer and `val_ptr` points into `block`.
    let ok = unsafe {
        VerQueryValueW(
            block.as_ptr() as *const c_void,
            PCWSTR(sub_wide.as_ptr()),
            &mut val_ptr,
            &mut val_len,
        )
        .as_bool()
    };
    if !ok || val_ptr.is_null() || val_len == 0 {
        return None;
    }
    // `VerQueryValueW` for string values returns length in UTF-16 code units.
    // Bounds-check inside `block` and decode bytes directly to avoid any unaligned `*const u16` cast.
    let max_bytes = (val_len as usize).saturating_mul(2);
    let bytes = slice_within_block(block, val_ptr, max_bytes)?;
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for &pair in bytes.as_chunks::<2>().0 {
        let unit = u16::from_ne_bytes(pair);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    Some(String::from_utf16_lossy(&units))
}
