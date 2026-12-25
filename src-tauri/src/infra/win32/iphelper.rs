//! 8-byte aligned buffer and retry helper for Win32 IP Helper table queries (`ERROR_INSUFFICIENT_BUFFER`).

use std::ffi::c_void;

use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};

/// RAII guard freeing a Win32 IP Helper MIB table allocated by `Get*Table` APIs.
pub(crate) struct MibTableGuard<T>(pub(crate) *mut T);

impl<T> Drop for MibTableGuard<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by a Win32 IP Helper `Get*Table` API and must be freed via `FreeMibTable`.
            unsafe {
                windows::Win32::NetworkManagement::IpHelper::FreeMibTable(self.0.cast::<c_void>());
            }
            self.0 = std::ptr::null_mut();
        }
    }
}

/// 8-byte aligned byte buffer for Win32 IP Helper table structs whose alignment exceeds 1 byte.
pub(crate) struct AlignedBuffer {
    storage: Vec<u64>,
    byte_len: usize,
}

impl AlignedBuffer {
    pub(crate) fn with_byte_capacity(bytes: usize) -> Self {
        let words = bytes.div_ceil(std::mem::size_of::<u64>());
        Self {
            storage: vec![0u64; words],
            byte_len: words.saturating_mul(std::mem::size_of::<u64>()),
        }
    }

    pub(crate) fn as_ptr(&self) -> *const u8 {
        self.storage.as_ptr().cast::<u8>()
    }

    pub(crate) fn as_mut_ptr(&mut self) -> *mut u8 {
        self.storage.as_mut_ptr().cast::<u8>()
    }

    pub(crate) fn byte_len(&self) -> usize {
        self.byte_len
    }

    pub(crate) fn truncate_bytes(&mut self, len: usize) {
        let cap = self.storage.len().saturating_mul(std::mem::size_of::<u64>());
        self.byte_len = len.min(cap);
    }

    /// Safely borrows the leading `table` rows of an IP Helper owner-PID table whose layout starts
    /// with `dwNumEntries: u32` followed by a flexible array of `R` at `rows_offset`.
    ///
    /// # Safety
    /// Caller must ensure the buffer was populated by the matching Win32 IP Helper API for `T`,
    /// that `T` starts with a `u32` entry count, that `rows_offset` is the exact byte offset of
    /// the first `R` element inside `T`, that `align_of::<R>() <= align_of::<u64>()`, and that
    /// `rows_offset % align_of::<R>() == 0`.
    pub(crate) unsafe fn read_table_rows<R>(&self, header_size: usize, rows_offset: usize) -> Option<&[R]> {
        debug_assert!(std::mem::align_of::<R>() <= std::mem::align_of::<u64>());
        debug_assert_eq!(rows_offset % std::mem::align_of::<R>(), 0);
        if self.byte_len < header_size || self.byte_len < std::mem::size_of::<u32>() {
            return None;
        }
        let base_ptr = self.as_ptr();
        let count = base_ptr.cast::<u32>().read() as usize;
        if count == 0 {
            return Some(&[]);
        }
        let needed = count
            .checked_mul(std::mem::size_of::<R>())
            .and_then(|bytes| rows_offset.checked_add(bytes))?;
        if needed > self.byte_len {
            return None;
        }
        let rows_ptr = base_ptr.add(rows_offset).cast::<R>();
        Some(std::slice::from_raw_parts(rows_ptr, count))
    }
}

/// Probes and fills a Win32 IP Helper table into an 8-byte aligned buffer, retrying up to 3 times
/// when the OS table grows between probe and fill.
pub(crate) fn query_iphelper_table<F>(max_bytes: usize, mut call: F) -> Option<AlignedBuffer>
where
    F: FnMut(Option<*mut c_void>, *mut u32) -> u32,
{
    let mut size: u32 = 0;
    let probe = call(None, &mut size);
    if probe != ERROR_INSUFFICIENT_BUFFER.0 && probe != NO_ERROR.0 {
        return None;
    }
    if size == 0 || (size as usize) > max_bytes {
        return None;
    }

    for _ in 0..3 {
        let alloc_len = (size as usize).saturating_add(4096).min(max_bytes);
        let mut buf = AlignedBuffer::with_byte_capacity(alloc_len);
        let Ok(mut cap) = u32::try_from(buf.byte_len()) else {
            return None;
        };
        let status = call(Some(buf.as_mut_ptr().cast::<c_void>()), &mut cap);
        if status == NO_ERROR.0 {
            buf.truncate_bytes(cap as usize);
            return Some(buf);
        }
        if status == ERROR_INSUFFICIENT_BUFFER.0 && (cap as usize) <= max_bytes {
            size = cap;
            continue;
        }
        return None;
    }
    None
}
