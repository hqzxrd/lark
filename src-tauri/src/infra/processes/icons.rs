//! Extracts 32x32 PNG data-URL icons from Windows executables with a bounded in-memory cache.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use super::evict_half_entries;
use crate::sync::MutexExt;

const ICON_CACHE_MAX_ENTRIES: usize = 1024;
static ICON_CACHE: OnceLock<Mutex<HashMap<String, Option<String>>>> = OnceLock::new();

fn icon_cache() -> &'static Mutex<HashMap<String, Option<String>>> {
    ICON_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_insert_icon(cache_key: String, value: Option<String>) {
    let mut guard = icon_cache().lock_unpoisoned();
    if guard.len() >= ICON_CACHE_MAX_ENTRIES && !guard.contains_key(&cache_key) {
        evict_half_entries(&mut guard);
    }
    guard.insert(cache_key, value);
}

/// Extracts a 32x32 PNG icon encoded as `data:image/png;base64,...` for `path`,
/// backed by a process-wide in-memory cache keyed by lowercase executable path.
pub fn extract_icon_data_url(path: &str) -> Option<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }

    let cache_key = trimmed.to_ascii_lowercase();

    {
        let guard = icon_cache().lock_unpoisoned();
        if let Some(cached) = guard.get(&cache_key) {
            return cached.clone();
        }
    }

    #[cfg(windows)]
    let extracted = win_icons::extract_icon_uncached(trimmed);
    #[cfg(not(windows))]
    let extracted: Option<String> = None;

    cache_insert_icon(cache_key, extracted.clone());

    extracted
}

#[cfg(windows)]
pub(super) use win_icons::resolve_icons_batch;

#[cfg(windows)]
mod win_icons {
    use std::collections::{HashMap, HashSet};
    use std::ffi::c_void;

    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine;
    use image::codecs::png::PngEncoder;
    use image::{ExtendedColorType, ImageEncoder, RgbaImage};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, SIZE, S_FALSE, S_OK};
    use windows::Win32::Graphics::Gdi::{
        CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO, BITMAPINFOHEADER,
        BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ,
    };
    use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, IBindCtx, COINIT_APARTMENTTHREADED};
    use windows::Win32::UI::Shell::{
        IShellItemImageFactory, SHCreateItemFromParsingName, SIIGBF, SIIGBF_BIGGERSIZEOK, SIIGBF_ICONONLY,
        SIIGBF_RESIZETOFIT,
    };

    use super::{cache_insert_icon, icon_cache};
    use crate::infra::win32::strings::to_wide_null;
    use crate::sync::MutexExt;

    struct OwnedBitmap(HBITMAP);

    impl Drop for OwnedBitmap {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0 .0.is_null() {
                // SAFETY: `self.0` is an owned GDI bitmap handle and must be released with `DeleteObject`.
                let _ = unsafe { DeleteObject(HGDIOBJ(self.0 .0)) };
            }
        }
    }

    struct OwnedDc(HDC);

    impl Drop for OwnedDc {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: `self.0` was created by `CreateCompatibleDC` and must be released via `DeleteDC`.
                let _ = unsafe { DeleteDC(self.0) };
            }
        }
    }

    struct ComStaGuard;

    impl Drop for ComStaGuard {
        fn drop(&mut self) {
            // SAFETY: Paired 1-to-1 with a successful `CoInitializeEx` returning `S_OK` or `S_FALSE`.
            unsafe { CoUninitialize() };
        }
    }

    #[cfg_attr(target_arch = "x86", repr(C, packed))]
    #[cfg_attr(not(target_arch = "x86"), repr(C))]
    struct RawShFileInfoW {
        h_icon: *mut c_void,
        i_icon: i32,
        dw_attributes: u32,
        sz_display_name: [u16; 260],
        sz_type_name: [u16; 80],
    }

    #[repr(C)]
    struct RawIconInfo {
        f_icon: i32,
        x_hotspot: u32,
        y_hotspot: u32,
        hbm_mask: *mut c_void,
        hbm_color: *mut c_void,
    }

    #[link(name = "shell32")]
    extern "system" {
        fn SHGetFileInfoW(
            psz_path: *const u16,
            dw_file_attributes: u32,
            psfi: *mut RawShFileInfoW,
            cb_file_info: u32,
            u_flags: u32,
        ) -> usize;
    }

    #[link(name = "user32")]
    extern "system" {
        fn GetIconInfo(h_icon: *mut c_void, piconinfo: *mut RawIconInfo) -> i32;
        fn DestroyIcon(h_icon: *mut c_void) -> i32;
    }

    struct OwnedIcon(*mut c_void);

    impl Drop for OwnedIcon {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was returned by `SHGetFileInfoW(SHGFI_ICON)` and must be freed via `DestroyIcon`.
                let _ = unsafe { DestroyIcon(self.0) };
                self.0 = std::ptr::null_mut();
            }
        }
    }

    /// Resolves icons for a batch of executable paths using the shared cache first and
    /// extracting all uncached icons together on a single clean STA worker thread.
    /// Avoids COM apartment thrashing or spawning one OS thread per process when called
    /// from an MTA Tokio worker thread.
    pub(in crate::infra::processes) fn resolve_icons_batch<'a>(
        paths: impl IntoIterator<Item = &'a str>,
    ) -> HashMap<String, Option<String>> {
        let mut resolved: HashMap<String, Option<String>> = HashMap::new();
        let mut uncached: Vec<(String, String)> = Vec::new();
        let mut seen_uncached: HashSet<String> = HashSet::new();

        {
            let guard = icon_cache().lock_unpoisoned();
            for raw in paths {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let key = trimmed.to_ascii_lowercase();
                if let Some(cached) = guard.get(&key) {
                    resolved.insert(key, cached.clone());
                } else if seen_uncached.insert(key.clone()) {
                    uncached.push((key, trimmed.to_string()));
                }
            }
        }

        if uncached.is_empty() {
            return resolved;
        }

        let extracted = std::thread::spawn(move || {
            // SAFETY: Dedicated clean worker thread has no prior COM apartment.
            let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
            if hr != S_OK && hr != S_FALSE {
                return Vec::new();
            }
            let _com_guard = ComStaGuard;

            uncached
                .into_iter()
                .map(|(key, path)| {
                    let icon = extract_icon_on_sta_thread(&path);
                    (key, icon)
                })
                .collect::<Vec<_>>()
        })
        .join()
        .unwrap_or_default();

        for (key, icon) in extracted {
            cache_insert_icon(key.clone(), icon.clone());
            resolved.insert(key, icon);
        }

        resolved
    }

    /// Extracts a 32x32 PNG data URL via `IShellItemImageFactory::GetImage`, transparently
    /// handling COM STA initialization (spawning a short-lived STA worker thread if the caller
    /// thread is already initialized as MTA).
    pub(super) fn extract_icon_uncached(path: &str) -> Option<String> {
        // SAFETY: Standard COM initialization for shell item factory on current thread.
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if hr == S_OK || hr == S_FALSE {
            let _com_guard = ComStaGuard;
            return extract_icon_on_sta_thread(path);
        }

        if hr == RPC_E_CHANGED_MODE {
            // Caller thread is MTA (e.g., Tokio worker); hop to a clean STA thread.
            let owned_path = path.to_string();
            return std::thread::spawn(move || {
                // SAFETY: Dedicated worker thread has no prior COM apartment.
                let worker_hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
                if worker_hr != S_OK && worker_hr != S_FALSE {
                    return None;
                }
                let _com_guard = ComStaGuard;
                extract_icon_on_sta_thread(&owned_path)
            })
            .join()
            .ok()
            .flatten();
        }

        None
    }

    fn extract_icon_on_sta_thread(path: &str) -> Option<String> {
        let wide_path = to_wide_null(path);

        // SAFETY: COM STA is active on this thread and `wide_path` is NUL-terminated UTF-16.
        let factory_res: windows::core::Result<IShellItemImageFactory> =
            unsafe { SHCreateItemFromParsingName(PCWSTR(wide_path.as_ptr()), None::<&IBindCtx>) };
        if let Ok(factory) = factory_res {
            let target_size = SIZE { cx: 32, cy: 32 };
            let flags_primary = SIIGBF(SIIGBF_ICONONLY.0 | SIIGBF_BIGGERSIZEOK.0);
            // SAFETY: `factory` is a valid COM `IShellItemImageFactory` on this STA thread.
            let primary_res = unsafe { factory.GetImage(target_size, flags_primary) };
            let image_res = primary_res.or_else(|_| {
                // SAFETY: `factory` remains valid on this STA thread; retrying with resize-to-fit flags.
                unsafe { factory.GetImage(target_size, SIIGBF_RESIZETOFIT) }
            });
            if let Ok(hbitmap_raw) = image_res {
                if let Some(png) = hbitmap_to_png_data_url(hbitmap_raw) {
                    return Some(png);
                }
            }
        }

        // Fallback for restricted paths (such as `C:\Program Files\WindowsApps\...` returning
        // `E_ACCESSDENIED` to `SHCreateItemFromParsingName`): try `SHGetFileInfoW` directly,
        // then with `SHGFI_USEFILEATTRIBUTES` so an icon is always resolved and `HICON` destroyed.
        extract_icon_via_shgetfileinfo(&wide_path)
    }

    fn extract_icon_via_shgetfileinfo(wide_path: &[u16]) -> Option<String> {
        const SHGFI_ICON: u32 = 0x0000_0100;
        const SHGFI_LARGEICON: u32 = 0x0000_0000;
        const SHGFI_USEFILEATTRIBUTES: u32 = 0x0000_0010;
        const FILE_ATTRIBUTE_NORMAL: u32 = 0x0000_0080;

        for (attrs, flags) in [
            (0u32, SHGFI_ICON | SHGFI_LARGEICON),
            (
                FILE_ATTRIBUTE_NORMAL,
                SHGFI_ICON | SHGFI_LARGEICON | SHGFI_USEFILEATTRIBUTES,
            ),
        ] {
            let mut shfi = RawShFileInfoW {
                h_icon: std::ptr::null_mut(),
                i_icon: 0,
                dw_attributes: 0,
                sz_display_name: [0; 260],
                sz_type_name: [0; 80],
            };
            // SAFETY: `wide_path` is NUL-terminated UTF-16 and `shfi` matches `SHFILEINFOW`.
            let rc = unsafe {
                SHGetFileInfoW(
                    wide_path.as_ptr(),
                    attrs,
                    &mut shfi,
                    std::mem::size_of::<RawShFileInfoW>() as u32,
                    flags,
                )
            };
            if rc == 0 || shfi.h_icon.is_null() {
                continue;
            }
            let icon_guard = OwnedIcon(shfi.h_icon);
            let mut icon_info = RawIconInfo {
                f_icon: 0,
                x_hotspot: 0,
                y_hotspot: 0,
                hbm_mask: std::ptr::null_mut(),
                hbm_color: std::ptr::null_mut(),
            };
            // SAFETY: `icon_guard.0` is a valid `HICON`; `GetIconInfo` allocates fresh bitmaps
            // for `hbm_mask` and `hbm_color` which are immediately wrapped in `OwnedBitmap`.
            if unsafe { GetIconInfo(icon_guard.0, &mut icon_info) } == 0 {
                continue;
            }
            let _mask_guard = OwnedBitmap(HBITMAP(icon_info.hbm_mask));
            if icon_info.hbm_color.is_null() {
                continue;
            }
            if let Some(png) = hbitmap_to_png_data_url(HBITMAP(icon_info.hbm_color)) {
                return Some(png);
            }
        }
        None
    }

    fn hbitmap_to_png_data_url(hbitmap_raw: HBITMAP) -> Option<String> {
        const MAX_ICON_DIMENSION: i32 = 4096;
        if hbitmap_raw.is_invalid() || hbitmap_raw.0.is_null() {
            return None;
        }
        let hbitmap = OwnedBitmap(hbitmap_raw);

        let mut bmp = BITMAP::default();
        // SAFETY: `hbitmap.0` is a valid `HBITMAP` and `bmp` has exact `BITMAP` size.
        let got_obj = unsafe {
            GetObjectW(
                HGDIOBJ(hbitmap.0 .0),
                std::mem::size_of::<BITMAP>() as i32,
                Some(&mut bmp as *mut _ as *mut c_void),
            )
        };
        if got_obj == 0
            || bmp.bmWidth <= 0
            || bmp.bmHeight <= 0
            || bmp.bmWidth > MAX_ICON_DIMENSION
            || bmp.bmHeight > MAX_ICON_DIMENSION
        {
            return None;
        }

        let width = bmp.bmWidth as u32;
        let height = bmp.bmHeight as u32;
        let pixel_bytes = (width as usize).checked_mul(height as usize)?.checked_mul(4)?;
        let bi_size_image = u32::try_from(pixel_bytes).ok()?;

        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: bmp.bmWidth,
                // Negative height requests top-down DIB scanlines matching PNG row order.
                biHeight: -bmp.bmHeight,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                biSizeImage: bi_size_image,
                ..Default::default()
            },
            ..Default::default()
        };

        // SAFETY: Creating a memory DC compatible with the screen; owned by `OwnedDc`.
        let mem_dc_raw = unsafe { CreateCompatibleDC(HDC::default()) };
        if mem_dc_raw.0.is_null() {
            return None;
        }
        let mem_dc = OwnedDc(mem_dc_raw);

        let mut pixels = vec![0u8; pixel_bytes];
        // SAFETY: `pixels` holds `width * height * 4` bytes matching the 32-bpp `BITMAPINFO`.
        let scanlines = unsafe {
            GetDIBits(
                mem_dc.0,
                hbitmap.0,
                0,
                height,
                Some(pixels.as_mut_ptr() as *mut c_void),
                &mut bmi,
                DIB_RGB_COLORS,
            )
        };
        if scanlines <= 0 {
            return None;
        }

        encode_bgra_to_png_data_url(width, height, pixels)
    }

    fn encode_bgra_to_png_data_url(width: u32, height: u32, mut pixels: Vec<u8>) -> Option<String> {
        // Convert BGRA -> RGBA in place and detect legacy 0-alpha 24-bit icons.
        let mut any_non_zero_alpha = false;
        let mut any_non_zero_rgb = false;
        for px in pixels.as_chunks_mut::<4>().0 {
            px.swap(0, 2);
            if px[3] != 0 {
                any_non_zero_alpha = true;
            }
            if px[0] != 0 || px[1] != 0 || px[2] != 0 {
                any_non_zero_rgb = true;
            }
        }
        if !any_non_zero_alpha && any_non_zero_rgb {
            for px in pixels.as_chunks_mut::<4>().0 {
                if px[0] != 0 || px[1] != 0 || px[2] != 0 {
                    px[3] = 255;
                }
            }
        }

        let mut rgba = RgbaImage::from_raw(width, height, pixels)?;
        if width != 32 || height != 32 {
            rgba = image::imageops::resize(&rgba, 32, 32, image::imageops::FilterType::Lanczos3);
        }

        let mut png_bytes = Vec::with_capacity(2048);
        let encoder = PngEncoder::new(&mut png_bytes);
        encoder
            .write_image(rgba.as_raw(), rgba.width(), rgba.height(), ExtendedColorType::Rgba8)
            .ok()?;

        let b64 = BASE64_STANDARD.encode(&png_bytes);
        Some(format!("data:image/png;base64,{b64}"))
    }
}
