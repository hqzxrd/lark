use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use crate::core::error::AppResult;
use crate::core::models::{AppFolderScopeInfo, AppTarget, RunningProcessInfo};
use crate::infra::interceptor::proxifyre::enumerate_executables_under;

/// Lowercase executable names of pure OS background binaries and Lark's own components
/// filtered out of the interactive application picker.
const EXCLUDED_SYSTEM_BINARIES: &[&str] = &[
    "svchost.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "smss.exe",
    "dwm.exe",
    "conhost.exe",
    "fontdrvhost.exe",
    "runtimebroker.exe",
    "searchhost.exe",
    "systemsettings.exe",
    "lark.exe",
    "lark-service.exe",
    "mihomo.exe",
    "proxifyre.exe",
];

const ICON_CACHE_MAX_ENTRIES: usize = 1024;
static ICON_CACHE: OnceLock<Mutex<HashMap<String, Option<String>>>> = OnceLock::new();

fn evict_half_entries<K: Clone + Eq + std::hash::Hash, V>(map: &mut HashMap<K, V>) {
    let remove_count = (map.len() / 2).max(1);
    let keys: Vec<K> = map.keys().take(remove_count).cloned().collect();
    for k in keys {
        map.remove(&k);
    }
}

fn icon_cache() -> &'static Mutex<HashMap<String, Option<String>>> {
    ICON_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_insert_icon(cache_key: String, value: Option<String>) {
    if let Ok(mut guard) = icon_cache().lock() {
        if guard.len() >= ICON_CACHE_MAX_ENTRIES && !guard.contains_key(&cache_key) {
            evict_half_entries(&mut guard);
        }
        guard.insert(cache_key, value);
    }
}

/// Enumerates running user applications without requiring administrator privileges,
/// deduplicating multi-process apps (browsers, Electron, etc.) by executable path,
/// merging active external TCP/UDP socket ownership across child PIDs, and extracting
/// friendly names, MSIX package family identities, normalized targets, and 32x32 PNG icons.
pub fn list_running_processes() -> AppResult<Vec<RunningProcessInfo>> {
    #[cfg(windows)]
    {
        windows_impl::list_running_processes()
    }
    #[cfg(not(windows))]
    {
        Ok(Vec::new())
    }
}

/// Extracts a 32x32 PNG icon encoded as `data:image/png;base64,...` for `path`,
/// backed by a process-wide in-memory cache keyed by lowercase executable path.
pub fn extract_icon_data_url(path: &str) -> Option<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }

    let cache_key = trimmed.to_ascii_lowercase();

    if let Ok(guard) = icon_cache().lock() {
        if let Some(cached) = guard.get(&cache_key) {
            return cached.clone();
        }
    }

    #[cfg(windows)]
    let extracted = windows_impl::extract_icon_uncached(trimmed);
    #[cfg(not(windows))]
    let extracted: Option<String> = None;

    cache_insert_icon(cache_key, extracted.clone());

    extracted
}

/// Normalizes an executable path and optional MSIX `PackageFamilyName` into a resilient
/// `AppTarget` that survives background auto-updates and captures bundled helper `.exe`s:
/// - MSIX / `\WindowsApps\` -> `AppTarget::MsixPackageFamily` (with sibling `%LOCALAPPDATA%\<Name>-Data`
///   prefix if present on disk)
/// - Squirrel / Electron (`\app-<digits>.` segment) -> `AppTarget::PathPrefix` on parent dir above `app-*`
/// - `%LOCALAPPDATA%\Programs\<AppFolder>\...` -> `AppTarget::PathPrefix` on `<AppFolder>`
/// - Steam library games (`\steamapps\common\<Game>\...`) -> `AppTarget::PathPrefix` on `<Game>`
/// - Non-shared application folders under `Program Files` / `Program Files (x86)` -> `AppTarget::PathPrefix`
/// - Everything else -> `AppTarget::ExactPath`
pub fn normalize_target_for_path(path: &str, package_family_name: Option<&str>) -> AppTarget {
    let normalized_path = path.replace('/', "\\");

    let resolved_family = package_family_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| parse_msix_family_from_path(&normalized_path));

    if let Some(family) = resolved_family {
        let extra_data_prefixes = discover_msix_extra_data_prefixes(&family);
        return AppTarget::MsixPackageFamily {
            package_family_name: family,
            extra_data_prefixes,
        };
    }

    if let Some(squirrel_parent) = detect_squirrel_root(&normalized_path) {
        return AppTarget::PathPrefix {
            prefix: squirrel_parent,
        };
    }

    if let Some(programs_app_root) = detect_local_programs_app_root(&normalized_path) {
        return AppTarget::PathPrefix {
            prefix: programs_app_root,
        };
    }

    if let Some(steam_game_root) = detect_steam_game_root(&normalized_path) {
        return AppTarget::PathPrefix {
            prefix: steam_game_root,
        };
    }

    if let Some(pf_app_root) = detect_program_files_app_root(&normalized_path) {
        return AppTarget::PathPrefix {
            prefix: pf_app_root,
        };
    }

    AppTarget::ExactPath {
        path: normalized_path,
    }
}

/// Top-level `Program Files` directories that hold shared runtimes, OS components, drivers, or
/// VPN clients and must NEVER be automatically broadened into a recursive `PathPrefix`.
const DENIED_PROGRAM_FILES_ROOTS: &[&str] = &[
    "common files",
    "windowsapps",
    "windows defender",
    "windows defender advanced threat protection",
    "windows nt",
    "windows mail",
    "windows media player",
    "windows multimedia platform",
    "windows photo viewer",
    "windows portable devices",
    "windows sidebar",
    "windows security",
    "windowspowershell",
    "powershell",
    "internet explorer",
    "microsoft",
    "microsoft.net",
    "dotnet",
    "reference assemblies",
    "msbuild",
    "nodejs",
    "git",
    "go",
    "rust",
    "cargo",
    "cmake",
    "llvm",
    "mingw",
    "mingw64",
    "msys64",
    "cygwin",
    "cygwin64",
    "openjdk",
    "eclipse adoptium",
    "corretto",
    "zulu",
    "proxifyre",
    "cisco",
    "openvpn",
    "wireguard",
    "tailscale",
    "docker",
    "wsl",
    "hyper-v",
    "virtualbox",
    "vmware",
    "nvidia corporation",
    "amd",
    "intel",
    "realtek",
];

/// Internal application subfolder names that live directly inside a single app's root folder
/// (e.g. `...\YandexBrowser\Application\browser.exe`, `...\WebStorm\bin\webstorm64.exe`).
const INTERNAL_APP_SUBFOLDERS: &[&str] = &[
    "application",
    "app",
    "bin",
    "bin32",
    "bin64",
    "x64",
    "x86",
    "win32",
    "win64",
    "resources",
    "runtime",
    "lib",
    "libexec",
    "core",
    "client",
    "engine",
    "binaries",
    "build",
    "dist",
    "current",
    "latest",
    "game",
    "launcher",
];

/// Generic umbrella/user folders whose immediate children are unrelated standalone executables
/// and must not be offered as a single-app folder scope.
const GENERIC_UMBRELLA_FOLDERS: &[&str] = &[
    "windows",
    "system32",
    "syswow64",
    "program files",
    "program files (x86)",
    "programdata",
    "users",
    "desktop",
    "downloads",
    "documents",
    "pictures",
    "videos",
    "music",
    "temp",
    "tmp",
    "appdata",
    "local",
    "roaming",
    "locallow",
    "programs",
    "apps",
    "applications",
    "tools",
    "utils",
    "utilities",
    "portable",
    "games",
    "scripts",
    "bin",
    "common",
    "common files",
    "windowsapps",
    "steamapps",
];

fn is_denied_program_files_top_folder(folder_lower: &str) -> bool {
    DENIED_PROGRAM_FILES_ROOTS.contains(&folder_lower)
        || folder_lower.starts_with("python")
        || folder_lower.starts_with("java")
        || folder_lower.starts_with("jdk")
        || folder_lower.starts_with("jre")
        || folder_lower.starts_with("microsoft ")
        || folder_lower.starts_with("windows ")
}

fn is_internal_app_subfolder(segment: &str) -> bool {
    let lower = segment.trim().to_ascii_lowercase();
    if INTERNAL_APP_SUBFOLDERS.contains(&lower.as_str()) {
        return true;
    }
    if is_squirrel_version_segment(&lower) {
        return true;
    }
    // Version directories such as `132.0.6834.83` or `v2.1.0`.
    let candidate = lower.strip_prefix('v').unwrap_or(&lower);
    candidate
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_digit())
        && candidate.contains('.')
}

/// Detects Steam game directories (`...\steamapps\common\<GameFolder>\...`) on any drive
/// so selecting a game launcher or `Win64-Shipping.exe` covers the whole game folder.
fn detect_steam_game_root(path: &str) -> Option<String> {
    let lower = path.to_ascii_lowercase();
    let marker = "\\steamapps\\common\\";
    let after_marker = lower.find(marker)? + marker.len();
    let remainder = &path[after_marker..];
    let game_folder = remainder.split('\\').next()?.trim();
    if game_folder.is_empty() || game_folder.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    let end = after_marker + game_folder.len();
    Some(path[..end].to_string())
}

/// Detects non-shared application roots under `Program Files` / `Program Files (x86)`:
/// - `C:\Program Files\Mozilla Firefox\firefox.exe` -> `C:\Program Files\Mozilla Firefox`
/// - `C:\Program Files\Yandex\YandexBrowser\Application\browser.exe` -> `C:\Program Files\Yandex\YandexBrowser`
/// - `C:\Program Files\Google\Chrome\Application\chrome.exe` -> `C:\Program Files\Google\Chrome`
/// - Denylisted/shared runtimes (`nodejs`, `Git`, `Python*`, `Common Files`, `Cisco`, ...) -> `None`
fn detect_program_files_app_root(path: &str) -> Option<String> {
    let lower = path.to_ascii_lowercase();
    let markers = ["\\program files (x86)\\", "\\program files\\"];
    let after_marker = markers
        .iter()
        .find_map(|m| lower.find(m).map(|idx| idx + m.len()))?;

    let prefix_root = &path[..after_marker.saturating_sub(1)];
    let remainder = &path[after_marker..];
    let raw_segments: Vec<&str> = remainder.split('\\').filter(|s| !s.is_empty()).collect();
    if raw_segments.len() < 2 {
        return None;
    }
    // Exclude trailing executable filename.
    let dir_segments = &raw_segments[..raw_segments.len() - 1];
    let top_lower = dir_segments[0].trim().to_ascii_lowercase();
    if top_lower.is_empty() || is_denied_program_files_top_folder(&top_lower) {
        return None;
    }

    if dir_segments.len() == 1 {
        return Some(format!(r"{prefix_root}\{}", dir_segments[0]));
    }

    // If segment[1] is an internal app subfolder (e.g. `Application`, `bin`, `resources`, version),
    // segment[0] is the app root; otherwise segment[0] is a vendor folder (`Google`, `Yandex`, `JetBrains`)
    // and segment[1] is the specific application root (`Chrome`, `YandexBrowser`, `WebStorm`).
    if is_internal_app_subfolder(dir_segments[1]) {
        Some(format!(r"{prefix_root}\{}", dir_segments[0]))
    } else {
        Some(format!(r"{prefix_root}\{}\{}", dir_segments[0], dir_segments[1]))
    }
}

/// Resolves a safe application folder for an arbitrary `ExactPath` executable so the UI can offer
/// a one-click "File <-> Folder" toggle without ever broadening into system or shared folders
/// (`Downloads`, `Desktop`, `System32`, drive roots, generic `apps`/`tools` umbrella folders).
pub fn resolve_safe_app_folder_for_exe(exe_path: &str) -> Option<String> {
    let normalized = exe_path.trim().trim_matches('"').replace('/', "\\");
    if normalized.is_empty() {
        return None;
    }
    if parse_msix_family_from_path(&normalized).is_some() {
        return None;
    }
    if let Some(root) = detect_squirrel_root(&normalized)
        .or_else(|| detect_local_programs_app_root(&normalized))
        .or_else(|| detect_steam_game_root(&normalized))
        .or_else(|| detect_program_files_app_root(&normalized))
    {
        return Some(root);
    }

    let path = Path::new(&normalized);
    let mut candidate = path.parent()?;
    // Walk up one level if the executable sits inside a standard internal subfolder (`bin`, `Application`, etc.)
    // unless the grandparent is a generic umbrella folder or drive root.
    if let Some(dir_name) = candidate.file_name().and_then(|s| s.to_str()) {
        if is_internal_app_subfolder(dir_name) {
            if let Some(grandparent) = candidate.parent() {
                if let Some(gp_name) = grandparent.file_name().and_then(|s| s.to_str()) {
                    let gp_lower = gp_name.trim().to_ascii_lowercase();
                    if !gp_lower.is_empty()
                        && !GENERIC_UMBRELLA_FOLDERS.contains(&gp_lower.as_str())
                        && !is_denied_program_files_top_folder(&gp_lower)
                    {
                        candidate = grandparent;
                    }
                }
            }
        }
    }

    let folder_name = candidate.file_name()?.to_str()?.trim();
    if folder_name.is_empty() {
        return None;
    }
    let folder_lower = folder_name.to_ascii_lowercase();
    if GENERIC_UMBRELLA_FOLDERS.contains(&folder_lower.as_str())
        || is_denied_program_files_top_folder(&folder_lower)
    {
        return None;
    }

    let candidate_str = candidate.to_string_lossy().replace('/', "\\");
    let lower_full = candidate_str.to_ascii_lowercase();
    // Never offer `%USERPROFILE%`, `C:\Windows*`, or drive root.
    if candidate_str.len() <= 3 || lower_full.contains("\\windows\\") || lower_full.ends_with("\\windows") {
        return None;
    }
    if let Ok(user_profile) = std::env::var("USERPROFILE") {
        let norm_profile = user_profile
            .trim()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if !norm_profile.is_empty() && lower_full.trim_end_matches('\\') == norm_profile {
            return None;
        }
    }

    Some(candidate_str.trim_end_matches('\\').to_string())
}

fn is_uninstaller_exe_name(file_name_lower: &str) -> bool {
    file_name_lower.starts_with("unins")
        || file_name_lower.starts_with("uninstall")
        || file_name_lower.contains("uninstall")
}

/// Inspects an `ExactPath` rule on disk to determine its safe app folder and any sibling `.exe`
/// binaries inside that folder that are currently NOT covered by the single-file rule.
pub fn inspect_app_folder_scope(app_id: &str, exe_path: &str) -> Option<AppFolderScopeInfo> {
    let folder_path = resolve_safe_app_folder_for_exe(exe_path)?;
    let folder = Path::new(&folder_path);
    if !folder.is_dir() {
        return None;
    }

    let self_norm = exe_path
        .trim()
        .trim_matches('"')
        .replace('/', "\\")
        .to_ascii_lowercase();
    let discovered = enumerate_executables_under(folder, 4, 64);

    let mut total_executables = 0usize;
    let mut sibling_names = Vec::new();
    let mut seen_sibling_names = HashSet::new();

    for cand in discovered {
        let cand_norm = cand.replace('/', "\\").to_ascii_lowercase();
        let file_name = Path::new(&cand)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .trim();
        let lower_name = file_name.to_ascii_lowercase();
        if lower_name.is_empty() || is_uninstaller_exe_name(&lower_name) {
            continue;
        }
        total_executables += 1;
        if cand_norm != self_norm && seen_sibling_names.insert(lower_name) {
            sibling_names.push(file_name.to_string());
        }
    }

    sibling_names.sort_by_key(|s| s.to_ascii_lowercase());
    sibling_names.truncate(12);

    Some(AppFolderScopeInfo {
        app_id: app_id.to_string(),
        folder_path,
        total_executables: total_executables.max(1),
        sibling_executables: sibling_names,
    })
}

fn is_excluded_system_binary(file_name: &str) -> bool {
    let lower = file_name.trim().to_ascii_lowercase();
    EXCLUDED_SYSTEM_BINARIES.contains(&lower.as_str())
}

/// Parses a `PackageFamilyName` (`<Name>_<PublisherId>`) from a `\WindowsApps\<PackageFullName>\...` path.
fn parse_msix_family_from_path(path: &str) -> Option<String> {
    let normalized = path.replace('/', "\\");
    let lower = normalized.to_ascii_lowercase();
    let marker = "\\windowsapps\\";
    let start = lower.find(marker)? + marker.len();
    let remainder = &normalized[start..];
    let folder = remainder.split('\\').next()?.trim();
    if folder.is_empty() {
        return None;
    }

    // MSIX PackageFullName layout: <Name>_<Version>_<Arch>_<ResourceId>_<PublisherId>
    // PackageFamilyName is always <Name>_<PublisherId>.
    let parts: Vec<&str> = folder.split('_').collect();
    if parts.len() < 4 {
        return None;
    }
    let name = parts.first()?.trim();
    let publisher_id = parts.last()?.trim();
    if name.is_empty() || publisher_id.is_empty() {
        return None;
    }
    Some(format!("{name}_{publisher_id}"))
}

/// Discovers optional sibling non-packaged data directories under `%LOCALAPPDATA%`
/// (such as `%LOCALAPPDATA%\<AppName>-Data`, used by MSIX apps that spawn native sidecars).
fn discover_msix_extra_data_prefixes(package_family_name: &str) -> Vec<String> {
    let mut prefixes = Vec::new();
    let Some(app_name) = package_family_name.split('_').next().filter(|s| !s.is_empty()) else {
        return prefixes;
    };

    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA") {
        let base = Path::new(&local_app_data);
        let candidate = base.join(format!("{app_name}-Data"));
        if candidate.is_dir() {
            prefixes.push(candidate.to_string_lossy().replace('/', "\\"));
        }
    }

    prefixes
}

/// Detects Squirrel / Electron versioned directories (`...\<AppRoot>\app-<digits>.<...>\App.exe`)
/// and returns `<AppRoot>`.
fn detect_squirrel_root(path: &str) -> Option<String> {
    let segments: Vec<&str> = path.split('\\').collect();
    for (idx, seg) in segments.iter().enumerate() {
        if idx == 0 {
            continue;
        }
        if is_squirrel_version_segment(seg) {
            let root = segments[..idx].join("\\");
            if !root.is_empty() {
                return Some(root);
            }
        }
    }
    None
}

fn is_squirrel_version_segment(segment: &str) -> bool {
    let lower = segment.to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix("app-") else {
        return false;
    };
    let mut chars = rest.chars();
    let starts_with_digit = chars.next().map(|c| c.is_ascii_digit()).unwrap_or(false);
    starts_with_digit && rest.contains('.')
}

/// Detects user-scoped Electron / IDE installations under `...\AppData\Local\Programs\<AppFolder>\...`
/// (e.g. VS Code, Cursor) so selecting the main app captures its embedded child
/// helpers (`language_server.exe`, etc.) automatically with one checkbox.
fn detect_local_programs_app_root(path: &str) -> Option<String> {
    let lower = path.to_ascii_lowercase();
    let marker = "\\appdata\\local\\programs\\";
    let after_marker_idx = lower.find(marker)? + marker.len();
    let remainder = &path[after_marker_idx..];
    let raw_folder = remainder.split('\\').next()?;
    let trimmed_folder = raw_folder.trim();
    if trimmed_folder.is_empty() || trimmed_folder.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    let root_end = after_marker_idx + raw_folder.len();
    Some(path[..root_end].to_string())
}

#[allow(dead_code)]
fn file_name_stem(path: &str, fallback_name: &str) -> String {
    Path::new(path)
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            fallback_name
                .strip_suffix(".exe")
                .or_else(|| fallback_name.strip_suffix(".EXE"))
                .unwrap_or(fallback_name)
                .to_string()
        })
}

#[cfg(windows)]
mod windows_impl {
    use std::collections::{HashMap, HashSet};
    use std::ffi::c_void;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::path::Path;

    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine;
    use image::codecs::png::PngEncoder;
    use image::{ExtendedColorType, ImageEncoder, RgbaImage};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE, NO_ERROR,
        RPC_E_CHANGED_MODE, SIZE, S_FALSE, S_OK,
    };
    use windows::Win32::Graphics::Gdi::{
        CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO,
        BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ,
    };
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_CLOSE_WAIT,
        MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_SYN_RCVD, MIB_TCP_STATE_SYN_SENT,
        MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID,
        MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
    };
    use windows::Win32::Storage::Packaging::Appx::GetPackageFamilyName;
    use windows::Win32::System::Com::{
        CoInitializeEx, CoUninitialize, IBindCtx, COINIT_APARTMENTTHREADED,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows::Win32::UI::Shell::{
        IShellItemImageFactory, SHCreateItemFromParsingName, SIIGBF, SIIGBF_BIGGERSIZEOK,
        SIIGBF_ICONONLY, SIIGBF_RESIZETOFIT,
    };

    use super::{
        cache_insert_icon, evict_half_entries, file_name_stem, icon_cache,
        is_excluded_system_binary, normalize_target_for_path, parse_msix_family_from_path,
    };
    use crate::core::error::{AppError, AppResult};
    use crate::core::models::RunningProcessInfo;

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: `self.0` is an exclusively owned Win32 kernel handle.
                let _ = unsafe { CloseHandle(self.0) };
                self.0 = HANDLE::default();
            }
        }
    }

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

    struct DedupProcessEntry {
        pid: u32,
        name: String,
        executable_path: String,
        package_family_name: Option<String>,
        has_active_sockets: bool,
        is_elevated_or_protected: bool,
    }

    pub fn list_running_processes() -> AppResult<Vec<RunningProcessInfo>> {
        let active_socket_pids = collect_active_socket_pids();

        // SAFETY: Taking a read-only snapshot of all processes requires no elevation.
        let snapshot_handle = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
            .map_err(|err| {
                AppError::Process(format!("CreateToolhelp32Snapshot failed: {err}"))
            })?;
        let snapshot = OwnedHandle(snapshot_handle);

        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        let mut dedup: HashMap<String, DedupProcessEntry> = HashMap::new();

        // SAFETY: `snapshot.0` is a valid ToolHelp snapshot handle and `entry.dwSize` is initialized.
        let mut has_next = unsafe { Process32FirstW(snapshot.0, &mut entry) }.is_ok();
        while has_next {
            let pid = entry.th32ProcessID;
            if pid > 4 {
                let exe_name = wide_array_to_string(&entry.szExeFile);
                if !exe_name.is_empty() && !is_excluded_system_binary(&exe_name) {
                    // SAFETY: `PROCESS_QUERY_LIMITED_INFORMATION` works without elevation even for
                    // elevated or protected processes on Windows 11.
                    if let Ok(proc_handle_raw) =
                        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
                    {
                        let proc_handle = OwnedHandle(proc_handle_raw);
                        if let Some(full_path) = query_process_image_path(proc_handle.0) {
                            let path_file_name = Path::new(&full_path)
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or(&exe_name)
                                .to_string();

                            if !is_excluded_system_binary(&path_file_name) {
                                let has_sockets = active_socket_pids.contains(&pid);
                                let key = full_path.to_ascii_lowercase();

                                if let Some(existing) = dedup.get_mut(&key) {
                                    if has_sockets && !existing.has_active_sockets {
                                        existing.pid = pid;
                                    }
                                    existing.has_active_sockets |= has_sockets;
                                    if !existing.is_elevated_or_protected {
                                        existing.is_elevated_or_protected =
                                            is_process_elevated_or_protected(proc_handle.0);
                                    }
                                    if existing.package_family_name.is_none() {
                                        existing.package_family_name =
                                            query_package_family_name(proc_handle.0);
                                    }
                                } else {
                                    let elevated = is_process_elevated_or_protected(proc_handle.0);
                                    let pfn = query_package_family_name(proc_handle.0)
                                        .or_else(|| parse_msix_family_from_path(&full_path));
                                    dedup.insert(
                                        key,
                                        DedupProcessEntry {
                                            pid,
                                            name: path_file_name,
                                            executable_path: full_path,
                                            package_family_name: pfn,
                                            has_active_sockets: has_sockets,
                                            is_elevated_or_protected: elevated,
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
            }

            // SAFETY: Advancing iteration on the valid snapshot with properly sized `entry`.
            has_next = unsafe { Process32NextW(snapshot.0, &mut entry) }.is_ok();
        }

        let dedup_items: Vec<DedupProcessEntry> = dedup.into_values().collect();
        let icons = resolve_icons_batch(
            dedup_items
                .iter()
                .map(|item| item.executable_path.as_str()),
        );

        let mut results: Vec<RunningProcessInfo> = dedup_items
            .into_iter()
            .map(|item| {
                let display_name = extract_friendly_name(&item.executable_path, &item.name);
                let suggested_target = normalize_target_for_path(
                    &item.executable_path,
                    item.package_family_name.as_deref(),
                );
                let icon_key = item.executable_path.trim().to_ascii_lowercase();
                let icon_data_url = icons.get(&icon_key).cloned().flatten();

                RunningProcessInfo {
                    pid: item.pid,
                    name: item.name,
                    display_name,
                    executable_path: item.executable_path,
                    suggested_target,
                    package_family_name: item.package_family_name,
                    icon_data_url,
                    has_active_sockets: item.has_active_sockets,
                    is_elevated_or_protected: item.is_elevated_or_protected,
                }
            })
            .collect();

        results.sort_by(|a, b| {
            b.has_active_sockets
                .cmp(&a.has_active_sockets)
                .then_with(|| {
                    a.display_name
                        .to_lowercase()
                        .cmp(&b.display_name.to_lowercase())
                })
                .then_with(|| {
                    a.executable_path
                        .to_lowercase()
                        .cmp(&b.executable_path.to_lowercase())
                })
        });

        Ok(results)
    }

    fn wide_array_to_string(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn query_process_image_path(handle: HANDLE) -> Option<String> {
        for cap in [1024usize, 4096usize] {
            let mut buf = vec![0u16; cap];
            let mut len = buf.len() as u32;
            // SAFETY: `buf` is a mutable UTF-16 buffer of length `len` and `handle` is open with
            // `PROCESS_QUERY_LIMITED_INFORMATION`.
            let res = unsafe {
                QueryFullProcessImageNameW(
                    handle,
                    PROCESS_NAME_WIN32,
                    PWSTR(buf.as_mut_ptr()),
                    &mut len,
                )
            };
            match res {
                Ok(()) if len > 0 => {
                    let safe_len = (len as usize).min(buf.len());
                    return Some(String::from_utf16_lossy(&buf[..safe_len]));
                }
                Ok(()) => return None,
                Err(err) => {
                    // Only retry with a larger buffer on ERROR_INSUFFICIENT_BUFFER (122).
                    if (err.code().0 & 0xFFFF) as u32 != ERROR_INSUFFICIENT_BUFFER.0 {
                        return None;
                    }
                }
            }
        }
        None
    }

    fn is_process_elevated_or_protected(handle: HANDLE) -> bool {
        let mut token_raw = HANDLE::default();
        // SAFETY: `handle` is an open process handle; if access is denied for token query, the
        // target process has a higher integrity level or is protected.
        let open_res = unsafe { OpenProcessToken(handle, TOKEN_QUERY, &mut token_raw) };
        if open_res.is_err() {
            return true;
        }
        let token = OwnedHandle(token_raw);

        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned_len: u32 = 0;
        // SAFETY: `token.0` is opened with `TOKEN_QUERY` and `elevation` matches `TokenElevation`.
        let info_res = unsafe {
            GetTokenInformation(
                token.0,
                TokenElevation,
                Some(&mut elevation as *mut _ as *mut c_void),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned_len,
            )
        };
        match info_res {
            Ok(()) => elevation.TokenIsElevated != 0,
            Err(_) => true,
        }
    }

    fn query_package_family_name(handle: HANDLE) -> Option<String> {
        const MAX_PFN_WCHARS: u32 = 4096;
        let mut len: u32 = 0;
        // SAFETY: Probing required length with `PWSTR::null()`.
        let err = unsafe { GetPackageFamilyName(handle, &mut len, PWSTR::null()) };
        if err != ERROR_INSUFFICIENT_BUFFER || len == 0 || len > MAX_PFN_WCHARS {
            return None;
        }

        let mut buf = vec![0u16; len as usize];
        // SAFETY: `buf` has exact capacity `len` UTF-16 code units as reported by the probe call.
        let err = unsafe { GetPackageFamilyName(handle, &mut len, PWSTR(buf.as_mut_ptr())) };
        if err != ERROR_SUCCESS {
            return None;
        }
        let s = wide_array_to_string(&buf);
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }

    fn collect_active_socket_pids() -> HashSet<u32> {
        let mut pids = HashSet::new();
        collect_tcp4_pids(&mut pids);
        collect_tcp6_pids(&mut pids);
        collect_udp4_pids(&mut pids);
        collect_udp6_pids(&mut pids);
        pids
    }

    fn is_active_tcp_state(state: u32) -> bool {
        state == MIB_TCP_STATE_ESTAB.0 as u32
            || state == MIB_TCP_STATE_SYN_SENT.0 as u32
            || state == MIB_TCP_STATE_SYN_RCVD.0 as u32
            || state == MIB_TCP_STATE_CLOSE_WAIT.0 as u32
    }

    /// 8-byte aligned byte buffer for Win32 IP Helper structs whose alignment exceeds 1 byte.
    struct AlignedBuffer {
        storage: Vec<u64>,
        byte_len: usize,
    }

    impl AlignedBuffer {
        fn with_byte_capacity(bytes: usize) -> Self {
            let words = bytes.div_ceil(std::mem::size_of::<u64>());
            Self {
                storage: vec![0u64; words],
                byte_len: words.saturating_mul(std::mem::size_of::<u64>()),
            }
        }

        fn as_ptr(&self) -> *const u8 {
            self.storage.as_ptr() as *const u8
        }

        fn as_mut_ptr(&mut self) -> *mut u8 {
            self.storage.as_mut_ptr() as *mut u8
        }

        fn byte_len(&self) -> usize {
            self.byte_len
        }

        fn truncate_bytes(&mut self, len: usize) {
            self.byte_len = len.min(self.storage.len().saturating_mul(std::mem::size_of::<u64>()));
        }
    }

    fn collect_tcp4_pids(out: &mut HashSet<u32>) {
        let Some(buf) = query_iphelper_table(|ptr, size| {
            // SAFETY: Valid 8-byte aligned buffer pointer (or `None` during size probe) and `size` out-param.
            unsafe {
                GetExtendedTcpTable(ptr, size, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0)
            }
        }) else {
            return;
        };

        if buf.byte_len() < std::mem::size_of::<u32>() {
            return;
        }
        // SAFETY: `buf` is 8-byte aligned (>= align_of::<MIB_TCPTABLE_OWNER_PID>()),
        // `dwNumEntries` is within `buf.byte_len()`, and we verify `needed <= buf.byte_len()`
        // before slicing `table`.
        unsafe {
            let table_ptr = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
            let count = std::ptr::addr_of!((*table_ptr).dwNumEntries).read() as usize;
            if count == 0 {
                return;
            }
            let base_offset =
                std::ptr::addr_of!((*table_ptr).table) as usize - table_ptr as usize;
            let Some(needed) = count
                .checked_mul(std::mem::size_of::<MIB_TCPROW_OWNER_PID>())
                .and_then(|bytes| base_offset.checked_add(bytes))
            else {
                return;
            };
            if needed <= buf.byte_len() {
                let rows_ptr = std::ptr::addr_of!((*table_ptr).table) as *const MIB_TCPROW_OWNER_PID;
                let rows = std::slice::from_raw_parts(rows_ptr, count);
                for row in rows {
                    if !is_active_tcp_state(row.dwState) {
                        continue;
                    }
                    let remote = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
                    if !remote.is_loopback() && !remote.is_unspecified() {
                        out.insert(row.dwOwningPid);
                    }
                }
            }
        }
    }

    fn collect_tcp6_pids(out: &mut HashSet<u32>) {
        let Some(buf) = query_iphelper_table(|ptr, size| {
            // SAFETY: Valid 8-byte aligned buffer pointer (or `None` during size probe) and `size` out-param.
            unsafe {
                GetExtendedTcpTable(
                    ptr,
                    size,
                    false,
                    AF_INET6.0 as u32,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            }
        }) else {
            return;
        };

        if buf.byte_len() < std::mem::size_of::<u32>() {
            return;
        }
        // SAFETY: `buf` is 8-byte aligned and bounds checked against `buf.byte_len()` before slicing.
        unsafe {
            let table_ptr = buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
            let count = std::ptr::addr_of!((*table_ptr).dwNumEntries).read() as usize;
            if count == 0 {
                return;
            }
            let base_offset =
                std::ptr::addr_of!((*table_ptr).table) as usize - table_ptr as usize;
            let Some(needed) = count
                .checked_mul(std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>())
                .and_then(|bytes| base_offset.checked_add(bytes))
            else {
                return;
            };
            if needed <= buf.byte_len() {
                let rows_ptr =
                    std::ptr::addr_of!((*table_ptr).table) as *const MIB_TCP6ROW_OWNER_PID;
                let rows = std::slice::from_raw_parts(rows_ptr, count);
                for row in rows {
                    if !is_active_tcp_state(row.dwState) {
                        continue;
                    }
                    let remote = Ipv6Addr::from(row.ucRemoteAddr);
                    let is_mapped_local = remote
                        .to_ipv4_mapped()
                        .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified());
                    if !remote.is_loopback() && !remote.is_unspecified() && !is_mapped_local {
                        out.insert(row.dwOwningPid);
                    }
                }
            }
        }
    }

    fn collect_udp4_pids(out: &mut HashSet<u32>) {
        let Some(buf) = query_iphelper_table(|ptr, size| {
            // SAFETY: Valid 8-byte aligned buffer pointer (or `None` during size probe) and `size` out-param.
            unsafe {
                GetExtendedUdpTable(ptr, size, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0)
            }
        }) else {
            return;
        };

        if buf.byte_len() < std::mem::size_of::<u32>() {
            return;
        }
        // SAFETY: `buf` is 8-byte aligned and bounds checked against `buf.byte_len()` before slicing.
        unsafe {
            let table_ptr = buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID;
            let count = std::ptr::addr_of!((*table_ptr).dwNumEntries).read() as usize;
            if count == 0 {
                return;
            }
            let base_offset =
                std::ptr::addr_of!((*table_ptr).table) as usize - table_ptr as usize;
            let Some(needed) = count
                .checked_mul(std::mem::size_of::<MIB_UDPROW_OWNER_PID>())
                .and_then(|bytes| base_offset.checked_add(bytes))
            else {
                return;
            };
            if needed <= buf.byte_len() {
                let rows_ptr = std::ptr::addr_of!((*table_ptr).table) as *const MIB_UDPROW_OWNER_PID;
                let rows = std::slice::from_raw_parts(rows_ptr, count);
                for row in rows {
                    if (row.dwLocalPort & 0xFFFF) == 0 {
                        continue;
                    }
                    let local = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                    if !local.is_loopback() {
                        out.insert(row.dwOwningPid);
                    }
                }
            }
        }
    }

    fn collect_udp6_pids(out: &mut HashSet<u32>) {
        let Some(buf) = query_iphelper_table(|ptr, size| {
            // SAFETY: Valid 8-byte aligned buffer pointer (or `None` during size probe) and `size` out-param.
            unsafe {
                GetExtendedUdpTable(ptr, size, false, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0)
            }
        }) else {
            return;
        };

        if buf.byte_len() < std::mem::size_of::<u32>() {
            return;
        }
        // SAFETY: `buf` is 8-byte aligned and bounds checked against `buf.byte_len()` before slicing.
        unsafe {
            let table_ptr = buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID;
            let count = std::ptr::addr_of!((*table_ptr).dwNumEntries).read() as usize;
            if count == 0 {
                return;
            }
            let base_offset =
                std::ptr::addr_of!((*table_ptr).table) as usize - table_ptr as usize;
            let Some(needed) = count
                .checked_mul(std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>())
                .and_then(|bytes| base_offset.checked_add(bytes))
            else {
                return;
            };
            if needed <= buf.byte_len() {
                let rows_ptr =
                    std::ptr::addr_of!((*table_ptr).table) as *const MIB_UDP6ROW_OWNER_PID;
                let rows = std::slice::from_raw_parts(rows_ptr, count);
                for row in rows {
                    if (row.dwLocalPort & 0xFFFF) == 0 {
                        continue;
                    }
                    let local = Ipv6Addr::from(row.ucLocalAddr);
                    let is_mapped_local = local
                        .to_ipv4_mapped()
                        .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified());
                    if !local.is_loopback() && !is_mapped_local {
                        out.insert(row.dwOwningPid);
                    }
                }
            }
        }
    }

    fn query_iphelper_table<F>(mut call: F) -> Option<AlignedBuffer>
    where
        F: FnMut(Option<*mut c_void>, *mut u32) -> u32,
    {
        const MAX_TABLE_BYTES: usize = 64 * 1024 * 1024;
        let mut size: u32 = 0;
        let probe = call(None, &mut size);
        if probe != ERROR_INSUFFICIENT_BUFFER.0 && probe != NO_ERROR.0 {
            return None;
        }
        if size == 0 || (size as usize) > MAX_TABLE_BYTES {
            return None;
        }

        // Retry up to 3 times if the OS socket table grows between probe and fill.
        for _ in 0..3 {
            let alloc_len = (size as usize).saturating_add(4096).min(MAX_TABLE_BYTES);
            let mut buf = AlignedBuffer::with_byte_capacity(alloc_len);
            let Ok(mut cap) = u32::try_from(buf.byte_len()) else {
                return None;
            };
            let status = call(Some(buf.as_mut_ptr() as *mut c_void), &mut cap);
            if status == NO_ERROR.0 {
                buf.truncate_bytes(cap as usize);
                return Some(buf);
            }
            if status == ERROR_INSUFFICIENT_BUFFER.0 && (cap as usize) <= MAX_TABLE_BYTES {
                size = cap;
                continue;
            }
            return None;
        }
        None
    }

    const FRIENDLY_NAME_CACHE_MAX_ENTRIES: usize = 1024;

    #[derive(Clone, Hash, PartialEq, Eq)]
    struct FriendlyNameCacheKey {
        lower_path: String,
        file_len: u64,
        modified_nanos: u128,
    }

    fn friendly_name_cache(
    ) -> &'static std::sync::Mutex<HashMap<FriendlyNameCacheKey, Option<String>>> {
        static CACHE: std::sync::OnceLock<
            std::sync::Mutex<HashMap<FriendlyNameCacheKey, Option<String>>>,
        > = std::sync::OnceLock::new();
        CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
    }

    /// Reads `FileDescription` -> `ProductName` from Win32 version resources (backed by a
    /// bounded cache keyed by lowercase path + file size + mtime), falling back to the filename stem.
    fn extract_friendly_name(path: &str, fallback_name: &str) -> String {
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

        if let Ok(guard) = friendly_name_cache().lock() {
            if let Some(cached) = guard.get(&key) {
                return cached.clone();
            }
        }

        let resolved = query_version_resource_name(path);
        if let Ok(mut guard) = friendly_name_cache().lock() {
            if guard.len() >= FRIENDLY_NAME_CACHE_MAX_ENTRIES && !guard.contains_key(&key) {
                evict_half_entries(&mut guard);
            }
            guard.insert(key, resolved.clone());
        }
        resolved
    }

    fn slice_within_block<'a>(
        block: &'a [u8],
        ptr: *const c_void,
        max_byte_len: usize,
    ) -> Option<&'a [u8]> {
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
        let size = unsafe {
            GetFileVersionInfoSizeW(PCWSTR(wide_path.as_ptr()), Some(&mut handle_zero))
        };
        if size == 0 || size > MAX_VERSION_INFO_BYTES {
            return None;
        }

        let mut data = vec![0u8; size as usize];
        // SAFETY: `data` has exact capacity `size` returned by `GetFileVersionInfoSizeW`.
        if unsafe {
            GetFileVersionInfoW(
                PCWSTR(wide_path.as_ptr()),
                0,
                size,
                data.as_mut_ptr() as *mut c_void,
            )
        }
        .is_err()
        {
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
                for chunk in bytes.chunks_exact(4) {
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
        for pair in bytes.chunks_exact(2) {
            let unit = u16::from_ne_bytes([pair[0], pair[1]]);
            if unit == 0 {
                break;
            }
            units.push(unit);
        }
        Some(String::from_utf16_lossy(&units))
    }

    /// Resolves icons for a batch of executable paths using the shared cache first and
    /// extracting all uncached icons together on a single clean STA worker thread.
    /// Avoids COM apartment thrashing or spawning one OS thread per process when called
    /// from an MTA Tokio worker thread.
    fn resolve_icons_batch<'a>(
        paths: impl IntoIterator<Item = &'a str>,
    ) -> HashMap<String, Option<String>> {
        let mut resolved: HashMap<String, Option<String>> = HashMap::new();
        let mut uncached: Vec<(String, String)> = Vec::new();
        let mut seen_uncached: HashSet<String> = HashSet::new();

        {
            let guard = icon_cache().lock().ok();
            for raw in paths {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let key = trimmed.to_ascii_lowercase();
                if let Some(Some(cached)) = guard.as_ref().map(|g| g.get(&key)) {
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

    fn extract_icon_on_sta_thread(path: &str) -> Option<String> {
        let wide_path = to_wide_null(path);

        // SAFETY: COM STA is active on this thread and `wide_path` is NUL-terminated UTF-16.
        let factory_res: windows::core::Result<IShellItemImageFactory> = unsafe {
            SHCreateItemFromParsingName(PCWSTR(wide_path.as_ptr()), None::<&IBindCtx>)
        };
        if let Ok(factory) = factory_res {
            let target_size = SIZE { cx: 32, cy: 32 };
            let flags_primary = SIIGBF(SIIGBF_ICONONLY.0 | SIIGBF_BIGGERSIZEOK.0);
            if let Ok(hbitmap_raw) = unsafe { factory.GetImage(target_size, flags_primary) }
                .or_else(|_| unsafe { factory.GetImage(target_size, SIIGBF_RESIZETOFIT) })
            {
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
            if rc != 0 && !shfi.h_icon.is_null() {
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
                if unsafe { GetIconInfo(icon_guard.0, &mut icon_info) } != 0 {
                    let _mask_guard = OwnedBitmap(HBITMAP(icon_info.hbm_mask));
                    if !icon_info.hbm_color.is_null() {
                        if let Some(png) = hbitmap_to_png_data_url(HBITMAP(icon_info.hbm_color)) {
                            return Some(png);
                        }
                    }
                }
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
        let pixel_bytes = (width as usize)
            .checked_mul(height as usize)?
            .checked_mul(4)?;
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

        // Convert BGRA -> RGBA in place and detect legacy 0-alpha 24-bit icons.
        let mut any_non_zero_alpha = false;
        let mut any_non_zero_rgb = false;
        for px in pixels.chunks_exact_mut(4) {
            px.swap(0, 2);
            if px[3] != 0 {
                any_non_zero_alpha = true;
            }
            if px[0] != 0 || px[1] != 0 || px[2] != 0 {
                any_non_zero_rgb = true;
            }
        }
        if !any_non_zero_alpha && any_non_zero_rgb {
            for px in pixels.chunks_exact_mut(4) {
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
            .write_image(
                rgba.as_raw(),
                rgba.width(),
                rgba.height(),
                ExtendedColorType::Rgba8,
            )
            .ok()?;

        let b64 = BASE64_STANDARD.encode(&png_bytes);
        Some(format!("data:image/png;base64,{b64}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_msix_explicit_and_windowsapps_paths() {
        let target = normalize_target_for_path(
            r"C:\Program Files\WindowsApps\Claude_1.1.3200.0_x64__pzs8sxrjxfjjc\app\Claude.exe",
            None,
        );
        match target {
            AppTarget::MsixPackageFamily {
                package_family_name,
                ..
            } => {
                assert_eq!(package_family_name, "Claude_pzs8sxrjxfjjc");
            }
            other => panic!("expected MsixPackageFamily, got {other:?}"),
        }

        let explicit = normalize_target_for_path(
            r"C:\Program Files\WindowsApps\SomePkg\app.exe",
            Some("Vendor.App_abc1234567890"),
        );
        match explicit {
            AppTarget::MsixPackageFamily {
                package_family_name,
                ..
            } => {
                assert_eq!(package_family_name, "Vendor.App_abc1234567890");
            }
            other => panic!("expected MsixPackageFamily, got {other:?}"),
        }
    }

    #[test]
    fn normalizes_squirrel_versioned_paths_to_parent_prefix() {
        let target = normalize_target_for_path(
            r"C:\Users\Alice\AppData\Local\Discord\app-1.0.9175\Discord.exe",
            None,
        );
        assert_eq!(
            target,
            AppTarget::PathPrefix {
                prefix: r"C:\Users\Alice\AppData\Local\Discord".to_string()
            }
        );
    }

    #[test]
    fn normalizes_program_files_and_steam_apps_while_protecting_shared_and_generic_paths() {
        assert_eq!(
            normalize_target_for_path(r"C:\Program Files\Mozilla Firefox\firefox.exe", None),
            AppTarget::PathPrefix {
                prefix: r"C:\Program Files\Mozilla Firefox".to_string()
            }
        );
        assert_eq!(
            normalize_target_for_path(
                r"C:\Program Files\Yandex\YandexBrowser\Application\browser.exe",
                None
            ),
            AppTarget::PathPrefix {
                prefix: r"C:\Program Files\Yandex\YandexBrowser".to_string()
            }
        );
        assert_eq!(
            normalize_target_for_path(
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                None
            ),
            AppTarget::PathPrefix {
                prefix: r"C:\Program Files\Google\Chrome".to_string()
            }
        );
        assert_eq!(
            normalize_target_for_path(
                r"D:\SteamLibrary\steamapps\common\Counter-Strike 2\game\bin\win64\cs2.exe",
                None
            ),
            AppTarget::PathPrefix {
                prefix: r"D:\SteamLibrary\steamapps\common\Counter-Strike 2".to_string()
            }
        );

        // Shared runtimes, VPN tools, and arbitrary external folders stay ExactPath by default:
        for exact in [
            r"C:\Program Files\nodejs\node.exe",
            r"C:\Program Files\Git\bin\git.exe",
            r"C:\Program Files\OpenVPN\bin\openvpn.exe",
            r"C:\Program Files\Common Files\Foo\bar.exe",
            r"D:\Portable\Telegram Desktop\Telegram.exe",
            r"C:\Users\Alice\Downloads\tool.exe",
        ] {
            assert_eq!(
                normalize_target_for_path(exact, None),
                AppTarget::ExactPath {
                    path: exact.to_string()
                },
                "expected ExactPath for {exact}"
            );
        }

        // Safe UI folder scope accepts dedicated portable app dirs (`Telegram Desktop`)
        // and rejects generic umbrella folders (`D:\Portable\tool.exe`, `Downloads`, `System32`):
        assert_eq!(
            resolve_safe_app_folder_for_exe(r"D:\Portable\Telegram Desktop\Telegram.exe").as_deref(),
            Some(r"D:\Portable\Telegram Desktop")
        );
        assert_eq!(
            resolve_safe_app_folder_for_exe(r"D:\Portable\portable-tool.exe"),
            None
        );
        assert_eq!(
            resolve_safe_app_folder_for_exe(r"C:\Users\Alice\Downloads\tool.exe"),
            None
        );
        assert_eq!(
            resolve_safe_app_folder_for_exe(r"C:\Windows\System32\curl.exe"),
            None
        );
    }

    #[test]
    fn filters_known_system_and_internal_binaries() {
        assert!(is_excluded_system_binary("svchost.exe"));
        assert!(is_excluded_system_binary("RuntimeBroker.EXE"));
        assert!(is_excluded_system_binary("mihomo.exe"));
        assert!(is_excluded_system_binary("ProxiFyre.exe"));
        assert!(!is_excluded_system_binary("Discord.exe"));
    }

    #[test]
    fn normalizes_local_programs_electron_apps_to_folder_prefix() {
        let target = normalize_target_for_path(
            r"C:\Users\alice\AppData\Local\Programs\acme-ide\AcmeIDE.exe",
            None,
        );
        assert_eq!(
            target,
            AppTarget::PathPrefix {
                prefix: r"C:\Users\alice\AppData\Local\Programs\acme-ide".to_string(),
            }
        );

        let helper = normalize_target_for_path(
            r"C:\Users\alice\AppData\Local\Programs\acme-ide\resources\bin\language_server.exe",
            None,
        );
        assert_eq!(helper, target);
    }

    #[cfg(windows)]
    #[test]
    fn live_windows_list_running_processes_smoke() {
        let start = std::time::Instant::now();
        let procs = list_running_processes().expect("list_running_processes should succeed");
        let elapsed = start.elapsed();

        let json = serde_json::to_string(&procs).expect("serialize RunningProcessInfo list");
        let with_icons = procs.iter().filter(|p| p.icon_data_url.is_some()).count();
        let with_sockets = procs.iter().filter(|p| p.has_active_sockets).count();
        let msix_entries: Vec<_> = procs
            .iter()
            .filter(|p| matches!(p.suggested_target, AppTarget::MsixPackageFamily { .. }))
            .collect();

        println!(
            "[LIVE PROCESSES] count={}, with_icons={}, with_sockets={}, msix_count={}, elapsed={:?}, json_bytes={}",
            procs.len(),
            with_icons,
            with_sockets,
            msix_entries.len(),
            elapsed,
            json.len()
        );
        if let Some(first_msix) = msix_entries.first() {
            println!(
                "[LIVE MSIX SAMPLE] {}",
                serde_json::to_string(first_msix).unwrap_or_default()
            );
        }
        assert!(!procs.is_empty(), "expected at least one running process on Windows");
    }

    #[cfg(windows)]
    #[test]
    fn live_windows_list_running_processes_from_mta_thread() {
        use windows::Win32::Foundation::{S_FALSE, S_OK};
        use windows::Win32::System::Com::{
            CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED,
        };

        let result = std::thread::spawn(|| {
            // SAFETY: Dedicated test thread initialized as COM MTA to simulate a Tokio worker.
            let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            let should_uninit = hr == S_OK || hr == S_FALSE;
            let res = list_running_processes();
            if should_uninit {
                // SAFETY: Paired with successful CoInitializeEx on this thread.
                unsafe { CoUninitialize() };
            }
            res
        })
        .join()
        .expect("MTA worker thread should not panic")
        .expect("list_running_processes from MTA thread should succeed");

        assert!(!result.is_empty());
    }
}
