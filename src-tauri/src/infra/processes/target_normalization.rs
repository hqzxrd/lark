//! Normalizes raw executable paths into stable `AppTarget` rules (MSIX, Steam, Squirrel, folder).
//!
//! Guards against broadening shared `Program Files` runtime, driver, or OS directories.

use std::path::Path;

use lark_core::models::AppTarget;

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
pub(super) const GENERIC_UMBRELLA_FOLDERS: &[&str] = &[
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

    if let Some(program_files_app_root) = detect_program_files_app_root(&normalized_path) {
        return AppTarget::PathPrefix {
            prefix: program_files_app_root,
        };
    }

    AppTarget::ExactPath { path: normalized_path }
}

pub(super) fn is_denied_program_files_top_folder(folder_lower: &str) -> bool {
    DENIED_PROGRAM_FILES_ROOTS.contains(&folder_lower)
        || folder_lower.starts_with("python")
        || folder_lower.starts_with("java")
        || folder_lower.starts_with("jdk")
        || folder_lower.starts_with("jre")
        || folder_lower.starts_with("microsoft ")
        || folder_lower.starts_with("windows ")
}

pub(super) fn is_internal_app_subfolder(segment: &str) -> bool {
    let lower = segment.trim().to_ascii_lowercase();
    if INTERNAL_APP_SUBFOLDERS.contains(&lower.as_str()) {
        return true;
    }
    if is_squirrel_version_segment(&lower) {
        return true;
    }
    // Version directories such as `132.0.6834.83` or `v2.1.0`.
    let candidate = lower.strip_prefix('v').unwrap_or(&lower);
    candidate.chars().next().is_some_and(|c| c.is_ascii_digit()) && candidate.contains('.')
}

/// Detects Steam game directories (`...\steamapps\common\<GameFolder>\...`) on any drive
/// so selecting a game launcher or `Win64-Shipping.exe` covers the whole game folder.
pub(super) fn detect_steam_game_root(path: &str) -> Option<String> {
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
pub(super) fn detect_program_files_app_root(path: &str) -> Option<String> {
    let lower = path.to_ascii_lowercase();
    let markers = ["\\program files (x86)\\", "\\program files\\"];
    let after_marker = markers.iter().find_map(|m| lower.find(m).map(|idx| idx + m.len()))?;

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

/// Parses a `PackageFamilyName` (`<Name>_<PublisherId>`) from a `\WindowsApps\<PackageFullName>\...` path.
pub(super) fn parse_msix_family_from_path(path: &str) -> Option<String> {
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
pub(super) fn detect_squirrel_root(path: &str) -> Option<String> {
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
pub(super) fn detect_local_programs_app_root(path: &str) -> Option<String> {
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
