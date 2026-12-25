use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use lark_ipc::{InterceptorApplyRequest, InterceptorProxyEntry, ServiceRequest, ServiceResponse};
use tracing::{info, warn};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
use windows::Win32::Storage::Packaging::Appx::{
    GetPackagePathByFullName, GetPackagesByPackageFamily,
};

use crate::core::error::{AppError, AppResult};
use crate::core::models::{
    AppRule, AppSettings, AppTarget, HealthSeverity, HealthWarning,
};
use crate::infra::interceptor::{AppInterceptor, InterceptorState};
use crate::infra::service_client::{read_pe_file_version, ServiceClient};
use crate::modules::ModuleHooksSnapshot;

pub const DEFAULT_PROXIFYRE_DIR: &str = r"C:\Program Files\ProxiFyre";
pub const MIN_RECURSIVE_GLOB_VERSION: (u32, u32, u32) = (2, 9, 0);
const MAX_COMPAT_ENUM_DEPTH: usize = 8;
const MAX_KILLSWITCH_ENUM_DEPTH: usize = 8;
const MAX_ENUM_EXES_PER_TARGET: usize = 256;

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Resolve the configured or default `ProxiFyre` installation directory.
pub fn resolve_proxifyre_dir(settings: &AppSettings) -> PathBuf {
    settings
        .proxifyre_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_PROXIFYRE_DIR))
}

pub fn resolve_proxifyre_exe_path(settings: &AppSettings) -> PathBuf {
    resolve_proxifyre_dir(settings).join("ProxiFyre.exe")
}

pub fn resolve_proxifyre_config_path(settings: &AppSettings) -> PathBuf {
    resolve_proxifyre_dir(settings).join("app-config.json")
}

/// Parse a `major.minor.patch` version string (ignoring optional fourth component or suffix).
pub fn parse_semver_triple(version: &str) -> Option<(u32, u32, u32)> {
    let mut parts = version.trim().split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    let patch_raw = parts.next().unwrap_or("0");
    let patch_digits: String = patch_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let patch = if patch_digits.is_empty() {
        0
    } else {
        patch_digits.parse::<u32>().ok()?
    };
    Some((major, minor, patch))
}

/// Returns `true` when installed ProxiFyre is `2.9.0+` and supports recursive `**` folder globs.
pub fn supports_recursive_globs(version: Option<&str>) -> bool {
    version
        .and_then(parse_semver_triple)
        .is_some_and(|v| v >= MIN_RECURSIVE_GLOB_VERSION)
}

/// Expand `%VAR%` Windows environment variables in a path string without invoking a shell.
pub fn expand_windows_env_vars(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(start) = rest.find('%') {
        result.push_str(&rest[..start]);
        let after_start = &rest[start + 1..];
        if let Some(end) = after_start.find('%') {
            let var_name = &after_start[..end];
            if !var_name.is_empty() {
                if let Some(val) = lookup_env_case_insensitive(var_name) {
                    result.push_str(&val);
                } else {
                    result.push('%');
                    result.push_str(var_name);
                    result.push('%');
                }
                rest = &after_start[end + 1..];
                continue;
            }
        }
        result.push('%');
        rest = after_start;
    }

    result.push_str(rest);
    result.replace('/', r"\")
}

fn lookup_env_case_insensitive(name: &str) -> Option<String> {
    if let Ok(v) = std::env::var(name) {
        return Some(v);
    }
    for (k, v) in std::env::vars() {
        if k.eq_ignore_ascii_case(name) {
            return Some(v);
        }
    }
    None
}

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
        warn!(
            "GetPackagesByPackageFamily('{pfn}') failed with {:?}",
            fetch
        );
        return Vec::new();
    }

    let mut paths = Vec::new();
    for full_name in full_names.into_iter().take(count as usize) {
        if full_name.is_null() {
            continue;
        }
        let mut path_len: u32 = 0;
        let p_probe = unsafe {
            GetPackagePathByFullName(PCWSTR(full_name.0), &mut path_len, PWSTR::null())
        };
        if p_probe != ERROR_INSUFFICIENT_BUFFER || path_len == 0 {
            continue;
        }

        let mut path_buf = vec![0u16; path_len as usize];
        let p_fetch = unsafe {
            GetPackagePathByFullName(
                PCWSTR(full_name.0),
                &mut path_len,
                PWSTR(path_buf.as_mut_ptr()),
            )
        };
        if p_fetch == ERROR_SUCCESS {
            let nul_pos = path_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(path_buf.len());
            let resolved = String::from_utf16_lossy(&path_buf[..nul_pos]);
            if !resolved.is_empty() {
                paths.push(resolved);
            }
        }
    }

    paths
}

/// Normalize user/system target input by stripping surrounding quotes and `\\?\` prefixes
/// before and after `%VAR%` environment expansion.
pub(crate) fn sanitize_target_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim();
    let no_prefix = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    let expanded = expand_windows_env_vars(no_prefix);
    let exp_trimmed = expanded.trim().trim_matches('"').trim();
    exp_trimmed
        .strip_prefix(r"\\?\")
        .unwrap_or(exp_trimmed)
        .to_string()
}

/// Breadth-first walk of `root` up to `max_depth` directory levels collecting concrete `.exe`
/// paths. BFS guarantees depth-0 / depth-1 primary executables are always captured before
/// deeply nested helper binaries even if a subdirectory has many `.exe` files.
pub fn enumerate_executables_under(
    root: &Path,
    max_depth: usize,
    max_results: usize,
) -> Vec<String> {
    enumerate_executables_under_detailed(root, max_depth, max_results).0
}

/// Detailed BFS enumeration returning `(executables, truncated)` where `truncated` is `true`
/// if either `max_results` or `max_depth` was exceeded while scanning `root`.
pub fn enumerate_executables_under_detailed(
    root: &Path,
    max_depth: usize,
    max_results: usize,
) -> (Vec<String>, bool) {
    let mut results = Vec::new();
    if !root.exists() {
        return (results, false);
    }

    if root.is_file() {
        if is_exe_path(root) {
            if let Some(s) = root.to_str() {
                let clean = s.strip_prefix(r"\\?\").unwrap_or(s);
                results.push(clean.to_string());
            }
        }
        return (results, false);
    }

    let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
    queue.push_back((root.to_path_buf(), 0));
    let mut hit_max_results = false;
    let mut hit_max_depth = false;

    while let Some((dir, depth)) = queue.pop_front() {
        if results.len() >= max_results {
            hit_max_results = true;
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };

        let mut subdirs = Vec::new();
        for entry in entries.flatten() {
            if results.len() >= max_results {
                hit_max_results = true;
                break;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if ft.is_file() && is_exe_path(&path) {
                if let Some(s) = path.to_str() {
                    let clean = s.strip_prefix(r"\\?\").unwrap_or(s);
                    results.push(clean.to_string());
                }
            } else if ft.is_dir() {
                if depth < max_depth {
                    subdirs.push(path);
                } else {
                    hit_max_depth = true;
                }
            }
        }

        if results.len() >= max_results && (!subdirs.is_empty() || !queue.is_empty()) {
            hit_max_results = true;
            break;
        }

        for subdir in subdirs {
            queue.push_back((subdir, depth + 1));
        }
    }

    if hit_max_results {
        warn!(
            "Executable enumeration under '{}' hit max_results cap ({max_results}); remaining executables were skipped",
            root.display()
        );
    }
    if hit_max_depth {
        warn!(
            "Executable enumeration under '{}' reached max_depth ({max_depth}); deeper subdirectories were skipped",
            root.display()
        );
    }

    (results, hit_max_results || hit_max_depth)
}

/// Extract the longest existing ancestor directory strictly before the first `*` or `?` wildcard.
fn wildcard_walk_root(pattern: &str) -> Option<String> {
    let norm = pattern.trim().replace('/', "\\");
    let first_wild = norm.find(['*', '?']).unwrap_or(norm.len());
    let prefix = &norm[..first_wild];
    let root = match prefix.rfind('\\') {
        Some(idx) => &prefix[..idx],
        None => return None,
    };
    let clean = root.trim_end_matches('\\');
    if clean.is_empty() {
        None
    } else if clean.len() == 2 && clean.ends_with(':') {
        Some(format!("{clean}\\"))
    } else {
        Some(clean.to_string())
    }
}

/// Case-insensitive Windows path wildcard matcher supporting `*` (single segment), `**` (any depth),
/// and `?` (single non-separator character).
pub(crate) fn wildcard_matches_path(pattern: &str, candidate: &str) -> bool {
    let p: Vec<char> = pattern.trim().replace('/', "\\").to_lowercase().chars().collect();
    let s: Vec<char> = candidate.trim().replace('/', "\\").to_lowercase().chars().collect();

    fn dp(p: &[char], s: &[char], pi: usize, si: usize, memo: &mut [Vec<Option<bool>>]) -> bool {
        if let Some(cached) = memo[pi][si] {
            return cached;
        }
        let ans = if pi == p.len() {
            si == s.len()
        } else if p[pi] == '*' {
            let is_double = pi + 1 < p.len() && p[pi + 1] == '*';
            if is_double {
                // `**` matches 0+ chars including path separators; also collapse optional `\` after `**`.
                let skip_next = if pi + 2 < p.len() && p[pi + 2] == '\\' {
                    dp(p, s, pi + 3, si, memo)
                } else {
                    false
                };
                dp(p, s, pi + 2, si, memo) || skip_next || (si < s.len() && dp(p, s, pi, si + 1, memo))
            } else {
                // Single `*` matches 0+ non-separator chars.
                dp(p, s, pi + 1, si, memo)
                    || (si < s.len() && s[si] != '\\' && dp(p, s, pi, si + 1, memo))
            }
        } else if si < s.len() && ((p[pi] == '?' && s[si] != '\\') || p[pi] == s[si]) {
            dp(p, s, pi + 1, si + 1, memo)
        } else {
            false
        };
        memo[pi][si] = Some(ans);
        ans
    }

    if p.len() > 512 || s.len() > 4096 {
        return false;
    }
    let mut memo = vec![vec![None; s.len() + 1]; p.len() + 1];
    dp(&p, &s, 0, 0, &mut memo)
}

fn is_exe_path(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
}

fn dedup_case_insensitive(items: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let key = trimmed.to_ascii_lowercase();
        if seen.insert(key) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn strip_trailing_glob(path: &str) -> &str {
    let mut s = path.trim();
    for suffix in [r"\**", r"/*", r"\*", "/**"] {
        if let Some(stripped) = s.strip_suffix(suffix) {
            s = stripped;
            break;
        }
    }
    s.trim_end_matches(['\\', '/'])
}

fn translate_prefix_for_proxifyre(raw_prefix: &str, recursive_globs: bool) -> Vec<String> {
    let expanded = sanitize_target_path(raw_prefix);
    let trimmed = strip_trailing_glob(&expanded);
    if trimmed.is_empty() {
        return Vec::new();
    }

    if recursive_globs {
        return vec![format!(r"{trimmed}\**")];
    }

    // Compatibility mode for ProxiFyre < 2.9.0 (e.g. 2.7.0) where `**` recursive globs are unsupported:
    // enumerate concrete `.exe` binaries up to MAX_COMPAT_ENUM_DEPTH, falling back to `prefix\` if unreadable/empty.
    let exes = enumerate_executables_under(
        Path::new(trimmed),
        MAX_COMPAT_ENUM_DEPTH,
        MAX_ENUM_EXES_PER_TARGET,
    );
    if !exes.is_empty() {
        exes
    } else {
        vec![format!(r"{trimmed}\")]
    }
}

/// Translate an `AppTarget` into ProxiFyre `appNames` entries respecting installed ProxiFyre capabilities.
pub fn translate_target_to_app_names(target: &AppTarget, recursive_globs: bool) -> Vec<String> {
    let raw = match target {
        AppTarget::ExactPath { path } => {
            let expanded = sanitize_target_path(path);
            if expanded.is_empty() {
                Vec::new()
            } else {
                vec![expanded]
            }
        }

        AppTarget::PathPrefix { prefix } => {
            translate_prefix_for_proxifyre(prefix, recursive_globs)
        }

        AppTarget::WildcardPattern { pattern } => {
            let expanded = sanitize_target_path(pattern);
            if expanded.is_empty() {
                Vec::new()
            } else if !recursive_globs && expanded.contains("**") {
                if let Some(root) = wildcard_walk_root(&expanded) {
                    let exes: Vec<String> = enumerate_executables_under(
                        Path::new(&root),
                        MAX_COMPAT_ENUM_DEPTH,
                        MAX_ENUM_EXES_PER_TARGET,
                    )
                    .into_iter()
                    .filter(|cand| wildcard_matches_path(&expanded, cand))
                    .collect();
                    if !exes.is_empty() {
                        exes
                    } else {
                        vec![format!(r"{root}\")]
                    }
                } else {
                    Vec::new()
                }
            } else {
                vec![expanded]
            }
        }

        AppTarget::MsixPackageFamily {
            package_family_name,
            extra_data_prefixes,
        } => {
            let mut entries = Vec::new();
            for pkg_path in resolve_msix_install_paths(package_family_name) {
                entries.extend(translate_prefix_for_proxifyre(&pkg_path, recursive_globs));
            }
            for extra in extra_data_prefixes {
                entries.extend(translate_prefix_for_proxifyre(extra, recursive_globs));
            }
            entries
        }
    };

    dedup_case_insensitive(raw)
}

/// Resolve an `AppTarget` into concrete `.exe` file paths on disk (used by WFP Kill-Switch,
/// which requires exact executable paths for `FwpmGetAppIdFromFileName0`).
pub fn resolve_target_executables(target: &AppTarget) -> Vec<String> {
    resolve_target_executables_detailed(target).0
}

/// Resolve an `AppTarget` into `(executable_paths, truncated)` so Kill-Switch health checks can
/// warn users whenever a broad folder rule hits the enumeration limit.
pub fn resolve_target_executables_detailed(target: &AppTarget) -> (Vec<String>, bool) {
    let mut truncated = false;
    let raw = match target {
        AppTarget::ExactPath { path } => {
            let expanded = sanitize_target_path(path);
            if expanded.is_empty() {
                Vec::new()
            } else {
                vec![expanded]
            }
        }

        AppTarget::PathPrefix { prefix } => {
            let expanded = sanitize_target_path(prefix);
            let base = strip_trailing_glob(&expanded);
            let (exes, trunc) = enumerate_executables_under_detailed(
                Path::new(base),
                MAX_KILLSWITCH_ENUM_DEPTH,
                MAX_ENUM_EXES_PER_TARGET,
            );
            truncated |= trunc;
            exes
        }

        AppTarget::WildcardPattern { pattern } => {
            let expanded = sanitize_target_path(pattern);
            let trimmed = expanded.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else if !trimmed.contains('*') && !trimmed.contains('?') {
                vec![trimmed.to_string()]
            } else if let Some(root) = wildcard_walk_root(trimmed) {
                let (exes, trunc) = enumerate_executables_under_detailed(
                    Path::new(&root),
                    MAX_KILLSWITCH_ENUM_DEPTH,
                    MAX_ENUM_EXES_PER_TARGET,
                );
                truncated |= trunc;
                exes.into_iter()
                    .filter(|cand| wildcard_matches_path(trimmed, cand))
                    .collect()
            } else {
                Vec::new()
            }
        }

        AppTarget::MsixPackageFamily {
            package_family_name,
            extra_data_prefixes,
        } => {
            let mut exes = Vec::new();
            for pkg_path in resolve_msix_install_paths(package_family_name) {
                let clean_pkg = sanitize_target_path(&pkg_path);
                if !clean_pkg.is_empty() {
                    let (found, trunc) = enumerate_executables_under_detailed(
                        Path::new(&clean_pkg),
                        MAX_KILLSWITCH_ENUM_DEPTH,
                        MAX_ENUM_EXES_PER_TARGET,
                    );
                    truncated |= trunc;
                    exes.extend(found);
                }
            }
            for extra in extra_data_prefixes {
                let expanded = sanitize_target_path(extra);
                let base = strip_trailing_glob(&expanded);
                if !base.is_empty() {
                    let (found, trunc) = enumerate_executables_under_detailed(
                        Path::new(base),
                        MAX_KILLSWITCH_ENUM_DEPTH,
                        MAX_ENUM_EXES_PER_TARGET,
                    );
                    truncated |= trunc;
                    exes.extend(found);
                }
            }
            exes
        }
    };

    (dedup_case_insensitive(raw), truncated)
}

fn build_version_warning(version: Option<&str>) -> Option<HealthWarning> {
    let ver = version?;
    let triple = parse_semver_triple(ver)?;
    if triple < MIN_RECURSIVE_GLOB_VERSION {
        Some(HealthWarning {
            code: "PROXIFYRE_OLD_VERSION".to_string(),
            title: format!("Обнаружен ProxiFyre {ver} (рекомендуется 2.9.0+)"),
            detail: format!(
                "Установленная версия ProxiFyre {ver} не поддерживает рекурсивные шаблоны папок `**`. \
                 Lark использует совместимый перебор `.exe`-файлов; обновите ProxiFyre до 2.9.0+, \
                 чтобы обновляемые приложения подхватывались автоматически."
            ),
            severity: HealthSeverity::Warn,
        })
    } else {
        None
    }
}

fn build_excludes_core(
    mihomo_path: Option<&str>,
    proxifyre_exe_path: &Path,
    interceptor_excludes: &[String],
    recursive_globs: bool,
    current_exe: Option<&Path>,
) -> Vec<String> {
    let mut excludes = vec![
        r"\mihomo.exe".to_string(),
        r"\lark-service.exe".to_string(),
        r"\ProxiFyre.exe".to_string(),
    ];

    let pf_exe = sanitize_target_path(&proxifyre_exe_path.to_string_lossy());
    if !pf_exe.is_empty() {
        excludes.push(pf_exe);
    }

    if let Some(mihomo) = mihomo_path.map(str::trim) {
        if !mihomo.is_empty() {
            let clean_mihomo = sanitize_target_path(mihomo);
            if !clean_mihomo.is_empty() {
                excludes.push(clean_mihomo);
            }
        }
    }

    let mut resolved_lark_full_path = false;
    if let Some(cur_exe) = current_exe {
        if let Some(s) = cur_exe.to_str() {
            let clean_cur = sanitize_target_path(s);
            if !clean_cur.is_empty() {
                excludes.push(clean_cur);
                resolved_lark_full_path = true;
            }
        }
        if let Some(parent) = cur_exe.parent() {
            let helper = parent.join("lark-service.exe");
            if let Some(s) = helper.to_str() {
                let clean = sanitize_target_path(s);
                if !clean.is_empty() {
                    excludes.push(clean);
                }
            }
            let bundled_mihomo = parent.join("bin").join("mihomo.exe");
            if let Some(s) = bundled_mihomo.to_str() {
                let clean = sanitize_target_path(s);
                if !clean.is_empty() {
                    excludes.push(clean);
                }
            }
        }
    }
    if !resolved_lark_full_path {
        // Use leading backslash `\lark.exe` rather than bare `"lark.exe"` so unrelated
        // binaries like `skylark.exe` are never substring-excluded by ProxiFyre.
        excludes.push(r"\lark.exe".to_string());
    }

    let program_data = std::env::var("ProgramData")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\ProgramData".to_string());
    if let Some(protected_helper) = PathBuf::from(program_data.trim())
        .join("Lark")
        .join("Helper")
        .join("lark-service.exe")
        .to_str()
    {
        excludes.push(sanitize_target_path(protected_helper));
    }

    for item in interceptor_excludes {
        let trimmed = sanitize_target_path(item);
        if trimmed.is_empty() {
            continue;
        }
        if !recursive_globs && trimmed.contains("**") {
            let prefix = trimmed.split("**").next().unwrap_or(&trimmed);
            excludes.extend(translate_prefix_for_proxifyre(prefix, false));
        } else {
            excludes.push(trimmed);
        }
    }

    dedup_case_insensitive(excludes)
}

fn build_excludes(
    settings: &AppSettings,
    module_hooks: &ModuleHooksSnapshot,
    recursive_globs: bool,
) -> Vec<String> {
    let cur = std::env::current_exe().ok();
    let pf_exe = resolve_proxifyre_exe_path(settings);
    build_excludes_core(
        settings.mihomo_path.as_deref(),
        &pf_exe,
        &module_hooks.interceptor_excludes,
        recursive_globs,
        cur.as_deref(),
    )
}

/// `AppInterceptor` implementation delegating `ProxiFyre` configuration and service
/// lifecycle to `LarkHelperService` over Named Pipe IPC.
pub struct ProxiFyreInterceptor {
    service_client: ServiceClient,
    last_config_path: Mutex<Option<String>>,
}

impl ProxiFyreInterceptor {
    pub fn new(service_client: ServiceClient) -> Self {
        Self {
            service_client,
            last_config_path: Mutex::new(None),
        }
    }
}

impl Default for ProxiFyreInterceptor {
    fn default() -> Self {
        Self::new(ServiceClient::new())
    }
}

impl AppInterceptor for ProxiFyreInterceptor {
    fn name(&self) -> &'static str {
        "ProxiFyre"
    }

    fn apply_and_start(
        &self,
        rules: &[AppRule],
        settings: &AppSettings,
        app_standard_port: u16,
        app_strict_port: u16,
        session_password: &str,
        module_hooks: &ModuleHooksSnapshot,
    ) -> AppResult<InterceptorState> {
        let exe_path = resolve_proxifyre_exe_path(settings);
        let config_path = resolve_proxifyre_config_path(settings);
        let exe_str = exe_path.to_string_lossy().to_string();
        let config_str = config_path.to_string_lossy().to_string();

        if let Ok(mut guard) = self.last_config_path.lock() {
            *guard = Some(config_str.clone());
        }

        let detected_version = read_pe_file_version(&exe_path).or_else(|| {
            self.service_client
                .query_status(Some(&exe_str))
                .proxifyre_version
        });
        let recursive_globs = supports_recursive_globs(detected_version.as_deref());

        let mut warnings = Vec::new();
        if let Some(w) = build_version_warning(detected_version.as_deref()) {
            warnings.push(w);
        }

        let mut proxies = Vec::new();
        for rule in rules.iter().filter(|r| r.enabled) {
            let app_names = translate_target_to_app_names(&rule.target, recursive_globs);
            if app_names.is_empty() {
                warnings.push(HealthWarning {
                    code: "APP_TARGET_UNRESOLVED".to_string(),
                    title: format!("No executables resolved for {}", rule.display_name),
                    detail: format!(
                        "Target for '{}' did not match any installed executable or folder and was skipped.",
                        rule.display_name
                    ),
                    severity: HealthSeverity::Warn,
                });
                continue;
            }

            let port = if rule.kill_switch {
                app_strict_port
            } else {
                app_standard_port
            };

            // Always capture BOTH TCP and UDP in ProxiFyre even when `tcp_only == true`!
            // Omitting "UDP" from ProxiFyre would let UDP/QUIC/WebRTC bypass ProxiFyre direct to ISP;
            // instead, `config_generator.rs` emits `AND,((IN-USER,app:<id>),(NETWORK,UDP)),REJECT`
            // so UDP is intercepted and cleanly rejected inside mihomo with zero direct IP leak.
            let supported_protocols = vec!["TCP".to_string(), "UDP".to_string()];

            let rule_id = rule.id.trim();
            if rule_id.is_empty() {
                continue;
            }

            proxies.push(InterceptorProxyEntry {
                app_names,
                socks5_proxy_endpoint: format!("127.0.0.1:{port}"),
                username: Some(format!("app:{rule_id}")),
                password: Some(session_password.to_string()),
                supported_protocols,
                supported_address_families: vec!["IPv4".to_string(), "IPv6".to_string()],
            });
        }

        let excludes = build_excludes(settings, module_hooks, recursive_globs);
        let start_service = !proxies.is_empty();
        let virtual_interface_aliases = if start_service {
            crate::infra::network::list_adapters(&module_hooks.virtual_adapter_keywords)
                .map(|adapters| {
                    adapters
                        .into_iter()
                        .filter(|a| a.is_virtual)
                        .map(|a| a.alias)
                        .collect::<Vec<String>>()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let apply_req = InterceptorApplyRequest {
            proxifyre_config_path: config_str,
            proxifyre_exe_path: exe_str,
            log_level: settings.log_level.clone(),
            excludes,
            proxies,
            start_service,
            block_inbound_interfaces: module_hooks.block_inbound_interfaces.clone(),
            virtual_interface_aliases,
        };

        info!(
            "Sending ApplyInterceptorConfig to lark-service (groups={}, start={})",
            apply_req.proxies.len(),
            apply_req.start_service
        );

        match self
            .service_client
            .send_request(ServiceRequest::ApplyInterceptorConfig(apply_req))?
        {
            ServiceResponse::Ok { .. } => {}
            ServiceResponse::Health(_) => {}
            ServiceResponse::Error { code, message } => {
                return Err(AppError::Interceptor(format!("[{code}] {message}")));
            }
        }

        let mut state = self.status(settings);
        for w in warnings {
            if !state.warnings.iter().any(|existing| existing.code == w.code && existing.title == w.title) {
                state.warnings.push(w);
            }
        }
        Ok(state)
    }

    fn stop(&self, settings: &AppSettings) -> AppResult<()> {
        let config_path = self
            .last_config_path
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .or_else(|| {
                let resolved = resolve_proxifyre_config_path(settings);
                resolved.to_str().map(str::to_string)
            });

        match self
            .service_client
            .send_request(ServiceRequest::StopInterceptor {
                proxifyre_config_path: config_path,
            })? {
            ServiceResponse::Ok { .. } | ServiceResponse::Health(_) => Ok(()),
            ServiceResponse::Error { code, message } => {
                Err(AppError::Interceptor(format!("[{code}] {message}")))
            }
        }
    }

    fn status(&self, settings: &AppSettings) -> InterceptorState {
        let exe_path = resolve_proxifyre_exe_path(settings);
        let exe_str = exe_path.to_string_lossy().to_string();

        let svc_status = self.service_client.query_status(Some(&exe_str));
        let version = svc_status
            .proxifyre_version
            .clone()
            .or_else(|| read_pe_file_version(&exe_path));

        let mut warnings = Vec::new();

        if !svc_status.proxifyre_installed {
            warnings.push(HealthWarning {
                code: "PROXIFYRE_NOT_INSTALLED".to_string(),
                title: "ProxiFyreService is not installed".to_string(),
                detail: "Install ProxiFyre 2.9.0+ and the WinpkFilter (ndisrd) driver to enable per-app tunneling."
                    .to_string(),
                severity: HealthSeverity::Error,
            });
        }

        if !svc_status.ndisrd_running {
            warnings.push(HealthWarning {
                code: "NDISRD_NOT_RUNNING".to_string(),
                title: "WinpkFilter kernel driver (ndisrd) is not running".to_string(),
                detail: "Per-app packet capture requires the signed ndisrd LightWeight Filter driver to be running."
                    .to_string(),
                severity: HealthSeverity::Error,
            });
        }

        if let Some(ver_warn) = build_version_warning(version.as_deref()) {
            warnings.push(ver_warn);
        }

        if svc_status
            .proxifyre_start_type
            .as_deref()
            .is_some_and(|st| st.eq_ignore_ascii_case("Automatic"))
        {
            warnings.push(HealthWarning {
                code: "PROXIFYRE_AUTO_START".to_string(),
                title: "ProxiFyreService is set to Automatic startup".to_string(),
                detail: "Automatic startup can block internet access after a reboot when Lark is not running. \
                         Install or apply rules via LarkHelperService to switch it to Manual."
                    .to_string(),
                severity: HealthSeverity::Warn,
            });
        }

        InterceptorState {
            active: svc_status.proxifyre_running && svc_status.ndisrd_running,
            version,
            driver_running: svc_status.ndisrd_running,
            warnings,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bfs_enumeration_captures_depth0_main_exe_and_depth5_ide_helper() {
        let root = std::env::temp_dir().join(format!("lark_bfs_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let noisy_sub = root.join("aaa_noisy");
        let deep_helper_dir = root
            .join("resources")
            .join("app")
            .join("extensions")
            .join("lang")
            .join("bin");
        std::fs::create_dir_all(&noisy_sub).unwrap();
        std::fs::create_dir_all(&deep_helper_dir).unwrap();

        // Populate 20 executables in alphabetically-first subdir + 1 root main exe + 1 depth-5 helper.
        for i in 0..20 {
            std::fs::write(noisy_sub.join(format!("tool_{i:02}.exe")), b"").unwrap();
        }
        let main_exe = root.join("Zed.exe");
        let helper_exe = deep_helper_dir.join("language_server.exe");
        std::fs::write(&main_exe, b"").unwrap();
        std::fs::write(&helper_exe, b"").unwrap();

        // Even with tight max_results = 5, BFS MUST capture depth-0 `Zed.exe` first.
        let capped = enumerate_executables_under(&root, MAX_KILLSWITCH_ENUM_DEPTH, 5);
        assert!(
            capped.iter().any(|p| p.ends_with("Zed.exe")),
            "BFS failed to prioritize depth-0 main exe: {capped:?}"
        );

        // Full depth-6 scan MUST capture depth-5 IDE helper too.
        let full = enumerate_executables_under(
            &root,
            MAX_KILLSWITCH_ENUM_DEPTH,
            MAX_ENUM_EXES_PER_TARGET,
        );
        assert!(
            full.iter().any(|p| p.ends_with("language_server.exe")),
            "Depth-5 IDE helper missed: {full:?}"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn wildcard_target_matches_app_version_dirs_without_overmatching_siblings() {
        let root = std::env::temp_dir().join(format!("lark_wild_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let discord_ver = root.join("Discord").join("app-1.0.9165");
        let unrelated = root.join("OtherApp");
        std::fs::create_dir_all(&discord_ver).unwrap();
        std::fs::create_dir_all(&unrelated).unwrap();

        let discord_exe = discord_ver.join("Discord.exe");
        let other_exe = unrelated.join("Notepad.exe");
        std::fs::write(&discord_exe, b"").unwrap();
        std::fs::write(&other_exe, b"").unwrap();

        let target = AppTarget::WildcardPattern {
            pattern: format!(r"{}\Discord\app-*\Discord.exe", root.display()),
        };
        let resolved = resolve_target_executables(&target);
        assert_eq!(resolved.len(), 1, "expected exact match only: {resolved:?}");
        assert!(resolved[0].ends_with("Discord.exe"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_oversized_wildcard_patterns() {
        let huge = "*".repeat(600);
        assert!(!wildcard_matches_path(&huge, r"C:\Program Files\App\app.exe"));
    }

    #[test]
    fn strips_quotes_and_extended_prefixes_and_avoids_bare_lark_substring_exclude() {
        let quoted_exact = AppTarget::ExactPath {
            path: r#" "\\?\C:\Program Files\Skylark\skylark.exe" "#.to_string(),
        };
        assert_eq!(
            translate_target_to_app_names(&quoted_exact, true),
            vec![r"C:\Program Files\Skylark\skylark.exe".to_string()]
        );
        assert_eq!(
            resolve_target_executables(&quoted_exact),
            vec![r"C:\Program Files\Skylark\skylark.exe".to_string()]
        );

        let pf_exe = Path::new(r"C:\Program Files\ProxiFyre\ProxiFyre.exe");
        let with_full = build_excludes_core(
            None,
            pf_exe,
            &[],
            true,
            Some(Path::new(r"\\?\C:\Portable\Lark\lark.exe")),
        );
        assert!(with_full.iter().any(|e| e == r"C:\Portable\Lark\lark.exe"));
        assert!(!with_full.iter().any(|e| e.eq_ignore_ascii_case("lark.exe")));
        assert!(!with_full.iter().any(|e| e.eq_ignore_ascii_case(r"\lark.exe")));

        let fallback = build_excludes_core(None, pf_exe, &[], true, None);
        assert!(fallback.iter().any(|e| e.eq_ignore_ascii_case(r"\lark.exe")));
        assert!(!fallback.iter().any(|e| e.eq_ignore_ascii_case("lark.exe")));
    }
}
