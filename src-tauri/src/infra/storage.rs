use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::core::error::{AppError, AppResult};
use crate::core::models::{AppRule, AppSettings, NetworkRule, Profile};

const PROTECTED_DIR_ENV_VARS: [&str; 5] = [
    "SystemRoot",
    "windir",
    "ProgramFiles",
    "ProgramFiles(x86)",
    "ProgramW6432",
];

const FALLBACK_PROTECTED_ROOTS: [&str; 3] = [
    r"C:\Windows",
    r"C:\Program Files",
    r"C:\Program Files (x86)",
];

/// Portable directory layout and atomic JSON/YAML persistence rooted next to `lark.exe`
/// (or overridden via `LARK_PORTABLE_DIR` in tests).
#[derive(Debug, Clone)]
pub struct PortableStorage {
    base_dir: PathBuf,
}

impl PortableStorage {
    /// Resolves the portable root strictly from `LARK_PORTABLE_DIR` (if set and non-empty)
    /// or `std::env::current_exe()?.parent()`. Never uses `std::env::current_dir()`.
    pub fn resolve() -> AppResult<Self> {
        if let Some(env_dir) = std::env::var_os("LARK_PORTABLE_DIR") {
            if !env_dir.is_empty() {
                return Ok(Self {
                    base_dir: PathBuf::from(env_dir),
                });
            }
        }

        let exe = std::env::current_exe().map_err(|err| {
            AppError::Storage(format!("Failed to resolve current executable path: {err}"))
        })?;
        let parent = exe.parent().ok_or_else(|| {
            AppError::Storage(format!(
                "Executable path '{}' has no parent directory",
                exe.display()
            ))
        })?;

        Ok(Self {
            base_dir: parent.to_path_buf(),
        })
    }

    /// Creates a `PortableStorage` rooted at an explicit directory (primarily for tests).
    pub fn from_dir(base_dir: PathBuf) -> Self {
        Self { base_dir }
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    pub fn config_dir(&self) -> PathBuf {
        self.base_dir.join("config")
    }

    pub fn profiles_dir(&self) -> PathBuf {
        self.config_dir().join("profiles")
    }

    pub fn modules_config_dir(&self) -> PathBuf {
        self.config_dir().join("modules")
    }

    pub fn runtime_dir(&self) -> PathBuf {
        self.base_dir.join("runtime")
    }

    pub fn bin_dir(&self) -> PathBuf {
        self.base_dir.join("bin")
    }

    pub fn mihomo_config_path(&self) -> PathBuf {
        self.runtime_dir().join("mihomo.yaml")
    }

    pub fn dirty_state_path(&self) -> PathBuf {
        self.runtime_dir().join("dirty-state.json")
    }

    pub fn mihomo_log_path(&self) -> PathBuf {
        self.runtime_dir().join("mihomo.log")
    }

    pub fn settings_path(&self) -> PathBuf {
        self.config_dir().join("settings.json")
    }

    pub fn app_rules_path(&self) -> PathBuf {
        self.config_dir().join("apps.json")
    }

    pub fn network_rules_path(&self) -> PathBuf {
        self.config_dir().join("rules.json")
    }

    /// Verifies that the portable directory is NOT in a UAC-protected system location
    /// (`\Program Files\`, `\Program Files (x86)\`, `\Windows\`) and performs a real
    /// temp-file create + write + sync + delete probe inside both `config/` and `runtime/`
    /// to prevent `VirtualStore` split-brain configurations.
    pub fn check_writable(&self) -> (bool, Option<String>) {
        if let Some(reason) = detect_restricted_location(&self.base_dir) {
            return (false, Some(reason));
        }

        for dir in [self.config_dir(), self.runtime_dir()] {
            if let Err(reason) = probe_directory_writable(&dir) {
                return (false, Some(reason));
            }
        }

        (true, None)
    }

    /// Returns `Ok(())` if `check_writable` succeeds, else `AppError::PortableNotWritable`.
    pub fn ensure_writable(&self) -> AppResult<()> {
        match self.check_writable() {
            (true, _) => Ok(()),
            (false, reason) => Err(AppError::PortableNotWritable(reason.unwrap_or_else(|| {
                format!(
                    "Portable directory '{}' is not writable",
                    self.base_dir.display()
                )
            }))),
        }
    }

    /// Ensures the standard portable directory tree exists.
    pub fn ensure_layout(&self) -> AppResult<()> {
        for dir in [
            self.config_dir(),
            self.profiles_dir(),
            self.modules_config_dir(),
            self.runtime_dir(),
            self.bin_dir(),
        ] {
            fs::create_dir_all(&dir).map_err(|err| {
                AppError::Storage(format!(
                    "Failed to create directory '{}': {err}",
                    dir.display()
                ))
            })?;
        }
        Ok(())
    }

    pub fn load_settings(&self) -> AppResult<AppSettings> {
        Ok(self
            .load_json_file(&self.settings_path())?
            .unwrap_or_default())
    }

    pub fn save_settings(&self, settings: &AppSettings) -> AppResult<()> {
        self.save_json_file(&self.settings_path(), settings)
    }

    pub fn list_profiles(&self) -> AppResult<Vec<Profile>> {
        let dir = self.profiles_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }

        let entries = fs::read_dir(&dir).map_err(|err| {
            AppError::Storage(format!(
                "Failed to list profiles directory '{}': {err}",
                dir.display()
            ))
        })?;

        let mut candidates: Vec<(String, PathBuf)> = Vec::new();
        for entry_res in entries {
            let entry = entry_res.map_err(|err| {
                AppError::Storage(format!(
                    "Failed to read entry in '{}': {err}",
                    dir.display()
                ))
            })?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let is_json = path
                .extension()
                .and_then(|ext| ext.to_str())
                .map(|ext| ext.eq_ignore_ascii_case("json"))
                .unwrap_or(false);
            if !is_json {
                continue;
            }

            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                tracing::warn!(
                    "Skipping profile file with non-UTF-8 stem '{}'",
                    path.display()
                );
                continue;
            };
            if let Err(err) = validate_safe_id(stem, "profile file stem") {
                tracing::warn!(
                    "Skipping profile file '{}' with invalid stem '{}': {err}",
                    path.display(),
                    stem
                );
                continue;
            }
            candidates.push((stem.to_string(), path));
        }

        candidates.sort_by(|a, b| a.0.cmp(&b.0));

        let mut seen_ids: HashSet<String> = HashSet::new();
        let mut profiles = Vec::new();
        for (stem, path) in candidates {
            if !seen_ids.insert(stem.to_ascii_lowercase()) {
                tracing::warn!(
                    "Skipping duplicate profile stem '{}' at '{}'",
                    stem,
                    path.display()
                );
                continue;
            }

            let raw = match fs::read_to_string(&path) {
                Ok(r) => r,
                Err(err) => {
                    tracing::warn!("Skipping unreadable profile file '{}': {err}", path.display());
                    continue;
                }
            };
            let mut profile: Profile =
                match serde_json::from_str(raw.trim_start_matches('\u{FEFF}')) {
                    Ok(p) => p,
                    Err(err) => {
                        tracing::warn!(
                            "Skipping malformed profile file '{}': {err}",
                            path.display()
                        );
                        continue;
                    }
                };

            if validate_safe_id(&profile.id, "profile id").is_err() || profile.id != stem {
                profile.id = stem;
            }
            profiles.push(profile);
        }

        profiles.sort_by(|a, b| {
            a.name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then_with(|| a.id.cmp(&b.id))
        });

        Ok(profiles)
    }

    pub fn load_profile(&self, id: &str) -> AppResult<Profile> {
        let path = self.profile_path(id)?;
        let mut profile: Profile = self
            .load_json_file(&path)?
            .ok_or_else(|| AppError::NotFound(format!("Profile '{id}' not found")))?;
        if profile.id != id {
            profile.id = id.to_string();
        }
        Ok(profile)
    }

    pub fn save_profile(&self, profile: &Profile) -> AppResult<()> {
        let path = self.profile_path(&profile.id)?;
        self.save_json_file(&path, profile)
    }

    pub fn delete_profile(&self, id: &str) -> AppResult<()> {
        let path = self.profile_path(id)?;
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Err(AppError::NotFound(format!("Profile '{id}' not found")))
            }
            Err(err) => Err(AppError::Storage(format!(
                "Failed to delete profile file '{}': {err}",
                path.display()
            ))),
        }
    }

    pub fn load_app_rules(&self) -> AppResult<Vec<AppRule>> {
        Ok(self
            .load_json_file(&self.app_rules_path())?
            .unwrap_or_default())
    }

    pub fn save_app_rules(&self, rules: &[AppRule]) -> AppResult<()> {
        self.save_json_file(&self.app_rules_path(), &rules)
    }

    pub fn load_network_rules(&self) -> AppResult<Vec<NetworkRule>> {
        Ok(self
            .load_json_file(&self.network_rules_path())?
            .unwrap_or_default())
    }

    pub fn save_network_rules(&self, rules: &[NetworkRule]) -> AppResult<()> {
        self.save_json_file(&self.network_rules_path(), &rules)
    }

    pub fn load_module_config<T: DeserializeOwned + Default>(
        &self,
        module_id: &str,
    ) -> AppResult<T> {
        let path = self.module_config_path(module_id)?;
        Ok(self.load_json_file(&path)?.unwrap_or_default())
    }

    pub fn save_module_config<T: Serialize>(&self, module_id: &str, value: &T) -> AppResult<()> {
        let path = self.module_config_path(module_id)?;
        self.save_json_file(&path, value)
    }

    pub fn write_runtime_mihomo_yaml(&self, yaml: &str) -> AppResult<PathBuf> {
        let path = self.mihomo_config_path();
        write_bytes_atomic(&path, yaml.as_bytes())?;
        Ok(path)
    }

    /// Reads and deserializes a JSON file, returning `Ok(None)` when the file does not exist.
    pub fn load_json_file<T: DeserializeOwned>(&self, path: &Path) -> AppResult<Option<T>> {
        let raw = match fs::read_to_string(path) {
            Ok(content) => content,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(AppError::Storage(format!(
                    "Failed to read '{}': {err}",
                    path.display()
                )))
            }
        };
        let parsed = serde_json::from_str(raw.trim_start_matches('\u{FEFF}')).map_err(|err| {
            AppError::Storage(format!("Failed to parse JSON '{}': {err}", path.display()))
        })?;
        Ok(Some(parsed))
    }

    /// Pretty-prints and atomically persists a JSON file.
    pub fn save_json_file<T: Serialize>(&self, path: &Path, value: &T) -> AppResult<()> {
        let json = serde_json::to_string_pretty(value).map_err(|err| {
            AppError::Storage(format!(
                "Failed to serialize JSON for '{}': {err}",
                path.display()
            ))
        })?;
        write_bytes_atomic(path, json.as_bytes())
    }

    fn profile_path(&self, id: &str) -> AppResult<PathBuf> {
        validate_safe_id(id, "profile id")?;
        Ok(self.profiles_dir().join(format!("{id}.json")))
    }

    fn module_config_path(&self, module_id: &str) -> AppResult<PathBuf> {
        validate_safe_id(module_id, "module id")?;
        Ok(self.modules_config_dir().join(format!("{module_id}.json")))
    }
}

fn validate_safe_id(id: &str, label: &str) -> AppResult<()> {
    if id.is_empty() || id.len() > 128 {
        return Err(AppError::Validation(format!(
            "Invalid {label}: must be 1..=128 characters"
        )));
    }
    if id.starts_with('.') || id.ends_with('.') || id.contains("..") {
        return Err(AppError::Validation(format!(
            "Invalid {label} '{id}': relative path segments are not allowed"
        )));
    }
    let valid = id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !valid {
        return Err(AppError::Validation(format!(
            "Invalid {label} '{id}': only ASCII letters, digits, '-', '_', '.' are allowed"
        )));
    }
    let stem = id.split('.').next().unwrap_or(id).to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    ) {
        return Err(AppError::Validation(format!(
            "Invalid {label} '{id}': Windows reserved device name is not allowed"
        )));
    }
    Ok(())
}

fn normalize_windows_prefix_path(raw: &str) -> Option<String> {
    let mut s = raw.trim().replace('/', "\\");
    let lower_head = s.to_ascii_lowercase();
    if lower_head.starts_with(r"\\?\unc\") {
        s = format!(r"\\{}", &s[8..]);
    } else if lower_head.starts_with(r"\\?\") || lower_head.starts_with(r"\??\") {
        s = s[4..].to_string();
    }

    let is_unc = s.starts_with(r"\\");
    let body = if is_unc { &s[2..] } else { s.as_str() };
    let min_root_parts = if is_unc { 2usize } else { 1usize };

    let mut parts: Vec<&str> = Vec::new();
    for seg in body.split('\\') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            if parts.len() > min_root_parts {
                parts.pop();
            }
            continue;
        }
        parts.push(seg);
    }

    if parts.len() < min_root_parts {
        return None;
    }
    if !is_unc {
        let first = parts[0].as_bytes();
        let is_drive = first.len() == 2 && first[0].is_ascii_alphabetic() && first[1] == b':';
        if !is_drive {
            return None;
        }
    }

    let joined = parts.join("\\");
    let rebuilt = if is_unc {
        format!(r"\\{joined}")
    } else {
        joined
    };
    Some(rebuilt.to_lowercase())
}

fn is_within_protected_root(candidate_norm: &str, root_norm: &str) -> bool {
    if root_norm.is_empty() {
        return false;
    }
    candidate_norm == root_norm
        || candidate_norm
            .strip_prefix(root_norm)
            .is_some_and(|rest| rest.starts_with('\\'))
}

fn detect_restricted_location(path: &Path) -> Option<String> {
    let raw_lossy = path.to_string_lossy();
    let candidate_norm = normalize_windows_prefix_path(&raw_lossy).or_else(|| {
        let cwd = std::env::current_dir().ok()?;
        normalize_windows_prefix_path(&cwd.join(path).to_string_lossy())
    })?;

    let mut roots: Vec<String> = Vec::with_capacity(8);
    for env_key in PROTECTED_DIR_ENV_VARS {
        if let Some(val) = std::env::var_os(env_key) {
            if let Some(norm) = normalize_windows_prefix_path(&val.to_string_lossy()) {
                if !roots.contains(&norm) {
                    roots.push(norm);
                }
            }
        }
    }
    for fallback in FALLBACK_PROTECTED_ROOTS {
        if let Some(norm) = normalize_windows_prefix_path(fallback) {
            if !roots.contains(&norm) {
                roots.push(norm);
            }
        }
    }

    if roots
        .iter()
        .any(|root| is_within_protected_root(&candidate_norm, root))
    {
        return Some(format!(
            "Portable folder '{}' is inside a protected Windows system directory. Move Lark to a user-writable folder (for example C:\\Tools\\Lark) to avoid UAC VirtualStore split-brain.",
            path.display()
        ));
    }
    None
}

fn probe_directory_writable(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|err| {
        format!(
            "Cannot create portable directory '{}': {err}",
            dir.display()
        )
    })?;

    let token = random_u64();
    let probe_path = dir.join(format!(
        ".lark-write-probe-{}-{token:016x}.tmp",
        std::process::id()
    ));

    let write_res = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&probe_path)?;
        file.write_all(b"lark-writable-probe")?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&probe_path);
        return Err(format!(
            "Directory '{}' is not writable without elevation: {err}",
            dir.display()
        ));
    }

    if let Err(err) = fs::remove_file(&probe_path) {
        return Err(format!(
            "Created write probe in '{}' but failed to remove it: {err}",
            dir.display()
        ));
    }

    Ok(())
}

fn random_u64() -> u64 {
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    u64::from_ne_bytes(bytes)
}

fn write_bytes_atomic(target: &Path, bytes: &[u8]) -> AppResult<()> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|err| {
            AppError::Storage(format!(
                "Failed to create parent directory '{}': {err}",
                parent.display()
            ))
        })?;
    }

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("lark-file");
    let tmp_name = format!(
        ".{file_name}.{}.{nonce:016x}.tmp",
        std::process::id(),
        nonce = random_u64()
    );
    let tmp_path = target.with_file_name(tmp_name);

    let write_result = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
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
    use std::os::windows::ffi::OsStrExt;
    use std::thread;
    use std::time::Duration;

    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let src_wide: Vec<u16> = tmp_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst_wide: Vec<u16> = target_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
    let mut last_err = None;

    for attempt in 0..5u32 {
        // SAFETY: `src_wide` and `dst_wide` are valid NUL-terminated UTF-16 buffers that outlive
        // the Win32 `MoveFileExW` call.
        let res = unsafe {
            MoveFileExW(
                PCWSTR(src_wide.as_ptr()),
                PCWSTR(dst_wide.as_ptr()),
                flags,
            )
        };
        match res {
            Ok(()) => return Ok(()),
            Err(win_err) => {
                let code = win_err.code().0 as u32;
                let win32_err = if (code & 0xFFFF_0000) == 0x8007_0000 {
                    (code & 0xFFFF) as i32
                } else {
                    win_err.code().0
                };
                let io_err = std::io::Error::from_raw_os_error(win32_err);
                let raw = io_err.raw_os_error().unwrap_or_default();
                last_err = Some(io_err);
                // Retry briefly on transient AV / indexer lock (ERROR_ACCESS_DENIED=5, ERROR_SHARING_VIOLATION=32).
                if (raw == 5 || raw == 32) && attempt < 4 {
                    thread::sleep(Duration::from_millis(15 * (attempt as u64 + 1)));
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};
    use serde_json::{Map, Value};

    use crate::core::models::{AppTarget, RuleAction, RuleMatchType};

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "lark-storage-test-{tag}-{}-{:016x}",
                std::process::id(),
                random_u64()
            ));
            fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    struct SampleModuleConfig {
        enabled: bool,
        label: String,
    }

    #[test]
    fn writable_check_rejects_protected_system_paths() {
        for protected in [
            r"C:\Program Files\Lark",
            r"C:\Program Files (x86)\Lark",
            r"C:\Windows\Lark",
            r"C:\Windows\System32\Lark",
        ] {
            let storage = PortableStorage::from_dir(PathBuf::from(protected));
            let (ok, reason) = storage.check_writable();
            assert!(!ok, "expected {protected} to be rejected");
            assert!(reason.is_some());
        }

        // User folders that merely contain `windows` or `Program Files` as inner directory names
        // must NOT be falsely flagged as OS system directories.
        for allowed_user_path in [
            r"C:\Users\Alice\Desktop\windows\Lark",
            r"D:\Projects\Program Files\Lark",
            r"C:\Windows_Portable\Lark",
        ] {
            assert!(
                detect_restricted_location(Path::new(allowed_user_path)).is_none(),
                "expected {allowed_user_path} not to be flagged as restricted"
            );
        }
    }

    #[test]
    fn writable_check_and_subpaths_in_temp_dir() {
        let tmp = TempDirGuard::new("writable");
        let storage = PortableStorage::from_dir(tmp.path.clone());

        let (ok, reason) = storage.check_writable();
        assert!(ok, "expected temp dir to be writable: {reason:?}");
        assert!(reason.is_none());

        assert_eq!(storage.config_dir(), tmp.path.join("config"));
        assert_eq!(
            storage.profiles_dir(),
            tmp.path.join("config").join("profiles")
        );
        assert_eq!(
            storage.modules_config_dir(),
            tmp.path.join("config").join("modules")
        );
        assert_eq!(storage.runtime_dir(), tmp.path.join("runtime"));
        assert_eq!(storage.bin_dir(), tmp.path.join("bin"));
        assert_eq!(
            storage.mihomo_config_path(),
            tmp.path.join("runtime").join("mihomo.yaml")
        );
        assert_eq!(
            storage.dirty_state_path(),
            tmp.path.join("runtime").join("dirty-state.json")
        );
        assert_eq!(
            storage.mihomo_log_path(),
            tmp.path.join("runtime").join("mihomo.log")
        );
    }

    #[test]
    fn settings_profiles_rules_and_module_config_roundtrip() {
        let tmp = TempDirGuard::new("roundtrip");
        let storage = PortableStorage::from_dir(tmp.path.clone());

        // Defaults when files are absent
        let default_settings = storage.load_settings().expect("default settings");
        assert!(default_settings.ru_direct);
        assert_eq!(default_settings.standard_port, 10808);
        assert!(storage.list_profiles().expect("empty profiles").is_empty());
        assert!(storage.load_app_rules().expect("empty app rules").is_empty());
        assert!(storage
            .load_network_rules()
            .expect("empty net rules")
            .is_empty());

        // Save + overwrite settings
        let mut settings = default_settings;
        settings.ru_direct = false;
        settings.active_profile_id = Some("srv-eu".to_string());
        storage.save_settings(&settings).expect("save settings");
        let loaded_settings = storage.load_settings().expect("reload settings");
        assert!(!loaded_settings.ru_direct);
        assert_eq!(loaded_settings.active_profile_id.as_deref(), Some("srv-eu"));

        // Save, list, and delete profiles
        let mut extra = Map::new();
        extra.insert("udp".to_string(), Value::Bool(true));
        let p1 = Profile {
            id: "srv-eu".to_string(),
            name: "Zulu Relay".to_string(),
            protocol: "vless".to_string(),
            server: "1.2.3.4".to_string(),
            port: 443,
            supports_ipv6: false,
            source_format: Some("uri".to_string()),
            subscription_url: None,
            latency_ms: Some(42),
            extra_fields: extra.clone(),
            updated_at: "2026-12-24T00:00:00Z".to_string(),
        };
        let p2 = Profile {
            id: "srv-alpha".to_string(),
            name: "Alpha Relay".to_string(),
            protocol: "wireguard".to_string(),
            server: "5.6.7.8".to_string(),
            port: 51820,
            supports_ipv6: true,
            source_format: Some("conf".to_string()),
            subscription_url: None,
            latency_ms: None,
            extra_fields: extra,
            updated_at: "2026-12-24T00:00:00Z".to_string(),
        };
        storage.save_profile(&p1).expect("save p1");
        storage.save_profile(&p2).expect("save p2");

        let listed = storage.list_profiles().expect("list profiles");
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].id, "srv-alpha");
        assert_eq!(listed[1].id, "srv-eu");

        storage.delete_profile("srv-alpha").expect("delete p2");
        assert_eq!(storage.list_profiles().expect("list after delete").len(), 1);
        assert!(matches!(
            storage.delete_profile("srv-alpha"),
            Err(AppError::NotFound(_))
        ));

        // App rules
        let app_rules = vec![AppRule {
            id: "discord".to_string(),
            display_name: "Discord".to_string(),
            target: AppTarget::PathPrefix {
                prefix: r"C:\Users\Alice\AppData\Local\Discord".to_string(),
            },
            enabled: true,
            kill_switch: true,
            kill_switch_persistent: false,
            tcp_only: false,
            pinned: true,
            icon_data_url: None,
        }];
        storage.save_app_rules(&app_rules).expect("save app rules");
        let loaded_apps = storage.load_app_rules().expect("load app rules");
        assert_eq!(loaded_apps.len(), 1);
        assert_eq!(loaded_apps[0].id, "discord");

        // Network rules
        let net_rules = vec![NetworkRule {
            id: "r1".to_string(),
            match_type: RuleMatchType::DomainSuffix,
            value: "example.org".to_string(),
            action: RuleAction::Proxy,
            enabled: true,
            comment: Some("test rule".to_string()),
        }];
        storage
            .save_network_rules(&net_rules)
            .expect("save net rules");
        let loaded_net = storage.load_network_rules().expect("load net rules");
        assert_eq!(loaded_net.len(), 1);
        assert_eq!(loaded_net[0].value, "example.org");

        // Generic module config
        let def_mod: SampleModuleConfig = storage
            .load_module_config("sample-guard")
            .expect("default module config");
        assert_eq!(def_mod, SampleModuleConfig::default());

        let mod_cfg = SampleModuleConfig {
            enabled: true,
            label: "strict".to_string(),
        };
        storage
            .save_module_config("sample-guard", &mod_cfg)
            .expect("save module config");
        let loaded_mod: SampleModuleConfig = storage
            .load_module_config("sample-guard")
            .expect("reload module config");
        assert_eq!(loaded_mod, mod_cfg);

        // Runtime YAML
        let yaml_path = storage
            .write_runtime_mihomo_yaml("mixed-port: 0\n")
            .expect("write runtime yaml");
        assert_eq!(yaml_path, storage.mihomo_config_path());
        assert_eq!(
            fs::read_to_string(&yaml_path).expect("read yaml"),
            "mixed-port: 0\n"
        );
    }

    #[test]
    fn loads_utf8_bom_json_settings_and_profiles() {
        let tmp = TempDirGuard::new("utf8-bom");
        let storage = PortableStorage::from_dir(tmp.path.clone());
        storage.ensure_layout().expect("ensure layout");

        let bom_settings = "\u{FEFF}{\"standardPort\":18080,\"strictPort\":18081}";
        fs::write(storage.settings_path(), bom_settings.as_bytes()).expect("write bom settings");
        let loaded_settings = storage.load_settings().expect("load bom settings");
        assert_eq!(loaded_settings.standard_port, 18080);
        assert_eq!(loaded_settings.strict_port, 18081);

        let bom_profile = "\u{FEFF}{\"id\":\"bom-node\",\"name\":\"BomNode\",\"protocol\":\"socks5\",\"server\":\"127.0.0.1\",\"port\":1080}";
        fs::write(
            storage.profiles_dir().join("bom-node.json"),
            bom_profile.as_bytes(),
        )
        .expect("write bom profile");
        let profiles = storage.list_profiles().expect("list bom profiles");
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].name, "BomNode");
    }

    #[test]
    fn rejects_path_traversal_ids() {
        let tmp = TempDirGuard::new("traversal");
        let storage = PortableStorage::from_dir(tmp.path.clone());

        assert!(matches!(
            storage.delete_profile("../outside"),
            Err(AppError::Validation(_))
        ));
        assert!(matches!(
            storage.load_module_config::<SampleModuleConfig>("..\\evil"),
            Err(AppError::Validation(_))
        ));
    }

    #[test]
    fn list_profiles_aligns_mismatched_or_unsafe_manual_ids_and_skips_invalid_stems() {
        let tmp = TempDirGuard::new("manual-profile-align");
        let storage = PortableStorage::from_dir(tmp.path.clone());
        storage.ensure_layout().expect("ensure layout");

        // Manual JSON with mismatched & unsafe internal `id` should align to file stem `manual-eu`.
        let mismatched = r#"{"id":"My Unsafe / ID","name":"Manual EU","protocol":"vless","server":"1.1.1.1","port":443}"#;
        fs::write(
            storage.profiles_dir().join("manual-eu.json"),
            mismatched.as_bytes(),
        )
        .expect("write manual-eu.json");

        // Invalid stem (`bad stem!.json`) should be skipped rather than breaking profile operations.
        fs::write(
            storage.profiles_dir().join("bad stem!.json"),
            mismatched.as_bytes(),
        )
        .expect("write bad stem");

        let listed = storage.list_profiles().expect("list profiles");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, "manual-eu");
        let loaded = storage.load_profile("manual-eu").expect("load manual-eu");
        assert_eq!(loaded.id, "manual-eu");
        storage
            .save_profile(&loaded)
            .expect("aligned manual profile must be editable/savable");
        storage
            .delete_profile(&listed[0].id)
            .expect("aligned manual profile must be deletable");
        assert!(storage.list_profiles().unwrap().is_empty());
    }
}
