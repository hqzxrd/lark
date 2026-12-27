//! Portable on-disk storage for profiles, app/network rules, settings, runtime YAML, and GeoDB.

mod atomic_io;
mod path_guard;

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::Serialize;

use lark_core::error::{AppError, AppResult};
use lark_core::models::{AppRule, AppSettings, NetworkRule, Profile};

#[cfg(test)]
pub(crate) use self::atomic_io::random_u64;
pub(crate) use self::atomic_io::write_bytes_atomic;
#[cfg(test)]
pub(crate) use self::path_guard::detect_restricted_location;
#[cfg(not(test))]
use self::path_guard::detect_restricted_location;
use self::path_guard::{probe_directory_writable, validate_safe_id};

/// Portable directory layout and atomic JSON/YAML persistence rooted next to `lark.exe`
/// (or overridden via `LARK_PORTABLE_DIR` in tests).
#[derive(Debug, Clone)]
pub struct PortableStorage {
    base_dir: PathBuf,
}

/// Result of probing whether the portable directory can be written safely without UAC VirtualStore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageWritability {
    Writable,
    ReadOnly(String),
}

impl StorageWritability {
    pub fn is_writable(&self) -> bool {
        matches!(self, Self::Writable)
    }

    /// Returns `None` when [`Self::Writable`].
    pub fn into_reason(self) -> Option<String> {
        match self {
            Self::Writable => None,
            Self::ReadOnly(reason) => Some(reason),
        }
    }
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

        let exe = std::env::current_exe()
            .map_err(|err| AppError::Storage(format!("Failed to resolve current executable path: {err}")))?;
        let parent = exe
            .parent()
            .ok_or_else(|| AppError::Storage(format!("Executable path '{}' has no parent directory", exe.display())))?;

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
    pub fn check_writable(&self) -> StorageWritability {
        if let Some(reason) = detect_restricted_location(&self.base_dir) {
            return StorageWritability::ReadOnly(reason);
        }

        for dir in [self.config_dir(), self.runtime_dir()] {
            if let Err(reason) = probe_directory_writable(&dir) {
                return StorageWritability::ReadOnly(reason.to_string());
            }
        }

        StorageWritability::Writable
    }

    /// Returns `Ok(())` if `check_writable` succeeds, else `AppError::PortableNotWritable`.
    pub fn ensure_writable(&self) -> AppResult<()> {
        match self.check_writable() {
            StorageWritability::Writable => Ok(()),
            StorageWritability::ReadOnly(reason) => Err(AppError::PortableNotWritable(reason)),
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
            fs::create_dir_all(&dir)
                .map_err(|err| AppError::Storage(format!("Failed to create directory '{}': {err}", dir.display())))?;
        }
        Ok(())
    }

    pub fn load_settings(&self) -> AppResult<AppSettings> {
        Ok(self.load_json_file(&self.settings_path())?.unwrap_or_default())
    }

    pub fn save_settings(&self, settings: &AppSettings) -> AppResult<()> {
        self.save_json_file(&self.settings_path(), settings)
    }

    pub fn list_profiles(&self) -> AppResult<Vec<Profile>> {
        let dir = self.profiles_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }

        let candidates = collect_profile_candidates(&dir)?;
        let mut seen_ids: HashSet<String> = HashSet::new();
        let mut profiles = Vec::new();

        for (stem, path) in candidates {
            if !seen_ids.insert(stem.to_ascii_lowercase()) {
                tracing::warn!("Skipping duplicate profile stem '{}' at '{}'", stem, path.display());
                continue;
            }
            if let Some(profile) = load_profile_candidate(stem, &path) {
                profiles.push(profile);
            }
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
        if profile.id.as_str() != id {
            profile.id = id.into();
        }
        Ok(profile)
    }

    pub fn save_profile(&self, profile: &Profile) -> AppResult<()> {
        let path = self.profile_path(profile.id.as_str())?;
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
        Ok(self.load_json_file(&self.app_rules_path())?.unwrap_or_default())
    }

    pub fn save_app_rules(&self, rules: &[AppRule]) -> AppResult<()> {
        self.save_json_file(&self.app_rules_path(), &rules)
    }

    pub fn load_network_rules(&self) -> AppResult<Vec<NetworkRule>> {
        Ok(self.load_json_file(&self.network_rules_path())?.unwrap_or_default())
    }

    pub fn save_network_rules(&self, rules: &[NetworkRule]) -> AppResult<()> {
        self.save_json_file(&self.network_rules_path(), &rules)
    }

    pub fn load_module_config<T: DeserializeOwned + Default>(&self, module_id: &str) -> AppResult<T> {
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
            Err(err) => return Err(AppError::Storage(format!("Failed to read '{}': {err}", path.display()))),
        };
        let parsed = serde_json::from_str(raw.trim_start_matches('\u{FEFF}'))
            .map_err(|err| AppError::Storage(format!("Failed to parse JSON '{}': {err}", path.display())))?;
        Ok(Some(parsed))
    }

    /// Pretty-prints and atomically persists a JSON file.
    pub fn save_json_file<T: Serialize>(&self, path: &Path, value: &T) -> AppResult<()> {
        let json = serde_json::to_string_pretty(value)
            .map_err(|err| AppError::Storage(format!("Failed to serialize JSON for '{}': {err}", path.display())))?;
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

fn collect_profile_candidates(dir: &Path) -> AppResult<Vec<(String, PathBuf)>> {
    let entries = fs::read_dir(dir)
        .map_err(|err| AppError::Storage(format!("Failed to list profiles directory '{}': {err}", dir.display())))?;

    let mut candidates: Vec<(String, PathBuf)> = Vec::new();
    for entry_res in entries {
        let entry = entry_res
            .map_err(|err| AppError::Storage(format!("Failed to read entry in '{}': {err}", dir.display())))?;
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
            tracing::warn!("Skipping profile file with non-UTF-8 stem '{}'", path.display());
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
    Ok(candidates)
}

fn load_profile_candidate(stem: String, path: &Path) -> Option<Profile> {
    let raw = match fs::read_to_string(path) {
        Ok(r) => r,
        Err(err) => {
            tracing::warn!("Skipping unreadable profile file '{}': {err}", path.display());
            return None;
        }
    };
    let mut profile: Profile = match serde_json::from_str(raw.trim_start_matches('\u{FEFF}')) {
        Ok(p) => p,
        Err(err) => {
            tracing::warn!("Skipping malformed profile file '{}': {err}", path.display());
            return None;
        }
    };

    if validate_safe_id(profile.id.as_str(), "profile id").is_err() || profile.id.as_str() != stem {
        profile.id = stem.into();
    }
    Some(profile)
}
