//! Initial persisted config loading and corrupt-file backup helpers.

use std::path::{Path, PathBuf};

use lark_core::diagnostics::Warning;
use lark_core::error::AppError;
use lark_core::models::AppSettings;
use tracing::{error, warn};

use crate::infra::autostart;
use crate::infra::storage::PortableStorage;
use crate::services::blocking::is_isolated_test_mode;

use super::store::ConfigData;

pub(super) fn load_initial_config_data(storage: &PortableStorage) -> (ConfigData, Vec<Warning>) {
    let writability = storage.check_writable();
    let portable_writable = writability.is_writable();
    let portable_warning = writability.into_reason();
    if portable_writable {
        if let Err(err) = storage.ensure_layout() {
            warn!("Failed to initialize portable layout: {err}");
        }
    }

    let mut startup_warnings: Vec<Warning> = Vec::new();
    let mut settings = load_or_backup(
        &mut startup_warnings,
        CorruptBackupSpec {
            base_dir: storage.base_dir(),
            default_name: "settings.json",
            candidates: &["settings.json"],
        },
        storage.load_settings(),
        AppSettings::default,
    );
    if !is_isolated_test_mode() {
        if let Ok(actual_autostart) = autostart::is_autostart_enabled() {
            settings.autostart = actual_autostart;
        }
    }

    let mut profiles = storage.list_profiles().unwrap_or_default();
    // Never show stale persisted latency values from previous app sessions;
    // live auto-ping populates fresh RTT automatically upon connection.
    for profile in &mut profiles {
        profile.latency_ms = None;
    }

    let app_rules = load_or_backup(
        &mut startup_warnings,
        CorruptBackupSpec {
            base_dir: storage.base_dir(),
            default_name: "apps.json",
            candidates: &["app_rules.json", "apps.json", "app-rules.json"],
        },
        storage.load_app_rules(),
        Vec::new,
    );
    let network_rules = load_or_backup(
        &mut startup_warnings,
        CorruptBackupSpec {
            base_dir: storage.base_dir(),
            default_name: "rules.json",
            candidates: &["network_rules.json", "rules.json", "network-rules.json"],
        },
        storage.load_network_rules(),
        Vec::new,
    );

    (
        ConfigData {
            settings,
            profiles,
            app_rules,
            network_rules,
            portable_writable,
            portable_warning,
        },
        startup_warnings,
    )
}

struct CorruptBackupSpec<'a> {
    base_dir: &'a Path,
    default_name: &'a str,
    candidates: &'a [&'a str],
}

fn load_or_backup<T>(
    startup_warnings: &mut Vec<Warning>,
    spec: CorruptBackupSpec<'_>,
    result: Result<T, AppError>,
    fallback: impl FnOnce() -> T,
) -> T {
    match result {
        Ok(value) => value,
        Err(err) => {
            error!(
                "Failed to parse {} config, backing up corrupt file: {err}",
                spec.default_name
            );
            let backup = backup_corrupt_config_file(spec.base_dir, spec.candidates);
            let backup_name = backup
                .as_deref()
                .and_then(Path::file_name)
                .and_then(|n| n.to_str())
                .map(str::to_string);
            startup_warnings.push(Warning::ConfigParseError {
                file_name: spec.default_name.to_string(),
                detail: err.to_string(),
                backup_name,
            });
            fallback()
        }
    }
}

pub(crate) fn backup_corrupt_config_file(base_dir: &Path, candidate_names: &[&str]) -> Option<PathBuf> {
    let search_dirs = [
        base_dir.join("config"),
        base_dir.join("data"),
        base_dir.join("data").join("config"),
        base_dir.to_path_buf(),
    ];
    for dir in &search_dirs {
        for name in candidate_names {
            let src = dir.join(name);
            if !src.is_file() {
                continue;
            }
            let backup = dir.join(format!("{name}.corrupt.bak"));
            if let Err(err) = std::fs::copy(&src, &backup) {
                warn!(
                    "Could not copy corrupt config '{}' to '{}': {err}",
                    src.display(),
                    backup.display()
                );
                return None;
            }
            return Some(backup);
        }
    }
    None
}
