//! Cached `mihomo` version state and unified async binary resolution/probing helpers.
//!
//! Missing version data defaults to `meets_min_version: true` so startup before a binary
//! is located or probed does not falsely surface a minimum-version warning.

use std::path::PathBuf;
use std::sync::RwLock;

use lark_core::error::{AppError, AppResult};
use lark_core::models::AppSettings;

use crate::infra::mihomo::{probe_version, resolve_mihomo_binary, MihomoVersion};
use crate::infra::storage::PortableStorage;
use crate::services::blocking::run_blocking;
use crate::sync::RwLockExt;

/// Snapshot of the last known `mihomo` core version and compatibility check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MihomoVersionSnapshot {
    pub version: Option<String>,
    pub meets_min_version: bool,
}

impl Default for MihomoVersionSnapshot {
    fn default() -> Self {
        Self {
            version: None,
            meets_min_version: true,
        }
    }
}

/// Successfully resolved `mihomo` binary path paired with its probed version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedMihomoBinary {
    pub binary_path: PathBuf,
    pub version: String,
    pub meets_min_version: bool,
}

/// Thread-safe, poison-tolerant cache for the currently known `mihomo` core version.
#[derive(Default)]
pub(crate) struct MihomoVersionCache {
    inner: RwLock<MihomoVersionSnapshot>,
}

impl MihomoVersionCache {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn snapshot(&self) -> MihomoVersionSnapshot {
        self.inner.read_unpoisoned().clone()
    }

    pub(crate) fn set(&self, version: Option<String>, meets_min_version: bool) {
        let mut guard = self.inner.write_unpoisoned();
        guard.version = version;
        guard.meets_min_version = meets_min_version;
    }

    pub(crate) fn set_if_missing(&self, version: String, meets_min_version: bool) {
        let mut guard = self.inner.write_unpoisoned();
        if guard.version.is_none() {
            guard.version = Some(version);
            guard.meets_min_version = meets_min_version;
        }
    }

    pub(crate) fn clear(&self) {
        *self.inner.write_unpoisoned() = MihomoVersionSnapshot::default();
    }
}

/// Resolves `mihomo` from settings/storage and probes its version on a blocking worker,
/// returning `None` if the binary is absent, probing fails, or the worker aborts.
pub(crate) async fn probe_mihomo_version_for_settings(
    settings: &AppSettings,
    storage: &PortableStorage,
) -> Option<MihomoVersion> {
    let settings = settings.clone();
    let storage = storage.clone();
    tokio::task::spawn_blocking(move || {
        resolve_mihomo_binary(&settings, &storage)
            .ok()
            .and_then(|bin| probe_version(&bin).ok())
    })
    .await
    .ok()
    .flatten()
}

/// Probes the version of an already-resolved `mihomo` binary on a blocking worker,
/// returning `None` if probing fails or the worker aborts.
pub(crate) async fn probe_mihomo_binary_version(binary_path: PathBuf) -> Option<MihomoVersion> {
    tokio::task::spawn_blocking(move || probe_version(&binary_path).ok())
        .await
        .ok()
        .flatten()
}

/// Resolves `mihomo` from settings/storage and probes its version on a blocking worker,
/// propagating lookup, probe, or worker-join failures as `AppError`.
pub(crate) async fn resolve_and_probe_mihomo(
    settings: &AppSettings,
    storage: &PortableStorage,
) -> AppResult<ResolvedMihomoBinary> {
    let settings = settings.clone();
    let storage = storage.clone();
    run_blocking(
        |err| AppError::Mihomo(format!("mihomo probe worker failed: {err}")),
        move || {
            let binary_path = resolve_mihomo_binary(&settings, &storage)?;
            let probed = probe_version(&binary_path)?;
            Ok(ResolvedMihomoBinary {
                binary_path,
                version: probed.version,
                meets_min_version: probed.meets_min_version,
            })
        },
    )
    .await
}
