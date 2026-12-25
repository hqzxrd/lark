//! Single owner of persisted application config state and synchronous read caches.
//!
//! All disk mutations serialize under `persist_lock` and refresh in-memory state plus
//! tray/stream caches atomically after committing so disk and memory never diverge.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use lark_core::diagnostics::{AppErrorPayload, Warning};
use lark_core::error::{AppError, AppResult};
use lark_core::models::{AppRule, AppSettings, NetworkRule, Profile, ProfileId};
use tokio::sync::{Mutex as AsyncMutex, RwLock, RwLockReadGuard};
use tracing::warn;

use crate::infra::storage::PortableStorage;
use crate::services::blocking::run_blocking;
use crate::sync::RwLockExt;

use super::apps::strip_app_rule_icons;
use super::loader::load_initial_config_data;

/// Compact profile descriptor cached for synchronous tray menu updates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSummary {
    pub id: String,
    pub name: String,
}

/// Snapshot of persisted config inputs needed to build or reload a VPN session.
pub(crate) struct SessionInputs {
    pub settings: AppSettings,
    pub profiles: Vec<Profile>,
    pub app_rules: Vec<AppRule>,
    pub network_rules: Vec<NetworkRule>,
    pub profile: Profile,
}

/// Persisted configuration state held behind `ConfigStore`'s async `RwLock`.
pub(crate) struct ConfigData {
    pub settings: AppSettings,
    pub profiles: Vec<Profile>,
    pub app_rules: Vec<AppRule>,
    pub network_rules: Vec<NetworkRule>,
    pub portable_writable: bool,
    pub portable_warning: Option<String>,
}

/// Owns `PortableStorage`, serialized config writes, and lock-free/sync read caches.
pub struct ConfigStore {
    storage: PortableStorage,
    persist_lock: AsyncMutex<()>,
    data: RwLock<ConfigData>,
    profile_summaries_cache: std::sync::RwLock<Vec<ProfileSummary>>,
    app_rules_light_cache: Arc<std::sync::RwLock<Arc<Vec<AppRule>>>>,
    minimize_to_tray_cache: AtomicBool,
}

impl ConfigStore {
    pub(crate) fn new(storage: PortableStorage) -> (Self, Vec<Warning>) {
        let (data_state, startup_warnings) = load_initial_config_data(&storage);
        let initial_summaries = build_profile_summaries(&data_state.profiles);
        let initial_light_rules = strip_app_rule_icons(&data_state.app_rules);
        let initial_minimize = data_state.settings.minimize_to_tray;

        let store = Self {
            storage,
            persist_lock: AsyncMutex::new(()),
            data: RwLock::new(data_state),
            profile_summaries_cache: std::sync::RwLock::new(initial_summaries),
            app_rules_light_cache: Arc::new(std::sync::RwLock::new(initial_light_rules)),
            minimize_to_tray_cache: AtomicBool::new(initial_minimize),
        };
        (store, startup_warnings)
    }

    pub(crate) fn storage(&self) -> &PortableStorage {
        &self.storage
    }

    pub(crate) async fn read(&self) -> RwLockReadGuard<'_, ConfigData> {
        self.data.read().await
    }

    pub(crate) async fn settings(&self) -> AppSettings {
        self.data.read().await.settings.clone()
    }

    pub(crate) fn try_profile_summaries(&self) -> Vec<ProfileSummary> {
        self.profile_summaries_cache.read_unpoisoned().clone()
    }

    pub(crate) fn try_minimize_to_tray(&self) -> bool {
        self.minimize_to_tray_cache.load(Ordering::Relaxed)
    }

    pub(crate) fn app_rules_light_cache(&self) -> Arc<std::sync::RwLock<Arc<Vec<AppRule>>>> {
        Arc::clone(&self.app_rules_light_cache)
    }

    pub(crate) async fn resolve_connect_inputs(&self) -> AppResult<SessionInputs> {
        let _persist_guard = self.persist_lock.lock().await;
        let (mut inputs, need_save) = {
            let data = self.data.read().await;
            let profile = select_active_profile(&data.settings, &data.profiles)
                .ok_or(AppError::Coded(AppErrorPayload::NoActiveProfile))?;
            let need_save = data.settings.active_profile_id.as_ref() != Some(&profile.id);
            let inputs = SessionInputs {
                settings: data.settings.clone(),
                profiles: data.profiles.clone(),
                app_rules: data.app_rules.clone(),
                network_rules: data.network_rules.clone(),
                profile,
            };
            (inputs, need_save)
        };

        if need_save {
            inputs.settings.active_profile_id = Some(inputs.profile.id.clone());
            let storage = self.storage.clone();
            let settings_to_save = inputs.settings.clone();
            match run_blocking(
                |err| AppError::Storage(format!("Settings save worker failed: {err}")),
                move || storage.save_settings(&settings_to_save),
            )
            .await
            {
                Ok(()) => {
                    self.data.write().await.settings.active_profile_id = Some(inputs.profile.id.clone());
                }
                Err(err) => {
                    warn!("Could not persist fallback active_profile_id: {err}");
                }
            }
        }

        Ok(inputs)
    }

    pub(crate) async fn load_session_inputs(&self) -> Option<SessionInputs> {
        let data = self.data.read().await;
        let profile = select_active_profile(&data.settings, &data.profiles)?;
        Some(SessionInputs {
            settings: data.settings.clone(),
            profiles: data.profiles.clone(),
            app_rules: data.app_rules.clone(),
            network_rules: data.network_rules.clone(),
            profile,
        })
    }

    pub(crate) async fn set_active_profile(&self, profile_id: &ProfileId) -> AppResult<()> {
        let _persist_guard = self.persist_lock.lock().await;
        let settings_for_disk = {
            let data = self.data.read().await;
            if !data.profiles.iter().any(|p| p.id == *profile_id) {
                return Err(AppError::Coded(AppErrorPayload::ProfileNotFound {
                    profile_id: profile_id.to_string(),
                }));
            }
            let mut settings = data.settings.clone();
            settings.active_profile_id = Some(profile_id.clone());
            settings
        };

        let storage = self.storage.clone();
        run_blocking(
            |err| AppError::Storage(format!("Settings save worker failed: {err}")),
            move || storage.save_settings(&settings_for_disk),
        )
        .await?;

        self.data.write().await.settings.active_profile_id = Some(profile_id.clone());
        Ok(())
    }

    pub(crate) async fn record_profile_latency(&self, profile_id: &ProfileId, latency: Option<u32>) -> bool {
        let mut data = self.data.write().await;
        if let Some(profile) = data.profiles.iter_mut().find(|p| p.id == *profile_id) {
            profile.latency_ms = latency;
            true
        } else {
            false
        }
    }

    /// Preserves backend-authoritative `active_profile_id`, saves `settings.json`, commits
    /// in-memory state + `minimize_to_tray_cache`, and returns whether routing settings changed.
    pub(crate) async fn persist_settings(&self, settings: &mut AppSettings) -> AppResult<bool> {
        let _persist_guard = self.persist_lock.lock().await;
        let routing_changed = {
            let data = self.data.read().await;
            // Always preserve backend-authoritative `active_profile_id` so stale frontend state
            // (e.g. after tray switch, import, or delete) can never wipe or revert the active server.
            settings.active_profile_id = data.settings.active_profile_id.clone();
            has_routing_settings_changed(&data.settings, settings)
        };

        let storage = self.storage.clone();
        let settings_for_disk = settings.clone();
        run_blocking(
            |err| AppError::Storage(format!("Settings save worker failed: {err}")),
            move || storage.save_settings(&settings_for_disk),
        )
        .await?;

        let mut data = self.data.write().await;
        data.settings = settings.clone();
        self.minimize_to_tray_cache
            .store(settings.minimize_to_tray, Ordering::Relaxed);
        Ok(routing_changed)
    }

    pub(crate) async fn clear_custom_mihomo_path_if_set(&self) {
        let _persist_guard = self.persist_lock.lock().await;
        let updated_settings = {
            let data = self.data.read().await;
            if data.settings.mihomo_path.is_some() {
                let mut settings = data.settings.clone();
                settings.mihomo_path = None;
                Some(settings)
            } else {
                None
            }
        };
        if let Some(settings) = updated_settings {
            let storage = self.storage.clone();
            match run_blocking(
                |err| AppError::Storage(format!("Settings save worker failed: {err}")),
                move || storage.save_settings(&settings),
            )
            .await
            {
                Ok(()) => {
                    self.data.write().await.settings.mihomo_path = None;
                }
                Err(err) => {
                    warn!("Could not persist cleared custom mihomo_path after update: {err}");
                }
            }
        }
    }

    pub(crate) async fn import_profiles(&self, parsed: &[Profile]) -> AppResult<()> {
        let _persist_guard = self.persist_lock.lock().await;
        let settings_to_save = {
            let data = self.data.read().await;
            if data.settings.active_profile_id.is_none() {
                parsed.first().map(|first| {
                    let mut settings = data.settings.clone();
                    settings.active_profile_id = Some(first.id.clone());
                    settings
                })
            } else {
                None
            }
        };

        let storage = self.storage.clone();
        let parsed_for_disk = parsed.to_vec();
        run_blocking(
            |err| AppError::Storage(format!("Profile import worker failed: {err}")),
            move || {
                let mut written_ids: Vec<String> = Vec::with_capacity(parsed_for_disk.len());
                for profile in &parsed_for_disk {
                    if let Err(err) = storage.save_profile(profile) {
                        for id in &written_ids {
                            let _ = storage.delete_profile(id);
                        }
                        return Err(err);
                    }
                    written_ids.push(profile.id.as_str().to_string());
                }
                if let Some(ref settings) = settings_to_save {
                    if let Err(err) = storage.save_settings(settings) {
                        for id in &written_ids {
                            let _ = storage.delete_profile(id);
                        }
                        return Err(err);
                    }
                }
                Ok(())
            },
        )
        .await?;

        let mut data = self.data.write().await;
        for profile in parsed {
            data.profiles.push(profile.clone());
        }
        if data.settings.active_profile_id.is_none() {
            if let Some(first) = parsed.first() {
                data.settings.active_profile_id = Some(first.id.clone());
            }
        }
        self.refresh_profile_summaries_cache(&data.profiles);
        Ok(())
    }

    /// Persists a profile and refreshes the summary cache. Returns `true` if it is active.
    pub(crate) async fn save_profile(&self, profile: &Profile) -> AppResult<bool> {
        let _persist_guard = self.persist_lock.lock().await;
        let storage = self.storage.clone();
        let profile_for_disk = profile.clone();
        run_blocking(
            |err| AppError::Storage(format!("Profile save worker failed: {err}")),
            move || storage.save_profile(&profile_for_disk),
        )
        .await?;

        let mut data = self.data.write().await;
        if let Some(existing) = data.profiles.iter_mut().find(|p| p.id == profile.id) {
            *existing = profile.clone();
        } else {
            data.profiles.push(profile.clone());
        }
        self.refresh_profile_summaries_cache(&data.profiles);
        Ok(data.settings.active_profile_id.as_ref() == Some(&profile.id))
    }

    /// Deletes a profile from disk and memory (advancing `active_profile_id` when needed) and
    /// refreshes the summary cache. Returns `true` if the deleted profile was active.
    pub(crate) async fn delete_profile(&self, profile_id: &ProfileId) -> AppResult<bool> {
        let _persist_guard = self.persist_lock.lock().await;
        let (was_active, updated_settings) = {
            let data = self.data.read().await;
            let was_active = data
                .settings
                .active_profile_id
                .as_ref()
                .is_some_and(|id| id == profile_id);
            let updated = if was_active {
                let mut settings = data.settings.clone();
                settings.active_profile_id = data
                    .profiles
                    .iter()
                    .filter(|p| p.id != *profile_id)
                    .map(|p| p.id.clone())
                    .next();
                Some(settings)
            } else {
                None
            };
            (was_active, updated)
        };

        let storage = self.storage.clone();
        let id_owned = profile_id.as_str().to_string();
        run_blocking(
            |err| AppError::Storage(format!("Profile delete worker failed: {err}")),
            move || {
                storage.delete_profile(&id_owned)?;
                if let Some(ref settings) = updated_settings {
                    storage.save_settings(settings)?;
                }
                Ok(())
            },
        )
        .await?;

        let mut data = self.data.write().await;
        data.profiles.retain(|p| p.id != *profile_id);
        if data
            .settings
            .active_profile_id
            .as_ref()
            .is_some_and(|id| id == profile_id)
        {
            data.settings.active_profile_id = data.profiles.first().map(|p| p.id.clone());
        }
        self.refresh_profile_summaries_cache(&data.profiles);
        Ok(was_active)
    }

    pub(crate) async fn mutate_app_rules<F>(&self, worker_err_label: &'static str, mutate: F) -> AppResult<Vec<AppRule>>
    where
        F: FnOnce(&mut Vec<AppRule>) -> AppResult<()>,
    {
        let _persist_guard = self.persist_lock.lock().await;
        let mut next_rules = self.data.read().await.app_rules.clone();
        mutate(&mut next_rules)?;

        let storage = self.storage.clone();
        let rules_for_disk = next_rules.clone();
        run_blocking(
            |err| AppError::Storage(format!("{worker_err_label}: {err}")),
            move || storage.save_app_rules(&rules_for_disk),
        )
        .await?;

        let mut data = self.data.write().await;
        data.app_rules = next_rules.clone();
        self.refresh_app_rules_cache(&data.app_rules);
        Ok(next_rules)
    }

    pub(crate) async fn mutate_network_rules<F>(&self, worker_err_label: &'static str, mutate: F) -> AppResult<()>
    where
        F: FnOnce(&mut Vec<NetworkRule>),
    {
        let _persist_guard = self.persist_lock.lock().await;
        let mut next_rules = self.data.read().await.network_rules.clone();
        mutate(&mut next_rules);

        let storage = self.storage.clone();
        let rules_for_disk = next_rules.clone();
        run_blocking(
            |err| AppError::Storage(format!("{worker_err_label}: {err}")),
            move || storage.save_network_rules(&rules_for_disk),
        )
        .await?;

        self.data.write().await.network_rules = next_rules;
        Ok(())
    }

    fn refresh_profile_summaries_cache(&self, profiles: &[Profile]) {
        *self.profile_summaries_cache.write_unpoisoned() = build_profile_summaries(profiles);
    }

    fn refresh_app_rules_cache(&self, rules: &[AppRule]) {
        *self.app_rules_light_cache.write_unpoisoned() = strip_app_rule_icons(rules);
    }
}

fn build_profile_summaries(profiles: &[Profile]) -> Vec<ProfileSummary> {
    profiles
        .iter()
        .map(|profile| ProfileSummary {
            id: profile.id.as_str().to_string(),
            name: profile.name.clone(),
        })
        .collect()
}

fn select_active_profile(settings: &AppSettings, profiles: &[Profile]) -> Option<Profile> {
    settings
        .active_profile_id
        .as_ref()
        .and_then(|id| profiles.iter().find(|p| &p.id == id).cloned())
        .or_else(|| profiles.first().cloned())
}

fn has_routing_settings_changed(prev: &AppSettings, next: &AppSettings) -> bool {
    prev.ru_direct != next.ru_direct
        || prev.bind_physical_interface != next.bind_physical_interface
        || prev.protected_dns != next.protected_dns
        || prev.ipv6_policy != next.ipv6_policy
        || prev.block_quic != next.block_quic
        || prev.standard_port != next.standard_port
        || prev.strict_port != next.strict_port
        || prev.log_level != next.log_level
        || prev.mihomo_path != next.mihomo_path
        || prev.proxifyre_dir != next.proxifyre_dir
}
