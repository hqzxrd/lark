//! Application service for persisted profiles, app rules, network rules, and settings CRUD.
//!
//! Owns the [`ConfigService`] facade and profile CRUD; app-rule management lives in `apps` and
//! network rules / settings live in `settings`.

use std::sync::Arc;

use lark_core::diagnostics::AppErrorPayload;
use lark_core::error::{AppError, AppResult};
use lark_core::models::{Profile, ProfileId};
use lark_core::profile_parser::{parse_import_input, profile_to_yaml_snippet, update_profile_from_yaml};
use lark_core::session::TransitionTrigger;
use tracing::warn;
use uuid::Uuid;

#[cfg(test)]
pub(crate) use crate::services::config::apps::{normalize_app_target_key, slugify_id, strip_app_rule_icons};
use crate::services::config::{ConfigStore, MihomoVersionCache, ProfileSummary};
use crate::services::status::StatusService;
use crate::services::tunnel::TunnelController;

const MAX_PROFILE_ID_LEN: usize = 128;

/// High-level CRUD service over [`ConfigStore`] that triggers tunnel reloads and status updates.
pub struct ConfigService {
    pub(super) store: Arc<ConfigStore>,
    pub(super) tunnel: Arc<TunnelController>,
    pub(super) status: Arc<StatusService>,
    pub(super) mihomo_version_cache: Arc<MihomoVersionCache>,
}

impl ConfigService {
    pub(crate) fn new(
        store: Arc<ConfigStore>,
        tunnel: Arc<TunnelController>,
        status: Arc<StatusService>,
        mihomo_version_cache: Arc<MihomoVersionCache>,
    ) -> Self {
        Self {
            store,
            tunnel,
            status,
            mihomo_version_cache,
        }
    }

    pub fn store(&self) -> &Arc<ConfigStore> {
        &self.store
    }

    pub fn try_profile_summaries(&self) -> Vec<ProfileSummary> {
        self.store.try_profile_summaries()
    }

    pub fn try_minimize_to_tray(&self) -> bool {
        self.store.try_minimize_to_tray()
    }

    // --- Profiles ---

    pub async fn list_profiles(&self) -> Vec<Profile> {
        self.store.read().await.profiles.clone()
    }

    pub async fn import_profiles(&self, input: &str) -> AppResult<Vec<Profile>> {
        let parsed = parse_import_input(input)?;
        for profile in &parsed {
            validate_profile_id(profile.id.as_str())?;
        }

        self.store.import_profiles(&parsed).await?;
        self.status.emit_status().await;
        Ok(parsed)
    }

    pub async fn save_profile(&self, mut profile: Profile) -> AppResult<Profile> {
        let trimmed_id = profile.id.as_str().trim().to_string();
        if trimmed_id.is_empty() {
            profile.id = ProfileId::new(Uuid::new_v4().to_string());
        } else {
            validate_profile_id(&trimmed_id)?;
            profile.id = ProfileId::new(trimmed_id);
        }
        profile.updated_at = chrono::Utc::now().to_rfc3339();

        let is_active_profile = self.store.save_profile(&profile).await?;

        if is_active_profile {
            if !self
                .tunnel
                .reconnect_if_active(TransitionTrigger::ConfigChanged)
                .await?
            {
                self.tunnel.clear_idle_error().await;
                self.status.emit_status().await;
            }
        } else {
            self.status.emit_status().await;
        }
        Ok(profile)
    }

    pub async fn profile_to_yaml(&self, profile_id: &ProfileId) -> AppResult<String> {
        let data = self.store.read().await;
        let profile = data.profiles.iter().find(|p| p.id == *profile_id).ok_or_else(|| {
            AppError::Coded(AppErrorPayload::ProfileNotFound {
                profile_id: profile_id.to_string(),
            })
        })?;
        profile_to_yaml_snippet(profile)
    }

    pub async fn update_profile_yaml(&self, profile_id: &ProfileId, yaml: &str) -> AppResult<Profile> {
        let existing = {
            let data = self.store.read().await;
            data.profiles
                .iter()
                .find(|p| p.id == *profile_id)
                .cloned()
                .ok_or_else(|| {
                    AppError::Coded(AppErrorPayload::ProfileNotFound {
                        profile_id: profile_id.to_string(),
                    })
                })?
        };
        let updated = update_profile_from_yaml(&existing, yaml)?;
        self.save_profile(updated).await
    }

    pub async fn delete_profile(&self, profile_id: &ProfileId) -> AppResult<()> {
        validate_profile_id(profile_id.as_str())?;
        let was_active = self.store.delete_profile(profile_id).await?;

        if self.tunnel.is_active_session_for(profile_id).await {
            self.tunnel.cancel_pending_reloads();
            if let Err(err) = self.tunnel.disconnect().await {
                warn!("Disconnect after delete_profile failed: {err}");
            }
            return Ok(());
        }

        if was_active {
            self.tunnel.clear_idle_error().await;
        }
        self.status.emit_status().await;
        Ok(())
    }
}

pub(crate) fn validate_profile_id(id: &str) -> AppResult<()> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_PROFILE_ID_LEN
        || trimmed != id
        || matches!(trimmed, "." | "..")
        || trimmed.contains("..")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(AppError::Coded(AppErrorPayload::InvalidProfileId {
            profile_id: id.to_string(),
        }));
    }
    Ok(())
}
