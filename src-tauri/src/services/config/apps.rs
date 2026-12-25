//! Per-app rule CRUD, process discovery, icon extraction, and folder-rule merging.

use std::path::Path;
use std::sync::Arc;

use lark_core::diagnostics::AppErrorPayload;
use lark_core::error::{AppError, AppResult};
use lark_core::models::{AppFolderScopeInfo, AppRule, AppRuleId, AppTarget, RunningProcessInfo};
use uuid::Uuid;

use crate::infra::processes::{
    extract_icon_data_url, inspect_app_folder_scope, list_running_processes, normalize_target_for_path,
};
use crate::services::blocking::run_blocking;
use crate::services::config::service::ConfigService;
use crate::services::tunnel::IdleKillSwitchPolicy;

const DEBOUNCE_APPS_MS: u64 = 250;
const MAX_APP_RULE_ID_LEN: usize = 64;
const MAX_SLUG_PREFIX_LEN: usize = 48;

impl ConfigService {
    pub async fn list_running_apps(&self) -> AppResult<Vec<RunningProcessInfo>> {
        run_blocking(
            |err| AppError::Process(format!("Process scan worker failed: {err}")),
            list_running_processes,
        )
        .await
    }

    pub async fn list_app_rules(&self) -> Vec<AppRule> {
        self.store.read().await.app_rules.clone()
    }

    pub async fn inspect_app_folder_scopes(&self) -> Vec<AppFolderScopeInfo> {
        let exact_rules: Vec<(String, String)> = {
            let data = self.store.read().await;
            data.app_rules
                .iter()
                .filter_map(|rule| match &rule.target {
                    AppTarget::ExactPath { path } => Some((rule.id.as_str().to_string(), path.clone())),
                    _ => None,
                })
                .collect()
        };

        if exact_rules.is_empty() {
            return Vec::new();
        }

        tokio::task::spawn_blocking(move || {
            exact_rules
                .into_iter()
                .filter_map(|(id, path)| inspect_app_folder_scope(&id, &path))
                .collect()
        })
        .await
        .unwrap_or_default()
    }

    /// Converts an `ExactPath` rule to a folder-wide `PathPrefix` rule and merges any child
    /// rules under that folder, preserving the strictest Kill-Switch and `tcp_only` flags.
    pub async fn expand_app_rule_to_folder(&self, app_id: &str, folder_path: &str) -> AppResult<Vec<AppRule>> {
        let clean_folder = folder_path
            .trim()
            .trim_matches('"')
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_string();
        if clean_folder.is_empty() || clean_folder.len() <= 3 {
            return Err(AppError::Coded(AppErrorPayload::AppFolderInvalid));
        }

        let next_rules = self
            .store
            .mutate_app_rules("App rules save worker failed", |rules| {
                let current = std::mem::take(rules);
                *rules = merge_rules_into_folder(current, app_id, clean_folder)?;
                Ok(())
            })
            .await?;

        self.tunnel
            .schedule_background_reload_debounced(DEBOUNCE_APPS_MS, IdleKillSwitchPolicy::Reconcile);
        Ok(next_rules)
    }

    pub async fn save_app_rule(&self, mut rule: AppRule) -> AppResult<AppRule> {
        let trimmed_id = rule.id.as_str().trim().to_string();
        if trimmed_id.is_empty() {
            rule.id = AppRuleId::new(slugify_id(&rule.display_name));
        } else if trimmed_id.len() > MAX_APP_RULE_ID_LEN
            || !trimmed_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(AppError::Coded(AppErrorPayload::AppRuleIdInvalid));
        } else {
            rule.id = AppRuleId::new(trimmed_id);
        }
        if rule.icon_data_url.is_none() {
            if let AppTarget::ExactPath { ref path } = rule.target {
                let owned_path = path.clone();
                rule.icon_data_url = tokio::task::spawn_blocking(move || extract_icon_data_url(&owned_path))
                    .await
                    .ok()
                    .flatten();
            }
        }

        let rule_for_save = rule.clone();
        self.store
            .mutate_app_rules("App rules save worker failed", |rules| {
                if let Some(existing) = rules.iter_mut().find(|r| r.id == rule_for_save.id) {
                    *existing = rule_for_save;
                } else {
                    rules.push(rule_for_save);
                }
                Ok(())
            })
            .await?;

        self.tunnel
            .schedule_background_reload_debounced(DEBOUNCE_APPS_MS, IdleKillSwitchPolicy::Reconcile);
        Ok(rule)
    }

    pub async fn delete_app_rule(&self, app_id: &str) -> AppResult<()> {
        let app_id_owned = app_id.to_string();
        self.store
            .mutate_app_rules("App rules delete worker failed", |rules| {
                rules.retain(|r| r.id.as_str() != app_id_owned);
                Ok(())
            })
            .await?;
        self.tunnel
            .schedule_background_reload_debounced(DEBOUNCE_APPS_MS, IdleKillSwitchPolicy::Reconcile);
        Ok(())
    }

    pub async fn create_app_rule_from_path(&self, path: &str, is_folder: bool) -> AppResult<AppRule> {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return Err(AppError::Coded(AppErrorPayload::AppPathEmpty));
        }

        let path_obj = Path::new(trimmed);
        let display_name = path_obj
            .file_stem()
            .or_else(|| path_obj.file_name())
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "App".to_string());

        let target = if is_folder {
            AppTarget::PathPrefix {
                prefix: trimmed.trim_end_matches(['\\', '/']).to_string(),
            }
        } else {
            let owned = trimmed.to_string();
            tokio::task::spawn_blocking(move || normalize_target_for_path(&owned, None))
                .await
                .map_err(|err| AppError::Process(format!("App target normalization failed: {err}")))?
        };

        let target_key = normalize_app_target_key(&target);
        let existing_match = {
            let data = self.store.read().await;
            data.app_rules
                .iter()
                .find(|r| normalize_app_target_key(&r.target) == target_key)
                .cloned()
        };
        if let Some(mut existing) = existing_match {
            if existing.enabled && existing.pinned && (is_folder || existing.icon_data_url.is_some()) {
                return Ok(existing);
            }
            existing.enabled = true;
            existing.pinned = true;
            if existing.icon_data_url.is_none() && !is_folder {
                let owned = trimmed.to_string();
                existing.icon_data_url = tokio::task::spawn_blocking(move || extract_icon_data_url(&owned))
                    .await
                    .ok()
                    .flatten();
            }
            return self.save_app_rule(existing).await;
        }

        let icon_data_url = if !is_folder {
            let owned = trimmed.to_string();
            tokio::task::spawn_blocking(move || extract_icon_data_url(&owned))
                .await
                .ok()
                .flatten()
        } else {
            None
        };

        let rule = AppRule {
            id: AppRuleId::new(slugify_id(&display_name)),
            display_name,
            target,
            enabled: true,
            kill_switch: false,
            kill_switch_persistent: false,
            tcp_only: false,
            pinned: true,
            icon_data_url,
        };
        self.save_app_rule(rule).await
    }
}

pub(crate) fn strip_app_rule_icons(rules: &[AppRule]) -> Arc<Vec<AppRule>> {
    Arc::new(
        rules
            .iter()
            .map(|rule| {
                let mut light = rule.clone();
                light.icon_data_url = None;
                light
            })
            .collect(),
    )
}

pub(crate) fn normalize_app_target_key(target: &AppTarget) -> String {
    let normalize_win_path = |value: &str| value.trim().replace('/', "\\").trim_end_matches('\\').to_lowercase();
    match target {
        AppTarget::ExactPath { path } => format!("exact:{}", normalize_win_path(path)),
        AppTarget::PathPrefix { prefix } => format!("prefix:{}", normalize_win_path(prefix)),
        other => serde_json::to_string(other)
            .unwrap_or_else(|_| format!("{other:?}"))
            .to_lowercase(),
    }
}

pub(crate) fn slugify_id(name: &str) -> String {
    let slug: String = name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        format!("app-{}", &Uuid::new_v4().simple().to_string()[..8])
    } else {
        // Cap the ASCII prefix so `{prefix}-{4-hex}` always fits within the 64-byte rule ID limit.
        let prefix: String = trimmed.chars().take(MAX_SLUG_PREFIX_LEN).collect();
        let prefix = prefix.trim_end_matches('-');
        let suffix = &Uuid::new_v4().simple().to_string()[..4];
        if prefix.is_empty() {
            format!("app-{suffix}")
        } else {
            format!("{prefix}-{suffix}")
        }
    }
}

fn merge_rules_into_folder(current: Vec<AppRule>, app_id: &str, clean_folder: String) -> AppResult<Vec<AppRule>> {
    let Some(mut primary) = current.iter().find(|r| r.id.as_str() == app_id).cloned() else {
        return Err(AppError::Coded(AppErrorPayload::AppRuleNotFound {
            app_id: app_id.to_string(),
        }));
    };

    let folder_lower_prefix = format!("{}\\", clean_folder.to_ascii_lowercase());
    let folder_lower_exact = clean_folder.to_ascii_lowercase();

    let mut merged_rules = Vec::with_capacity(current.len());
    let mut primary_slot_idx: Option<usize> = None;

    for rule in current {
        if rule.id.as_str() == app_id {
            primary_slot_idx = Some(merged_rules.len());
            merged_rules.push(rule);
            continue;
        }

        let absorbed = match &rule.target {
            AppTarget::ExactPath { path } => {
                let norm = path.trim().trim_matches('"').replace('/', "\\").to_ascii_lowercase();
                norm.starts_with(&folder_lower_prefix)
            }
            AppTarget::PathPrefix { prefix } => {
                let norm = prefix
                    .trim()
                    .trim_matches('"')
                    .replace('/', "\\")
                    .trim_end_matches('\\')
                    .to_ascii_lowercase();
                norm == folder_lower_exact || norm.starts_with(&folder_lower_prefix)
            }
            _ => false,
        };

        if absorbed {
            primary.enabled |= rule.enabled;
            primary.kill_switch |= rule.kill_switch;
            primary.kill_switch_persistent |= rule.kill_switch_persistent;
            primary.tcp_only |= rule.tcp_only;
            primary.pinned |= rule.pinned;
            if primary.icon_data_url.is_none() {
                primary.icon_data_url = rule.icon_data_url;
            }
        } else {
            merged_rules.push(rule);
        }
    }

    primary.target = AppTarget::PathPrefix { prefix: clean_folder };
    if let Some(idx) = primary_slot_idx {
        merged_rules[idx] = primary;
    }

    Ok(merged_rules)
}
