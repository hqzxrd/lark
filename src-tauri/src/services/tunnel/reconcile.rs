//! Hot reload preserves the active session and falls back to cold connect under `lifecycle_lock`.

use std::collections::HashMap;
use std::path::PathBuf;

use lark_core::config_generator::{GeneratedMihomoConfig, ProtectedDnsMode};
use lark_core::diagnostics::{AppErrorPayload, Warning};
use lark_core::error::{AppError, AppResult};
use lark_core::models::ids::ProfileId;
use lark_core::models::{ConnectionState, RuntimeStatus};
use lark_core::session::{
    physical_binding_warning, DesiredSession, HotReloadPlan, SessionHealth, ShieldState, TransitionPlan,
    TransitionTrigger,
};
use tracing::{info, warn};

use crate::infra::interceptor::InterceptorState;
use crate::services::blocking::run_blocking;
use crate::services::config::SessionInputs;
use crate::services::tunnel::adapters::ResolvedSessionHooks;
use crate::services::tunnel::controller::TunnelController;
use crate::services::tunnel::protection::ProtectionScope;
use crate::services::tunnel::shared::LifecycleGuard;
use crate::services::tunnel::shield::{InterceptorApplyMode, InterceptorApplyOutcome};
use crate::services::tunnel::state::{ActiveSessionContext, SessionCommit};
use crate::services::tunnel::{adapters, connect, latency, mihomo_session};

impl TunnelController {
    pub(super) async fn change_profile(
        &self,
        lock: &LifecycleGuard,
        profile_id: &ProfileId,
    ) -> AppResult<RuntimeStatus> {
        let (target_profile, all_profiles) = {
            let data = self.shared.config.read().await;
            let chosen = data
                .profiles
                .iter()
                .find(|profile| &profile.id == profile_id)
                .cloned()
                .ok_or_else(|| {
                    AppError::Coded(AppErrorPayload::ProfileNotFound {
                        profile_id: profile_id.to_string(),
                    })
                })?;
            (chosen, data.profiles.clone())
        };
        let is_active = self.shared.live.is_active().await;

        if is_active {
            adapters::validate_profile(
                &self.shared.modules,
                &target_profile,
                &all_profiles,
                "Module pre-switch check failed",
            )
            .await?;
        }

        self.shared.config.set_active_profile(profile_id).await?;

        if is_active {
            self.reconcile(lock, TransitionTrigger::ProfileSwitched).await
        } else {
            self.shared.live.clear_idle_error().await;
            Ok(self.shared.status.emit_status().await)
        }
    }

    pub(super) async fn reconcile(
        &self,
        lock: &LifecycleGuard,
        trigger: TransitionTrigger,
    ) -> AppResult<RuntimeStatus> {
        if trigger == TransitionTrigger::Connect {
            let inputs = self.shared.config.resolve_connect_inputs().await?;
            return self.connect_cold(lock, inputs, ShieldState::default()).await;
        }

        let Some(inputs) = self.shared.config.load_session_inputs().await else {
            let inputs = self.shared.config.resolve_connect_inputs().await?;
            return self.connect_cold(lock, inputs, ShieldState::default()).await;
        };

        // Pre-validate before disturbing the live tunnel.
        adapters::validate_profile(
            &self.shared.modules,
            &inputs.profile,
            &inputs.profiles,
            "Module pre-connect check failed",
        )
        .await?;

        let binary_path = match mihomo_session::resolve_binary(&inputs.settings, self.shared.config.storage()).await {
            Ok(path) => path,
            Err(_) => {
                return self.connect_cold(lock, inputs, ShieldState::default()).await;
            }
        };

        let resolved_hooks = adapters::resolve_hooks(&self.shared.modules, &inputs).await;
        let scope = ProtectionScope::from_inputs(&inputs, &resolved_hooks.module_hooks);
        let has_enabled_apps = scope.has_enabled_apps();
        let has_kill_switch = scope.has_kill_switch();
        let signatures = adapters::compute_signatures(&inputs, &resolved_hooks);
        let desired = DesiredSession {
            profile_id: inputs.profile.id.clone(),
            mihomo_binary_path: binary_path,
            standard_port: inputs.settings.standard_port,
            strict_port: inputs.settings.strict_port,
            protected_dns: inputs.settings.protected_dns,
            has_enabled_apps,
            has_kill_switch_rules: has_kill_switch,
            signatures: signatures.clone(),
        };

        match self.shared.live.plan_transition(&desired, trigger).await {
            TransitionPlan::NoOp => Ok(self.shared.status.get_status().await),
            TransitionPlan::ColdRestart(_) => {
                self.restart_cold(lock, inputs, resolved_hooks, scope, ShieldState::default())
                    .await
            }
            TransitionPlan::HotReload(plan) => {
                self.reload_hot(lock, inputs, resolved_hooks, scope, plan, desired.mihomo_binary_path)
                    .await
            }
        }
    }

    async fn reload_hot(
        &self,
        lock: &LifecycleGuard,
        inputs: SessionInputs,
        resolved_hooks: ResolvedSessionHooks,
        scope: ProtectionScope,
        plan: HotReloadPlan,
        binary_path: PathBuf,
    ) -> AppResult<RuntimeStatus> {
        let Some(active) = self.shared.live.session_context().await else {
            return self
                .restart_cold(lock, inputs, resolved_hooks, scope, ShieldState::default())
                .await;
        };
        let geo_db_status = mihomo_session::sync_geodb(self.shared.config.storage(), &binary_path).await;
        let protected_dns_mode = ProtectedDnsMode::from_enabled(active.protected_dns_active);
        let generate = |external_profiles| {
            mihomo_session::generate_config(
                &inputs,
                &resolved_hooks.module_hooks,
                &active.ports,
                geo_db_status,
                protected_dns_mode,
                external_profiles,
            )
        };
        let generated = if plan.reload_mihomo {
            Some(generate(&inputs.profiles)?)
        } else {
            None
        };

        let shield = if plan.engage_reload_shield {
            self.engage_hot_shield(lock, &scope).await?
        } else {
            ShieldState::default()
        };

        // Apply updated YAML in-memory via `PUT /configs?force=true` BEFORE writing disk snapshot.
        let applied_config = if let Some(generated) = generated {
            let Some(applied) = mihomo_session::reload_config(&active.client, generated, || generate(&[]).ok()).await
            else {
                return self.restart_cold(lock, inputs, resolved_hooks, scope, shield).await;
            };
            Some(applied)
        } else {
            None
        };

        let apply_outcome = self.apply_hot_protection(lock, &scope, &active, shield, &plan).await;

        if plan.close_connections {
            if let Err(err) = active.client.close_all_connections().await {
                warn!("Could not close stale connections after hot config reload: {err}");
            }
        }

        let proxy_name_map = match applied_config {
            Some(applied) => Some(self.persist_runtime_config(applied).await),
            None => None,
        };

        let profile_name = inputs.profile.name.clone();
        let restarted_interceptor = plan.restart_interceptor;
        let restarted_poller = plan.restart_latency_poller;
        self.notify_connected(&inputs.profile).await;
        let commit = SessionCommit {
            profile_id: inputs.profile.id.clone(),
            sibling_profile_ids: connect::sibling_profiles(&inputs, proxy_name_map.as_ref()),
            proxy_name_map,
            signatures: adapters::compute_signatures(&inputs, &resolved_hooks),
            kill_switch_target_warnings: self
                .shared
                .protection
                .target_warnings(scope.has_kill_switch(), &scope)
                .await,
            physical_binding_warning: physical_binding_warning(
                inputs.settings.bind_physical_interface,
                &inputs.profile.server,
                resolved_hooks.binding.physical.as_deref(),
            ),
            binding: resolved_hooks.binding,
            health: apply_outcome.health,
            last_error: apply_outcome.last_error,
            restart_latency_poller: plan.restart_latency_poller,
            interceptor_state: apply_outcome.interceptor_state_update,
        };
        let status = self.commit_hot(lock, &scope, plan.restart_watchdog, commit).await;

        info!(
            "Hot-reloaded mihomo config seamlessly (profile='{}', proxifyre_restarted={}, profile_changed={})",
            profile_name, restarted_interceptor, restarted_poller
        );
        Ok(status)
    }

    async fn engage_hot_shield(&self, lock: &LifecycleGuard, scope: &ProtectionScope) -> AppResult<ShieldState> {
        let has_enabled_apps = scope.has_enabled_apps();
        let has_kill_switch = scope.has_kill_switch();
        let was_degraded = self.shared.live.connection_state().await == ConnectionState::Degraded;
        self.shared.live.abort_watchdog().await;
        match self.shared.protection.engage_shield(scope).await {
            Ok(transient_shield_engaged) => Ok(ShieldState {
                kill_switch_engaged: has_kill_switch,
                transient_shield_engaged,
            }),
            Err(err) => {
                warn!("Hot-reload WFP shield failed, preserving active session fail-closed: {err}");
                let kill_switch_warning = has_kill_switch.then(|| Warning::KillSwitchEngageFailed {
                    detail: err.to_string(),
                });
                self.shared
                    .live
                    .record_shield_error(AppErrorPayload::from_app_error(&err), kill_switch_warning)
                    .await;
                self.respawn_watchdog(lock, has_enabled_apps && was_degraded).await;
                self.shared.status.emit_status().await;
                Err(err)
            }
        }
    }

    async fn apply_hot_protection(
        &self,
        lock: &LifecycleGuard,
        scope: &ProtectionScope,
        active: &ActiveSessionContext,
        shield: ShieldState,
        plan: &HotReloadPlan,
    ) -> InterceptorApplyOutcome {
        if plan.restart_interceptor {
            let mut outcome = self
                .apply_protection(
                    lock,
                    scope,
                    &active.ports,
                    shield,
                    InterceptorApplyMode::HotReload {
                        previous_kill_switch_blocked: active.kill_switch_blocked,
                        kill_switch_changed: plan.kill_switch_changed,
                    },
                )
                .await;
            outcome.interceptor_state_update = Some(outcome.interceptor_state.clone());
            return outcome;
        }
        if plan.sync_kill_switch_in_place {
            let last_error = match self.shared.protection.release(scope).await {
                Ok(()) => None,
                Err(err) => {
                    warn!("Could not synchronize Kill-Switch policy during hot-reload: {err}");
                    Some(AppErrorPayload::from_app_error(&err))
                }
            };
            let mut outcome = InterceptorApplyOutcome::healthy(InterceptorState::default());
            outcome.last_error = last_error;
            return outcome;
        }
        InterceptorApplyOutcome::healthy(InterceptorState::default())
    }

    async fn persist_runtime_config(&self, applied_config: GeneratedMihomoConfig) -> HashMap<String, String> {
        let storage = self.shared.config.storage().clone();
        let yaml_to_write = applied_config.yaml;
        if let Err(err) = run_blocking(
            |err| AppError::Storage(format!("runtime/mihomo.yaml writer worker failed: {err}")),
            move || storage.write_runtime_mihomo_yaml(&yaml_to_write),
        )
        .await
        {
            warn!("Hot-reload succeeded in mihomo, but could not persist runtime/mihomo.yaml: {err}");
        }
        applied_config.profile_proxy_names
    }

    async fn commit_hot(
        &self,
        lock: &LifecycleGuard,
        scope: &ProtectionScope,
        restart_watchdog: bool,
        commit: SessionCommit,
    ) -> RuntimeStatus {
        let profile_id = commit.profile_id.clone();
        let sibling_profile_ids = commit.sibling_profile_ids.clone();
        let restart_latency_poller = commit.restart_latency_poller;
        let is_degraded = matches!(commit.health, SessionHealth::Degraded { .. });
        self.shared.live.commit_hot(commit).await;

        if restart_watchdog {
            self.respawn_watchdog(lock, scope.has_enabled_apps() && is_degraded)
                .await;
        }
        if restart_latency_poller {
            let poller = latency::spawn_poller(self.shared.clone(), profile_id, sibling_profile_ids);
            self.shared.live.replace_poller(poller).await;
        }
        self.shared.status.emit_status().await
    }
}
