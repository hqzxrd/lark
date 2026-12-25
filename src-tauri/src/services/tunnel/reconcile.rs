//! Transition planning, profile switching, and hot-reload execution under `lifecycle_lock`.
//!
//! Evaluates `lark_core::session::plan_transition` and either applies an in-memory `mihomo`
//! config reload (falling back seamlessly to cold connect on failure) or triggers a cold restart.

use lark_core::config_generator::{GeoDbStatus, ProtectedDnsMode};
use lark_core::diagnostics::{AppErrorPayload, Warning};
use lark_core::error::{AppError, AppResult};
use lark_core::models::ids::ProfileId;
use lark_core::models::{ConnectionState, RuntimeStatus};
use lark_core::session::{
    DesiredSession, HotReloadPlan, SessionHealth, SessionSignatures, ShieldState, TransitionPlan, TransitionTrigger,
};
use tracing::{info, warn};

use crate::infra::interceptor::InterceptorState;
use crate::services::blocking::run_blocking;
use crate::services::config::SessionInputs;
use crate::services::tunnel::adapters::{
    collect_hooks_and_adapters, compute_signatures, validate_profile_with_modules, PhysicalBindingLogMode,
    ResolvedSessionHooks,
};
use crate::services::tunnel::connect::{SessionCommitKind, SessionLauncher};
use crate::services::tunnel::mihomo_session::{
    generate_session_config, reload_mihomo_with_fallback, resolve_mihomo_binary_async, sync_and_detect_runtime_geodb,
};
use crate::services::tunnel::protection::ProtectionOps;
use crate::services::tunnel::shared::TunnelShared;
use crate::services::tunnel::shield::{InterceptorApplyMode, InterceptorApplyOutcome, ShieldCoordinator};
use crate::services::tunnel::state::ActiveSessionContext;

enum HotReloadOutcome {
    Applied(Box<RuntimeStatus>),
    FallbackToCold {
        inputs: Box<SessionInputs>,
        shield: ShieldState,
    },
}

/// Coordinates transition planning, profile switching, and hot-reloads under `lifecycle_lock`.
#[derive(Clone)]
pub(super) struct ReconcileCoordinator {
    shared: TunnelShared,
    shield: ShieldCoordinator,
    launcher: SessionLauncher,
}

impl ReconcileCoordinator {
    pub(super) fn new(shared: TunnelShared, shield: ShieldCoordinator, launcher: SessionLauncher) -> Self {
        Self {
            shared,
            shield,
            launcher,
        }
    }

    pub(super) async fn switch_profile_locked(&self, profile_id: &ProfileId) -> AppResult<RuntimeStatus> {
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
            validate_profile_with_modules(
                &self.shared.modules,
                &target_profile,
                &all_profiles,
                "Module pre-switch check failed",
            )
            .await?;
        }

        self.shared.config.set_active_profile(profile_id).await?;

        if is_active {
            self.reconcile_locked(TransitionTrigger::ProfileSwitched).await
        } else {
            self.shared.live.clear_idle_error().await;
            Ok(self.shared.status.emit_status().await)
        }
    }

    pub(super) async fn reconcile_locked(&self, trigger: TransitionTrigger) -> AppResult<RuntimeStatus> {
        if trigger == TransitionTrigger::Connect {
            let inputs = self.shared.config.resolve_connect_inputs().await?;
            return self.launcher.cold_connect_locked(inputs, ShieldState::default()).await;
        }

        let Some(inputs) = self.shared.config.load_session_inputs().await else {
            let inputs = self.shared.config.resolve_connect_inputs().await?;
            return self.launcher.cold_connect_locked(inputs, ShieldState::default()).await;
        };

        // Pre-validate before disturbing the live tunnel.
        validate_profile_with_modules(
            &self.shared.modules,
            &inputs.profile,
            &inputs.profiles,
            "Module pre-connect check failed",
        )
        .await?;

        let binary_path = match resolve_mihomo_binary_async(&inputs.settings, self.shared.config.storage()).await {
            Ok(path) => path,
            Err(_) => {
                return self.launcher.cold_connect_locked(inputs, ShieldState::default()).await;
            }
        };

        let resolved_hooks = collect_hooks_and_adapters(
            &self.shared.modules,
            &inputs.settings,
            &inputs.profile,
            &inputs.app_rules,
            PhysicalBindingLogMode::Silent,
        )
        .await;
        let has_enabled_apps = inputs.app_rules.iter().any(|rule| rule.enabled);
        let has_kill_switch = ProtectionOps::has_kill_switch_rules(&inputs.app_rules);
        let signatures = compute_signatures(&inputs, &resolved_hooks);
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
            TransitionPlan::ColdRestart(_) => self.launcher.cold_connect_locked(inputs, ShieldState::default()).await,
            TransitionPlan::HotReload(plan) => {
                let Some(active) = self.shared.live.active_session_context().await else {
                    return self.launcher.cold_connect_locked(inputs, ShieldState::default()).await;
                };
                let geo_db_status =
                    sync_and_detect_runtime_geodb(self.shared.config.storage(), &desired.mihomo_binary_path).await;
                match self
                    .execute_hot_reload_locked(inputs, resolved_hooks, signatures, plan, geo_db_status, active)
                    .await?
                {
                    HotReloadOutcome::Applied(status) => Ok(*status),
                    HotReloadOutcome::FallbackToCold { inputs, shield } => {
                        self.launcher.cold_connect_locked(*inputs, shield).await
                    }
                }
            }
        }
    }

    async fn execute_hot_reload_locked(
        &self,
        inputs: SessionInputs,
        resolved_hooks: ResolvedSessionHooks,
        signatures: SessionSignatures,
        plan: HotReloadPlan,
        geo_db_status: GeoDbStatus,
        active: ActiveSessionContext,
    ) -> AppResult<HotReloadOutcome> {
        let has_enabled_apps = inputs.app_rules.iter().any(|rule| rule.enabled);
        let has_kill_switch = ProtectionOps::has_kill_switch_rules(&inputs.app_rules);
        let protected_dns_mode = ProtectedDnsMode::from_enabled(active.protected_dns_active);
        let generated = if plan.reload_mihomo {
            Some(generate_session_config(
                &inputs,
                &resolved_hooks.module_hooks,
                &active.ports,
                geo_db_status,
                protected_dns_mode,
                &inputs.profiles,
            )?)
        } else {
            None
        };

        let shield = if plan.engage_reload_shield {
            let was_degraded = self.shared.live.connection_state().await == ConnectionState::Degraded;
            self.shared.live.abort_watchdog().await;
            match self
                .shared
                .protection
                .engage_reload_shield(&inputs.app_rules, &inputs.settings, &resolved_hooks.module_hooks)
                .await
            {
                Ok(transient_shield_engaged) => ShieldState {
                    kill_switch_engaged: has_kill_switch,
                    transient_shield_engaged,
                },
                Err(err) => {
                    warn!("Hot-reload WFP shield failed, preserving active session fail-closed: {err}");
                    let kill_switch_warning = has_kill_switch.then(|| Warning::KillSwitchEngageFailed {
                        detail: err.to_string(),
                    });
                    self.shared
                        .live
                        .record_reload_shield_failure(AppErrorPayload::from_app_error(&err), kill_switch_warning)
                        .await;
                    self.shield.respawn_watchdog(has_enabled_apps && was_degraded).await;
                    self.shared.status.emit_status().await;
                    return Err(err);
                }
            }
        } else {
            ShieldState::default()
        };

        // Apply updated YAML in-memory via `PUT /configs?force=true` BEFORE writing disk snapshot.
        let applied_config = if let Some(generated) = generated {
            let Some(applied) = reload_mihomo_with_fallback(
                &active.client,
                &inputs,
                &resolved_hooks.module_hooks,
                &active.ports,
                geo_db_status,
                protected_dns_mode,
                generated,
            )
            .await
            else {
                return Ok(HotReloadOutcome::FallbackToCold {
                    inputs: Box::new(inputs),
                    shield,
                });
            };
            Some(applied)
        } else {
            None
        };

        let (apply_outcome, interceptor_state) = if plan.restart_interceptor {
            let outcome = self
                .shield
                .apply_and_reconcile(
                    &inputs.app_rules,
                    &inputs.settings,
                    &resolved_hooks.module_hooks,
                    &active.ports,
                    shield,
                    InterceptorApplyMode::HotReload {
                        previous_kill_switch_blocked: active.kill_switch_blocked,
                        kill_switch_changed: plan.kill_switch_changed,
                    },
                )
                .await;
            let updated_state = Some(outcome.interceptor_state.clone());
            (outcome, updated_state)
        } else if plan.sync_kill_switch_in_place {
            let last_error = match self
                .shared
                .protection
                .release_while_connected(&inputs.app_rules, &inputs.settings, &resolved_hooks.module_hooks)
                .await
            {
                Ok(()) => None,
                Err(err) => {
                    warn!("Could not synchronize Kill-Switch policy during hot-reload: {err}");
                    Some(AppErrorPayload::from_app_error(&err))
                }
            };
            (
                InterceptorApplyOutcome {
                    health: SessionHealth::Healthy,
                    interceptor_state: InterceptorState::default(),
                    last_error,
                },
                None,
            )
        } else {
            (
                InterceptorApplyOutcome {
                    health: SessionHealth::Healthy,
                    interceptor_state: InterceptorState::default(),
                    last_error: None,
                },
                None,
            )
        };

        if plan.close_connections {
            if let Err(err) = active.client.close_all_connections().await {
                warn!("Could not close stale connections after hot config reload: {err}");
            }
        }

        let proxy_name_map = if let Some(applied_config) = applied_config {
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
            Some(applied_config.profile_proxy_names)
        } else {
            None
        };

        let profile_name = inputs.profile.name.clone();
        let restarted_interceptor = plan.restart_interceptor;
        let restarted_poller = plan.restart_latency_poller;
        let status = self
            .launcher
            .finalize_session_tail(
                inputs,
                resolved_hooks,
                signatures,
                apply_outcome,
                SessionCommitKind::HotReload {
                    hot_plan: plan,
                    proxy_name_map,
                    interceptor_state,
                },
            )
            .await;

        info!(
            "Hot-reloaded mihomo config seamlessly (profile='{}', proxifyre_restarted={}, profile_changed={})",
            profile_name, restarted_interceptor, restarted_poller
        );
        Ok(HotReloadOutcome::Applied(Box::new(status)))
    }
}
