//! Stateless async facade over Kill-Switch firewall rules and the per-app interceptor.
//!
//! Owns no locks of its own; clones inputs locally and dispatches every blocking Win32/IPC
//! call onto Tokio's blocking pool so callers stay concise and lock-order safe.

use std::sync::Arc;

use crate::infra::firewall::KillSwitchManager;
use crate::infra::interceptor::{AppInterceptor, InterceptorApplyParams, InterceptorState, ProxiFyreInterceptor};
use crate::infra::service_client::ServiceClient;
use crate::modules::ModuleHooksSnapshot;
use crate::services::blocking::run_blocking;
use lark_core::diagnostics::Warning;
use lark_core::error::{AppError, AppResult};
use lark_core::models::{AppRule, AppSettings};
use tracing::warn;

/// Outcome of a background per-app interceptor health probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InterceptorHealthProbe {
    pub healthy: bool,
    pub driver_running: bool,
}

/// Policy mode when reconciling Kill-Switch state while the tunnel is disconnected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DisconnectedKillSwitchMode {
    /// App is running: keep all enabled Kill-Switch rules blocked fail-closed.
    RuntimeActive,
    /// App is exiting: keep only `kill_switch_persistent` rules blocked.
    AppShutdown,
}

/// Stateless async bridge to `KillSwitchManager` and `AppInterceptor`.
#[derive(Clone)]
pub struct ProtectionOps {
    kill_switch: KillSwitchManager,
    interceptor: Arc<dyn AppInterceptor>,
}

impl ProtectionOps {
    pub(crate) fn new(service_client: ServiceClient) -> Self {
        Self::with_components(
            KillSwitchManager::new(service_client.clone()),
            Arc::new(ProxiFyreInterceptor::new(service_client)),
        )
    }

    pub(crate) fn with_components(kill_switch: KillSwitchManager, interceptor: Arc<dyn AppInterceptor>) -> Self {
        Self {
            kill_switch,
            interceptor,
        }
    }

    pub(crate) fn has_kill_switch_rules(app_rules: &[AppRule]) -> bool {
        KillSwitchManager::has_kill_switch_rules(app_rules)
    }

    pub(crate) fn has_persistent_rules(app_rules: &[AppRule]) -> bool {
        KillSwitchManager::has_persistent_rules(app_rules)
    }

    pub(crate) async fn engage_block(
        &self,
        app_rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
    ) -> AppResult<()> {
        self.run_kill_switch_op(
            app_rules,
            settings,
            module_hooks,
            "Kill-Switch worker failed",
            KillSwitchManager::engage_block,
        )
        .await
    }

    /// Engages Kill-Switch blocks plus a transient reload shield for enabled non-Kill-Switch
    /// apps during brief `ProxiFyreService` reloads. Returns whether a transient shield is active.
    pub(crate) async fn engage_reload_shield(
        &self,
        app_rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
    ) -> AppResult<bool> {
        self.run_kill_switch_op(
            app_rules,
            settings,
            module_hooks,
            "Kill-Switch shield worker failed",
            KillSwitchManager::engage_reload_shield,
        )
        .await
    }

    pub(crate) async fn release_while_connected(
        &self,
        app_rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
    ) -> AppResult<()> {
        self.run_kill_switch_op(
            app_rules,
            settings,
            module_hooks,
            "Kill-Switch release worker failed",
            KillSwitchManager::release_while_connected,
        )
        .await
    }

    /// Reconciles disconnected Kill-Switch state according to `mode`.
    ///
    /// Returns `Ok(true)` when blocking remains active and `Ok(false)` when released.
    pub(crate) async fn reconcile_disconnected(
        &self,
        app_rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
        mode: DisconnectedKillSwitchMode,
    ) -> AppResult<bool> {
        let has_kill_switch = Self::has_kill_switch_rules(app_rules);
        let has_persistent = Self::has_persistent_rules(app_rules);

        match mode {
            DisconnectedKillSwitchMode::AppShutdown => {
                self.apply_shutdown_policy(app_rules, settings, module_hooks).await?;
                Ok(has_persistent)
            }
            DisconnectedKillSwitchMode::RuntimeActive => {
                if has_kill_switch {
                    self.engage_block(app_rules, settings, module_hooks).await?;
                    Ok(true)
                } else if has_persistent {
                    self.apply_shutdown_policy(app_rules, settings, module_hooks).await?;
                    Ok(true)
                } else {
                    self.release_while_connected(app_rules, settings, module_hooks).await?;
                    Ok(false)
                }
            }
        }
    }

    pub(crate) async fn inspect_target_warnings(
        &self,
        has_kill_switch: bool,
        app_rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
    ) -> Vec<Warning> {
        if !has_kill_switch {
            return Vec::new();
        }
        let kill_switch = self.kill_switch.clone();
        let rules_clone = app_rules.to_vec();
        let settings_clone = settings.clone();
        let hooks_clone = module_hooks.clone();
        tokio::task::spawn_blocking(move || {
            kill_switch.inspect_target_warnings(&rules_clone, &settings_clone, &hooks_clone)
        })
        .await
        .unwrap_or_else(|err| {
            warn!("Kill-Switch target inspection worker failed: {err}");
            Vec::new()
        })
    }

    pub(crate) async fn apply_interceptor(
        &self,
        app_rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
        standard_port: u16,
        strict_port: u16,
        session_password: &str,
    ) -> AppResult<InterceptorState> {
        let interceptor = Arc::clone(&self.interceptor);
        let rules_clone = app_rules.to_vec();
        let settings_clone = settings.clone();
        let hooks_clone = module_hooks.clone();
        let password_clone = session_password.to_string();
        run_blocking(
            |err| AppError::Interceptor(format!("Interceptor worker failed: {err}")),
            move || {
                interceptor.apply_and_start(InterceptorApplyParams {
                    rules: &rules_clone,
                    settings: &settings_clone,
                    app_standard_port: standard_port,
                    app_strict_port: strict_port,
                    session_password: &password_clone,
                    module_hooks: &hooks_clone,
                })
            },
        )
        .await
    }

    pub(crate) async fn stop_interceptor(&self, settings: &AppSettings) {
        let interceptor = Arc::clone(&self.interceptor);
        let settings_clone = settings.clone();
        match tokio::task::spawn_blocking(move || interceptor.stop(&settings_clone)).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => warn!("Interceptor stop warning: {err}"),
            Err(err) => warn!("Interceptor stop worker error: {err}"),
        }
    }

    pub(crate) async fn probe_interceptor_health(&self, settings: &AppSettings) -> InterceptorHealthProbe {
        let interceptor = Arc::clone(&self.interceptor);
        let settings_clone = settings.clone();
        tokio::task::spawn_blocking(move || {
            let state = interceptor.status(&settings_clone);
            InterceptorHealthProbe {
                healthy: state.active && state.driver_running,
                driver_running: state.driver_running,
            }
        })
        .await
        .unwrap_or_else(|err| {
            warn!("Interceptor health probe worker failed: {err}");
            InterceptorHealthProbe {
                healthy: false,
                driver_running: false,
            }
        })
    }

    async fn apply_shutdown_policy(
        &self,
        app_rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
    ) -> AppResult<()> {
        self.run_kill_switch_op(
            app_rules,
            settings,
            module_hooks,
            "Kill-Switch shutdown worker failed",
            KillSwitchManager::apply_shutdown_policy,
        )
        .await
    }

    async fn run_kill_switch_op<T, F>(
        &self,
        app_rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
        err_label: &'static str,
        op: F,
    ) -> AppResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&KillSwitchManager, &[AppRule], &AppSettings, &ModuleHooksSnapshot) -> AppResult<T> + Send + 'static,
    {
        let kill_switch = self.kill_switch.clone();
        let rules = app_rules.to_vec();
        let settings = settings.clone();
        let hooks = module_hooks.clone();
        run_blocking(
            move |err| AppError::Firewall(format!("{err_label}: {err}")),
            move || op(&kill_switch, &rules, &settings, &hooks),
        )
        .await
    }
}
