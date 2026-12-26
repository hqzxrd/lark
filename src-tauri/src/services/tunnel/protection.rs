//! Stateless async facade over Kill-Switch firewall rules and the per-app interceptor.
//!
//! Owns no locks of its own; clones inputs locally and dispatches every blocking Win32/IPC
//! call onto Tokio's blocking pool so callers stay concise and lock-order safe.

use std::sync::Arc;

use crate::infra::firewall::KillSwitchManager;
use crate::infra::interceptor::{AppInterceptor, InterceptorApplyParams, InterceptorState, ProxiFyreInterceptor};
use crate::infra::service_client::ServiceClient;
use crate::modules::ModuleHooksSnapshot;
use crate::services::blocking::{run_blocking, run_blocking_logged};
use crate::services::config::SessionInputs;
use lark_core::diagnostics::Warning;
use lark_core::error::{AppError, AppResult};
use lark_core::models::{AppRule, AppSettings};
use tracing::warn;

// These values are read together and define what Kill-Switch and the interceptor protect
// throughout one lifecycle transition.
#[derive(Clone)]
pub(crate) struct ProtectionScope {
    app_rules: Vec<AppRule>,
    settings: AppSettings,
    hooks: ModuleHooksSnapshot,
}

impl ProtectionScope {
    pub(crate) fn new(app_rules: Vec<AppRule>, settings: AppSettings, hooks: ModuleHooksSnapshot) -> Self {
        Self {
            app_rules,
            settings,
            hooks,
        }
    }

    pub(crate) fn from_inputs(inputs: &SessionInputs, hooks: &ModuleHooksSnapshot) -> Self {
        Self::new(inputs.app_rules.clone(), inputs.settings.clone(), hooks.clone())
    }

    pub(crate) fn settings(&self) -> &AppSettings {
        &self.settings
    }

    pub(crate) fn has_kill_switch(&self) -> bool {
        KillSwitchManager::has_kill_switch_rules(&self.app_rules)
    }

    pub(crate) fn has_persistent(&self) -> bool {
        KillSwitchManager::has_persistent_rules(&self.app_rules)
    }

    pub(crate) fn has_enabled_apps(&self) -> bool {
        self.app_rules.iter().any(|rule| rule.enabled)
    }
}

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

    pub(crate) async fn engage(&self, scope: &ProtectionScope) -> AppResult<()> {
        self.run_kill_switch(scope, "Kill-Switch worker failed", KillSwitchManager::engage_block)
            .await
    }

    /// Engages Kill-Switch blocks plus a transient reload shield for enabled non-Kill-Switch
    /// apps during brief `ProxiFyreService` reloads. Returns whether a transient shield is active.
    pub(crate) async fn engage_shield(&self, scope: &ProtectionScope) -> AppResult<bool> {
        self.run_kill_switch(
            scope,
            "Kill-Switch shield worker failed",
            KillSwitchManager::engage_reload_shield,
        )
        .await
    }

    pub(crate) async fn release(&self, scope: &ProtectionScope) -> AppResult<()> {
        self.run_kill_switch(
            scope,
            "Kill-Switch release worker failed",
            KillSwitchManager::release_while_connected,
        )
        .await
    }

    /// Reconciles disconnected Kill-Switch state according to `mode`.
    ///
    /// Returns `Ok(true)` when blocking remains active and `Ok(false)` when released.
    pub(crate) async fn reconcile_idle(
        &self,
        scope: &ProtectionScope,
        mode: DisconnectedKillSwitchMode,
    ) -> AppResult<bool> {
        match mode {
            DisconnectedKillSwitchMode::AppShutdown => {
                self.apply_shutdown(scope).await?;
                Ok(scope.has_persistent())
            }
            DisconnectedKillSwitchMode::RuntimeActive => {
                if scope.has_kill_switch() {
                    self.engage(scope).await?;
                    Ok(true)
                } else if scope.has_persistent() {
                    self.apply_shutdown(scope).await?;
                    Ok(true)
                } else {
                    self.release(scope).await?;
                    Ok(false)
                }
            }
        }
    }

    pub(crate) async fn target_warnings(&self, has_kill_switch: bool, scope: &ProtectionScope) -> Vec<Warning> {
        if !has_kill_switch {
            return Vec::new();
        }
        let kill_switch = self.kill_switch.clone();
        let scope = scope.clone();
        run_blocking_logged("Kill-Switch target inspection", move || {
            kill_switch.inspect_target_warnings(&scope.app_rules, &scope.settings, &scope.hooks)
        })
        .await
        .unwrap_or_default()
    }

    pub(crate) async fn apply_interceptor(
        &self,
        scope: &ProtectionScope,
        standard_port: u16,
        strict_port: u16,
        session_password: &str,
    ) -> AppResult<InterceptorState> {
        let interceptor = Arc::clone(&self.interceptor);
        let scope = scope.clone();
        let password = session_password.to_string();
        run_blocking(
            |err| AppError::Interceptor(format!("Interceptor worker failed: {err}")),
            move || {
                interceptor.apply_and_start(InterceptorApplyParams {
                    rules: &scope.app_rules,
                    settings: &scope.settings,
                    app_standard_port: standard_port,
                    app_strict_port: strict_port,
                    session_password: &password,
                    module_hooks: &scope.hooks,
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

    pub(crate) async fn probe_interceptor(&self, settings: &AppSettings) -> InterceptorHealthProbe {
        let interceptor = Arc::clone(&self.interceptor);
        let settings_clone = settings.clone();
        run_blocking_logged("Interceptor health probe", move || {
            let state = interceptor.status(&settings_clone);
            InterceptorHealthProbe {
                healthy: state.active && state.driver_running,
                driver_running: state.driver_running,
            }
        })
        .await
        .unwrap_or(InterceptorHealthProbe {
            healthy: false,
            driver_running: false,
        })
    }

    async fn apply_shutdown(&self, scope: &ProtectionScope) -> AppResult<()> {
        self.run_kill_switch(
            scope,
            "Kill-Switch shutdown worker failed",
            KillSwitchManager::apply_shutdown_policy,
        )
        .await
    }

    async fn run_kill_switch<T, F>(&self, scope: &ProtectionScope, err_label: &'static str, op: F) -> AppResult<T>
    where
        T: Send + 'static,
        F: FnOnce(&KillSwitchManager, &[AppRule], &AppSettings, &ModuleHooksSnapshot) -> AppResult<T> + Send + 'static,
    {
        let kill_switch = self.kill_switch.clone();
        let scope = scope.clone();
        run_blocking(
            move |err| AppError::Firewall(format!("{err_label}: {err}")),
            move || op(&kill_switch, &scope.app_rules, &scope.settings, &scope.hooks),
        )
        .await
    }
}
