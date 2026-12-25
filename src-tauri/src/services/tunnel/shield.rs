//! Fail-closed Kill-Switch shield engagement, interceptor apply, disconnect, and error rollback.
//!
//! Keeps dynamic WFP protection, interceptor activation/degradation, and handle teardown ordering
//! (Protected DNS NRPT released before stopping `mihomo`) in one cohesive module.

use lark_core::diagnostics::{AppErrorPayload, Warning};
use lark_core::error::{AppError, AppResult};
use lark_core::models::{AppRule, AppSettings, ConnectionState, RuntimeStatus};
use lark_core::session::{DegradedReason, SessionHealth, ShieldState, TeardownTrigger};
use tracing::warn;

use crate::infra::interceptor::InterceptorState;
use crate::modules::ModuleHooksSnapshot;
use crate::services::config::SessionInputs;
use crate::services::tunnel::protection::{DisconnectedKillSwitchMode, ProtectionOps};
use crate::services::tunnel::shared::TunnelShared;
use crate::services::tunnel::state::{BeginConnectOutcome, SessionPorts};
use crate::services::tunnel::teardown::run_teardown;
use crate::services::tunnel::watchdog;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum InterceptorApplyMode {
    Connect,
    HotReload {
        previous_kill_switch_blocked: bool,
        kill_switch_changed: bool,
    },
}

impl InterceptorApplyMode {
    fn is_hot_reload(self) -> bool {
        matches!(self, Self::HotReload { .. })
    }

    fn should_release_on_healthy(self, shield_active: bool) -> bool {
        match self {
            Self::Connect => shield_active,
            Self::HotReload {
                previous_kill_switch_blocked,
                ..
            } => shield_active || previous_kill_switch_blocked,
        }
    }

    fn should_release_when_no_apps(self, shield_active: bool) -> bool {
        match self {
            Self::Connect => shield_active,
            Self::HotReload {
                previous_kill_switch_blocked,
                kill_switch_changed,
            } => shield_active || previous_kill_switch_blocked || kill_switch_changed,
        }
    }
}

pub(super) struct InterceptorApplyOutcome {
    pub(super) health: SessionHealth,
    pub(super) interceptor_state: InterceptorState,
    pub(super) last_error: Option<AppErrorPayload>,
}

/// Coordinates fail-closed Kill-Switch shielding, interceptor apply, disconnect, and teardown.
#[derive(Clone)]
pub(super) struct ShieldCoordinator {
    shared: TunnelShared,
}

impl ShieldCoordinator {
    pub(super) fn new(shared: TunnelShared) -> Self {
        Self { shared }
    }

    pub(super) async fn respawn_watchdog(&self, initially_degraded: bool) {
        let handle = watchdog::spawn_watchdog(self.shared.clone(), initially_degraded);
        self.shared.live.replace_watchdog(handle).await;
    }

    pub(super) async fn engage_pre_connect(
        &self,
        inputs: &SessionInputs,
        begin: BeginConnectOutcome,
        previous_protected_dns: bool,
        initial_shield: ShieldState,
        module_hooks: &ModuleHooksSnapshot,
    ) -> AppResult<ShieldState> {
        let app_rules = &inputs.app_rules;
        let settings = &inputs.settings;
        let has_kill_switch = ProtectionOps::has_kill_switch_rules(app_rules);
        let has_enabled_apps = app_rules.iter().any(|rule| rule.enabled);

        if !(has_kill_switch || (begin.was_already_active && has_enabled_apps)) {
            if let Err(err) = self
                .shared
                .protection
                .release_while_connected(app_rules, settings, module_hooks)
                .await
            {
                warn!("Could not release stale Kill-Switch block on connect: {err}");
            }
            let shield = ShieldState::default();
            self.shared.live.set_connecting_shield(shield, None).await;
            return Ok(shield);
        }

        let use_reload_shield = begin.was_already_active && has_enabled_apps;
        // Reuse an already-engaged shield handed off from hot-reload fallback so we never
        // drop or spuriously fail protection during cold restart.
        if initial_shield.is_any_engaged()
            && (!has_kill_switch || initial_shield.kill_switch_engaged)
            && (!use_reload_shield || initial_shield.transient_shield_engaged)
        {
            self.shared.live.set_connecting_shield(initial_shield, None).await;
            return Ok(initial_shield);
        }

        let result = if use_reload_shield {
            self.shared
                .protection
                .engage_reload_shield(app_rules, settings, module_hooks)
                .await
        } else {
            self.shared
                .protection
                .engage_block(app_rules, settings, module_hooks)
                .await
                .map(|()| false)
        };

        match result {
            Ok(transient_shield_engaged) => {
                let shield = ShieldState {
                    kill_switch_engaged: has_kill_switch,
                    transient_shield_engaged: transient_shield_engaged || initial_shield.transient_shield_engaged,
                };
                self.shared.live.set_connecting_shield(shield, None).await;
                Ok(shield)
            }
            Err(err) => {
                let kill_switch_warning = has_kill_switch.then(|| Warning::KillSwitchEngageFailed {
                    detail: err.to_string(),
                });
                let (preserved_live, _) = self
                    .shared
                    .live
                    .rollback_shield_failure(
                        AppErrorPayload::from_app_error(&err),
                        initial_shield.kill_switch_engaged,
                        kill_switch_warning,
                    )
                    .await;
                if preserved_live {
                    warn!(
                        "Pre-reload Kill-Switch shield failed while active tunnel is still running; preserving live session fail-closed: {err}"
                    );
                    self.respawn_watchdog(has_enabled_apps && begin.previous_state == ConnectionState::Degraded)
                        .await;
                    self.shared.status.emit_status().await;
                    return Err(err);
                }

                warn!("Pre-connect Kill-Switch engagement failed, aborting connect fail-closed: {err}");
                self.record_connect_error(
                    &err,
                    use_reload_shield && has_kill_switch,
                    previous_protected_dns,
                    initial_shield,
                )
                .await;
                Err(err)
            }
        }
    }

    pub(super) async fn apply_and_reconcile(
        &self,
        app_rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
        ports: &SessionPorts,
        shield: ShieldState,
        mode: InterceptorApplyMode,
    ) -> InterceptorApplyOutcome {
        let has_enabled_apps = app_rules.iter().any(|rule| rule.enabled);
        let shield_active = shield.is_any_engaged();

        if !has_enabled_apps {
            self.shared.protection.stop_interceptor(settings).await;
            if mode.should_release_when_no_apps(shield_active) {
                if let Err(err) = self
                    .shared
                    .protection
                    .release_while_connected(app_rules, settings, module_hooks)
                    .await
                {
                    warn!("Could not release Kill-Switch block when no apps are enabled: {err}");
                }
            }
            return InterceptorApplyOutcome {
                health: SessionHealth::Healthy,
                interceptor_state: InterceptorState::default(),
                last_error: None,
            };
        }

        let apply_result = self
            .shared
            .protection
            .apply_interceptor(
                app_rules,
                settings,
                module_hooks,
                ports.app_standard_port,
                ports.app_strict_port,
                &ports.session_password,
            )
            .await;

        match apply_result {
            Ok(state) if state.active && state.driver_running => {
                if !mode.should_release_on_healthy(shield_active) {
                    return InterceptorApplyOutcome {
                        health: SessionHealth::Healthy,
                        interceptor_state: state,
                        last_error: None,
                    };
                }
                match self
                    .shared
                    .protection
                    .release_while_connected(app_rules, settings, module_hooks)
                    .await
                {
                    Ok(()) => InterceptorApplyOutcome {
                        health: SessionHealth::Healthy,
                        interceptor_state: state,
                        last_error: None,
                    },
                    Err(err) => {
                        let context = if mode.is_hot_reload() {
                            "after hot-reload"
                        } else {
                            "after connect"
                        };
                        warn!("Failed to release dynamic Kill-Switch block {context}: {err}");
                        InterceptorApplyOutcome {
                            health: SessionHealth::Degraded {
                                reason: DegradedReason::KillSwitchReleaseFailed {
                                    detail: err.to_string(),
                                },
                                kill_switch_blocked: shield.kill_switch_engaged,
                            },
                            interceptor_state: state,
                            last_error: Some(AppErrorPayload::from_app_error(&err)),
                        }
                    }
                }
            }
            Ok(state) => {
                if shield.transient_shield_engaged {
                    let has_kill_switch = ProtectionOps::has_kill_switch_rules(app_rules);
                    self.drop_transient_shield_preserving_kill_switch(
                        has_kill_switch,
                        app_rules,
                        settings,
                        module_hooks,
                    )
                    .await;
                }
                let error_payload = if !state.driver_running {
                    AppErrorPayload::NdisrdNotActive
                } else {
                    AppErrorPayload::ProxifyreNotActive
                };
                InterceptorApplyOutcome {
                    health: SessionHealth::Degraded {
                        reason: DegradedReason::InterceptorDown {
                            driver_running: state.driver_running,
                        },
                        kill_switch_blocked: shield.kill_switch_engaged,
                    },
                    interceptor_state: state,
                    last_error: Some(error_payload),
                }
            }
            Err(err) => {
                if mode.is_hot_reload() {
                    warn!("Per-app interceptor reload degraded: {err}");
                } else {
                    warn!("Per-app interceptor activation degraded: {err}");
                }
                if shield.transient_shield_engaged {
                    let has_kill_switch = ProtectionOps::has_kill_switch_rules(app_rules);
                    self.drop_transient_shield_preserving_kill_switch(
                        has_kill_switch,
                        app_rules,
                        settings,
                        module_hooks,
                    )
                    .await;
                }
                InterceptorApplyOutcome {
                    health: SessionHealth::Degraded {
                        reason: DegradedReason::InterceptorDown { driver_running: false },
                        kill_switch_blocked: shield.kill_switch_engaged,
                    },
                    interceptor_state: InterceptorState::default(),
                    last_error: Some(AppErrorPayload::from_app_error(&err)),
                }
            }
        }
    }

    async fn drop_transient_shield_preserving_kill_switch(
        &self,
        has_kill_switch: bool,
        app_rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
    ) {
        let result = if has_kill_switch {
            self.shared
                .protection
                .engage_block(app_rules, settings, module_hooks)
                .await
        } else {
            self.shared
                .protection
                .release_while_connected(app_rules, settings, module_hooks)
                .await
        };
        if let Err(err) = result {
            warn!("Failed to update transient reload shield after degradation: {err}");
        }
    }

    pub(super) async fn disconnect_locked(&self, error_override: Option<String>) -> AppResult<RuntimeStatus> {
        self.shared.live.abort_watchdog().await;

        let (settings, app_rules) = {
            let data = self.shared.config.read().await;
            (data.settings.clone(), data.app_rules.clone())
        };
        let had_protected_dns = self.shared.live.is_protected_dns_active().await;
        let module_hooks = self.shared.collect_module_hooks().await;

        // Re-engage fail-closed WFP block BEFORE tearing down Protected DNS, mihomo, or ProxiFyre.
        run_teardown(
            &self.shared,
            TeardownTrigger::UserDisconnect {
                module_reason: error_override,
            },
            &settings,
            &app_rules,
            &module_hooks,
            had_protected_dns,
            None,
        )
        .await;

        self.shared.status.emit_applying(false).await;
        Ok(self.shared.status.emit_status().await)
    }

    pub(super) async fn record_connect_error(
        &self,
        err: &AppError,
        try_engage_kill_switch: bool,
        had_protected_dns: bool,
        shield: ShieldState,
    ) {
        let (settings, app_rules) = {
            let data = self.shared.config.read().await;
            (data.settings.clone(), data.app_rules.clone())
        };
        let module_hooks = self.shared.collect_module_hooks().await;

        run_teardown(
            &self.shared,
            TeardownTrigger::ConnectErrorRollback {
                error: AppErrorPayload::from_app_error(err),
                apply_disconnected_kill_switch: try_engage_kill_switch,
                shield,
            },
            &settings,
            &app_rules,
            &module_hooks,
            had_protected_dns,
            None,
        )
        .await;
        self.shared.status.emit_status().await;
    }

    pub(super) async fn reconcile_disconnected_locked(&self) {
        if self.shared.live.is_active().await {
            return;
        }
        let (settings, app_rules) = {
            let data = self.shared.config.read().await;
            (data.settings.clone(), data.app_rules.clone())
        };
        let has_kill_switch = ProtectionOps::has_kill_switch_rules(&app_rules);
        let has_persistent = ProtectionOps::has_persistent_rules(&app_rules);
        let hooks = self.shared.collect_module_hooks().await;

        let target_warnings: Vec<Warning> = self
            .shared
            .protection
            .inspect_target_warnings(has_kill_switch || has_persistent, &app_rules, &settings, &hooks)
            .await;

        if has_kill_switch || has_persistent {
            let mode = if has_kill_switch {
                DisconnectedKillSwitchMode::RuntimeActive
            } else {
                DisconnectedKillSwitchMode::AppShutdown
            };
            match self
                .shared
                .protection
                .reconcile_disconnected(&app_rules, &settings, &hooks, mode)
                .await
            {
                Ok(blocked) => {
                    self.shared
                        .live
                        .set_kill_switch_disconnected_state(blocked, None, target_warnings)
                        .await;
                }
                Err(err) => {
                    warn!("Disconnected Kill-Switch reconcile warning: {err}");
                    self.shared
                        .live
                        .set_kill_switch_disconnected_state(
                            false,
                            Some(Warning::KillSwitchEngageFailed {
                                detail: err.to_string(),
                            }),
                            target_warnings,
                        )
                        .await;
                }
            }
        } else {
            if let Err(err) = self
                .shared
                .protection
                .release_while_connected(&app_rules, &settings, &hooks)
                .await
            {
                warn!("Disconnected Kill-Switch release warning: {err}");
            }
            self.shared
                .live
                .set_kill_switch_disconnected_state(false, None, target_warnings)
                .await;
        }
    }
}
