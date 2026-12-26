//! Kill-Switch stays fail-closed across shield failures and interceptor degradation.

use lark_core::diagnostics::{AppErrorPayload, Warning};
use lark_core::error::{AppError, AppResult};
use lark_core::models::{ConnectionState, RuntimeStatus};
use lark_core::session::{DegradedReason, KillSwitchStatus, SessionHealth, ShieldState, TeardownTrigger};
use tracing::warn;

use crate::infra::interceptor::InterceptorState;
use crate::services::tunnel::controller::TunnelController;
use crate::services::tunnel::protection::{DisconnectedKillSwitchMode, ProtectionScope};
use crate::services::tunnel::shared::LifecycleGuard;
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

    fn release_on_healthy(self, shield_active: bool) -> bool {
        match self {
            Self::Connect => shield_active,
            Self::HotReload {
                previous_kill_switch_blocked,
                ..
            } => shield_active || previous_kill_switch_blocked,
        }
    }

    fn release_without_apps(self, shield_active: bool) -> bool {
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
    /// `None` preserves the previous interceptor state during hot reload.
    pub(super) interceptor_state_update: Option<InterceptorState>,
}

impl InterceptorApplyOutcome {
    pub(super) fn healthy(state: InterceptorState) -> Self {
        Self {
            health: SessionHealth::Healthy,
            interceptor_state: state,
            last_error: None,
            interceptor_state_update: None,
        }
    }

    pub(super) fn degraded(
        reason: DegradedReason,
        kill_switch_blocked: bool,
        state: InterceptorState,
        error: AppErrorPayload,
    ) -> Self {
        Self {
            health: SessionHealth::Degraded {
                reason,
                kill_switch_blocked,
            },
            interceptor_state: state,
            last_error: Some(error),
            interceptor_state_update: None,
        }
    }
}

impl TunnelController {
    pub(super) async fn respawn_watchdog(&self, _lock: &LifecycleGuard, initially_degraded: bool) {
        let handle = watchdog::spawn_watchdog(self.shared.clone(), initially_degraded);
        self.shared.live.replace_watchdog(handle).await;
    }

    pub(super) async fn engage_shield(
        &self,
        lock: &LifecycleGuard,
        scope: &ProtectionScope,
        begin: BeginConnectOutcome,
        previous_protected_dns: bool,
        initial_shield: ShieldState,
    ) -> AppResult<ShieldState> {
        let has_kill_switch = scope.has_kill_switch();
        let has_enabled_apps = scope.has_enabled_apps();

        if !(has_kill_switch || (begin.was_already_active && has_enabled_apps)) {
            if let Err(err) = self.shared.protection.release(scope).await {
                warn!("Could not release stale Kill-Switch block on connect: {err}");
            }
            let shield = ShieldState::default();
            self.shared.live.set_shield(shield, None).await;
            return Ok(shield);
        }

        let use_reload_shield = begin.was_already_active && has_enabled_apps;
        // Reuse an already-engaged shield handed off from hot-reload fallback so we never
        // drop or spuriously fail protection during cold restart.
        if initial_shield.is_any_engaged()
            && (!has_kill_switch || initial_shield.kill_switch_engaged)
            && (!use_reload_shield || initial_shield.transient_shield_engaged)
        {
            self.shared.live.set_shield(initial_shield, None).await;
            return Ok(initial_shield);
        }

        let result = if use_reload_shield {
            self.shared.protection.engage_shield(scope).await
        } else {
            self.shared.protection.engage(scope).await.map(|()| false)
        };

        match result {
            Ok(transient_shield_engaged) => {
                let shield = ShieldState {
                    kill_switch_engaged: has_kill_switch,
                    transient_shield_engaged: transient_shield_engaged || initial_shield.transient_shield_engaged,
                };
                self.shared.live.set_shield(shield, None).await;
                Ok(shield)
            }
            Err(err) => {
                let kill_switch_warning = has_kill_switch.then(|| Warning::KillSwitchEngageFailed {
                    detail: err.to_string(),
                });
                let preserved_live = self
                    .shared
                    .live
                    .rollback_shield(
                        AppErrorPayload::from_app_error(&err),
                        KillSwitchStatus {
                            blocked: initial_shield.kill_switch_engaged,
                            warning: kill_switch_warning,
                        },
                    )
                    .await;
                if preserved_live {
                    warn!(
                        "Pre-reload Kill-Switch shield failed while active tunnel is still running; preserving live session fail-closed: {err}"
                    );
                    self.respawn_watchdog(
                        lock,
                        has_enabled_apps && begin.previous_state == ConnectionState::Degraded,
                    )
                    .await;
                    self.shared.status.emit_status().await;
                    return Err(err);
                }

                warn!("Pre-connect Kill-Switch engagement failed, aborting connect fail-closed: {err}");
                self.record_error(
                    lock,
                    &err,
                    use_reload_shield && has_kill_switch,
                    previous_protected_dns,
                    initial_shield,
                    scope,
                )
                .await;
                Err(err)
            }
        }
    }

    pub(super) async fn apply_protection(
        &self,
        lock: &LifecycleGuard,
        scope: &ProtectionScope,
        ports: &SessionPorts,
        shield: ShieldState,
        mode: InterceptorApplyMode,
    ) -> InterceptorApplyOutcome {
        let has_enabled_apps = scope.has_enabled_apps();
        let shield_active = shield.is_any_engaged();

        if !has_enabled_apps {
            self.shared.protection.stop_interceptor(scope.settings()).await;
            if mode.release_without_apps(shield_active) {
                if let Err(err) = self.shared.protection.release(scope).await {
                    warn!("Could not release Kill-Switch block when no apps are enabled: {err}");
                }
            }
            return InterceptorApplyOutcome::healthy(InterceptorState::default());
        }

        let apply_result = self
            .shared
            .protection
            .apply_interceptor(
                scope,
                ports.app_standard_port,
                ports.app_strict_port,
                &ports.session_password,
            )
            .await;

        match apply_result {
            Ok(state) if state.active && state.driver_running => {
                if !mode.release_on_healthy(shield_active) {
                    return InterceptorApplyOutcome::healthy(state);
                }
                match self.shared.protection.release(scope).await {
                    Ok(()) => InterceptorApplyOutcome::healthy(state),
                    Err(err) => {
                        let context = if mode.is_hot_reload() {
                            "after hot-reload"
                        } else {
                            "after connect"
                        };
                        warn!("Failed to release dynamic Kill-Switch block {context}: {err}");
                        InterceptorApplyOutcome::degraded(
                            DegradedReason::KillSwitchReleaseFailed {
                                detail: err.to_string(),
                            },
                            shield.kill_switch_engaged,
                            state,
                            AppErrorPayload::from_app_error(&err),
                        )
                    }
                }
            }
            Ok(state) => {
                if shield.transient_shield_engaged {
                    self.reconcile_shield(lock, scope).await;
                }
                let error_payload = if !state.driver_running {
                    AppErrorPayload::NdisrdNotActive
                } else {
                    AppErrorPayload::ProxifyreNotActive
                };
                InterceptorApplyOutcome::degraded(
                    DegradedReason::InterceptorDown {
                        driver_running: state.driver_running,
                    },
                    shield.kill_switch_engaged,
                    state,
                    error_payload,
                )
            }
            Err(err) => {
                if mode.is_hot_reload() {
                    warn!("Per-app interceptor reload degraded: {err}");
                } else {
                    warn!("Per-app interceptor activation degraded: {err}");
                }
                if shield.transient_shield_engaged {
                    self.reconcile_shield(lock, scope).await;
                }
                InterceptorApplyOutcome::degraded(
                    DegradedReason::InterceptorDown { driver_running: false },
                    shield.kill_switch_engaged,
                    InterceptorState::default(),
                    AppErrorPayload::from_app_error(&err),
                )
            }
        }
    }

    async fn reconcile_shield(&self, _lock: &LifecycleGuard, scope: &ProtectionScope) {
        let result = if scope.has_kill_switch() {
            self.shared.protection.engage(scope).await
        } else {
            self.shared.protection.release(scope).await
        };
        if let Err(err) = result {
            warn!("Failed to update transient reload shield after degradation: {err}");
        }
    }

    pub(super) async fn teardown_session(
        &self,
        lock: &LifecycleGuard,
        error_override: Option<String>,
    ) -> AppResult<RuntimeStatus> {
        self.shared.live.abort_watchdog().await;

        let scope = self.shared.protection_scope().await;
        let had_protected_dns = self.shared.live.is_protected_dns_active().await;

        // Re-engage fail-closed WFP block BEFORE tearing down Protected DNS, mihomo, or ProxiFyre.
        run_teardown(
            lock,
            &self.shared,
            TeardownTrigger::UserDisconnect {
                module_reason: error_override,
            },
            &scope,
            had_protected_dns,
            None,
        )
        .await;

        self.shared.status.emit_applying(false).await;
        Ok(self.shared.status.emit_status().await)
    }

    pub(super) async fn record_error(
        &self,
        lock: &LifecycleGuard,
        err: &AppError,
        try_engage_kill_switch: bool,
        had_protected_dns: bool,
        shield: ShieldState,
        scope: &ProtectionScope,
    ) {
        run_teardown(
            lock,
            &self.shared,
            TeardownTrigger::ConnectErrorRollback {
                error: AppErrorPayload::from_app_error(err),
                apply_disconnected_kill_switch: try_engage_kill_switch,
                shield,
            },
            scope,
            had_protected_dns,
            None,
        )
        .await;
        self.shared.status.emit_status().await;
    }

    pub(super) async fn reconcile_idle(&self, _lock: &LifecycleGuard) {
        if self.shared.live.is_active().await {
            return;
        }
        let scope = self.shared.protection_scope().await;
        let has_kill_switch = scope.has_kill_switch();
        let has_persistent = scope.has_persistent();

        let target_warnings: Vec<Warning> = self
            .shared
            .protection
            .target_warnings(has_kill_switch || has_persistent, &scope)
            .await;

        if has_kill_switch || has_persistent {
            let mode = if has_kill_switch {
                DisconnectedKillSwitchMode::RuntimeActive
            } else {
                DisconnectedKillSwitchMode::AppShutdown
            };
            match self.shared.protection.reconcile_idle(&scope, mode).await {
                Ok(blocked) => {
                    self.shared
                        .live
                        .set_idle_kill_switch(KillSwitchStatus { blocked, warning: None }, target_warnings)
                        .await;
                }
                Err(err) => {
                    warn!("Disconnected Kill-Switch reconcile warning: {err}");
                    self.shared
                        .live
                        .set_idle_kill_switch(
                            KillSwitchStatus {
                                blocked: false,
                                warning: Some(Warning::KillSwitchEngageFailed {
                                    detail: err.to_string(),
                                }),
                            },
                            target_warnings,
                        )
                        .await;
                }
            }
        } else {
            if let Err(err) = self.shared.protection.release(&scope).await {
                warn!("Disconnected Kill-Switch release warning: {err}");
            }
            self.shared
                .live
                .set_idle_kill_switch(KillSwitchStatus::default(), target_warnings)
                .await;
        }
    }
}
