//! Fail-closed background watchdog monitoring `mihomo` liveness and per-app interceptor health.
//!
//! Uses `try_lock_lifecycle()` so ticks never race with transitions, and engages Kill-Switch
//! before releasing NRPT or stopping `ProxiFyre` on unexpected exits.

use std::time::Duration;

use lark_core::diagnostics::{AppErrorPayload, Warning};
use lark_core::session::{DegradedReason, KillSwitchStatus, TeardownTrigger};
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::infra::interceptor::InterceptorState;
use crate::services::tunnel::protection::{InterceptorHealthProbe, ProtectionScope};
use crate::services::tunnel::shared::{LifecycleGuard, TunnelShared};
use crate::services::tunnel::teardown::run_teardown;

const WATCHDOG_TICK_INTERVAL: Duration = Duration::from_secs(3);

/// Spawns the background health watchdog for an active tunnel session.
pub(super) fn spawn_watchdog(shared: TunnelShared, initially_degraded: bool) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(WATCHDOG_TICK_INTERVAL);
        interval.tick().await;
        let mut reported_interceptor_degraded = initially_degraded;

        loop {
            interval.tick().await;

            // Never race concurrently with connect, disconnect, reconcile, or upgrade pause.
            let Some(lock) = shared.try_lock_lifecycle() else {
                continue;
            };

            let was_running = shared.live.connection_state().await.is_running();
            if !was_running {
                break;
            }
            let mihomo_alive = shared.live.is_running_and_alive().await;

            let scope = shared.protection_scope().await;
            let has_kill_switch = scope.has_kill_switch();
            let has_enabled_apps = scope.has_enabled_apps();

            let probe = if has_enabled_apps {
                shared.protection.probe_interceptor(scope.settings()).await
            } else {
                InterceptorHealthProbe {
                    healthy: true,
                    driver_running: false,
                }
            };

            if !mihomo_alive {
                handle_exit(&lock, &shared, &scope).await;
                break;
            }

            if has_enabled_apps && !probe.healthy {
                if !reported_interceptor_degraded {
                    reported_interceptor_degraded = true;
                    handle_degraded(&lock, &shared, has_kill_switch, probe, &scope).await;
                }
            } else if reported_interceptor_degraded
                && try_recovery(&lock, &shared, has_enabled_apps, has_kill_switch, &scope).await
            {
                reported_interceptor_degraded = false;
            }
        }
    })
}

async fn handle_exit(lock: &LifecycleGuard, shared: &TunnelShared, scope: &ProtectionScope) {
    warn!("Watchdog detected mihomo process exit");
    let had_protected_dns = shared.live.is_protected_dns_active().await;

    // Engage Kill-Switch FIRST (before releasing Protected DNS NRPT or stopping
    // ProxiFyre) so protected apps never leak direct packets/DNS after a crash.
    run_teardown(
        lock,
        shared,
        TeardownTrigger::WatchdogMihomoExited,
        scope,
        had_protected_dns,
        None,
    )
    .await;
    shared.status.emit_status().await;
}

async fn handle_degraded(
    _lock: &LifecycleGuard,
    shared: &TunnelShared,
    has_kill_switch: bool,
    probe: InterceptorHealthProbe,
    scope: &ProtectionScope,
) {
    warn!("Watchdog detected interceptor degradation while per-app rules are active");
    let mut kill_switch_blocked = false;
    let mut kill_switch_error_detail: Option<String> = None;
    if has_kill_switch {
        match shared.protection.engage(scope).await {
            Ok(()) => kill_switch_blocked = true,
            Err(err) => {
                warn!("Watchdog Kill-Switch engage failed: {err}");
                kill_switch_error_detail = Some(err.to_string());
            }
        }
    }

    let kill_switch_warning = if has_kill_switch && !kill_switch_blocked {
        Some(Warning::KillSwitchEngageFailed {
            detail: kill_switch_error_detail
                .clone()
                .unwrap_or_else(|| "unknown error".to_string()),
        })
    } else {
        None
    };
    let last_error = AppErrorPayload::WatchdogInterceptorStopped {
        kill_switch_failed: has_kill_switch && !kill_switch_blocked,
        detail: kill_switch_error_detail,
    };
    let reason = DegradedReason::InterceptorDown {
        driver_running: probe.driver_running,
    };
    let degraded_state = InterceptorState {
        active: false,
        driver_running: probe.driver_running,
        ..InterceptorState::default()
    };

    shared
        .live
        .degrade(
            reason,
            KillSwitchStatus {
                blocked: kill_switch_blocked,
                warning: kill_switch_warning,
            },
            Some(last_error),
            Some(degraded_state),
        )
        .await;
    shared.status.emit_status().await;
}

async fn try_recovery(
    lock: &LifecycleGuard,
    shared: &TunnelShared,
    has_enabled_apps: bool,
    has_kill_switch: bool,
    scope: &ProtectionScope,
) -> bool {
    let recovered_state = if has_enabled_apps {
        let Some(state) = reapply(lock, shared, scope).await else {
            return false;
        };
        Some(state)
    } else {
        None
    };

    let need_kill_switch_release = has_kill_switch || shared.live.is_kill_switch_blocked().await;
    if need_kill_switch_release {
        if let Err(err) = shared.protection.release(scope).await {
            warn!("Watchdog could not release dynamic Kill-Switch after interceptor recovery: {err}");
            shared
                .live
                .degrade(
                    DegradedReason::KillSwitchReleaseFailed {
                        detail: err.to_string(),
                    },
                    KillSwitchStatus {
                        blocked: true,
                        warning: None,
                    },
                    Some(AppErrorPayload::from_app_error(&err)),
                    recovered_state,
                )
                .await;
            shared.status.emit_status().await;
            return false;
        }
    }

    info!("Watchdog detected ProxiFyre interceptor recovery; restoring Connected state");
    shared.live.recover(Some(recovered_state.unwrap_or_default())).await;
    shared.status.emit_status().await;
    true
}

async fn reapply(_lock: &LifecycleGuard, shared: &TunnelShared, scope: &ProtectionScope) -> Option<InterceptorState> {
    let Some(context) = shared.live.session_context().await else {
        warn!("Watchdog cannot re-apply ProxiFyre config without active session ports/password; staying Degraded");
        return None;
    };

    let apply_result = shared
        .protection
        .apply_interceptor(
            scope,
            context.ports.app_standard_port,
            context.ports.app_strict_port,
            &context.ports.session_password,
        )
        .await;

    match apply_result {
        Ok(state) if state.active && state.driver_running => Some(state),
        Ok(state) => {
            warn!(
                "Watchdog ProxiFyre re-apply remained inactive (active={}, driver_running={}); staying Degraded",
                state.active, state.driver_running
            );
            let driver_running = state.driver_running;
            let kill_switch_blocked = shared.live.is_kill_switch_blocked().await;
            shared
                .live
                .degrade(
                    DegradedReason::InterceptorDown { driver_running },
                    KillSwitchStatus {
                        blocked: kill_switch_blocked,
                        warning: None,
                    },
                    None,
                    Some(state),
                )
                .await;
            None
        }
        Err(err) => {
            warn!("Watchdog ProxiFyre re-apply failed during recovery; staying Degraded: {err}");
            let kill_switch_blocked = shared.live.is_kill_switch_blocked().await;
            shared
                .live
                .degrade(
                    DegradedReason::InterceptorDown { driver_running: false },
                    KillSwitchStatus {
                        blocked: kill_switch_blocked,
                        warning: None,
                    },
                    Some(AppErrorPayload::from_app_error(&err)),
                    None,
                )
                .await;
            None
        }
    }
}
