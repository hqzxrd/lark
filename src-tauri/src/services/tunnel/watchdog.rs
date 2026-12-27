//! Fail-closed background watchdog monitoring `mihomo` liveness and per-app interceptor health.
//!
//! Uses `try_lock_lifecycle()` so ticks never race with transitions, and engages Kill-Switch
//! before releasing NRPT or stopping `ProxiFyre` on unexpected exits.

use std::sync::Weak;
use std::time::Duration;

use lark_core::diagnostics::{AppErrorPayload, Warning};
use lark_core::session::{DegradedReason, KillSwitchStatus, TeardownTrigger};
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::infra::interceptor::InterceptorState;
use crate::services::tunnel::controller::{LifecycleGuard, TunnelController};
use crate::services::tunnel::protection::{InterceptorHealthProbe, ProtectionScope};

const WATCHDOG_TICK_INTERVAL: Duration = Duration::from_secs(3);

/// Spawns the background health watchdog for an active tunnel session.
pub(super) fn spawn_watchdog(controller: Weak<TunnelController>, initially_degraded: bool) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(WATCHDOG_TICK_INTERVAL);
        interval.tick().await;
        let mut reported_interceptor_degraded = initially_degraded;

        loop {
            interval.tick().await;

            // Stop automatically if `TunnelController` has been dropped; the temporary `Arc`
            // is released at the end of each tick before sleeping again.
            let Some(tunnel) = controller.upgrade() else {
                break;
            };

            // Never race concurrently with connect, disconnect, reconcile, or upgrade pause.
            let Some(lock) = tunnel.try_lock_lifecycle() else {
                continue;
            };

            let was_running = tunnel.live.connection_state().await.is_running();
            if !was_running {
                break;
            }
            let mihomo_alive = tunnel.live.is_running_and_alive().await;

            let (settings, has_enabled_apps) = {
                let data = tunnel.config.read().await;
                (data.settings.clone(), data.app_rules.iter().any(|rule| rule.enabled))
            };

            let probe = if has_enabled_apps {
                tunnel.protection.probe_interceptor(&settings).await
            } else {
                InterceptorHealthProbe {
                    healthy: true,
                    driver_running: false,
                }
            };

            if !mihomo_alive {
                let scope = tunnel.protection_scope().await;
                handle_exit(&lock, &tunnel, &scope).await;
                break;
            }

            if has_enabled_apps && !probe.healthy {
                if !reported_interceptor_degraded {
                    reported_interceptor_degraded = true;
                    let scope = tunnel.protection_scope().await;
                    handle_degraded(&lock, &tunnel, scope.has_kill_switch(), probe, &scope).await;
                }
            } else if reported_interceptor_degraded {
                let scope = tunnel.protection_scope().await;
                if try_recovery(
                    &lock,
                    &tunnel,
                    scope.has_enabled_apps(),
                    scope.has_kill_switch(),
                    &scope,
                )
                .await
                {
                    reported_interceptor_degraded = false;
                }
            }
        }
    })
}

async fn handle_exit(lock: &LifecycleGuard, tunnel: &TunnelController, scope: &ProtectionScope) {
    warn!("Watchdog detected mihomo process exit");
    let had_protected_dns = tunnel.live.is_protected_dns_active().await;

    // Engage Kill-Switch FIRST (before releasing Protected DNS NRPT or stopping
    // ProxiFyre) so protected apps never leak direct packets/DNS after a crash.
    tunnel
        .run_teardown(
            lock,
            TeardownTrigger::WatchdogMihomoExited,
            scope,
            had_protected_dns,
            None,
        )
        .await;
    tunnel.status.emit_status().await;
}

async fn handle_degraded(
    _lock: &LifecycleGuard,
    tunnel: &TunnelController,
    has_kill_switch: bool,
    probe: InterceptorHealthProbe,
    scope: &ProtectionScope,
) {
    warn!("Watchdog detected interceptor degradation while per-app rules are active");
    let mut kill_switch_blocked = false;
    let mut kill_switch_error_detail: Option<String> = None;
    if has_kill_switch {
        match tunnel.protection.engage(scope).await {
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

    tunnel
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
    tunnel.status.emit_status().await;
}

async fn try_recovery(
    lock: &LifecycleGuard,
    tunnel: &TunnelController,
    has_enabled_apps: bool,
    has_kill_switch: bool,
    scope: &ProtectionScope,
) -> bool {
    let recovered_state = if has_enabled_apps {
        let Some(state) = reapply(lock, tunnel, scope).await else {
            return false;
        };
        Some(state)
    } else {
        None
    };

    let need_kill_switch_release = has_kill_switch || tunnel.live.is_kill_switch_blocked().await;
    if need_kill_switch_release {
        if let Err(err) = tunnel.protection.release(scope).await {
            warn!("Watchdog could not release dynamic Kill-Switch after interceptor recovery: {err}");
            tunnel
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
            tunnel.status.emit_status().await;
            return false;
        }
    }

    info!("Watchdog detected ProxiFyre interceptor recovery; restoring Connected state");
    tunnel.live.recover(Some(recovered_state.unwrap_or_default())).await;
    tunnel.status.emit_status().await;
    true
}

async fn reapply(
    _lock: &LifecycleGuard,
    tunnel: &TunnelController,
    scope: &ProtectionScope,
) -> Option<InterceptorState> {
    let Some(context) = tunnel.live.session_context().await else {
        warn!("Watchdog cannot re-apply ProxiFyre config without active session ports/password; staying Degraded");
        return None;
    };

    let apply_result = tunnel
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
            let kill_switch_blocked = tunnel.live.is_kill_switch_blocked().await;
            tunnel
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
            let kill_switch_blocked = tunnel.live.is_kill_switch_blocked().await;
            tunnel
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
