//! Transactional pause and resume helpers for in-place component binary upgrades.
//!
//! Holds `TunnelController::lifecycle_lock` across `mihomo` or `ProxiFyre` binary swaps and
//! engages Kill-Switch fail-closed before stopping the targeted component.

use std::sync::Arc;

use lark_core::error::AppResult;
use lark_core::models::{AppSettings, ConnectionState};
use lark_core::session::{ShieldState, TeardownTrigger};
use tokio::sync::OwnedMutexGuard;

use crate::services::tunnel::connect::SessionLauncher;
use crate::services::tunnel::protection::ProtectionOps;
use crate::services::tunnel::reload_gate::ReloadGate;
use crate::services::tunnel::shared::TunnelShared;
use crate::services::tunnel::shield::ShieldCoordinator;
use crate::services::tunnel::teardown::{run_teardown, TeardownResult};

/// Component whose upgrade requires pausing live tunnel supervision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradePauseKind {
    Mihomo,
    Proxifyre,
}

/// Transactional pause token holding `lifecycle_lock` across a component binary swap/install.
#[derive(Debug)]
pub struct UpgradeSessionPause {
    kind: UpgradePauseKind,
    was_active: bool,
    was_degraded: bool,
    had_kill_switch: bool,
    has_enabled_apps: bool,
    settings: AppSettings,
    _lifecycle_guard: OwnedMutexGuard<()>,
}

/// Coordinates transactional pause and resume around in-place binary upgrades.
#[derive(Clone)]
pub(super) struct UpgradeCoordinator {
    shared: TunnelShared,
    shield: ShieldCoordinator,
    launcher: SessionLauncher,
    reload_gate: ReloadGate,
}

impl UpgradeCoordinator {
    pub(super) fn new(
        shared: TunnelShared,
        shield: ShieldCoordinator,
        launcher: SessionLauncher,
        reload_gate: ReloadGate,
    ) -> Self {
        Self {
            shared,
            shield,
            launcher,
            reload_gate,
        }
    }

    /// Acquires `lifecycle_lock`, pauses watchdog, engages Kill-Switch fail-closed, and stops
    /// the targeted component before an in-place upgrade runs.
    pub(super) async fn pause_for_component_upgrade(&self, kind: UpgradePauseKind) -> AppResult<UpgradeSessionPause> {
        self.reload_gate.cancel_pending();
        let lifecycle_guard = Arc::clone(&self.shared.lifecycle_lock).lock_owned().await;
        self.shared.live.abort_watchdog().await;

        let conn_state = self.shared.live.connection_state().await;
        let was_active = conn_state.is_running();
        let was_degraded = conn_state == ConnectionState::Degraded;
        let (settings, app_rules) = {
            let data = self.shared.config.read().await;
            (data.settings.clone(), data.app_rules.clone())
        };
        let has_kill_switch = ProtectionOps::has_kill_switch_rules(&app_rules);
        let has_enabled_apps = app_rules.iter().any(|rule| rule.enabled);
        let had_protected_dns = self.shared.live.is_protected_dns_active().await;
        let module_hooks = self.shared.collect_module_hooks().await;

        let trigger = match kind {
            UpgradePauseKind::Mihomo => TeardownTrigger::UpgradePauseMihomo {
                session_was_active: was_active,
            },
            UpgradePauseKind::Proxifyre => TeardownTrigger::UpgradePauseProxifyre,
        };

        // Engage Kill-Switch BEFORE stopping mihomo or ProxiFyre; the plan aborts immediately on
        // Kill-Switch failure so live components are never stopped unprotected.
        if let TeardownResult::AbortedOnKillSwitch(err) = run_teardown(
            &self.shared,
            trigger,
            &settings,
            &app_rules,
            &module_hooks,
            had_protected_dns,
            None,
        )
        .await
        {
            if was_active {
                self.shield.respawn_watchdog(has_enabled_apps && was_degraded).await;
            }
            return Err(err);
        }

        Ok(UpgradeSessionPause {
            kind,
            was_active,
            was_degraded,
            had_kill_switch: has_kill_switch,
            has_enabled_apps,
            settings,
            _lifecycle_guard: lifecycle_guard,
        })
    }

    /// Completes a transactional component upgrade pause, reconnecting active sessions or
    /// reconciling disconnected Kill-Switch state before releasing `lifecycle_lock`.
    pub(super) async fn resume_after_component_upgrade(&self, pause: UpgradeSessionPause) -> AppResult<bool> {
        let UpgradeSessionPause {
            kind,
            was_active,
            was_degraded,
            had_kill_switch,
            has_enabled_apps,
            settings,
            _lifecycle_guard,
        } = pause;

        if kind == UpgradePauseKind::Proxifyre {
            // Re-enforce Manual start type after MSI/setup completes.
            self.shared.protection.stop_interceptor(&settings).await;
        }

        let reconnected = match kind {
            UpgradePauseKind::Mihomo => {
                if was_active {
                    let inputs = self.shared.config.resolve_connect_inputs().await?;
                    self.launcher
                        .cold_connect_locked(inputs, ShieldState::default())
                        .await?;
                    true
                } else {
                    if !had_kill_switch {
                        self.shield.reconcile_disconnected_locked().await;
                    }
                    self.shared.status.emit_status().await;
                    false
                }
            }
            UpgradePauseKind::Proxifyre => {
                if was_active && (has_enabled_apps || !self.shared.live.is_running_and_alive().await) {
                    let inputs = self.shared.config.resolve_connect_inputs().await?;
                    self.launcher
                        .cold_connect_locked(inputs, ShieldState::default())
                        .await?;
                    true
                } else if was_active {
                    self.shield.respawn_watchdog(was_degraded).await;
                    self.shared.status.emit_status().await;
                    false
                } else {
                    if !had_kill_switch {
                        self.shield.reconcile_disconnected_locked().await;
                    }
                    self.shared.status.emit_status().await;
                    false
                }
            }
        };

        Ok(reconnected)
    }
}
