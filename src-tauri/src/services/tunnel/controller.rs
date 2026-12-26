//! Serialized VPN tunnel lifecycle controller driven by `lark_core::session::plan_transition`.
//!
//! Owns the public lifecycle API, background reload debouncing, and the network adapter watcher;
//! delegates fail-closed shielding, cold launch, transition planning, and transactional upgrade
//! pauses to dedicated coordinator structs (`ShieldCoordinator`, `SessionLauncher`,
//! `ReconcileCoordinator`, `UpgradeCoordinator`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::Duration;

use lark_core::config_generator::is_loopback_server;
use lark_core::error::AppResult;
use lark_core::models::{ConnectionState, EnrichedConnection, ProfileId, RuntimeStatus};
use lark_core::session::{evaluate_adapter_drift, AdapterDriftInput, TeardownTrigger, TransitionTrigger};
use tracing::{info, warn};

use crate::infra::network::NetworkChangeWatcher;
use crate::modules::ModuleRegistry;
use crate::services::blocking::is_isolated_test_mode;
use crate::services::config::{probe_mihomo_version_for_settings, ConfigStore, MihomoVersionCache};
use crate::services::events::{EventSinkSlot, RuntimeEventSink};
use crate::services::service::ServiceSupervisor;
use crate::services::status::StatusService;
use crate::services::tunnel::adapters::probe_network_adapters;
use crate::services::tunnel::connect::SessionLauncher;
use crate::services::tunnel::latency;
use crate::services::tunnel::protection::ProtectionOps;
use crate::services::tunnel::reconcile::ReconcileCoordinator;
use crate::services::tunnel::reload_gate::ReloadGate;
use crate::services::tunnel::shared::TunnelShared;
use crate::services::tunnel::shield::ShieldCoordinator;
use crate::services::tunnel::state::LiveRuntime;
use crate::services::tunnel::teardown::run_teardown;
use crate::services::tunnel::upgrade::{UpgradeCoordinator, UpgradePauseKind, UpgradeSessionPause};
use crate::sync::{MutexExt, RwLockExt};

const DEBOUNCE_HOT_RELOAD_MS: u64 = 150;

/// Dependencies injected into [`TunnelController::new`].
pub(crate) struct TunnelDeps {
    pub config: Arc<ConfigStore>,
    pub live: Arc<LiveRuntime>,
    pub mihomo_version_cache: Arc<MihomoVersionCache>,
    pub service_supervisor: Arc<ServiceSupervisor>,
    pub modules: Arc<ModuleRegistry>,
    pub status: Arc<StatusService>,
    pub event_sink: Arc<EventSinkSlot>,
    pub protection: ProtectionOps,
}

/// Controls whether a debounced background reload reconciles Kill-Switch when disconnected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdleKillSwitchPolicy {
    Reconcile,
    Skip,
}

/// Orchestrates all VPN tunnel transitions under a single async lifecycle mutex.
pub struct TunnelController {
    weak_self: Weak<Self>,
    shared: TunnelShared,
    shield: ShieldCoordinator,
    reconciler: ReconcileCoordinator,
    upgrader: UpgradeCoordinator,
    reload_gate: ReloadGate,
    network_watcher: StdMutex<Option<NetworkChangeWatcher>>,
}

impl TunnelController {
    pub(crate) fn new(deps: TunnelDeps) -> Arc<Self> {
        let shared = TunnelShared::new(deps);
        let shield = ShieldCoordinator::new(shared.clone());
        let launcher = SessionLauncher::new(shared.clone(), shield.clone());
        let reconciler = ReconcileCoordinator::new(shared.clone(), shield.clone(), launcher.clone());
        let reload_gate = ReloadGate::new();
        let upgrader = UpgradeCoordinator::new(shared.clone(), shield.clone(), launcher, reload_gate.clone());
        Arc::new_cyclic(|weak| Self {
            weak_self: weak.clone(),
            shared,
            shield,
            reconciler,
            upgrader,
            reload_gate,
            network_watcher: StdMutex::new(None),
        })
    }

    /// Registers the shell event sink, starts the network adapter watcher, probes the initial
    /// `mihomo` version, reconciles startup Kill-Switch rules, and emits initial status.
    pub async fn attach_event_sink(self: &Arc<Self>, sink: Arc<dyn RuntimeEventSink>) {
        self.shared.capture_current_runtime_handle();
        self.shared.event_sink.set(sink).await;
        self.start_network_watcher_if_needed();

        let this = Arc::clone(self);
        self.shared.spawn_tracked(async move {
            this.probe_initial_mihomo_version_if_missing().await;
            this.reconcile_startup_kill_switch().await;
            this.shared.status.emit_status().await;
        });
    }

    pub async fn connect(self: &Arc<Self>) -> AppResult<RuntimeStatus> {
        self.reload_gate.cancel_pending();
        let _lifecycle_guard = self.shared.lifecycle_lock.lock().await;
        let result = self.reconciler.reconcile_locked(TransitionTrigger::Connect).await;
        self.shared.status.emit_applying(false).await;
        result
    }

    pub async fn disconnect(&self) -> AppResult<RuntimeStatus> {
        self.reload_gate.cancel_pending();
        let _lifecycle_guard = self.shared.lifecycle_lock.lock().await;
        self.shield.disconnect_locked(None).await
    }

    pub async fn switch_profile(self: &Arc<Self>, profile_id: &ProfileId) -> AppResult<RuntimeStatus> {
        self.reload_gate.cancel_pending();
        let _lifecycle_guard = self.shared.lifecycle_lock.lock().await;
        let result = self.reconciler.switch_profile_locked(profile_id).await;
        self.shared.status.emit_applying(false).await;
        result
    }

    pub fn schedule_background_reload(self: &Arc<Self>, reason: &'static str) {
        info!("Scheduling background VPN reload ({reason})");
        self.schedule_background_reload_debounced(DEBOUNCE_HOT_RELOAD_MS, IdleKillSwitchPolicy::Skip);
    }

    pub fn schedule_background_reload_debounced(
        self: &Arc<Self>,
        debounce_ms: u64,
        idle_kill_switch: IdleKillSwitchPolicy,
    ) {
        self.schedule_background_reload_with_trigger(debounce_ms, idle_kill_switch, TransitionTrigger::ConfigChanged);
    }

    fn schedule_background_reload_with_trigger(
        self: &Arc<Self>,
        debounce_ms: u64,
        idle_kill_switch: IdleKillSwitchPolicy,
        trigger: TransitionTrigger,
    ) {
        let generation = self.reload_gate.advance();
        let this = Arc::clone(self);

        self.shared.spawn_tracked(async move {
            let initially_active = this.shared.live.is_active().await;
            if initially_active {
                this.shared.status.emit_applying(true).await;
            }
            if debounce_ms > 0 {
                tokio::time::sleep(Duration::from_millis(debounce_ms)).await;
            }

            if !this.reload_gate.is_current(generation) {
                return;
            }

            if !this.shared.live.is_active().await {
                if idle_kill_switch == IdleKillSwitchPolicy::Reconcile {
                    this.reconcile_disconnected_kill_switch().await;
                }
                if this.reload_gate.is_current(generation) {
                    this.shared.status.emit_applying(false).await;
                }
                this.shared.status.emit_status().await;
                return;
            }

            if !initially_active {
                this.shared.status.emit_applying(true).await;
            }

            if let Err(err) = this.reconnect_if_active(trigger).await {
                warn!("Background reload error: {err}");
            }

            if this.reload_gate.is_current(generation) {
                this.shared.status.emit_applying(false).await;
            }
        });
    }

    pub async fn reconnect_if_active(self: &Arc<Self>, trigger: TransitionTrigger) -> AppResult<bool> {
        let _lifecycle_guard = self.shared.lifecycle_lock.lock().await;
        if !self.shared.live.is_active().await {
            return Ok(false);
        }
        self.reconciler.reconcile_locked(trigger).await?;
        Ok(true)
    }

    pub fn request_safety_disconnect(self: &Arc<Self>, reason: String) {
        self.reload_gate.cancel_pending();
        let this = Arc::clone(self);
        self.shared.spawn_tracked(async move {
            this.reload_gate.cancel_pending();
            let _lifecycle_guard = this.shared.lifecycle_lock.lock().await;
            if !this.shared.live.is_active().await {
                return;
            }
            warn!("Module triggered safety disconnect: {reason}");
            if let Err(err) = this.shield.disconnect_locked(Some(reason)).await {
                warn!("Module safety disconnect error: {err}");
            }
        });
    }

    pub fn cancel_pending_reloads(&self) {
        self.reload_gate.cancel_pending();
    }

    pub async fn reconcile_disconnected_kill_switch(&self) {
        let _lifecycle_guard = self.shared.lifecycle_lock.lock().await;
        self.shield.reconcile_disconnected_locked().await;
    }

    /// Reconciles disconnected Kill-Switch state (clearing stale startup/service warnings
    /// and re-engaging fail-closed rules) or recovers a degraded/service-blocked active session
    /// after `lark-service` is installed or reinstalled.
    pub async fn reconcile_after_service_install(&self, service_connected: bool) {
        let _lifecycle_guard = self.shared.lifecycle_lock.lock().await;
        if !self.shared.live.is_active().await {
            self.reload_gate.cancel_pending();
            self.shield.reconcile_disconnected_locked().await;
            if service_connected {
                self.shared.live.clear_idle_error().await;
            }
            return;
        }
        if service_connected && self.shared.live.needs_service_recovery().await {
            self.reload_gate.cancel_pending();
            if let Err(err) = self.reconciler.reconcile_locked(TransitionTrigger::Connect).await {
                warn!("Post-service-install tunnel recovery warning: {err}");
            }
            self.shared.status.emit_applying(false).await;
        }
    }

    pub async fn pause_for_component_upgrade(&self, kind: UpgradePauseKind) -> AppResult<UpgradeSessionPause> {
        self.upgrader.pause_for_component_upgrade(kind).await
    }

    pub async fn resume_after_component_upgrade(&self, pause: UpgradeSessionPause) -> AppResult<bool> {
        self.upgrader.resume_after_component_upgrade(pause).await
    }

    pub async fn test_profile_delay(&self, profile_id: &ProfileId) -> AppResult<Option<u32>> {
        latency::test_profile_delay(&self.shared, profile_id).await
    }

    pub(crate) async fn is_active_session_for(&self, profile_id: &ProfileId) -> bool {
        self.shared.live.is_active_session_for(profile_id).await
    }

    pub async fn test_all_delays(&self) -> AppResult<HashMap<ProfileId, Option<u32>>> {
        latency::test_all_delays(&self.shared).await
    }

    pub async fn list_connections(&self) -> AppResult<Vec<EnrichedConnection>> {
        if let Some(client) = self.shared.live.mihomo_client().await {
            let cache = self.shared.config.app_rules_light_cache();
            let rules = cache.read_unpoisoned().clone();
            client.list_connections(&rules).await
        } else {
            Ok(Vec::new())
        }
    }

    pub async fn close_connection(&self, id: &str) -> AppResult<()> {
        if let Some(client) = self.shared.live.mihomo_client().await {
            client.close_connection(id).await?;
        }
        Ok(())
    }

    pub async fn close_all_connections(&self) -> AppResult<()> {
        if let Some(client) = self.shared.live.mihomo_client().await {
            client.close_all_connections().await?;
        }
        Ok(())
    }

    pub async fn get_logs(&self) -> Vec<String> {
        self.shared.live.recent_logs().await
    }

    pub async fn connection_state(&self) -> ConnectionState {
        self.shared.live.connection_state().await
    }

    pub async fn is_running_and_alive(&self) -> bool {
        self.shared.live.is_running_and_alive().await
    }

    pub async fn clear_idle_error(&self) {
        self.shared.live.clear_idle_error().await;
    }

    pub(crate) fn spawn_async<F>(&self, future: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.shared.spawn_tracked(future);
    }

    pub async fn shutdown(&self) {
        let watcher = self.network_watcher.lock_unpoisoned().take();
        if let Some(mut watcher) = watcher {
            if let Err(err) = tokio::task::spawn_blocking(move || watcher.stop()).await {
                warn!("Network watcher stop worker failed: {err}");
            }
        }
        self.reload_gate.cancel_pending();
        let _lifecycle_guard = self.shared.lifecycle_lock.lock().await;
        // Abort only after acquiring the lock: an in-flight transition must finish so applied
        // NRPT/WFP state is recorded in `LiveRuntime` and torn down below; remaining tasks are
        // parked on the lock or debounce sleep, which are safe cancellation points.
        self.shared.abort_background_tasks();
        self.shared.live.abort_watchdog().await;

        let (settings, app_rules) = {
            let data = self.shared.config.read().await;
            (data.settings.clone(), data.app_rules.clone())
        };
        let module_hooks = self.shared.collect_module_hooks().await;
        let had_protected_dns = self.shared.live.is_protected_dns_active().await;

        // Apply persistent Kill-Switch policy BEFORE tearing down Protected DNS, mihomo, or ProxiFyre.
        run_teardown(
            &self.shared,
            TeardownTrigger::AppShutdown,
            &settings,
            &app_rules,
            &module_hooks,
            had_protected_dns,
            None,
        )
        .await;
    }

    async fn handle_network_change_event(self: &Arc<Self>) {
        if !self.shared.live.connection_state().await.is_running() {
            return;
        }
        let Some((current_physical, current_virtual)) = self.shared.live.active_adapter_binding().await else {
            return;
        };
        let (bind_physical, has_enabled_apps, server_is_loopback) = {
            let data = self.shared.config.read().await;
            let is_loopback = data
                .settings
                .active_profile_id
                .as_ref()
                .and_then(|id| data.profiles.iter().find(|profile| &profile.id == id))
                .is_some_and(|profile| is_loopback_server(&profile.server));
            (
                data.settings.bind_physical_interface,
                data.app_rules.iter().any(|rule| rule.enabled),
                is_loopback,
            )
        };
        let Some(probe) = probe_network_adapters(
            &self.shared.modules,
            bind_physical,
            server_is_loopback,
            has_enabled_apps,
        )
        .await
        else {
            return;
        };

        let drift = evaluate_adapter_drift(&AdapterDriftInput {
            module_owns_interface: probe.module_owns_interface,
            server_is_loopback,
            bind_physical_interface: bind_physical,
            has_enabled_apps,
            current_physical_interface: current_physical.as_deref(),
            desired_physical_interface: probe.desired_physical.as_deref(),
            current_virtual_interfaces: &current_virtual,
            desired_virtual_interfaces: &probe.desired_virtual,
        });
        if drift.should_reload() {
            info!(
                "Network adapter change detected while connected (physical: {:?} -> {:?}, virtual_drifted: {}); scheduling reload",
                current_physical, probe.desired_physical, drift.virtual_drifted
            );
            self.schedule_background_reload_with_trigger(
                DEBOUNCE_HOT_RELOAD_MS,
                IdleKillSwitchPolicy::Skip,
                TransitionTrigger::NetworkChanged,
            );
        }
    }

    fn start_network_watcher_if_needed(&self) {
        if is_isolated_test_mode() {
            return;
        }
        let mut guard = self.network_watcher.lock_unpoisoned();
        if guard.is_some() {
            return;
        }
        let weak = self.weak_self.clone();
        match NetworkChangeWatcher::start(move || {
            if let Some(controller) = weak.upgrade() {
                let controller_clone = Arc::clone(&controller);
                controller.shared.spawn_tracked(async move {
                    controller_clone.handle_network_change_event().await;
                });
            }
        }) {
            Ok(watcher) => *guard = Some(watcher),
            Err(err) => warn!("Could not start physical adapter watcher: {err}"),
        }
    }

    async fn probe_initial_mihomo_version_if_missing(&self) {
        if self.shared.mihomo_version_cache.snapshot().version.is_some() {
            return;
        }
        let settings = self.shared.config.settings().await;
        if let Some((version, meets_min_version)) =
            probe_mihomo_version_for_settings(&settings, self.shared.config.storage()).await
        {
            self.shared
                .mihomo_version_cache
                .set_if_missing(version, meets_min_version);
        }
    }

    async fn reconcile_startup_kill_switch(&self) {
        let has_kill_switch = {
            let data = self.shared.config.read().await;
            ProtectionOps::has_kill_switch_rules(&data.app_rules)
                || ProtectionOps::has_persistent_rules(&data.app_rules)
        };
        let should_reconcile = if has_kill_switch || !self.shared.live.startup_warnings().is_empty() {
            true
        } else {
            let client = self.shared.service_supervisor.client().clone();
            match tokio::task::spawn_blocking(move || client.query_status(None).running).await {
                Ok(running) => running,
                Err(err) => {
                    warn!("Startup service status check worker failed: {err}");
                    false
                }
            }
        };
        if should_reconcile {
            self.reconcile_disconnected_kill_switch().await;
        }
    }
}
