//! Serialized tunnel lifecycle driven by `lark_core::session::plan_transition`.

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
use crate::services::blocking::{is_isolated_test_mode, run_blocking_logged};
use crate::services::config::{probe_mihomo_version_for_settings, ConfigStore, MihomoVersionCache};
use crate::services::events::{EventSinkSlot, RuntimeEventSink};
use crate::services::service::ServiceSupervisor;
use crate::services::status::StatusService;
use crate::services::tunnel::adapters;
use crate::services::tunnel::latency;
use crate::services::tunnel::protection::ProtectionOps;
use crate::services::tunnel::reload_gate::ReloadGate;
use crate::services::tunnel::shared::TunnelShared;
use crate::services::tunnel::state::LiveRuntime;
use crate::services::tunnel::teardown::run_teardown;
use crate::sync::{MutexExt, RwLockExt};

const DEBOUNCE_HOT_RELOAD_MS: u64 = 150;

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

pub struct TunnelController {
    weak_self: Weak<Self>,
    pub(super) shared: TunnelShared,
    pub(super) reload_gate: ReloadGate,
    network_watcher: StdMutex<Option<NetworkChangeWatcher>>,
}

impl TunnelController {
    pub(crate) fn new(deps: TunnelDeps) -> Arc<Self> {
        Arc::new_cyclic(|weak| Self {
            weak_self: weak.clone(),
            shared: TunnelShared::new(deps),
            reload_gate: ReloadGate::new(),
            network_watcher: StdMutex::new(None),
        })
    }

    pub async fn attach_event_sink(self: &Arc<Self>, sink: Arc<dyn RuntimeEventSink>) {
        self.shared.capture_runtime();
        self.shared.event_sink.set(sink).await;
        self.start_watcher();

        let this = Arc::clone(self);
        self.shared.spawn_tracked(async move {
            this.probe_initial_version().await;
            this.reconcile_startup().await;
            this.shared.status.emit_status().await;
        });
    }

    pub async fn connect(self: &Arc<Self>) -> AppResult<RuntimeStatus> {
        self.reload_gate.cancel_pending();
        let lock = self.shared.lock_lifecycle().await;
        let result = self.reconcile(&lock, TransitionTrigger::Connect).await;
        self.shared.status.emit_applying(false).await;
        result
    }

    pub async fn disconnect(&self) -> AppResult<RuntimeStatus> {
        self.reload_gate.cancel_pending();
        let lock = self.shared.lock_lifecycle().await;
        self.teardown_session(&lock, None).await
    }

    pub async fn switch_profile(self: &Arc<Self>, profile_id: &ProfileId) -> AppResult<RuntimeStatus> {
        self.reload_gate.cancel_pending();
        let lock = self.shared.lock_lifecycle().await;
        let result = self.change_profile(&lock, profile_id).await;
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
        self.schedule_reload(debounce_ms, idle_kill_switch, TransitionTrigger::ConfigChanged);
    }

    fn schedule_reload(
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
        let lock = self.shared.lock_lifecycle().await;
        if !self.shared.live.is_active().await {
            return Ok(false);
        }
        self.reconcile(&lock, trigger).await?;
        Ok(true)
    }

    pub fn request_safety_disconnect(self: &Arc<Self>, reason: String) {
        self.reload_gate.cancel_pending();
        let this = Arc::clone(self);
        self.shared.spawn_tracked(async move {
            this.reload_gate.cancel_pending();
            let lock = this.shared.lock_lifecycle().await;
            if !this.shared.live.is_active().await {
                return;
            }
            warn!("Module triggered safety disconnect: {reason}");
            if let Err(err) = this.teardown_session(&lock, Some(reason)).await {
                warn!("Module safety disconnect error: {err}");
            }
        });
    }

    pub fn cancel_pending_reloads(&self) {
        self.reload_gate.cancel_pending();
    }

    pub async fn reconcile_disconnected_kill_switch(&self) {
        let lock = self.shared.lock_lifecycle().await;
        self.reconcile_idle(&lock).await;
    }

    /// Reconciles disconnected Kill-Switch state (clearing stale startup/service warnings
    /// and re-engaging fail-closed rules) or recovers a degraded/service-blocked active session
    /// after `lark-service` is installed or reinstalled.
    pub async fn reconcile_after_service_install(&self, service_connected: bool) {
        let lock = self.shared.lock_lifecycle().await;
        if !self.shared.live.is_active().await {
            self.reload_gate.cancel_pending();
            self.reconcile_idle(&lock).await;
            if service_connected {
                self.shared.live.clear_idle_error().await;
            }
            return;
        }
        if service_connected && self.shared.live.needs_recovery().await {
            self.reload_gate.cancel_pending();
            if let Err(err) = self.reconcile(&lock, TransitionTrigger::Connect).await {
                warn!("Post-service-install tunnel recovery warning: {err}");
            }
            self.shared.status.emit_applying(false).await;
        }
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
            let _ = run_blocking_logged("Network watcher stop", move || watcher.stop()).await;
        }
        self.reload_gate.cancel_pending();
        let lock = self.shared.lock_lifecycle().await;
        // Abort only after acquiring the lock: an in-flight transition must finish so applied
        // NRPT/WFP state is recorded in `LiveRuntime` and torn down below; remaining tasks are
        // parked on the lock or debounce sleep, which are safe cancellation points.
        self.shared.abort_tasks();
        self.shared.live.abort_watchdog().await;

        let scope = self.shared.protection_scope().await;
        let had_protected_dns = self.shared.live.is_protected_dns_active().await;

        // Apply persistent Kill-Switch policy BEFORE tearing down Protected DNS, mihomo, or ProxiFyre.
        run_teardown(
            &lock,
            &self.shared,
            TeardownTrigger::AppShutdown,
            &scope,
            had_protected_dns,
            None,
        )
        .await;
    }

    async fn handle_network_change(self: &Arc<Self>) {
        if !self.shared.live.connection_state().await.is_running() {
            return;
        }
        let Some(binding) = self.shared.live.adapter_binding().await else {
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
        let Some(probe) = adapters::probe_adapters(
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
            current_physical_interface: binding.physical.as_deref(),
            desired_physical_interface: probe.desired_physical.as_deref(),
            current_virtual_interfaces: &binding.virtual_aliases,
            desired_virtual_interfaces: &probe.desired_virtual,
        });
        if drift.should_reload() {
            info!(
                "Network adapter change detected while connected (physical: {:?} -> {:?}, virtual_drifted: {}); scheduling reload",
                binding.physical, probe.desired_physical, drift.virtual_drifted
            );
            self.schedule_reload(
                DEBOUNCE_HOT_RELOAD_MS,
                IdleKillSwitchPolicy::Skip,
                TransitionTrigger::NetworkChanged,
            );
        }
    }

    fn start_watcher(&self) {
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
                    controller_clone.handle_network_change().await;
                });
            }
        }) {
            Ok(watcher) => *guard = Some(watcher),
            Err(err) => warn!("Could not start physical adapter watcher: {err}"),
        }
    }

    async fn probe_initial_version(&self) {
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

    async fn reconcile_startup(&self) {
        let has_kill_switch = {
            let data = self.shared.config.read().await;
            ProtectionOps::has_kill_switch_rules(&data.app_rules)
                || ProtectionOps::has_persistent_rules(&data.app_rules)
        };
        let should_reconcile = if has_kill_switch || !self.shared.live.startup_warnings().is_empty() {
            true
        } else {
            let client = self.shared.service_supervisor.client().clone();
            run_blocking_logged("Startup service status check", move || {
                client.query_status(None).running
            })
            .await
            .unwrap_or(false)
        };
        if should_reconcile {
            self.reconcile_disconnected_kill_switch().await;
        }
    }
}
