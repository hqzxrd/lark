//! Serialized tunnel lifecycle driven by `lark_core::session::plan_transition`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::Duration;

use lark_core::config_generator::is_loopback_server;
use lark_core::error::AppResult;
use lark_core::models::{ConnectionState, EnrichedConnection, ProfileId, RuntimeStatus, TrafficSample};
use lark_core::session::{evaluate_adapter_drift, AdapterDriftInput, TeardownTrigger, TransitionTrigger};
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};
use tokio::task::AbortHandle;
use tracing::{info, warn};

use crate::infra::network::NetworkChangeWatcher;
use crate::modules::{ModuleHooksSnapshot, ModuleRegistry};
use crate::services::blocking::{is_isolated_test_mode, run_blocking_logged};
use crate::services::config::{probe_mihomo_version_for_settings, ConfigStore, MihomoVersionCache};
use crate::services::events::{EventSinkSlot, RuntimeEventSink};
use crate::services::service::ServiceSupervisor;
use crate::services::status::StatusService;
use crate::services::tunnel::adapters;
use crate::services::tunnel::latency::LatencyProber;
use crate::services::tunnel::protection::{ProtectionOps, ProtectionScope};
use crate::services::tunnel::reload_gate::ReloadGate;
use crate::services::tunnel::state::LiveRuntime;
use crate::sync::{MutexExt, RwLockExt};

const DEBOUNCE_HOT_RELOAD_MS: u64 = 150;

#[derive(Debug)]
#[expect(dead_code, reason = "the owned guard releases the lifecycle lock on drop")]
pub(super) struct LifecycleGuard(OwnedMutexGuard<()>);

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
    pub(super) weak_self: Weak<Self>,
    pub(super) config: Arc<ConfigStore>,
    pub(super) live: Arc<LiveRuntime>,
    pub(super) mihomo_version_cache: Arc<MihomoVersionCache>,
    pub(super) service_supervisor: Arc<ServiceSupervisor>,
    pub(super) modules: Arc<ModuleRegistry>,
    pub(super) status: Arc<StatusService>,
    pub(super) event_sink: Arc<EventSinkSlot>,
    pub(super) protection: ProtectionOps,
    lifecycle_lock: Arc<AsyncMutex<()>>,
    runtime_handle: StdMutex<Option<tokio::runtime::Handle>>,
    background_tasks: StdMutex<Vec<AbortHandle>>,
    pub(super) reload_gate: ReloadGate,
    network_watcher: StdMutex<Option<NetworkChangeWatcher>>,
}

impl TunnelController {
    pub(crate) fn new(deps: TunnelDeps) -> Arc<Self> {
        let initial_handle = tokio::runtime::Handle::try_current().ok();
        Arc::new_cyclic(|weak| Self {
            weak_self: weak.clone(),
            config: deps.config,
            live: deps.live,
            mihomo_version_cache: deps.mihomo_version_cache,
            service_supervisor: deps.service_supervisor,
            modules: deps.modules,
            status: deps.status,
            event_sink: deps.event_sink,
            protection: deps.protection,
            lifecycle_lock: Arc::new(AsyncMutex::new(())),
            runtime_handle: StdMutex::new(initial_handle),
            background_tasks: StdMutex::new(Vec::new()),
            reload_gate: ReloadGate::new(),
            network_watcher: StdMutex::new(None),
        })
    }

    pub(super) async fn lock_lifecycle(&self) -> LifecycleGuard {
        LifecycleGuard(Arc::clone(&self.lifecycle_lock).lock_owned().await)
    }

    pub(super) fn try_lock_lifecycle(&self) -> Option<LifecycleGuard> {
        Arc::clone(&self.lifecycle_lock)
            .try_lock_owned()
            .ok()
            .map(LifecycleGuard)
    }

    pub(super) fn dirty_state_path(&self) -> String {
        self.config.storage().dirty_state_path().to_string_lossy().to_string()
    }

    pub(super) async fn collect_hooks(&self) -> ModuleHooksSnapshot {
        let modules = Arc::clone(&self.modules);
        run_blocking_logged("Module hooks collection", move || modules.collect_hooks())
            .await
            .unwrap_or_default()
    }

    pub(super) async fn protection_scope(&self) -> ProtectionScope {
        let (app_rules, settings) = {
            let data = self.config.read().await;
            (data.app_rules.clone(), data.settings.clone())
        };
        let hooks = self.collect_hooks().await;
        ProtectionScope::new(app_rules, settings, hooks)
    }

    pub(super) async fn notify_disconnect(&self) {
        let modules = Arc::clone(&self.modules);
        let _ = run_blocking_logged("Module disconnect notification", move || modules.notify_disconnected()).await;
    }

    pub(super) async fn clear_streams(&self) {
        self.event_sink.emit_connections(&[]).await;
        self.event_sink.emit_traffic(&TrafficSample::default()).await;
    }

    pub(super) fn latency_prober(&self) -> LatencyProber {
        LatencyProber {
            live: Arc::clone(&self.live),
            config: Arc::clone(&self.config),
            status: Arc::clone(&self.status),
            modules: Arc::clone(&self.modules),
            event_sink: Arc::clone(&self.event_sink),
        }
    }

    fn capture_runtime(&self) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            *self.runtime_handle.lock_unpoisoned() = Some(handle);
        }
    }

    pub(super) fn runtime_handle(&self) -> Option<tokio::runtime::Handle> {
        tokio::runtime::Handle::try_current()
            .ok()
            .or_else(|| self.runtime_handle.lock_unpoisoned().clone())
    }

    fn spawn_tracked<F>(&self, future: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let Some(handle) = self.runtime_handle() else {
            warn!("Cannot spawn background tunnel task: no active Tokio runtime handle");
            return;
        };
        let join_handle = handle.spawn(future);
        let mut tasks = self.background_tasks.lock_unpoisoned();
        tasks.retain(|task| !task.is_finished());
        tasks.push(join_handle.abort_handle());
    }

    fn abort_tasks(&self) {
        let mut tasks = self.background_tasks.lock_unpoisoned();
        for task in tasks.drain(..) {
            task.abort();
        }
    }

    pub async fn attach_event_sink(self: &Arc<Self>, sink: Arc<dyn RuntimeEventSink>) {
        self.capture_runtime();
        self.event_sink.set(sink).await;
        self.start_watcher();

        let this = Arc::clone(self);
        self.spawn_tracked(async move {
            this.probe_initial_version().await;
            this.reconcile_startup().await;
            this.status.emit_status().await;
        });
    }

    pub async fn connect(self: &Arc<Self>) -> AppResult<RuntimeStatus> {
        self.reload_gate.cancel_pending();
        let lock = self.lock_lifecycle().await;
        let result = self.reconcile(&lock, TransitionTrigger::Connect).await;
        self.status.emit_applying(false).await;
        result
    }

    pub async fn disconnect(&self) -> AppResult<RuntimeStatus> {
        self.reload_gate.cancel_pending();
        let lock = self.lock_lifecycle().await;
        self.teardown_session(&lock, None).await
    }

    pub async fn switch_profile(self: &Arc<Self>, profile_id: &ProfileId) -> AppResult<RuntimeStatus> {
        self.reload_gate.cancel_pending();
        let lock = self.lock_lifecycle().await;
        let result = self.change_profile(&lock, profile_id).await;
        self.status.emit_applying(false).await;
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

        self.spawn_tracked(async move {
            let initially_active = this.live.is_active().await;
            if initially_active {
                this.status.emit_applying(true).await;
            }
            if debounce_ms > 0 {
                tokio::time::sleep(Duration::from_millis(debounce_ms)).await;
            }

            if !this.reload_gate.is_current(generation) {
                return;
            }

            if !this.live.is_active().await {
                if idle_kill_switch == IdleKillSwitchPolicy::Reconcile {
                    this.reconcile_disconnected_kill_switch().await;
                }
                if this.reload_gate.is_current(generation) {
                    this.status.emit_applying(false).await;
                }
                this.status.emit_status().await;
                return;
            }

            if !initially_active {
                this.status.emit_applying(true).await;
            }

            if let Err(err) = this.reconnect_if_active(trigger).await {
                warn!("Background reload error: {err}");
            }

            if this.reload_gate.is_current(generation) {
                this.status.emit_applying(false).await;
            }
        });
    }

    pub async fn reconnect_if_active(self: &Arc<Self>, trigger: TransitionTrigger) -> AppResult<bool> {
        let lock = self.lock_lifecycle().await;
        if !self.live.is_active().await {
            return Ok(false);
        }
        self.reconcile(&lock, trigger).await?;
        Ok(true)
    }

    pub fn request_safety_disconnect(self: &Arc<Self>, reason: String) {
        self.reload_gate.cancel_pending();
        let this = Arc::clone(self);
        self.spawn_tracked(async move {
            this.reload_gate.cancel_pending();
            let lock = this.lock_lifecycle().await;
            if !this.live.is_active().await {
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
        let lock = self.lock_lifecycle().await;
        self.reconcile_idle(&lock).await;
    }

    /// Reconciles disconnected Kill-Switch state (clearing stale startup/service warnings
    /// and re-engaging fail-closed rules) or recovers a degraded/service-blocked active session
    /// after `lark-service` is installed or reinstalled.
    pub async fn reconcile_after_service_install(&self, service_connected: bool) {
        let lock = self.lock_lifecycle().await;
        if !self.live.is_active().await {
            self.reload_gate.cancel_pending();
            self.reconcile_idle(&lock).await;
            if service_connected {
                self.live.clear_idle_error().await;
            }
            return;
        }
        if service_connected && self.live.needs_recovery().await {
            self.reload_gate.cancel_pending();
            if let Err(err) = self.reconcile(&lock, TransitionTrigger::Connect).await {
                warn!("Post-service-install tunnel recovery warning: {err}");
            }
            self.status.emit_applying(false).await;
        }
    }

    pub async fn test_profile_delay(&self, profile_id: &ProfileId) -> AppResult<Option<u32>> {
        self.latency_prober().test_profile_delay(profile_id).await
    }

    pub(crate) async fn is_active_session_for(&self, profile_id: &ProfileId) -> bool {
        self.live.is_active_session_for(profile_id).await
    }

    pub async fn test_all_delays(&self) -> AppResult<HashMap<ProfileId, Option<u32>>> {
        self.latency_prober().test_all_delays().await
    }

    pub async fn list_connections(&self) -> AppResult<Vec<EnrichedConnection>> {
        if let Some(client) = self.live.mihomo_client().await {
            let cache = self.config.app_rules_light_cache();
            let rules = cache.read_unpoisoned().clone();
            client.list_connections(&rules).await
        } else {
            Ok(Vec::new())
        }
    }

    pub async fn close_connection(&self, id: &str) -> AppResult<()> {
        if let Some(client) = self.live.mihomo_client().await {
            client.close_connection(id).await?;
        }
        Ok(())
    }

    pub async fn close_all_connections(&self) -> AppResult<()> {
        if let Some(client) = self.live.mihomo_client().await {
            client.close_all_connections().await?;
        }
        Ok(())
    }

    pub async fn get_logs(&self) -> Vec<String> {
        self.live.recent_logs().await
    }

    pub async fn connection_state(&self) -> ConnectionState {
        self.live.connection_state().await
    }

    pub async fn is_running_and_alive(&self) -> bool {
        self.live.is_running_and_alive().await
    }

    pub async fn clear_idle_error(&self) {
        self.live.clear_idle_error().await;
    }

    pub(crate) fn spawn_async<F>(&self, future: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.spawn_tracked(future);
    }

    pub async fn shutdown(&self) {
        let watcher = self.network_watcher.lock_unpoisoned().take();
        if let Some(mut watcher) = watcher {
            let _ = run_blocking_logged("Network watcher stop", move || watcher.stop()).await;
        }
        self.reload_gate.cancel_pending();
        let lock = self.lock_lifecycle().await;
        // Abort only after acquiring the lock: an in-flight transition must finish so applied
        // NRPT/WFP state is recorded in `LiveRuntime` and torn down below; remaining tasks are
        // parked on the lock or debounce sleep, which are safe cancellation points.
        self.abort_tasks();
        self.live.abort_watchdog().await;

        let scope = self.protection_scope().await;
        let had_protected_dns = self.live.is_protected_dns_active().await;

        // Apply persistent Kill-Switch policy BEFORE tearing down Protected DNS, mihomo, or ProxiFyre.
        self.run_teardown(&lock, TeardownTrigger::AppShutdown, &scope, had_protected_dns, None)
            .await;
    }

    async fn handle_network_change(self: &Arc<Self>) {
        if !self.live.connection_state().await.is_running() {
            return;
        }
        let Some(binding) = self.live.adapter_binding().await else {
            return;
        };
        let (bind_physical, has_enabled_apps, server_is_loopback) = {
            let data = self.config.read().await;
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
        let Some(probe) =
            adapters::probe_adapters(&self.modules, bind_physical, server_is_loopback, has_enabled_apps).await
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
                controller.spawn_tracked(async move {
                    controller_clone.handle_network_change().await;
                });
            }
        }) {
            Ok(watcher) => *guard = Some(watcher),
            Err(err) => warn!("Could not start physical adapter watcher: {err}"),
        }
    }

    async fn probe_initial_version(&self) {
        if self.mihomo_version_cache.snapshot().version.is_some() {
            return;
        }
        let settings = self.config.settings().await;
        if let Some(probed) = probe_mihomo_version_for_settings(&settings, self.config.storage()).await {
            self.mihomo_version_cache
                .set_if_missing(probed.version, probed.meets_min_version);
        }
    }

    async fn reconcile_startup(&self) {
        let has_kill_switch = {
            let data = self.config.read().await;
            ProtectionOps::has_kill_switch_rules(&data.app_rules)
                || ProtectionOps::has_persistent_rules(&data.app_rules)
        };
        let should_reconcile = if has_kill_switch || !self.live.startup_warnings().is_empty() {
            true
        } else {
            let client = self.service_supervisor.client().clone();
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
