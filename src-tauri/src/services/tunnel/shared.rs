//! Cloneable handle for teardown and tracked tasks without a cyclic `Arc<TunnelController>`.

use std::sync::{Arc, Mutex as StdMutex};

use lark_core::models::TrafficSample;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};
use tokio::task::AbortHandle;
use tracing::warn;

use crate::modules::{ModuleHooksSnapshot, ModuleRegistry};
use crate::services::blocking::run_blocking_logged;
use crate::services::config::{ConfigStore, MihomoVersionCache};
use crate::services::events::EventSinkSlot;
use crate::services::service::ServiceSupervisor;
use crate::services::status::StatusService;
use crate::services::tunnel::controller::TunnelDeps;
use crate::services::tunnel::protection::{ProtectionOps, ProtectionScope};
use crate::services::tunnel::state::LiveRuntime;
use crate::sync::MutexExt;

#[derive(Debug)]
#[expect(dead_code, reason = "the owned guard releases the lifecycle lock on drop")]
pub(super) struct LifecycleGuard(OwnedMutexGuard<()>);

#[derive(Clone)]
pub(super) struct TunnelShared {
    pub(super) config: Arc<ConfigStore>,
    pub(super) live: Arc<LiveRuntime>,
    pub(super) mihomo_version_cache: Arc<MihomoVersionCache>,
    pub(super) service_supervisor: Arc<ServiceSupervisor>,
    pub(super) modules: Arc<ModuleRegistry>,
    pub(super) status: Arc<StatusService>,
    pub(super) event_sink: Arc<EventSinkSlot>,
    pub(super) protection: ProtectionOps,
    lifecycle_lock: Arc<AsyncMutex<()>>,
    runtime_handle: Arc<StdMutex<Option<tokio::runtime::Handle>>>,
    background_tasks: Arc<StdMutex<Vec<AbortHandle>>>,
}

impl TunnelShared {
    pub(super) fn new(deps: TunnelDeps) -> Self {
        let initial_handle = tokio::runtime::Handle::try_current().ok();
        Self {
            config: deps.config,
            live: deps.live,
            mihomo_version_cache: deps.mihomo_version_cache,
            service_supervisor: deps.service_supervisor,
            modules: deps.modules,
            status: deps.status,
            event_sink: deps.event_sink,
            protection: deps.protection,
            lifecycle_lock: Arc::new(AsyncMutex::new(())),
            runtime_handle: Arc::new(StdMutex::new(initial_handle)),
            background_tasks: Arc::new(StdMutex::new(Vec::new())),
        }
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

    pub(super) fn capture_runtime(&self) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            *self.runtime_handle.lock_unpoisoned() = Some(handle);
        }
    }

    pub(super) fn runtime_handle(&self) -> Option<tokio::runtime::Handle> {
        tokio::runtime::Handle::try_current()
            .ok()
            .or_else(|| self.runtime_handle.lock_unpoisoned().clone())
    }

    pub(super) fn spawn_tracked<F>(&self, future: F)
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

    pub(super) fn abort_tasks(&self) {
        let mut tasks = self.background_tasks.lock_unpoisoned();
        for task in tasks.drain(..) {
            task.abort();
        }
    }
}
