//! Shared handles and runtime helpers injected into tunnel coordinator structs.
//!
//! Centralizes tracked background task spawning, module hook collection, Kill-Switch engagement
//! with current hooks, and best-effort cleanup notifications without duplicating `Arc` fields.

use std::sync::{Arc, Mutex as StdMutex};

use lark_core::error::AppResult;
use lark_core::models::{AppRule, AppSettings, TrafficSample};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::AbortHandle;
use tracing::warn;

use crate::modules::{ModuleHooksSnapshot, ModuleRegistry};
use crate::services::config::{ConfigStore, MihomoVersionCache};
use crate::services::events::EventSinkSlot;
use crate::services::service::ServiceSupervisor;
use crate::services::status::StatusService;
use crate::services::tunnel::controller::TunnelDeps;
use crate::services::tunnel::protection::ProtectionOps;
use crate::services::tunnel::state::LiveRuntime;
use crate::sync::MutexExt;

/// Cheaply cloneable bag of shared services and runtime tracking owned by tunnel coordinators.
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
    pub(super) lifecycle_lock: Arc<AsyncMutex<()>>,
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

    pub(super) fn dirty_state_path(&self) -> String {
        self.config.storage().dirty_state_path().to_string_lossy().to_string()
    }

    pub(super) async fn collect_module_hooks(&self) -> ModuleHooksSnapshot {
        let modules = Arc::clone(&self.modules);
        match tokio::task::spawn_blocking(move || modules.collect_hooks()).await {
            Ok(hooks) => hooks,
            Err(err) => {
                warn!("Module hooks collection worker failed: {err}");
                ModuleHooksSnapshot::default()
            }
        }
    }

    pub(super) async fn engage_kill_switch_with_current_hooks(
        &self,
        app_rules: &[AppRule],
        settings: &AppSettings,
    ) -> AppResult<()> {
        let hooks = self.collect_module_hooks().await;
        self.protection.engage_block(app_rules, settings, &hooks).await
    }

    pub(super) async fn notify_modules_disconnected(&self) {
        let modules = Arc::clone(&self.modules);
        if let Err(err) = tokio::task::spawn_blocking(move || modules.notify_disconnected()).await {
            warn!("Module disconnect notification worker failed: {err}");
        }
    }

    pub(super) async fn emit_cleared_streams(&self) {
        self.event_sink.emit_connections(&[]).await;
        self.event_sink.emit_traffic(&TrafficSample::default()).await;
    }

    pub(super) fn capture_current_runtime_handle(&self) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            *self.runtime_handle.lock_unpoisoned() = Some(handle);
        }
    }

    pub(super) fn try_runtime_handle(&self) -> Option<tokio::runtime::Handle> {
        tokio::runtime::Handle::try_current()
            .ok()
            .or_else(|| self.runtime_handle.lock_unpoisoned().clone())
    }

    pub(super) fn spawn_tracked<F>(&self, future: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let Some(handle) = self.try_runtime_handle() else {
            warn!("Cannot spawn background tunnel task: no active Tokio runtime handle");
            return;
        };
        let join_handle = handle.spawn(future);
        let mut tasks = self.background_tasks.lock_unpoisoned();
        tasks.retain(|task| !task.is_finished());
        tasks.push(join_handle.abort_handle());
    }

    pub(super) fn abort_background_tasks(&self) {
        let mut tasks = self.background_tasks.lock_unpoisoned();
        for task in tasks.drain(..) {
            task.abort();
        }
    }
}
