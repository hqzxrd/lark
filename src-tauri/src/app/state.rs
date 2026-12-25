//! Tauri composition-root state and [`RuntimeEventSink`] bridge to frontend events.
//!
//! Emits runtime status, traffic, connections, applying, and latency updates while throttling
//! high-frequency streams when the main window is hidden.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use lark_core::models::{EnrichedConnection, ProfileId, RuntimeStatus, TrafficSample};
use tauri::{AppHandle, Emitter, Manager};

use crate::app::lifecycle::ShutdownCoordinator;
use crate::app::tray::TrayCoordinator;
use crate::services::config::ConfigService;
use crate::services::events::RuntimeEventSink;
use crate::services::module_coordinator::ModuleCoordinator;
use crate::services::service::ServiceSupervisor;
use crate::services::status::StatusService;
use crate::services::tunnel::TunnelController;

pub const EVENT_STATUS: &str = "lark://status";
pub const EVENT_TRAFFIC: &str = "lark://traffic";
pub const EVENT_CONNECTIONS: &str = "lark://connections";
pub const EVENT_APPLYING: &str = "lark://applying";
pub const EVENT_LATENCIES: &str = "lark://latencies";
pub const EVENT_COMPONENT_PROGRESS: &str = "lark://component-progress";

pub(crate) const MAIN_WINDOW_LABEL: &str = "main";

pub struct AppState {
    pub config: Arc<ConfigService>,
    pub tunnel: Arc<TunnelController>,
    pub service: Arc<ServiceSupervisor>,
    pub updater: Arc<crate::services::updater::ComponentUpdater>,
    pub status: Arc<StatusService>,
    pub module_coordinator: Arc<ModuleCoordinator>,
    pub tray: Arc<TrayCoordinator>,
    pub shutdown: Arc<ShutdownCoordinator>,
}

pub struct TauriEventSink {
    app_handle: AppHandle,
    tray: Arc<TrayCoordinator>,
    last_connections_non_empty: AtomicBool,
    last_traffic_non_zero: AtomicBool,
}

impl TauriEventSink {
    pub fn new(app_handle: AppHandle, tray: Arc<TrayCoordinator>) -> Arc<Self> {
        Arc::new(Self {
            app_handle,
            tray,
            last_connections_non_empty: AtomicBool::new(false),
            last_traffic_non_zero: AtomicBool::new(false),
        })
    }

    fn is_main_window_hidden(&self) -> bool {
        self.app_handle
            .get_webview_window(MAIN_WINDOW_LABEL)
            .is_some_and(|w| !w.is_visible().unwrap_or(true))
    }
}

impl RuntimeEventSink for TauriEventSink {
    fn on_status_changed(&self, status: &RuntimeStatus) {
        let seq = self.tray.next_status_seq();
        let _ = self.app_handle.emit(EVENT_STATUS, status);
        // Schedule Win32 tray redraw asynchronously so callers never block waiting for UI thread message dispatch.
        let app = self.app_handle.clone();
        let tray = Arc::clone(&self.tray);
        let status_clone = status.clone();
        let _ = self.app_handle.run_on_main_thread(move || {
            tray.refresh_sequenced(&app, &status_clone, seq);
        });
    }

    fn on_traffic_sample(&self, sample: &TrafficSample) {
        let is_zero = sample.up_bytes_per_sec == 0
            && sample.down_bytes_per_sec == 0
            && sample.total_upload == 0
            && sample.total_download == 0;
        if self.is_main_window_hidden() {
            if !(is_zero && self.last_traffic_non_zero.swap(false, Ordering::AcqRel)) {
                return;
            }
        } else {
            self.last_traffic_non_zero.store(!is_zero, Ordering::Release);
        }
        let _ = self.app_handle.emit(EVENT_TRAFFIC, sample);
    }

    fn on_connections_updated(&self, connections: &[EnrichedConnection]) {
        if self.is_main_window_hidden() {
            if !(connections.is_empty() && self.last_connections_non_empty.swap(false, Ordering::AcqRel)) {
                return;
            }
        } else {
            self.last_connections_non_empty
                .store(!connections.is_empty(), Ordering::Release);
        }
        let _ = self.app_handle.emit(EVENT_CONNECTIONS, connections);
    }

    fn on_applying_changed(&self, applying: bool) {
        let _ = self.app_handle.emit(EVENT_APPLYING, applying);
    }

    fn on_latencies_updated(&self, updates: &HashMap<ProfileId, Option<u32>>) {
        let _ = self.app_handle.emit(EVENT_LATENCIES, updates);
    }
}
