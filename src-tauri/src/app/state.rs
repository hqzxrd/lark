use std::collections::HashMap;
use std::sync::Arc;

use tauri::{AppHandle, Emitter, Manager};

use crate::app::tray;
use crate::core::models::{EnrichedConnection, RuntimeStatus, TrafficSample};
use crate::core::orchestrator::{Orchestrator, RuntimeEventSink};

pub const EVENT_STATUS: &str = "lark://status";
pub const EVENT_TRAFFIC: &str = "lark://traffic";
pub const EVENT_CONNECTIONS: &str = "lark://connections";
pub const EVENT_APPLYING: &str = "lark://applying";
pub const EVENT_LATENCIES: &str = "lark://latencies";

pub struct AppState {
    pub orchestrator: Arc<Orchestrator>,
}

impl AppState {
    pub fn new(orchestrator: Arc<Orchestrator>) -> Self {
        Self { orchestrator }
    }
}

pub struct TauriEventSink {
    app_handle: AppHandle,
}

impl TauriEventSink {
    pub fn new(app_handle: AppHandle) -> Arc<Self> {
        Arc::new(Self { app_handle })
    }

    fn is_main_window_hidden(&self) -> bool {
        self.app_handle
            .get_webview_window("main")
            .is_some_and(|w| !w.is_visible().unwrap_or(true))
    }
}

impl RuntimeEventSink for TauriEventSink {
    fn on_status_changed(&self, status: &RuntimeStatus) {
        let seq = tray::next_status_seq();
        let _ = self.app_handle.emit(EVENT_STATUS, status);
        // Schedule Win32 tray redraw asynchronously so callers never block waiting for UI thread message dispatch.
        let app = self.app_handle.clone();
        let status_clone = status.clone();
        let _ = self.app_handle.run_on_main_thread(move || {
            tray::refresh_tray_sequenced(&app, &status_clone, seq);
        });
    }

    fn on_traffic_sample(&self, sample: &TrafficSample) {
        if self.is_main_window_hidden() {
            return;
        }
        let _ = self.app_handle.emit(EVENT_TRAFFIC, sample);
    }

    fn on_connections_updated(&self, connections: &[EnrichedConnection]) {
        if self.is_main_window_hidden() {
            return;
        }
        let _ = self.app_handle.emit(EVENT_CONNECTIONS, connections);
    }

    fn on_applying_changed(&self, applying: bool) {
        let _ = self.app_handle.emit(EVENT_APPLYING, applying);
    }

    fn on_latencies_updated(&self, updates: &HashMap<String, Option<u32>>) {
        let _ = self.app_handle.emit(EVENT_LATENCIES, updates);
    }
}
