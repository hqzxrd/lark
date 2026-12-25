//! Shell event-sink boundary decoupling backend services from Tauri.
//!
//! Holds an optional [`RuntimeEventSink`] behind an async `RwLock`, always releasing
//! the lock before invoking callbacks so event handlers cannot deadlock on the slot.

use std::collections::HashMap;
use std::sync::Arc;

use tokio::sync::RwLock;

use lark_core::models::{EnrichedConnection, ProfileId, RuntimeStatus, TrafficSample};

/// UI / shell notification sink so backend services remain completely decoupled from Tauri.
pub trait RuntimeEventSink: Send + Sync {
    fn on_status_changed(&self, status: &RuntimeStatus);
    fn on_traffic_sample(&self, sample: &TrafficSample);
    fn on_connections_updated(&self, connections: &[EnrichedConnection]);
    fn on_applying_changed(&self, _applying: bool) {}
    fn on_latencies_updated(&self, _updates: &HashMap<ProfileId, Option<u32>>) {}
}

/// Thread-safe holder for the currently registered [`RuntimeEventSink`].
#[derive(Default)]
pub struct EventSinkSlot {
    inner: RwLock<Option<Arc<dyn RuntimeEventSink>>>,
}

impl EventSinkSlot {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn set(&self, sink: Arc<dyn RuntimeEventSink>) {
        *self.inner.write().await = Some(sink);
    }

    pub async fn get(&self) -> Option<Arc<dyn RuntimeEventSink>> {
        self.inner.read().await.clone()
    }

    pub async fn emit_status(&self, status: &RuntimeStatus) {
        if let Some(sink) = self.get().await {
            sink.on_status_changed(status);
        }
    }

    pub async fn emit_traffic(&self, sample: &TrafficSample) {
        if let Some(sink) = self.get().await {
            sink.on_traffic_sample(sample);
        }
    }

    pub async fn emit_connections(&self, connections: &[EnrichedConnection]) {
        if let Some(sink) = self.get().await {
            sink.on_connections_updated(connections);
        }
    }

    pub async fn emit_applying(&self, applying: bool) {
        if let Some(sink) = self.get().await {
            sink.on_applying_changed(applying);
        }
    }

    pub async fn emit_latencies(&self, updates: &HashMap<ProfileId, Option<u32>>) {
        if let Some(sink) = self.get().await {
            sink.on_latencies_updated(updates);
        }
    }
}
