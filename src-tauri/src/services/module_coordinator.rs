//! Narrow 3-method coordination facade exposed to optional `local/` feature modules.
//!
//! Replaces direct module references to the legacy `Orchestrator`, ensuring optional
//! modules can request reloads, status refreshes, or safety disconnects without
//! accessing internal runtime state.

use std::sync::Arc;

use crate::services::status::StatusService;
use crate::services::tunnel::TunnelController;

/// Restricted lifecycle callback handle passed to optional modules.
pub struct ModuleCoordinator {
    tunnel: Arc<TunnelController>,
    status: Arc<StatusService>,
}

impl ModuleCoordinator {
    pub(crate) fn new(tunnel: Arc<TunnelController>, status: Arc<StatusService>) -> Self {
        Self { tunnel, status }
    }

    pub fn request_reload(&self, reason: &'static str) {
        self.tunnel.schedule_background_reload(reason);
    }

    pub fn request_status_refresh(&self) {
        let status = Arc::clone(&self.status);
        self.tunnel.spawn_async(async move {
            status.emit_status().await;
        });
    }

    pub fn request_safety_disconnect(&self, reason: String) {
        self.tunnel.request_safety_disconnect(reason);
    }
}
