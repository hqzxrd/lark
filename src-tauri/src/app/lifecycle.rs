//! Coordinated desktop window close handling and idempotent async shutdown.
//!
//! Hides the window to tray when configured, or coalesces quit requests through
//! [`ShutdownCoordinator`] with a bounded timeout for tunnel teardown.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tauri::{AppHandle, Manager, WindowEvent};
use tracing::warn;

use crate::app::state::{AppState, MAIN_WINDOW_LABEL};

const STATE_RUNNING: u8 = 0;
const STATE_SHUTTING_DOWN: u8 = 1;
const STATE_READY_TO_EXIT: u8 = 2;

const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(8);

/// Coordinates idempotent asynchronous shutdown for an application instance.
pub struct ShutdownCoordinator {
    state: AtomicU8,
}

impl Default for ShutdownCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

impl ShutdownCoordinator {
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(STATE_RUNNING),
        }
    }

    pub fn is_exiting(&self) -> bool {
        self.state.load(Ordering::SeqCst) != STATE_RUNNING
    }

    pub fn is_ready_to_exit(&self) -> bool {
        self.state.load(Ordering::SeqCst) == STATE_READY_TO_EXIT
    }

    pub fn try_begin_shutdown(&self) -> bool {
        self.state
            .compare_exchange(STATE_RUNNING, STATE_SHUTTING_DOWN, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    pub fn mark_ready_to_exit(&self) {
        self.state.store(STATE_READY_TO_EXIT, Ordering::SeqCst);
    }
}

/// Returns `true` once application shutdown has been initiated.
pub fn is_exiting(app: &AppHandle) -> bool {
    app.try_state::<AppState>().is_some_and(|st| st.shutdown.is_exiting())
}

/// Returns `true` once asynchronous shutdown has finished and the event loop may terminate.
pub fn is_ready_to_exit(app: &AppHandle) -> bool {
    app.try_state::<AppState>()
        .map(|st| st.shutdown.is_ready_to_exit())
        .unwrap_or(true)
}

/// Initiates a clean, idempotent asynchronous shutdown and exits the application.
/// Multiple concurrent close/quit triggers are coalesced into a single shutdown sequence.
pub fn request_app_exit(app: &AppHandle) {
    let Some(state) = app.try_state::<AppState>() else {
        app.exit(0);
        return;
    };
    if !state.shutdown.try_begin_shutdown() {
        return;
    }
    let shutdown = Arc::clone(&state.shutdown);
    let tunnel = Arc::clone(&state.tunnel);

    if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let _ = window.hide();
    }

    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        if tokio::time::timeout(SHUTDOWN_TIMEOUT, tunnel.shutdown()).await.is_err() {
            warn!(
                "Tunnel shutdown timed out after {}s; forcing app exit",
                SHUTDOWN_TIMEOUT.as_secs()
            );
        }
        shutdown.mark_ready_to_exit();
        app_handle.exit(0);
    });
}

/// Intercepts window close requests: hides to system tray when `minimize_to_tray` is enabled
/// and a tray icon is actually available, or runs async clean shutdown before exiting so the UI
/// thread never blocks or leaves a hidden zombie process.
pub fn handle_window_event(app: &AppHandle, event: &WindowEvent) {
    if let WindowEvent::CloseRequested { api, .. } = event {
        if is_ready_to_exit(app) {
            return;
        }
        if is_exiting(app) {
            api.prevent_close();
            if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
                let _ = window.hide();
            }
            return;
        }
        let minimize = app
            .try_state::<AppState>()
            .map(|st| st.config.try_minimize_to_tray())
            .unwrap_or(true);
        let has_tray = app.tray_by_id(crate::app::tray::TRAY_ID).is_some();

        api.prevent_close();
        if minimize && has_tray {
            if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
                let _ = window.hide();
            }
        } else {
            request_app_exit(app);
        }
    }
}
