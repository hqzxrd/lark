use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

use tauri::{AppHandle, Manager, WindowEvent};
use tracing::warn;

use crate::app::state::AppState;

const STATE_RUNNING: u8 = 0;
const STATE_SHUTTING_DOWN: u8 = 1;
const STATE_READY_TO_EXIT: u8 = 2;

static EXIT_STATE: AtomicU8 = AtomicU8::new(STATE_RUNNING);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(8);

/// Returns `true` once application shutdown has been initiated.
pub fn is_exiting() -> bool {
    EXIT_STATE.load(Ordering::SeqCst) != STATE_RUNNING
}

/// Returns `true` once asynchronous shutdown has finished and the event loop may terminate.
pub fn is_ready_to_exit() -> bool {
    EXIT_STATE.load(Ordering::SeqCst) == STATE_READY_TO_EXIT
}

/// Initiates a clean, idempotent asynchronous shutdown and exits the application.
/// Multiple concurrent close/quit triggers are coalesced into a single shutdown sequence.
pub fn request_app_exit(app: &AppHandle) {
    if EXIT_STATE
        .compare_exchange(
            STATE_RUNNING,
            STATE_SHUTTING_DOWN,
            Ordering::SeqCst,
            Ordering::SeqCst,
        )
        .is_err()
    {
        return;
    }

    if let Some(window) = app.get_webview_window("main") {
        let _ = window.hide();
    }

    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        if let Some(state) = app_handle.try_state::<AppState>() {
            if tokio::time::timeout(SHUTDOWN_TIMEOUT, state.orchestrator.shutdown())
                .await
                .is_err()
            {
                warn!(
                    "Orchestrator shutdown timed out after {}s; forcing app exit",
                    SHUTDOWN_TIMEOUT.as_secs()
                );
            }
        }
        EXIT_STATE.store(STATE_READY_TO_EXIT, Ordering::SeqCst);
        app_handle.exit(0);
    });
}

/// Intercepts window close requests: hides to system tray when `minimize_to_tray` is enabled
/// and a tray icon is actually available, or runs async clean shutdown before exiting so the UI
/// thread never blocks or leaves a hidden zombie process.
pub fn handle_window_event(app: &AppHandle, event: &WindowEvent) {
    if let WindowEvent::CloseRequested { api, .. } = event {
        if is_ready_to_exit() {
            return;
        }
        if is_exiting() {
            api.prevent_close();
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.hide();
            }
            return;
        }
        let minimize = app
            .try_state::<AppState>()
            .map(|st| st.orchestrator.try_minimize_to_tray())
            .unwrap_or(true);
        let has_tray = app.tray_by_id(crate::app::tray::TRAY_ID).is_some();

        api.prevent_close();
        if minimize && has_tray {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.hide();
            }
        } else {
            request_app_exit(app);
        }
    }
}
