use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tauri::{AppHandle, Manager, WindowEvent};
use tracing::warn;

use crate::app::state::AppState;

static EXITING: AtomicBool = AtomicBool::new(false);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(8);

/// Returns `true` once application shutdown has been initiated.
pub fn is_exiting() -> bool {
    EXITING.load(Ordering::SeqCst)
}

/// Initiates a clean, idempotent asynchronous shutdown and exits the application.
/// Multiple concurrent close/quit triggers are coalesced into a single shutdown sequence.
pub fn request_app_exit(app: &AppHandle) {
    if EXITING.swap(true, Ordering::SeqCst) {
        return;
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
        app_handle.exit(0);
    });
}

/// Intercepts window close requests: hides to system tray when `minimize_to_tray` is enabled
/// and a tray icon is actually available, or runs async clean shutdown before exiting so the UI
/// thread never blocks or leaves a hidden zombie process.
pub fn handle_window_event(app: &AppHandle, event: &WindowEvent) {
    if let WindowEvent::CloseRequested { api, .. } = event {
        if is_exiting() {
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
