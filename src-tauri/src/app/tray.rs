//! System tray icon, context menu, and sequenced status synchronization.
//!
//! Coalesces overlapping initial and live status updates via [`TrayCoordinator`] so stale
//! snapshots cannot overwrite newer icons, tooltips, or profile menus.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use lark_core::models::{ConnectionState, HealthSeverity, ProfileId, RuntimeStatus};
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager};
use tracing::warn;

use crate::app::lifecycle;
use crate::app::messages;
use crate::app::state::{AppState, MAIN_WINDOW_LABEL};
use crate::services::config::ProfileSummary;
use crate::sync::MutexExt;

pub const TRAY_ID: &str = "lark-tray";
const MENU_SHOW: &str = "tray-show";
const MENU_TOGGLE_VPN: &str = "tray-toggle-vpn";
const MENU_QUIT: &str = "tray-quit";
const MENU_PROFILE_PREFIX: &str = "tray-profile:";

const ICON_OFF: &[u8] = include_bytes!("../../icons/tray-off.png");
const ICON_ON: &[u8] = include_bytes!("../../icons/tray-on.png");
const ICON_WARN: &[u8] = include_bytes!("../../icons/tray-warn.png");

#[derive(Clone, Copy, PartialEq, Eq)]
enum TrayRefreshMode {
    Force,
    OnlyIfUnmodified,
}

#[derive(PartialEq, Eq)]
struct TrayRenderKey {
    state: ConnectionState,
    has_warning: bool,
    active_profile_id: Option<ProfileId>,
    active_profile_name: Option<String>,
    profiles: Vec<ProfileSummary>,
}

#[derive(Default)]
struct TraySyncState {
    last_key: Option<TrayRenderKey>,
    last_seq: u64,
}

/// Token captured before loading initial status so the initial tray refresh only applies
/// if no newer status event raced ahead of it.
#[derive(Clone, Copy)]
pub struct InitialTraySyncToken {
    seq: u64,
}

/// Owns tray status sequencing and deduplicated render state for an application instance.
#[derive(Default)]
pub struct TrayCoordinator {
    status_seq: AtomicU64,
    sync_state: Mutex<TraySyncState>,
}

impl TrayCoordinator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn next_status_seq(&self) -> u64 {
        self.status_seq.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub fn current_status_seq(&self) -> u64 {
        self.status_seq.load(Ordering::SeqCst)
    }

    pub fn begin_initial_sync(&self) -> InitialTraySyncToken {
        InitialTraySyncToken {
            seq: self.current_status_seq(),
        }
    }

    pub fn refresh_sequenced(&self, app: &AppHandle, status: &RuntimeStatus, seq: u64) {
        self.refresh_internal(app, status, seq, TrayRefreshMode::Force);
    }

    pub fn sync_initial_if_unmodified(&self, app: &AppHandle, status: &RuntimeStatus, token: InitialTraySyncToken) {
        if self.current_status_seq() != token.seq {
            return;
        }
        self.refresh_internal(app, status, token.seq, TrayRefreshMode::OnlyIfUnmodified);
    }

    pub fn sync_initial_on_main_thread(
        self: &Arc<Self>,
        app: &AppHandle,
        status: RuntimeStatus,
        token: InitialTraySyncToken,
    ) {
        if self.current_status_seq() != token.seq {
            return;
        }
        let tray = Arc::clone(self);
        let handle_for_main = app.clone();
        let _ = app.run_on_main_thread(move || {
            tray.sync_initial_if_unmodified(&handle_for_main, &status, token);
        });
    }

    fn refresh_internal(&self, app: &AppHandle, status: &RuntimeStatus, seq: u64, mode: TrayRefreshMode) {
        let Some(tray) = app.tray_by_id(TRAY_ID) else {
            return;
        };

        let has_warning = status.warnings.iter().any(|w| w.severity() != HealthSeverity::Ok);
        let profiles = app
            .try_state::<AppState>()
            .map(|st| st.config.try_profile_summaries())
            .unwrap_or_default();

        let key = TrayRenderKey {
            state: status.state,
            has_warning,
            active_profile_id: status.active_profile_id.clone(),
            active_profile_name: status.active_profile_name.clone(),
            profiles: profiles.clone(),
        };
        if !self.commit_render_key(key, seq, mode) {
            return;
        }

        let icon_bytes = match status.state {
            ConnectionState::Connected if !has_warning => ICON_ON,
            ConnectionState::Connected
            | ConnectionState::Connecting
            | ConnectionState::Degraded
            | ConnectionState::Error => ICON_WARN,
            ConnectionState::Disconnected => ICON_OFF,
        };
        if let Ok(img) = Image::from_bytes(icon_bytes) {
            let _ = tray.set_icon(Some(img));
        }

        let tooltip = format_tray_tooltip(status, has_warning);
        let _ = tray.set_tooltip(Some(&tooltip));

        match build_tray_menu(app, Some(status), &profiles) {
            Ok(menu) => {
                if let Err(err) = tray.set_menu(Some(menu)) {
                    warn!("Failed to update tray menu: {err}");
                }
            }
            Err(err) => warn!("Failed to build tray menu: {err}"),
        }
    }

    fn commit_render_key(&self, key: TrayRenderKey, seq: u64, mode: TrayRefreshMode) -> bool {
        let mut guard = self.sync_state.lock_unpoisoned();
        if mode == TrayRefreshMode::OnlyIfUnmodified && (self.current_status_seq() != seq || guard.last_seq > seq) {
            return false;
        }
        if seq < guard.last_seq || guard.last_key.as_ref() == Some(&key) {
            return false;
        }
        guard.last_seq = seq;
        guard.last_key = Some(key);
        true
    }
}

pub fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let profiles = app
        .try_state::<AppState>()
        .map(|st| st.config.try_profile_summaries())
        .unwrap_or_default();
    let menu = build_tray_menu(app, None, &profiles)?;
    let icon = Image::from_bytes(ICON_OFF)?;

    TrayIconBuilder::with_id(TRAY_ID)
        .icon(icon)
        .tooltip(messages::TOOLTIP_DISCONNECTED)
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| {
            handle_menu_event(app, event.id().as_ref());
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        })
        .build(app)?;

    Ok(())
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window(MAIN_WINDOW_LABEL) {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn format_tray_tooltip(status: &RuntimeStatus, has_warning: bool) -> String {
    let profile_name = status
        .active_profile_name
        .as_deref()
        .unwrap_or(messages::TOOLTIP_FALLBACK_PROFILE_NAME);
    match status.state {
        ConnectionState::Connected if has_warning => messages::tooltip_connected_with_warnings(profile_name),
        ConnectionState::Connected => messages::tooltip_connected(profile_name),
        ConnectionState::Connecting => messages::TOOLTIP_CONNECTING.to_string(),
        ConnectionState::Degraded => messages::TOOLTIP_DEGRADED.to_string(),
        ConnectionState::Error => messages::TOOLTIP_ERROR.to_string(),
        ConnectionState::Disconnected => messages::TOOLTIP_DISCONNECTED.to_string(),
    }
}

fn build_tray_menu(
    app: &AppHandle,
    status: Option<&RuntimeStatus>,
    profiles: &[ProfileSummary],
) -> tauri::Result<Menu<tauri::Wry>> {
    let connected = status.is_some_and(|s| s.state.is_active());
    let toggle_label = if connected {
        messages::MENU_LABEL_DISCONNECT
    } else {
        messages::MENU_LABEL_CONNECT
    };

    let show_item = MenuItem::with_id(app, MENU_SHOW, messages::MENU_LABEL_SHOW, true, None::<&str>)?;
    let toggle_item = MenuItem::with_id(app, MENU_TOGGLE_VPN, toggle_label, true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, MENU_QUIT, messages::MENU_LABEL_QUIT, true, None::<&str>)?;
    let active_id = status.and_then(|s| s.active_profile_id.as_ref().map(ProfileId::as_str));

    let menu = Menu::new(app)?;
    menu.append(&show_item)?;
    menu.append(&toggle_item)?;

    if !profiles.is_empty() {
        let submenu = Submenu::new(app, messages::MENU_LABEL_SERVER_SUBMENU, true)?;
        for profile in profiles {
            let label = if active_id == Some(profile.id.as_str()) {
                messages::active_profile_menu_label(&profile.name)
            } else {
                profile.name.clone()
            };
            let item = MenuItem::with_id(
                app,
                format!("{MENU_PROFILE_PREFIX}{}", profile.id),
                label,
                true,
                None::<&str>,
            )?;
            submenu.append(&item)?;
        }
        menu.append(&submenu)?;
    }

    menu.append(&PredefinedMenuItem::separator(app)?)?;
    menu.append(&quit_item)?;
    Ok(menu)
}

fn handle_menu_event(app: &AppHandle, id: &str) {
    match id {
        MENU_SHOW => show_main_window(app),
        MENU_TOGGLE_VPN => spawn_tray_toggle_vpn(app),
        MENU_QUIT => lifecycle::request_app_exit(app),
        other => {
            if let Some(profile_id) = other.strip_prefix(MENU_PROFILE_PREFIX) {
                spawn_tray_switch_profile(app, ProfileId::new(profile_id));
            }
        }
    }
}

fn spawn_tray_toggle_vpn(app: &AppHandle) {
    if lifecycle::is_exiting(app) {
        return;
    }
    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        if lifecycle::is_exiting(&app_handle) {
            return;
        }
        let Some(state) = app_handle.try_state::<AppState>() else {
            return;
        };
        let current_state = state.tunnel.connection_state().await;
        if lifecycle::is_exiting(&app_handle) {
            return;
        }
        let res = if current_state.is_active() {
            state.tunnel.disconnect().await
        } else {
            state.tunnel.connect().await
        };
        if let Err(err) = res {
            warn!("Tray VPN toggle error: {err}");
        }
    });
}

fn spawn_tray_switch_profile(app: &AppHandle, profile_id: ProfileId) {
    if lifecycle::is_exiting(app) {
        return;
    }
    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        if lifecycle::is_exiting(&app_handle) {
            return;
        }
        if let Some(state) = app_handle.try_state::<AppState>() {
            if let Err(err) = state.tunnel.switch_profile(&profile_id).await {
                warn!("Tray server switch failed: {err}");
            }
        }
    });
}
