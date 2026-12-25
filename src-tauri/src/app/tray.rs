use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager};
use tracing::warn;

use crate::app::lifecycle;
use crate::app::state::AppState;
use crate::core::models::{ConnectionState, HealthSeverity, RuntimeStatus};

pub const TRAY_ID: &str = "lark-tray";
const MENU_SHOW: &str = "tray-show";
const MENU_TOGGLE_VPN: &str = "tray-toggle-vpn";
const MENU_QUIT: &str = "tray-quit";
const MENU_PROFILE_PREFIX: &str = "tray-profile:";

const ICON_OFF: &[u8] = include_bytes!("../../icons/tray-off.png");
const ICON_ON: &[u8] = include_bytes!("../../icons/tray-on.png");
const ICON_WARN: &[u8] = include_bytes!("../../icons/tray-warn.png");

pub fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let profiles = app
        .try_state::<AppState>()
        .map(|st| st.orchestrator.try_profile_summaries())
        .unwrap_or_default();
    let menu = build_tray_menu(app, None, &profiles)?;
    let icon = Image::from_bytes(ICON_OFF)?;

    TrayIconBuilder::with_id(TRAY_ID)
        .icon(icon)
        .tooltip("Lark — Отключён")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| {
            let id = event.id().as_ref().to_string();
            handle_menu_event(app, &id);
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

static STATUS_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn next_status_seq() -> u64 {
    STATUS_SEQ.fetch_add(1, Ordering::SeqCst) + 1
}

pub fn current_status_seq() -> u64 {
    STATUS_SEQ.load(Ordering::SeqCst)
}

#[derive(PartialEq, Eq)]
struct TrayRenderKey {
    state: ConnectionState,
    has_warning: bool,
    active_profile_id: Option<String>,
    active_profile_name: Option<String>,
    profiles: Vec<(String, String)>,
}

#[derive(Default)]
struct TraySyncState {
    last_key: Option<TrayRenderKey>,
    last_seq: u64,
}

fn tray_sync_state() -> &'static Mutex<TraySyncState> {
    static STATE: OnceLock<Mutex<TraySyncState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(TraySyncState::default()))
}

pub fn refresh_tray(app: &AppHandle, status: &RuntimeStatus) {
    refresh_tray_internal(app, status, None, false);
}

pub fn refresh_tray_sequenced(app: &AppHandle, status: &RuntimeStatus, seq: u64) {
    refresh_tray_internal(app, status, Some(seq), false);
}

pub fn refresh_tray_initial(app: &AppHandle, status: &RuntimeStatus, expected_seq: u64) {
    if current_status_seq() != expected_seq {
        return;
    }
    refresh_tray_internal(app, status, Some(expected_seq), true);
}

fn refresh_tray_internal(
    app: &AppHandle,
    status: &RuntimeStatus,
    seq: Option<u64>,
    require_unmodified: bool,
) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else {
        return;
    };

    let has_warning = status
        .warnings
        .iter()
        .any(|w| matches!(w.severity, HealthSeverity::Warn | HealthSeverity::Error));

    let profiles = app
        .try_state::<AppState>()
        .map(|st| st.orchestrator.try_profile_summaries())
        .unwrap_or_default();

    let key = TrayRenderKey {
        state: status.state,
        has_warning,
        active_profile_id: status.active_profile_id.clone(),
        active_profile_name: status.active_profile_name.clone(),
        profiles: profiles.clone(),
    };
    {
        let mut guard = tray_sync_state()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(s) = seq {
            if require_unmodified && (current_status_seq() != s || guard.last_seq > s) {
                return;
            }
            if s < guard.last_seq {
                return;
            }
            guard.last_seq = s;
        }
        if guard.last_key.as_ref() == Some(&key) {
            return;
        }
        guard.last_key = Some(key);
    }

    let icon_bytes = match status.state {
        ConnectionState::Connected if !has_warning => ICON_ON,
        ConnectionState::Connected | ConnectionState::Degraded | ConnectionState::Error => {
            ICON_WARN
        }
        ConnectionState::Connecting => ICON_WARN,
        ConnectionState::Disconnected => ICON_OFF,
    };

    if let Ok(img) = Image::from_bytes(icon_bytes) {
        let _ = tray.set_icon(Some(img));
    }

    let tooltip = match status.state {
        ConnectionState::Connected if has_warning => format!(
            "Lark — Подключён ({}) · Есть предупреждения",
            status.active_profile_name.as_deref().unwrap_or("VPN")
        ),
        ConnectionState::Connected => format!(
            "Lark — Подключён ({})",
            status.active_profile_name.as_deref().unwrap_or("VPN")
        ),
        ConnectionState::Connecting => "Lark — Подключение...".to_string(),
        ConnectionState::Degraded => "Lark — Подключён с предупреждением".to_string(),
        ConnectionState::Error => "Lark — Ошибка подключения".to_string(),
        ConnectionState::Disconnected => "Lark — Отключён".to_string(),
    };
    let _ = tray.set_tooltip(Some(&tooltip));

    match build_tray_menu(app, Some(status), &profiles) {
        Ok(menu) => {
            if let Err(err) = tray.set_menu(Some(menu)) {
                warn!("Failed to update tray menu: {err}");
            }
        }
        Err(err) => {
            warn!("Failed to build tray menu: {err}");
        }
    }
}

fn build_tray_menu(
    app: &AppHandle,
    status: Option<&RuntimeStatus>,
    profiles: &[(String, String)],
) -> tauri::Result<Menu<tauri::Wry>> {
    let connected = status
        .map(|s| {
            matches!(
                s.state,
                ConnectionState::Connected
                    | ConnectionState::Connecting
                    | ConnectionState::Degraded
            )
        })
        .unwrap_or(false);

    let toggle_label = if connected {
        "Отключить VPN"
    } else {
        "Подключить VPN"
    };

    let show_item = MenuItem::with_id(app, MENU_SHOW, "Открыть Lark", true, None::<&str>)?;
    let toggle_item = MenuItem::with_id(app, MENU_TOGGLE_VPN, toggle_label, true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, MENU_QUIT, "Выход", true, None::<&str>)?;

    let active_id = status.and_then(|s| s.active_profile_id.as_deref());

    let menu = Menu::new(app)?;
    menu.append(&show_item)?;
    menu.append(&toggle_item)?;

    if !profiles.is_empty() {
        let submenu = Submenu::new(app, "Сервер", true)?;
        for (profile_id, profile_name) in profiles {
            let label = if active_id == Some(profile_id.as_str()) {
                format!("• {profile_name}")
            } else {
                profile_name.clone()
            };
            let item = MenuItem::with_id(
                app,
                format!("{MENU_PROFILE_PREFIX}{profile_id}"),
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
        MENU_TOGGLE_VPN => {
            if lifecycle::is_exiting() {
                return;
            }
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                if lifecycle::is_exiting() {
                    return;
                }
                let Some(state) = app_handle.try_state::<AppState>() else {
                    return;
                };
                let current_state = state.orchestrator.connection_state().await;
                if lifecycle::is_exiting() {
                    return;
                }
                let res = match current_state {
                    ConnectionState::Connected
                    | ConnectionState::Connecting
                    | ConnectionState::Degraded => state.orchestrator.disconnect().await,
                    _ => state.orchestrator.connect().await,
                };
                if let Err(err) = res {
                    warn!("Tray VPN toggle error: {err}");
                }
            });
        }
        MENU_QUIT => {
            lifecycle::request_app_exit(app);
        }
        other => {
            if let Some(profile_id) = other.strip_prefix(MENU_PROFILE_PREFIX) {
                if lifecycle::is_exiting() {
                    return;
                }
                let profile_id = profile_id.to_string();
                let app_handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    if lifecycle::is_exiting() {
                        return;
                    }
                    if let Some(state) = app_handle.try_state::<AppState>() {
                        if let Err(err) = state.orchestrator.switch_profile(&profile_id).await {
                            warn!("Tray server switch failed: {err}");
                        }
                    }
                });
            }
        }
    }
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}
