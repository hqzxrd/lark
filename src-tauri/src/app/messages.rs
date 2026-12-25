//! User-facing Russian labels and tooltips for the application shell and system tray.

pub(super) const TOOLTIP_DISCONNECTED: &str = "Lark — Отключён";
pub(super) const TOOLTIP_CONNECTING: &str = "Lark — Подключение...";
pub(super) const TOOLTIP_DEGRADED: &str = "Lark — Подключён с предупреждением";
pub(super) const TOOLTIP_ERROR: &str = "Lark — Ошибка подключения";
pub(super) const TOOLTIP_FALLBACK_PROFILE_NAME: &str = "VPN";

pub(super) const MENU_LABEL_SHOW: &str = "Открыть Lark";
pub(super) const MENU_LABEL_CONNECT: &str = "Подключить VPN";
pub(super) const MENU_LABEL_DISCONNECT: &str = "Отключить VPN";
pub(super) const MENU_LABEL_SERVER_SUBMENU: &str = "Сервер";
pub(super) const MENU_LABEL_QUIT: &str = "Выход";

pub(super) fn tooltip_connected(profile_name: &str) -> String {
    format!("Lark — Подключён ({profile_name})")
}

pub(super) fn tooltip_connected_with_warnings(profile_name: &str) -> String {
    format!("Lark — Подключён ({profile_name}) · Есть предупреждения")
}

pub(super) fn active_profile_menu_label(profile_name: &str) -> String {
    format!("• {profile_name}")
}
