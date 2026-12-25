//! Desktop shell layer: composition root (`AppState`), Tauri bootstrap, system tray,
//! single-instance handoff, shutdown coordination, and WebView2 fallback dialog.

pub mod bootstrap;
pub mod lifecycle;
mod messages;
pub mod single_instance;
pub mod state;
pub mod tray;
pub mod webview2_fallback;
