use lark_core::error::AppResult;
use lark_core::models::{ProfileId, RuntimeStatus};
use tauri::State;

use crate::app::state::AppState;

#[tauri::command]
pub async fn get_status(state: State<'_, AppState>) -> AppResult<RuntimeStatus> {
    Ok(state.status.get_status().await)
}

#[tauri::command]
pub async fn connect_vpn(state: State<'_, AppState>) -> AppResult<RuntimeStatus> {
    state.tunnel.connect().await
}

#[tauri::command]
pub async fn disconnect_vpn(state: State<'_, AppState>) -> AppResult<RuntimeStatus> {
    state.tunnel.disconnect().await
}

#[tauri::command]
pub async fn switch_profile(state: State<'_, AppState>, profile_id: ProfileId) -> AppResult<RuntimeStatus> {
    state.tunnel.switch_profile(&profile_id).await
}
