use tauri::State;

use crate::app::state::AppState;
use crate::core::error::AppResult;
use crate::core::models::RuntimeStatus;

#[tauri::command]
pub async fn get_status(state: State<'_, AppState>) -> AppResult<RuntimeStatus> {
    Ok(state.orchestrator.get_status().await)
}

#[tauri::command]
pub async fn connect_vpn(state: State<'_, AppState>) -> AppResult<RuntimeStatus> {
    state.orchestrator.connect().await
}

#[tauri::command]
pub async fn disconnect_vpn(state: State<'_, AppState>) -> AppResult<RuntimeStatus> {
    state.orchestrator.disconnect().await
}

#[tauri::command]
pub async fn switch_profile(
    state: State<'_, AppState>,
    profile_id: String,
) -> AppResult<RuntimeStatus> {
    state.orchestrator.switch_profile(&profile_id).await
}
