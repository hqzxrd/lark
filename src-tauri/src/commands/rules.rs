use tauri::State;

use crate::app::state::AppState;
use crate::core::error::AppResult;
use crate::core::models::{AppSettings, NetworkRule};

#[tauri::command]
pub async fn list_network_rules(state: State<'_, AppState>) -> AppResult<Vec<NetworkRule>> {
    Ok(state.orchestrator.list_network_rules().await)
}

#[tauri::command]
pub async fn save_network_rule(
    state: State<'_, AppState>,
    rule: NetworkRule,
) -> AppResult<NetworkRule> {
    state.orchestrator.save_network_rule(rule).await
}

#[tauri::command]
pub async fn delete_network_rule(state: State<'_, AppState>, rule_id: String) -> AppResult<()> {
    state.orchestrator.delete_network_rule(&rule_id).await
}

#[tauri::command]
pub async fn get_settings(state: State<'_, AppState>) -> AppResult<AppSettings> {
    Ok(state.orchestrator.get_settings().await)
}

#[tauri::command]
pub async fn update_settings(
    state: State<'_, AppState>,
    settings: AppSettings,
) -> AppResult<AppSettings> {
    state.orchestrator.update_settings(settings).await
}
