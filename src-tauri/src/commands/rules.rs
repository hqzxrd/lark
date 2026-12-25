use lark_core::error::AppResult;
use lark_core::models::NetworkRule;
use tauri::State;

use crate::app::state::AppState;

#[tauri::command]
pub async fn list_network_rules(state: State<'_, AppState>) -> AppResult<Vec<NetworkRule>> {
    Ok(state.config.list_network_rules().await)
}

#[tauri::command]
pub async fn save_network_rule(state: State<'_, AppState>, rule: NetworkRule) -> AppResult<NetworkRule> {
    state.config.save_network_rule(rule).await
}

#[tauri::command]
pub async fn delete_network_rule(state: State<'_, AppState>, rule_id: String) -> AppResult<()> {
    state.config.delete_network_rule(&rule_id).await
}
