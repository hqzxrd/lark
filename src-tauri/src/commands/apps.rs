use tauri::State;

use crate::app::state::AppState;
use crate::core::error::AppResult;
use crate::core::models::{AppFolderScopeInfo, AppRule, RunningProcessInfo};

#[tauri::command]
pub async fn list_running_apps(state: State<'_, AppState>) -> AppResult<Vec<RunningProcessInfo>> {
    state.orchestrator.list_running_apps().await
}

#[tauri::command]
pub async fn list_app_rules(state: State<'_, AppState>) -> AppResult<Vec<AppRule>> {
    Ok(state.orchestrator.list_app_rules().await)
}

#[tauri::command]
pub async fn save_app_rule(state: State<'_, AppState>, rule: AppRule) -> AppResult<AppRule> {
    state.orchestrator.save_app_rule(rule).await
}

#[tauri::command]
pub async fn delete_app_rule(state: State<'_, AppState>, app_id: String) -> AppResult<()> {
    state.orchestrator.delete_app_rule(&app_id).await
}

#[tauri::command]
pub async fn create_app_rule_from_path(
    state: State<'_, AppState>,
    path: String,
    is_folder: bool,
) -> AppResult<AppRule> {
    state
        .orchestrator
        .create_app_rule_from_path(&path, is_folder)
        .await
}

#[tauri::command]
pub async fn inspect_app_folder_scopes(
    state: State<'_, AppState>,
) -> AppResult<Vec<AppFolderScopeInfo>> {
    Ok(state.orchestrator.inspect_app_folder_scopes().await)
}

#[tauri::command]
pub async fn expand_app_rule_to_folder(
    state: State<'_, AppState>,
    app_id: String,
    folder_path: String,
) -> AppResult<Vec<AppRule>> {
    state
        .orchestrator
        .expand_app_rule_to_folder(&app_id, &folder_path)
        .await
}
