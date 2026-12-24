use tauri::State;

use crate::app::state::AppState;
use crate::core::error::AppResult;
use crate::core::models::EnrichedConnection;

#[tauri::command]
pub async fn list_connections(state: State<'_, AppState>) -> AppResult<Vec<EnrichedConnection>> {
    state.orchestrator.list_connections().await
}

#[tauri::command]
pub async fn close_connection(state: State<'_, AppState>, id: String) -> AppResult<()> {
    state.orchestrator.close_connection(&id).await
}

#[tauri::command]
pub async fn close_all_connections(state: State<'_, AppState>) -> AppResult<()> {
    state.orchestrator.close_all_connections().await
}

#[tauri::command]
pub async fn get_logs(state: State<'_, AppState>) -> AppResult<Vec<String>> {
    Ok(state.orchestrator.get_logs().await)
}
