use lark_core::error::AppResult;
use lark_core::models::EnrichedConnection;
use tauri::State;

use crate::app::state::AppState;

#[tauri::command]
pub async fn list_connections(state: State<'_, AppState>) -> AppResult<Vec<EnrichedConnection>> {
    state.tunnel.list_connections().await
}

#[tauri::command]
pub async fn close_connection(state: State<'_, AppState>, id: String) -> AppResult<()> {
    state.tunnel.close_connection(&id).await
}

#[tauri::command]
pub async fn close_all_connections(state: State<'_, AppState>) -> AppResult<()> {
    state.tunnel.close_all_connections().await
}

#[tauri::command]
pub async fn get_logs(state: State<'_, AppState>) -> AppResult<Vec<String>> {
    Ok(state.tunnel.get_logs().await)
}
