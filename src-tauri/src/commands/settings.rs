use lark_core::error::AppResult;
use lark_core::models::AppSettings;
use tauri::State;

use crate::app::state::AppState;

#[tauri::command]
pub async fn get_settings(state: State<'_, AppState>) -> AppResult<AppSettings> {
    Ok(state.config.get_settings().await)
}

#[tauri::command]
pub async fn update_settings(state: State<'_, AppState>, settings: AppSettings) -> AppResult<AppSettings> {
    state.config.update_settings(settings).await
}
