use std::collections::HashMap;
use tauri::State;

use crate::app::state::AppState;
use crate::core::error::AppResult;
use crate::core::models::Profile;

#[tauri::command]
pub async fn list_profiles(state: State<'_, AppState>) -> AppResult<Vec<Profile>> {
    Ok(state.orchestrator.list_profiles().await)
}

#[tauri::command]
pub async fn import_profiles(
    state: State<'_, AppState>,
    input: String,
) -> AppResult<Vec<Profile>> {
    state.orchestrator.import_profiles(&input).await
}

#[tauri::command]
pub async fn save_profile(state: State<'_, AppState>, profile: Profile) -> AppResult<Profile> {
    state.orchestrator.save_profile(profile).await
}

#[tauri::command]
pub async fn profile_to_yaml(
    state: State<'_, AppState>,
    profile_id: String,
) -> AppResult<String> {
    state.orchestrator.profile_to_yaml(&profile_id).await
}

#[tauri::command]
pub async fn update_profile_yaml(
    state: State<'_, AppState>,
    profile_id: String,
    yaml: String,
) -> AppResult<Profile> {
    state
        .orchestrator
        .update_profile_yaml(&profile_id, &yaml)
        .await
}

#[tauri::command]
pub async fn delete_profile(state: State<'_, AppState>, profile_id: String) -> AppResult<()> {
    state.orchestrator.delete_profile(&profile_id).await
}

#[tauri::command]
pub async fn test_profile_delay(
    state: State<'_, AppState>,
    profile_id: String,
) -> AppResult<Option<u32>> {
    state.orchestrator.test_profile_delay(&profile_id).await
}

#[tauri::command]
pub async fn test_all_delays(
    state: State<'_, AppState>,
) -> AppResult<HashMap<String, Option<u32>>> {
    state.orchestrator.test_all_delays().await
}
