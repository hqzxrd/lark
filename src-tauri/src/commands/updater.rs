use lark_core::error::AppResult;
use tauri::{Emitter, State};

use crate::app::state::{AppState, EVENT_COMPONENT_PROGRESS};
use crate::infra::updater::{ComponentUpdateResult, ComponentsCheckReport};

#[tauri::command]
pub async fn check_component_updates(state: State<'_, AppState>) -> AppResult<ComponentsCheckReport> {
    Ok(state.updater.check_component_updates().await)
}

#[tauri::command]
pub async fn update_mihomo_component(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> AppResult<ComponentUpdateResult> {
    state
        .updater
        .update_mihomo_component(move |ev| {
            let _ = app.emit(EVENT_COMPONENT_PROGRESS, &ev);
        })
        .await
}

#[tauri::command]
pub async fn update_proxifyre_component(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> AppResult<ComponentUpdateResult> {
    state
        .updater
        .update_proxifyre_component(move |ev| {
            let _ = app.emit(EVENT_COMPONENT_PROGRESS, &ev);
        })
        .await
}

#[tauri::command]
pub async fn update_geodb_component(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> AppResult<ComponentUpdateResult> {
    state
        .updater
        .update_geodb_component(move |ev| {
            let _ = app.emit(EVENT_COMPONENT_PROGRESS, &ev);
        })
        .await
}
