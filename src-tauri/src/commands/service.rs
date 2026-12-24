use tauri::{AppHandle, Emitter, State};

use crate::app::state::AppState;
use crate::core::error::AppResult;
use crate::core::models::{RuntimeStatus, ServiceStatus, UdpDiagnosticsReport};
use crate::infra::updater::{ComponentUpdateResult, ComponentsCheckReport};

const EVENT_COMPONENT_PROGRESS: &str = "lark://component-progress";

#[tauri::command]
pub async fn get_service_status(state: State<'_, AppState>) -> AppResult<ServiceStatus> {
    Ok(state.orchestrator.get_service_status().await)
}

#[tauri::command]
pub async fn install_service(state: State<'_, AppState>) -> AppResult<ServiceStatus> {
    state.orchestrator.install_service().await
}

#[tauri::command]
pub async fn uninstall_service(state: State<'_, AppState>) -> AppResult<ServiceStatus> {
    state.orchestrator.uninstall_service().await
}

#[tauri::command]
pub async fn run_udp_diagnostics(state: State<'_, AppState>) -> AppResult<UdpDiagnosticsReport> {
    state.orchestrator.run_udp_diagnostics().await
}

#[tauri::command]
pub async fn disable_system_proxy(state: State<'_, AppState>) -> AppResult<RuntimeStatus> {
    state.orchestrator.disable_system_proxy().await
}

#[tauri::command]
pub async fn disable_udp_offload(state: State<'_, AppState>) -> AppResult<RuntimeStatus> {
    state.orchestrator.disable_udp_offload().await
}

#[tauri::command]
pub async fn check_component_updates(
    state: State<'_, AppState>,
) -> AppResult<ComponentsCheckReport> {
    Ok(state.orchestrator.check_component_updates().await)
}

#[tauri::command]
pub async fn update_mihomo_component(
    app: AppHandle,
    state: State<'_, AppState>,
) -> AppResult<ComponentUpdateResult> {
    state
        .orchestrator
        .update_mihomo_component(move |ev| {
            let _ = app.emit(EVENT_COMPONENT_PROGRESS, &ev);
        })
        .await
}

#[tauri::command]
pub async fn update_proxifyre_component(
    app: AppHandle,
    state: State<'_, AppState>,
) -> AppResult<ComponentUpdateResult> {
    state
        .orchestrator
        .update_proxifyre_component(move |ev| {
            let _ = app.emit(EVENT_COMPONENT_PROGRESS, &ev);
        })
        .await
}

#[tauri::command]
pub async fn update_geodb_component(
    app: AppHandle,
    state: State<'_, AppState>,
) -> AppResult<ComponentUpdateResult> {
    state
        .orchestrator
        .update_geodb_component(move |ev| {
            let _ = app.emit(EVENT_COMPONENT_PROGRESS, &ev);
        })
        .await
}
