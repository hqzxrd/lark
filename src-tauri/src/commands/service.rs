use lark_core::diagnostics::AppErrorPayload;
use lark_core::error::{AppError, AppResult};
use lark_core::models::{RuntimeStatus, ServiceStatus, UdpDiagnosticsReport};
use tauri::State;

use crate::app::state::AppState;

#[tauri::command]
pub async fn get_service_status(state: State<'_, AppState>) -> AppResult<ServiceStatus> {
    let settings = state.config.store().settings().await;
    Ok(state.service.query_status(&settings).await)
}

#[tauri::command]
pub async fn install_service(state: State<'_, AppState>) -> AppResult<ServiceStatus> {
    let settings = state.config.store().settings().await;
    let status = state.service.install_service(&settings).await?;
    state
        .tunnel
        .reconcile_after_service_install(status.pipe_connected)
        .await;
    let _ = state.status.emit_status().await;
    Ok(status)
}

#[tauri::command]
pub async fn uninstall_service(state: State<'_, AppState>) -> AppResult<ServiceStatus> {
    let settings = state.config.store().settings().await;
    let status = state.service.uninstall_service(&settings).await?;
    state.tunnel.reconcile_disconnected_kill_switch().await;
    let _ = state.status.emit_status().await;
    Ok(status)
}

#[tauri::command]
pub async fn run_udp_diagnostics(state: State<'_, AppState>) -> AppResult<UdpDiagnosticsReport> {
    if !state.tunnel.is_running_and_alive().await {
        return Err(AppError::Coded(AppErrorPayload::UdpDiagnosticsRequiresVpn));
    }
    let standard_port = state.config.store().settings().await.standard_port;
    state.service.run_udp_diagnostics(standard_port).await
}

#[tauri::command]
pub async fn disable_system_proxy(state: State<'_, AppState>) -> AppResult<RuntimeStatus> {
    state.service.disable_system_proxy().await?;
    Ok(state.status.emit_status().await)
}

#[tauri::command]
pub async fn disable_udp_offload(state: State<'_, AppState>) -> AppResult<RuntimeStatus> {
    state.service.disable_udp_offload().await?;
    Ok(state.status.emit_status().await)
}
