pub mod app;
pub mod commands;
pub mod core;
pub mod infra;
pub mod modules;

use std::sync::Arc;

use tauri::Manager;
use tracing::{error, info};

use crate::app::lifecycle::handle_window_event;
use crate::app::state::{AppState, TauriEventSink};
use crate::app::tray;
use crate::core::orchestrator::Orchestrator;
use crate::infra::service_client::ServiceClient;
use crate::infra::storage::PortableStorage;
use crate::modules::ModuleRegistry;

pub fn run() {
    let Some(mut _single_instance) = app::single_instance::acquire_or_focus_existing() else {
        return;
    };
    let focus_listener = _single_instance.take_focus_listener();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    app::webview2_fallback::ensure_runtime_env();

    let storage = match PortableStorage::resolve() {
        Ok(s) => s,
        Err(err) => {
            error!("Failed to resolve portable storage directory: {err}");
            return;
        }
    };

    let service_client = ServiceClient::new();
    #[allow(unused_mut)]
    let mut registry = ModuleRegistry::new();

    #[cfg(feature = "local-modules")]
    let local_modules = modules::local::LocalModulesHandle::register(
        &storage,
        &service_client,
        &mut registry,
    );

    let orchestrator = match Orchestrator::new(storage, service_client, Arc::new(registry)) {
        Ok(o) => o,
        Err(err) => {
            error!("Failed to initialize orchestrator: {err}");
            return;
        }
    };

    let app_state = AppState::new(orchestrator.clone());

    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(app_state);

    #[cfg(feature = "local-modules")]
    let builder = local_modules.attach_plugins(builder);

    let build_result = builder
        .invoke_handler(tauri::generate_handler![
            commands::vpn::get_status,
            commands::vpn::connect_vpn,
            commands::vpn::disconnect_vpn,
            commands::vpn::switch_profile,
            commands::profiles::list_profiles,
            commands::profiles::import_profiles,
            commands::profiles::save_profile,
            commands::profiles::profile_to_yaml,
            commands::profiles::update_profile_yaml,
            commands::profiles::delete_profile,
            commands::profiles::test_profile_delay,
            commands::profiles::test_all_delays,
            commands::apps::list_running_apps,
            commands::apps::list_app_rules,
            commands::apps::save_app_rule,
            commands::apps::delete_app_rule,
            commands::apps::create_app_rule_from_path,
            commands::apps::inspect_app_folder_scopes,
            commands::apps::expand_app_rule_to_folder,
            commands::rules::list_network_rules,
            commands::rules::save_network_rule,
            commands::rules::delete_network_rule,
            commands::rules::get_settings,
            commands::rules::update_settings,
            commands::connections::list_connections,
            commands::connections::close_connection,
            commands::connections::close_all_connections,
            commands::connections::get_logs,
            commands::service::get_service_status,
            commands::service::install_service,
            commands::service::uninstall_service,
            commands::service::run_udp_diagnostics,
            commands::service::disable_system_proxy,
            commands::service::disable_udp_offload,
            commands::service::check_component_updates,
            commands::service::update_mihomo_component,
            commands::service::update_proxifyre_component,
            commands::service::update_geodb_component,
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            focus_listener.start(handle.clone());
            if let Err(err) = tray::setup_tray(&handle) {
                error!("Failed to initialize system tray: {err}");
            }

            let sink = TauriEventSink::new(handle.clone());
            let orch = orchestrator.clone();
            tauri::async_runtime::spawn(async move {
                orch.set_event_sink(sink).await;
                let seq_before = tray::current_status_seq();
                let initial = orch.get_status().await;
                if tray::current_status_seq() == seq_before {
                    let handle_for_main = handle.clone();
                    let _ = handle.run_on_main_thread(move || {
                        tray::refresh_tray_initial(&handle_for_main, &initial, seq_before);
                    });
                }
            });

            #[cfg(feature = "local-modules")]
            {
                local_modules.on_setup(app);
            }

            info!("Lark initialized");
            Ok(())
        })
        .on_window_event(|window, event| {
            handle_window_event(window.app_handle(), event);
        })
        .build(tauri::generate_context!());

    match build_result {
        Ok(app) => {
            app.run(|app_handle, event| {
                if let tauri::RunEvent::ExitRequested { api, .. } = event {
                    if !app::lifecycle::is_ready_to_exit() {
                        api.prevent_exit();
                        app::lifecycle::request_app_exit(app_handle);
                    }
                }
            });
        }
        Err(err) => {
            error!("Lark application terminated with error: {err}");
        }
    }
}
