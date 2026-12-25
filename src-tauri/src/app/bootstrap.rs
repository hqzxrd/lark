//! Application composition root and Tauri desktop shell bootstrap.
//!
//! Acquires the single-instance guard, wires backend services and optional local modules,
//! registers IPC commands, initializes the tray icon, and runs the event loop.

use std::sync::Arc;

use tauri::Manager;
use tracing::{error, info};

use crate::app::lifecycle::{self, handle_window_event, ShutdownCoordinator};
use crate::app::single_instance::{self, FocusListenerConfig};
use crate::app::state::{AppState, TauriEventSink};
use crate::app::tray::{self, TrayCoordinator};
use crate::app::webview2_fallback;
use crate::commands;
use crate::infra::service_client::ServiceClient;
use crate::infra::storage::PortableStorage;
use crate::modules::ModuleRegistry;
use crate::services::config::{ConfigService, ConfigStore, MihomoVersionCache};
use crate::services::events::EventSinkSlot;
use crate::services::module_coordinator::ModuleCoordinator;
use crate::services::service::ServiceSupervisor;
use crate::services::status::StatusService;
use crate::services::tunnel::state::LiveRuntime;
use crate::services::tunnel::{ProtectionOps, TunnelController, TunnelDeps};
use crate::services::updater::ComponentUpdater;

/// Initializes logging, single-instance guard, optional local modules, application services,
/// tray icon, and runs the Tauri desktop event loop.
pub fn run() {
    let Some(mut _single_instance) = single_instance::acquire_or_focus_existing() else {
        return;
    };
    let focus_listener = _single_instance.take_focus_listener();

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    webview2_fallback::ensure_runtime_env();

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
    let local_modules = crate::modules::local::LocalModulesHandle::register(&storage, &service_client, &mut registry);

    let (config_store, startup_warnings) = ConfigStore::new(storage);
    let config_store = Arc::new(config_store);
    let mihomo_version_cache = Arc::new(MihomoVersionCache::new());
    let live = Arc::new(LiveRuntime::new(startup_warnings));
    let service_supervisor = Arc::new(ServiceSupervisor::new(service_client.clone()));
    let event_sink = Arc::new(EventSinkSlot::new());
    let modules = Arc::new(registry);

    let tray = Arc::new(TrayCoordinator::new());
    let shutdown = Arc::new(ShutdownCoordinator::new());

    let status = Arc::new(StatusService::new(
        Arc::clone(&config_store),
        Arc::clone(&live),
        Arc::clone(&mihomo_version_cache),
        Arc::clone(&service_supervisor),
        Arc::clone(&modules),
        Arc::clone(&event_sink),
    ));
    let protection = ProtectionOps::new(service_client);
    let tunnel = TunnelController::new(TunnelDeps {
        config: Arc::clone(&config_store),
        live: Arc::clone(&live),
        mihomo_version_cache: Arc::clone(&mihomo_version_cache),
        service_supervisor: Arc::clone(&service_supervisor),
        modules: Arc::clone(&modules),
        status: Arc::clone(&status),
        event_sink: Arc::clone(&event_sink),
        protection,
    });
    let config = Arc::new(ConfigService::new(
        Arc::clone(&config_store),
        Arc::clone(&tunnel),
        Arc::clone(&status),
        Arc::clone(&mihomo_version_cache),
    ));
    let updater = Arc::new(ComponentUpdater::new(
        Arc::clone(&config_store),
        Arc::clone(&tunnel),
        Arc::clone(&service_supervisor),
        Arc::clone(&status),
        Arc::clone(&mihomo_version_cache),
    ));
    let module_coordinator = Arc::new(ModuleCoordinator::new(Arc::clone(&tunnel), Arc::clone(&status)));

    let app_state = AppState {
        config,
        tunnel: Arc::clone(&tunnel),
        service: service_supervisor,
        updater,
        status: Arc::clone(&status),
        module_coordinator,
        tray: Arc::clone(&tray),
        shutdown,
    };

    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(app_state);

    #[cfg(feature = "local-modules")]
    let builder = local_modules.attach_plugins(builder);

    let build_result = register_commands(builder)
        .setup(move |app| {
            setup_app_shell(
                app,
                focus_listener,
                Arc::clone(&tunnel),
                Arc::clone(&status),
                Arc::clone(&tray),
            );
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
                    if !lifecycle::is_ready_to_exit(app_handle) {
                        api.prevent_exit();
                        lifecycle::request_app_exit(app_handle);
                    }
                }
            });
        }
        Err(err) => {
            error!("Lark application terminated with error: {err}");
        }
    }
}

fn setup_app_shell(
    app: &mut tauri::App,
    focus_listener: FocusListenerConfig,
    tunnel: Arc<TunnelController>,
    status: Arc<StatusService>,
    tray: Arc<TrayCoordinator>,
) {
    let handle = app.handle().clone();
    focus_listener.start(handle.clone());
    if let Err(err) = tray::setup_tray(&handle) {
        error!("Failed to initialize system tray: {err}");
    }

    let sink = TauriEventSink::new(handle.clone(), Arc::clone(&tray));
    tauri::async_runtime::spawn(async move {
        tunnel.attach_event_sink(sink).await;
        let token = tray.begin_initial_sync();
        let initial = status.get_status().await;
        tray.sync_initial_on_main_thread(&handle, initial, token);
    });
}

fn register_commands(builder: tauri::Builder<tauri::Wry>) -> tauri::Builder<tauri::Wry> {
    builder.invoke_handler(tauri::generate_handler![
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
        commands::settings::get_settings,
        commands::settings::update_settings,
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
        commands::updater::check_component_updates,
        commands::updater::update_mihomo_component,
        commands::updater::update_proxifyre_component,
        commands::updater::update_geodb_component,
    ])
}
