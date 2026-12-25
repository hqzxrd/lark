//! Linear `mihomo` session lifecycle helpers: binary lookup, ports, GeoDB sync, launch, hot-reload, and streams.
//!
//! [`MihomoLaunchSpec`] bundles the borrowed inputs needed to spawn `mihomo` and regenerate a
//! minimal active-profile fallback config; callers always release Protected DNS NRPT before
//! invoking [`stop_mihomo_handles`].

use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use crate::infra::mihomo::{
    generate_random_secret, pick_free_local_port, resolve_mihomo_binary, MihomoClient, MihomoProcess,
    MihomoStreamHandle,
};
use crate::infra::network::{disable_windows_system_proxy, find_tcp_port_owner, read_windows_system_proxy};
use crate::infra::storage::PortableStorage;
use crate::modules::ModuleHooksSnapshot;
use crate::services::blocking::{is_isolated_test_mode, run_blocking};
use crate::services::config::{ConfigStore, SessionInputs};
use crate::services::events::EventSinkSlot;
use crate::services::status::detect_geodb_in_dirs;
use crate::services::tunnel::state::{ActiveSessionHandles, LiveRuntime, SessionPorts};
use crate::sync::{MutexExt, RwLockExt};
use lark_core::config_generator::{
    generate_mihomo_config_with_options, GeneratedMihomoConfig, GeoDbStatus, MihomoConfigInput, ProtectedDnsMode,
    GEO_FILES,
};
use lark_core::diagnostics::{AppErrorPayload, PortOwner, PortRole};
use lark_core::error::{AppError, AppResult};
use lark_core::models::{AppSettings, Profile, TrafficSample};
use tracing::{info, warn};

const MIHOMO_READY_TIMEOUT: Duration = Duration::from_secs(10);
const MIHOMO_EXIT_SETTLE_DELAY: Duration = Duration::from_millis(150);
const MIHOMO_ERROR_EXCERPT_LINES: usize = 5;
const PORT_PICK_MAX_ATTEMPTS: usize = 32;

/// Log marker emitted by `mihomo` when a listener socket fails to bind asynchronously.
const MIHOMO_LISTEN_ERR_MARKER: &str = "listen err:";

/// Case-insensitive substrings identifying error/fatal lines in `mihomo` stdout/stderr logs.
const MIHOMO_ERROR_LOG_MARKERS: &[&str] = &["level=error", "level=fatal", "[stderr]", "error", "failed"];

/// Case-insensitive loopback host markers used when matching Windows system proxy settings.
const LOOPBACK_HOST_MARKERS: &[&str] = &["127.0.0.1", "localhost"];

/// Parameters needed to spawn `mihomo` and regenerate a minimal fallback config if needed.
pub(crate) struct MihomoLaunchSpec<'a> {
    pub storage: &'a PortableStorage,
    pub inputs: &'a SessionInputs,
    pub module_hooks: &'a ModuleHooksSnapshot,
    pub binary_path: &'a Path,
    pub ports: &'a SessionPorts,
    pub geo_db_status: GeoDbStatus,
    pub protected_dns_mode: ProtectedDnsMode,
}

struct BusyLocalPort {
    role: PortRole,
    port: u16,
    protocol: &'static str,
    owner: Option<PortOwner>,
}

enum SpawnAttemptFailure {
    HardError(AppError),
    WaitFailed {
        wait_error: AppError,
        exit_status: Option<std::process::ExitStatus>,
        recent_logs: Vec<String>,
    },
}

/// Resolves the `mihomo` binary path on Tokio's blocking pool.
pub(crate) async fn resolve_mihomo_binary_async(
    settings: &AppSettings,
    storage: &PortableStorage,
) -> AppResult<PathBuf> {
    let settings_clone = settings.clone();
    let storage_clone = storage.clone();
    run_blocking(
        |err| AppError::Mihomo(format!("mihomo binary lookup worker failed: {err}")),
        move || resolve_mihomo_binary(&settings_clone, &storage_clone),
    )
    .await
}

/// Allocates ephemeral local API and per-app listener ports plus session credentials.
pub(crate) fn allocate_session_ports(settings: &AppSettings) -> AppResult<SessionPorts> {
    let api_port = pick_free_local_port()?;
    let app_standard_port = pick_distinct_free_port(&[settings.standard_port, settings.strict_port, api_port])?;
    let app_strict_port = pick_distinct_free_port(&[
        settings.standard_port,
        settings.strict_port,
        api_port,
        app_standard_port,
    ])?;
    Ok(SessionPorts {
        api_port,
        app_standard_port,
        app_strict_port,
        api_secret: generate_random_secret(),
        session_password: generate_random_secret(),
    })
}

/// Verifies that both configured local proxy ports are free on TCP and UDP before launch.
pub(crate) async fn verify_connect_proxy_ports_free(settings: &AppSettings) -> AppResult<()> {
    let standard_port = settings.standard_port;
    let strict_port = settings.strict_port;
    run_blocking(
        |err| AppError::Mihomo(format!("Port pre-flight worker failed: {err}")),
        move || {
            if let Some(busy) =
                find_busy_local_port(&[(PortRole::Standard, standard_port), (PortRole::Strict, strict_port)])
            {
                return Err(AppError::Coded(AppErrorPayload::PortBusy {
                    protocol: busy.protocol.to_string(),
                    port: busy.port,
                    role: busy.role,
                    owner: busy.owner,
                }));
            }
            Ok(())
        },
    )
    .await
}

/// Clears a stale loopback Windows system proxy so per-app interception starts cleanly.
pub(crate) async fn clear_stale_loopback_system_proxy() {
    if is_isolated_test_mode() {
        return;
    }
    if let Err(err) = tokio::task::spawn_blocking(|| {
        let Some(proxy_server) = read_windows_system_proxy() else {
            return;
        };
        let lower = proxy_server.to_ascii_lowercase();
        if !LOOPBACK_HOST_MARKERS.iter().any(|marker| lower.contains(marker)) {
            return;
        }
        if let Err(err) = disable_windows_system_proxy() {
            warn!("Could not auto-disable loopback Windows system proxy: {err}");
        } else {
            info!("Auto-disabled stale loopback Windows system proxy ({proxy_server})");
        }
    })
    .await
    {
        warn!("Stale loopback proxy cleanup worker failed: {err}");
    }
}

/// Syncs GeoDB files from `bin/` and the `mihomo` binary directory into `runtime/` and reports availability.
pub(crate) async fn sync_and_detect_runtime_geodb(storage: &PortableStorage, mihomo_bin: &Path) -> GeoDbStatus {
    let bin_for_geo = mihomo_bin.to_path_buf();
    let storage_for_geo = storage.clone();
    match tokio::task::spawn_blocking(move || {
        sync_geo_databases(&bin_for_geo, &storage_for_geo);
        detect_geodb_in_dirs(&[storage_for_geo.runtime_dir()])
    })
    .await
    {
        Ok(status) => status,
        Err(err) => {
            warn!("GeoDB sync worker failed: {err}");
            GeoDbStatus::all_present()
        }
    }
}

/// Generates `mihomo.yaml` and proxy name mappings for the given session inputs.
pub(crate) fn generate_session_config(
    inputs: &SessionInputs,
    module_hooks: &ModuleHooksSnapshot,
    ports: &SessionPorts,
    geo_db_status: GeoDbStatus,
    protected_dns_mode: ProtectedDnsMode,
    external_profiles: &[Profile],
) -> AppResult<GeneratedMihomoConfig> {
    generate_mihomo_config_with_options(
        &MihomoConfigInput {
            profile: &inputs.profile,
            settings: &inputs.settings,
            app_rules: &inputs.app_rules,
            network_rules: &inputs.network_rules,
            module_hooks,
            api_port: ports.api_port,
            app_standard_port: Some(ports.app_standard_port),
            app_strict_port: Some(ports.app_strict_port),
            api_secret: &ports.api_secret,
            session_auth_password: &ports.session_password,
            external_profiles,
        },
        geo_db_status,
        protected_dns_mode,
    )
}

/// Writes config, launches `mihomo`, waits for readiness, and rejects async listener bind errors.
///
/// Retries once without embedded sibling profiles so one malformed unused profile never breaks connect.
pub(crate) async fn launch_mihomo(
    spec: MihomoLaunchSpec<'_>,
    mut generated: GeneratedMihomoConfig,
) -> AppResult<(MihomoProcess, MihomoClient, GeneratedMihomoConfig)> {
    let mut attempt_with_externals = true;

    loop {
        let (process, client) =
            match try_spawn_mihomo_once(spec.storage, spec.binary_path, spec.ports, &generated.yaml).await {
                Ok(pair) => pair,
                Err(SpawnAttemptFailure::HardError(err)) => return Err(err),
                Err(SpawnAttemptFailure::WaitFailed {
                    wait_error,
                    exit_status,
                    recent_logs,
                }) => {
                    if attempt_with_externals && generated.profile_proxy_names.len() > 1 {
                        warn!(
                            "mihomo startup failed with {} embedded profiles; retrying with active profile only",
                            generated.profile_proxy_names.len()
                        );
                        attempt_with_externals = false;
                        if let Ok(minimal_config) = generate_session_config(
                            spec.inputs,
                            spec.module_hooks,
                            spec.ports,
                            spec.geo_db_status,
                            spec.protected_dns_mode,
                            &[],
                        ) {
                            generated = minimal_config;
                            continue;
                        }
                    }
                    return Err(build_mihomo_startup_error(&wait_error, exit_status, &recent_logs));
                }
            };

        let startup_logs = process.recent_logs();
        if let Some(bind_error_line) = startup_logs
            .iter()
            .find(|line| line.contains(MIHOMO_LISTEN_ERR_MARKER))
            .cloned()
        {
            stop_mihomo_process(process, "after bind error").await;
            return Err(AppError::Coded(AppErrorPayload::MihomoBindFailed {
                detail: bind_error_line,
            }));
        }

        return Ok((process, client, generated));
    }
}

/// Applies updated YAML in-memory via `PUT /configs?force=true` before disk persistence.
///
/// Retries once with only the active profile if sibling profiles fail reload; returns `None`
/// when a full cold restart is required.
pub(crate) async fn reload_mihomo_with_fallback(
    client: &MihomoClient,
    inputs: &SessionInputs,
    module_hooks: &ModuleHooksSnapshot,
    ports: &SessionPorts,
    geo_db_status: GeoDbStatus,
    protected_dns_mode: ProtectedDnsMode,
    mut generated: GeneratedMihomoConfig,
) -> Option<GeneratedMihomoConfig> {
    let mut attempt_with_externals = true;
    loop {
        let err = match client.reload_config_payload(&generated.yaml).await {
            Ok(()) => return Some(generated),
            Err(err) => err,
        };
        if attempt_with_externals && generated.profile_proxy_names.len() > 1 {
            warn!(
                "mihomo hot-reload failed with {} embedded profiles ({err}); retrying active profile only",
                generated.profile_proxy_names.len()
            );
            attempt_with_externals = false;
            if let Ok(minimal_config) =
                generate_session_config(inputs, module_hooks, ports, geo_db_status, protected_dns_mode, &[])
            {
                generated = minimal_config;
                continue;
            }
        }
        warn!("mihomo PUT /configs?force=true hot-reload failed ({err}); falling back to cold restart");
        return None;
    }
}

/// Spawns `/traffic` and `/connections` WebSocket streams merging monotonic byte totals.
pub(crate) fn spawn_live_streams(
    client: &MihomoClient,
    live: Arc<LiveRuntime>,
    config: Arc<ConfigStore>,
    event_sink: Arc<EventSinkSlot>,
    runtime_handle: Option<tokio::runtime::Handle>,
) -> (Option<MihomoStreamHandle>, Option<MihomoStreamHandle>) {
    let Some(runtime_handle) = runtime_handle else {
        warn!("Skipping mihomo live telemetry streams: no active Tokio runtime handle");
        return (None, None);
    };

    let shared_traffic = Arc::new(StdMutex::new(TrafficSample::default()));

    let traffic_totals = Arc::clone(&shared_traffic);
    let live_traffic = Arc::clone(&live);
    let sink_traffic = Arc::clone(&event_sink);
    let handle_traffic = runtime_handle.clone();
    let traffic_stream = client.spawn_traffic_stream(move |sample| {
        let merged = {
            let mut guard = traffic_totals.lock_unpoisoned();
            guard.up_bytes_per_sec = sample.up_bytes_per_sec;
            guard.down_bytes_per_sec = sample.down_bytes_per_sec;
            if sample.total_upload > guard.total_upload {
                guard.total_upload = sample.total_upload;
            }
            if sample.total_download > guard.total_download {
                guard.total_download = sample.total_download;
            }
            guard.clone()
        };

        let live_update = Arc::clone(&live_traffic);
        let sink_update = Arc::clone(&sink_traffic);
        handle_traffic.spawn(async move {
            live_update.set_last_traffic(merged.clone()).await;
            sink_update.emit_traffic(&merged).await;
        });
    });

    let rules_cache = config.app_rules_light_cache();
    let connections_totals = shared_traffic;
    let live_connections = live;
    let sink_connections = event_sink;
    let connections_stream = client.spawn_connections_stream(
        move || rules_cache.read_unpoisoned().as_ref().clone(),
        move |snapshot| {
            let merged = {
                let mut guard = connections_totals.lock_unpoisoned();
                guard.total_upload = guard.total_upload.max(snapshot.total_upload);
                guard.total_download = guard.total_download.max(snapshot.total_download);
                guard.clone()
            };

            let live_update = Arc::clone(&live_connections);
            let sink_update = Arc::clone(&sink_connections);
            let connections = snapshot.connections;
            runtime_handle.spawn(async move {
                live_update.set_last_traffic(merged.clone()).await;
                sink_update.emit_connections(&connections).await;
                sink_update.emit_traffic(&merged).await;
            });
        },
    );

    (Some(traffic_stream), Some(connections_stream))
}

/// Aborts session pollers/streams and terminates the `mihomo` process on a blocking worker.
pub(crate) async fn stop_mihomo_handles(mut handles: ActiveSessionHandles) {
    handles.stop_handles();
    // Move the whole `ActiveSessionHandles` into the closure because it implements `Drop`.
    if let Err(err) = tokio::task::spawn_blocking(move || handles.process.stop()).await {
        warn!("mihomo stop worker failed during handle teardown: {err}");
    }
}

async fn stop_mihomo_process(mut process: MihomoProcess, context: &str) {
    if let Err(err) = tokio::task::spawn_blocking(move || process.stop()).await {
        warn!("mihomo stop worker failed {context}: {err}");
    }
}

async fn try_spawn_mihomo_once(
    storage: &PortableStorage,
    binary_path: &Path,
    ports: &SessionPorts,
    yaml: &str,
) -> Result<(MihomoProcess, MihomoClient), SpawnAttemptFailure> {
    let storage_for_write = storage.clone();
    let yaml_owned = yaml.to_string();
    let config_file = run_blocking(
        |err| AppError::Storage(format!("mihomo config write worker failed: {err}")),
        move || storage_for_write.write_runtime_mihomo_yaml(&yaml_owned),
    )
    .await
    .map_err(SpawnAttemptFailure::HardError)?;

    let binary_for_spawn = binary_path.to_path_buf();
    let runtime_dir = storage.runtime_dir();
    let log_file = storage.mihomo_log_path();
    let mut candidate_process = run_blocking(
        |err| AppError::Mihomo(format!("mihomo spawn worker failed: {err}")),
        move || MihomoProcess::spawn(&binary_for_spawn, &runtime_dir, &config_file, &log_file),
    )
    .await
    .map_err(SpawnAttemptFailure::HardError)?;

    let candidate_client = match MihomoClient::new(ports.api_port, ports.api_secret.clone()) {
        Ok(client) => client,
        Err(err) => {
            stop_mihomo_process(candidate_process, "after client init error").await;
            return Err(SpawnAttemptFailure::HardError(err));
        }
    };

    match candidate_client
        .wait_ready_with_check(MIHOMO_READY_TIMEOUT, || candidate_process.is_running())
        .await
    {
        Ok(_) => Ok((candidate_process, candidate_client)),
        Err(wait_error) => {
            tokio::time::sleep(MIHOMO_EXIT_SETTLE_DELAY).await;
            let exit_status = candidate_process.try_exit_status();
            let recent_logs = candidate_process.recent_logs();
            stop_mihomo_process(candidate_process, "after readiness timeout").await;
            Err(SpawnAttemptFailure::WaitFailed {
                wait_error,
                exit_status,
                recent_logs,
            })
        }
    }
}

fn build_mihomo_startup_error(
    wait_error: &AppError,
    exit_status: Option<std::process::ExitStatus>,
    recent_logs: &[String],
) -> AppError {
    let error_lines: Vec<&str> = recent_logs
        .iter()
        .map(String::as_str)
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            MIHOMO_ERROR_LOG_MARKERS.iter().any(|marker| lower.contains(marker))
        })
        .collect();

    let excerpt: Vec<&str> = if !error_lines.is_empty() {
        error_lines
            .iter()
            .rev()
            .take(MIHOMO_ERROR_EXCERPT_LINES)
            .rev()
            .copied()
            .collect()
    } else {
        recent_logs
            .iter()
            .rev()
            .take(MIHOMO_ERROR_EXCERPT_LINES)
            .rev()
            .map(String::as_str)
            .collect()
    };

    let excerpt_opt = (!excerpt.is_empty()).then(|| excerpt.join(" | "));
    if exit_status.is_some() {
        return AppError::Coded(AppErrorPayload::MihomoExitedEarly { excerpt: excerpt_opt });
    }
    let mut message = wait_error.to_string();
    if let Some(detail) = excerpt_opt {
        message.push_str(": ");
        message.push_str(&detail);
    }
    AppError::Mihomo(message)
}

fn sync_geo_databases(mihomo_bin: &Path, storage: &PortableStorage) {
    let runtime_dir = storage.runtime_dir();
    if let Err(err) = std::fs::create_dir_all(&runtime_dir) {
        warn!(
            "Could not create runtime directory '{}' for geo databases: {err}",
            runtime_dir.display()
        );
        return;
    }

    let mut search_dirs = vec![storage.bin_dir()];
    if let Some(parent) = mihomo_bin.parent() {
        let path = parent.to_path_buf();
        if !search_dirs.contains(&path) {
            search_dirs.push(path);
        }
    }

    for file in GEO_FILES {
        sync_single_geo_file(file, &search_dirs, &runtime_dir);
    }
}

fn sync_single_geo_file(file: &str, search_dirs: &[PathBuf], runtime_dir: &Path) {
    let destination = runtime_dir.join(file);
    let destination_meta = destination
        .metadata()
        .ok()
        .filter(|meta| meta.is_file() && meta.len() > 0);
    for dir in search_dirs {
        let source = dir.join(file);
        let Ok(source_meta) = source.metadata() else {
            continue;
        };
        if !source_meta.is_file() || source_meta.len() == 0 {
            continue;
        }
        let up_to_date = destination_meta.as_ref().is_some_and(|dest_meta| {
            dest_meta.len() == source_meta.len()
                && dest_meta
                    .modified()
                    .ok()
                    .zip(source_meta.modified().ok())
                    .is_some_and(|(dest_time, src_time)| dest_time >= src_time)
        });
        if up_to_date {
            return;
        }
        if let Err(err) = std::fs::copy(&source, &destination) {
            warn!(
                "Could not copy geo database '{}' to '{}': {err}",
                source.display(),
                destination.display()
            );
        }
        return;
    }
}

fn find_busy_local_port(ports: &[(PortRole, u16)]) -> Option<BusyLocalPort> {
    for &(role, port) in ports {
        let tcp_busy = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_err();
        let udp_busy = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_err();
        if tcp_busy || udp_busy {
            let protocol = if tcp_busy { "TCP" } else { "UDP" };
            let owner = find_tcp_port_owner(port).map(|(pid, process_name)| PortOwner { process_name, pid });
            return Some(BusyLocalPort {
                role,
                port,
                protocol,
                owner,
            });
        }
    }
    None
}

fn pick_distinct_free_port(excluded: &[u16]) -> AppResult<u16> {
    for _ in 0..PORT_PICK_MAX_ATTEMPTS {
        let port = pick_free_local_port()?;
        if !excluded.contains(&port) {
            return Ok(port);
        }
    }
    Err(AppError::Coded(AppErrorPayload::InternalPortAllocationFailed))
}
