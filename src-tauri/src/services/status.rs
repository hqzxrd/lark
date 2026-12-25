//! Runtime status assembly service backed by `lark_core::session::evaluate_warnings`.
//!
//! Snapshots `LiveRuntime` (strictly read-only) and `ConfigStore` under separate short locks
//! (never nested), caches `last_service_connected` locally for non-blocking transition emissions,
//! runs OS/service/GeoDB probes off the async runtime, and emits UI updates via `EventSinkSlot`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use lark_core::config_generator::{
    GeoDbStatus, COUNTRY_MMDB_FILENAME, GEOIP_DAT_FILENAME, GEOIP_METADB_FILENAME, GEOSITE_DAT_FILENAME,
};
use lark_core::diagnostics::Warning;
use lark_core::models::{AppSettings, ConnectionState, ProfileId, RuntimeStatus, ServiceStatus};
use lark_core::session::{evaluate_warnings, SystemProbeSnapshot, WarningEvalInput};
use tracing::warn;

use crate::infra::interceptor::proxifyre::resolve_proxifyre_exe_path;
use crate::infra::mihomo::resolve_mihomo_binary;
use crate::infra::network::read_windows_system_proxy;
use crate::infra::service_client::read_pe_file_version;
use crate::infra::storage::PortableStorage;
use crate::modules::ModuleRegistry;
use crate::services::blocking::is_isolated_test_mode;
use crate::services::config::{ConfigStore, MihomoVersionCache};
use crate::services::events::EventSinkSlot;
use crate::services::service::ServiceSupervisor;
use crate::services::tunnel::state::LiveRuntime;
use crate::services::tunnel::ProtectionOps;

struct StatusConfigSnapshot {
    active_profile_id: Option<ProfileId>,
    active_profile_name: Option<String>,
    active_protocol: Option<String>,
    standard_port: u16,
    strict_port: u16,
    ru_direct: bool,
    settings: AppSettings,
    portable_writable: bool,
    portable_warning: Option<String>,
    has_enabled_apps: bool,
    has_kill_switch_rules: bool,
    has_persistent_kill_switch_rules: bool,
    proxifyre_exe: PathBuf,
}

struct StatusProbeResults {
    service_status: ServiceStatus,
    pe_version: Option<String>,
    active_system_proxy: Option<String>,
    udp_offload_enabled: bool,
    geodb_status: GeoDbStatus,
    module_warnings: Vec<Warning>,
}

/// Composes snapshots from independent services into [`RuntimeStatus`] for IPC and events.
pub struct StatusService {
    config: Arc<ConfigStore>,
    live: Arc<LiveRuntime>,
    mihomo_version_cache: Arc<MihomoVersionCache>,
    service_supervisor: Arc<ServiceSupervisor>,
    modules: Arc<ModuleRegistry>,
    event_sink: Arc<EventSinkSlot>,
    last_service_connected: AtomicBool,
}

impl StatusService {
    pub(crate) fn new(
        config: Arc<ConfigStore>,
        live: Arc<LiveRuntime>,
        mihomo_version_cache: Arc<MihomoVersionCache>,
        service_supervisor: Arc<ServiceSupervisor>,
        modules: Arc<ModuleRegistry>,
        event_sink: Arc<EventSinkSlot>,
    ) -> Self {
        Self {
            config,
            live,
            mihomo_version_cache,
            service_supervisor,
            modules,
            event_sink,
            last_service_connected: AtomicBool::new(false),
        }
    }

    /// Computes a full [`RuntimeStatus`] including blocking OS, service, and GeoDB probes.
    pub async fn get_status(&self) -> RuntimeStatus {
        // Always snapshot `live` and `config` under separate short locks (never nested).
        let live_view = self.live.snapshot_for_status().await;

        let config_snapshot = {
            let data = self.config.read().await;
            let effective_profile_id = if live_view.connection_state.is_running() {
                live_view
                    .active_session_profile_id
                    .as_ref()
                    .or(data.settings.active_profile_id.as_ref())
            } else {
                data.settings.active_profile_id.as_ref()
            };
            let active_profile = effective_profile_id.and_then(|id| data.profiles.iter().find(|p| &p.id == id));
            StatusConfigSnapshot {
                active_profile_id: active_profile.map(|p| p.id.clone()),
                active_profile_name: active_profile.map(|p| p.name.clone()),
                active_protocol: active_profile.map(|p| p.protocol.clone()),
                standard_port: data.settings.standard_port,
                strict_port: data.settings.strict_port,
                ru_direct: data.settings.ru_direct,
                settings: data.settings.clone(),
                portable_writable: data.portable_writable,
                portable_warning: data.portable_warning.clone(),
                has_enabled_apps: data.app_rules.iter().any(|rule| rule.enabled),
                has_kill_switch_rules: ProtectionOps::has_kill_switch_rules(&data.app_rules),
                has_persistent_kill_switch_rules: ProtectionOps::has_persistent_rules(&data.app_rules),
                proxifyre_exe: resolve_proxifyre_exe_path(&data.settings),
            }
        };

        let service_supervisor = Arc::clone(&self.service_supervisor);
        let service_client = self.service_supervisor.client().clone();
        let storage = self.config.storage().clone();
        let modules = Arc::clone(&self.modules);
        let isolated_test = is_isolated_test_mode();
        let protected_dns_enabled = config_snapshot.settings.protected_dns;
        let has_enabled_apps = config_snapshot.has_enabled_apps;
        let proxifyre_exe = config_snapshot.proxifyre_exe;
        let probe_settings = config_snapshot.settings;

        let probes = tokio::task::spawn_blocking(move || {
            let service_status = service_client.query_status(proxifyre_exe.to_str());
            let pe_version = if service_status.proxifyre_version.is_none() {
                read_pe_file_version(&proxifyre_exe)
            } else {
                None
            };
            let active_system_proxy = if isolated_test {
                None
            } else {
                read_windows_system_proxy()
            };
            let udp_offload_enabled = if has_enabled_apps {
                service_supervisor.is_udp_offload_enabled_cached()
            } else {
                false
            };
            let resolved_mihomo = resolve_mihomo_binary(&probe_settings, &storage).ok();
            let geodb_status = detect_runtime_or_bin_geodb_status(&storage, resolved_mihomo.as_deref());
            StatusProbeResults {
                service_status,
                pe_version,
                active_system_proxy,
                udp_offload_enabled,
                geodb_status,
                module_warnings: modules.health_warnings(),
            }
        })
        .await
        .unwrap_or_else(|err| {
            warn!(error = %err, "Status probe worker failed; using safe defaults");
            StatusProbeResults {
                service_status: ServiceStatus::default(),
                pe_version: None,
                active_system_proxy: None,
                udp_offload_enabled: false,
                geodb_status: GeoDbStatus::all_present(),
                module_warnings: Vec::new(),
            }
        });

        let proxifyre_version = probes
            .service_status
            .proxifyre_version
            .clone()
            .or(probes.pe_version)
            .or(live_view.interceptor_version);
        let interceptor_active = probes.service_status.proxifyre_running && probes.service_status.ndisrd_running;
        let mihomo_version_snapshot = self.mihomo_version_cache.snapshot();

        let eval_input = WarningEvalInput {
            startup_warnings: self.live.startup_warnings(),
            runtime_warnings: &live_view.runtime_warnings,
            module_warnings: &probes.module_warnings,
            portable_writable: config_snapshot.portable_writable,
            portable_warning_detail: config_snapshot.portable_warning.as_deref(),
            ru_direct: config_snapshot.ru_direct,
            mihomo_version: mihomo_version_snapshot.version.as_deref(),
            mihomo_meets_min_version: mihomo_version_snapshot.meets_min_version,
            has_enabled_apps,
            has_kill_switch_rules: config_snapshot.has_kill_switch_rules,
            has_persistent_kill_switch_rules: config_snapshot.has_persistent_kill_switch_rules,
            protected_dns_enabled,
        };
        let probe_snapshot = SystemProbeSnapshot {
            service_status: &probes.service_status,
            proxifyre_version: proxifyre_version.as_deref(),
            active_system_proxy: probes.active_system_proxy.as_deref(),
            udp_offload_enabled: probes.udp_offload_enabled,
            geodb_status: probes.geodb_status,
        };
        let warnings = evaluate_warnings(&eval_input, Some(&probe_snapshot));

        self.last_service_connected
            .store(probes.service_status.pipe_connected, Ordering::Relaxed);

        RuntimeStatus {
            state: live_view.connection_state,
            active_profile_id: config_snapshot.active_profile_id,
            active_profile_name: config_snapshot.active_profile_name,
            active_protocol: config_snapshot.active_protocol,
            mihomo_version: mihomo_version_snapshot.version,
            mihomo_running: live_view.mihomo_running,
            interceptor_active,
            proxifyre_version,
            service_connected: probes.service_status.pipe_connected,
            kill_switch_active: live_view.kill_switch_blocked
                || probes.service_status.wfp_dynamic_active
                || (matches!(live_view.connection_state, ConnectionState::Connected)
                    && config_snapshot.has_kill_switch_rules),
            standard_port: config_snapshot.standard_port,
            strict_port: config_snapshot.strict_port,
            portable_dir: self.config.storage().base_dir().to_string_lossy().to_string(),
            portable_writable: config_snapshot.portable_writable,
            warnings,
            last_error: live_view.last_error,
        }
    }

    /// Computes a full [`RuntimeStatus`], emits it to the event sink, and returns it.
    pub async fn emit_status(&self) -> RuntimeStatus {
        let status = self.get_status().await;
        self.event_sink.emit_status(&status).await;
        status
    }

    /// Emits a non-blocking transition status without running SCM, Named Pipe, or `netsh` probes.
    pub async fn emit_transition_status(&self) {
        let live_view = self.live.snapshot_for_status().await;
        let (active_profile_id, active_profile_name, active_protocol, standard_port, strict_port, portable_writable) = {
            let data = self.config.read().await;
            let active_profile = data
                .settings
                .active_profile_id
                .as_ref()
                .and_then(|id| data.profiles.iter().find(|p| &p.id == id));
            (
                active_profile.map(|p| p.id.clone()),
                active_profile.map(|p| p.name.clone()),
                active_profile.map(|p| p.protocol.clone()),
                data.settings.standard_port,
                data.settings.strict_port,
                data.portable_writable,
            )
        };
        let mihomo_version_snapshot = self.mihomo_version_cache.snapshot();
        let eval_input = WarningEvalInput {
            startup_warnings: self.live.startup_warnings(),
            runtime_warnings: &live_view.runtime_warnings,
            module_warnings: &[],
            portable_writable,
            portable_warning_detail: None,
            ru_direct: false,
            mihomo_version: mihomo_version_snapshot.version.as_deref(),
            mihomo_meets_min_version: mihomo_version_snapshot.meets_min_version,
            has_enabled_apps: false,
            has_kill_switch_rules: false,
            has_persistent_kill_switch_rules: false,
            protected_dns_enabled: false,
        };
        let warnings = evaluate_warnings(&eval_input, None);

        let status = RuntimeStatus {
            state: live_view.connection_state,
            active_profile_id,
            active_profile_name,
            active_protocol,
            mihomo_version: mihomo_version_snapshot.version,
            mihomo_running: live_view.mihomo_running,
            interceptor_active: live_view.interceptor_active,
            proxifyre_version: live_view.interceptor_version,
            service_connected: self.last_service_connected.load(Ordering::Relaxed) || live_view.interceptor_active,
            kill_switch_active: live_view.kill_switch_blocked,
            standard_port,
            strict_port,
            portable_dir: self.config.storage().base_dir().display().to_string(),
            portable_writable,
            warnings,
            last_error: live_view.last_error,
        };
        self.event_sink.emit_status(&status).await;
    }

    pub async fn emit_applying(&self, applying: bool) {
        self.event_sink.emit_applying(applying).await;
    }
}

pub(crate) fn detect_geodb_in_dirs(dirs: &[PathBuf]) -> GeoDbStatus {
    let any_has = |name: &str| dirs.iter().any(|dir| non_empty_file_exists(&dir.join(name)));
    GeoDbStatus {
        has_geosite: any_has(GEOSITE_DAT_FILENAME),
        has_mmdb: any_has(GEOIP_METADB_FILENAME) || any_has(COUNTRY_MMDB_FILENAME),
        has_geoip_dat: any_has(GEOIP_DAT_FILENAME),
    }
}

fn detect_runtime_or_bin_geodb_status(storage: &PortableStorage, mihomo_bin: Option<&Path>) -> GeoDbStatus {
    let mut dirs = vec![storage.runtime_dir(), storage.bin_dir()];
    if let Some(parent) = mihomo_bin.and_then(Path::parent) {
        let path = parent.to_path_buf();
        if !dirs.contains(&path) {
            dirs.push(path);
        }
    }
    detect_geodb_in_dirs(&dirs)
}

fn non_empty_file_exists(path: &Path) -> bool {
    path.metadata().is_ok_and(|meta| meta.is_file() && meta.len() > 0)
}
