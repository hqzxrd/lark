use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::{Duration, Instant};

use futures_util::stream::{self, StreamExt};
use lark_ipc::{NrptPolicyRequest, NrptZoneRule, ServiceRequest, NRPT_SCOPE_PROTECTED_DNS};
use tokio::sync::{Mutex as AsyncMutex, RwLock};
use tokio::task::JoinHandle;
use tracing::{error, info, warn};
use uuid::Uuid;

use crate::core::config_generator::{
    generate_mihomo_config_with_options, is_loopback_server, normalize_domain_suffix,
    validate_and_normalize_ipv4_cidr, validate_and_normalize_ipv6_cidr, GeoDbStatus,
    MihomoConfigInput,
};
use crate::core::error::{AppError, AppResult};
use crate::core::models::{
    AppFolderScopeInfo, AppRule, AppSettings, AppTarget, ConnectionState, EnrichedConnection,
    HealthSeverity, HealthWarning, NetworkRule, Profile, RuleMatchType, RunningProcessInfo,
    RuntimeStatus, ServiceStatus, TrafficSample, UdpDiagnosticsReport,
};
use crate::core::profile_parser::{
    parse_import_input, profile_to_yaml_snippet, update_profile_from_yaml,
};
use crate::infra::autostart;
use crate::infra::firewall::KillSwitchManager;
use crate::infra::interceptor::{AppInterceptor, InterceptorState, ProxiFyreInterceptor};
use crate::infra::mihomo::{
    generate_random_secret, pick_free_local_port, probe_version, resolve_mihomo_binary,
    MihomoClient, MihomoProcess, MihomoStreamHandle,
};
use crate::infra::network::{
    detect_physical_adapter, disable_windows_system_proxy, disable_windows_udp_offload_elevated,
    find_tcp_port_owner, is_usable_unicast_ipv4, is_windows_udp_offload_enabled, list_adapters,
    read_windows_system_proxy, resolve_hostname_via_doh_async, run_udp_diagnostics,
    NetworkChangeWatcher,
};
use crate::infra::processes::{
    extract_icon_data_url, inspect_app_folder_scope, list_running_processes,
    normalize_target_for_path,
};
use crate::infra::service_client::{read_pe_file_version, ServiceClient};
use crate::infra::storage::PortableStorage;
use crate::modules::ModuleRegistry;

const DELAY_TEST_URL: &str = "https://www.gstatic.com/generate_204";
const DELAY_TEST_TIMEOUT_MS: u32 = 5_000;
const AUTO_PING_INITIAL_DELAY: Duration = Duration::from_millis(350);
const AUTO_PING_INTERVAL: Duration = Duration::from_secs(30);
const AUTO_PING_MAX_SIBLINGS_ON_CONNECT: usize = 10;

fn is_isolated_test_mode() -> bool {
    #[cfg(any(test, feature = "test-hooks"))]
    {
        return std::env::var("LARK_ISOLATED_TEST_MODE")
            .ok()
            .is_some_and(|v| {
                let t = v.trim();
                !t.is_empty() && t != "0" && !t.eq_ignore_ascii_case("false")
            });
    }
    #[cfg(not(any(test, feature = "test-hooks")))]
    {
        false
    }
}

fn effective_delay_test_url() -> String {
    #[cfg(any(test, feature = "test-hooks"))]
    if let Ok(custom) = std::env::var("LARK_TEST_DELAY_URL") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    DELAY_TEST_URL.to_string()
}

/// UI / shell notification sink so `core::orchestrator` remains completely decoupled from Tauri.
pub trait RuntimeEventSink: Send + Sync {
    fn on_status_changed(&self, status: &RuntimeStatus);
    fn on_traffic_sample(&self, sample: &TrafficSample);
    fn on_connections_updated(&self, connections: &[EnrichedConnection]);
    fn on_applying_changed(&self, _applying: bool) {}
    fn on_latencies_updated(&self, _updates: &HashMap<String, Option<u32>>) {}
}

#[derive(Default)]
struct LiveRuntime {
    connection_state: ConnectionState,
    mihomo_process: Option<MihomoProcess>,
    mihomo_client: Option<MihomoClient>,
    mihomo_version: Option<String>,
    mihomo_meets_min_version: bool,
    session_auth_password: Option<String>,
    api_port: Option<u16>,
    api_secret: Option<String>,
    app_standard_port: Option<u16>,
    app_strict_port: Option<u16>,
    live_standard_port: Option<u16>,
    live_strict_port: Option<u16>,
    live_protected_dns: bool,
    live_mihomo_bin: Option<PathBuf>,
    live_proxifyre_sig: Option<String>,
    live_profile_sig: Option<String>,
    live_ks_sig: Option<String>,
    live_routing_sig: Option<String>,
    active_session_profile_id: Option<String>,
    proxy_name_map: HashMap<String, String>,
    traffic_stream: Option<MihomoStreamHandle>,
    connections_stream: Option<MihomoStreamHandle>,
    watchdog: Option<JoinHandle<()>>,
    latency_poller: Option<JoinHandle<()>>,
    interceptor_state: InterceptorState,
    kill_switch_blocked: bool,
    kill_switch_warning: Option<HealthWarning>,
    kill_switch_target_warnings: Vec<HealthWarning>,
    transient_shield_active: bool,
    bound_physical_interface: Option<String>,
    physical_binding_warning: Option<HealthWarning>,
    bound_virtual_interfaces: Vec<String>,
    protected_dns_active: bool,
    protected_dns_warning: Option<HealthWarning>,
    protected_dns_upstream_warning: Option<HealthWarning>,
    last_connections: Vec<EnrichedConnection>,
    last_traffic: TrafficSample,
    last_mihomo_logs: Vec<String>,
    last_error: Option<String>,
}

struct OrchestratorData {
    settings: AppSettings,
    profiles: Vec<Profile>,
    app_rules: Vec<AppRule>,
    network_rules: Vec<NetworkRule>,
    portable_writable: bool,
    portable_warning: Option<String>,
}

pub struct Orchestrator {
    weak_self: Weak<Self>,
    runtime_handle: StdMutex<Option<tokio::runtime::Handle>>,
    storage: PortableStorage,
    service_client: ServiceClient,
    interceptor: Arc<dyn AppInterceptor>,
    kill_switch: KillSwitchManager,
    modules: Arc<ModuleRegistry>,
    /// Serializes `connect()`, `disconnect()`, and `shutdown()` to prevent concurrent
    /// `mihomo.exe` spawns or overlapping Kill-Switch/interceptor transitions.
    lifecycle_lock: Arc<AsyncMutex<()>>,
    /// Serializes disk mutations (`settings.json`, `profiles/*`, `app_rules`, `network_rules`)
    /// outside `data.write().await` so memory and disk never diverge or race.
    persist_lock: AsyncMutex<()>,
    /// Serializes on-demand component updates (`mihomo`, `ProxiFyre`, `GeoDB`) so concurrent
    /// calls cannot clobber shared staging paths.
    update_lock: AsyncMutex<()>,
    data: Arc<RwLock<OrchestratorData>>,
    live: Arc<RwLock<LiveRuntime>>,
    /// Lock-free / contention-free caches for synchronous Tauri tray, close, & 1 Hz `/connections` callbacks.
    profile_summaries_cache: std::sync::RwLock<Vec<(String, String)>>,
    app_rules_light_cache: Arc<std::sync::RwLock<Arc<Vec<AppRule>>>>,
    startup_warnings: Vec<HealthWarning>,
    minimize_to_tray_cache: AtomicBool,
    last_service_connected: AtomicBool,
    /// Monotonic generation counter for coalescing rapid rule/settings toggles into one background reload.
    reload_generation: Arc<AtomicU64>,
    /// Short-TTL cache for `netsh int udp show global` so rapid `get_status()` calls never
    /// spawn `netsh.exe` repeatedly during connect/disconnect/UI interactions.
    udp_offload_cache: Arc<StdMutex<Option<(Instant, bool)>>>,
    net_watcher: StdMutex<Option<NetworkChangeWatcher>>,
    event_sink: Arc<RwLock<Option<Arc<dyn RuntimeEventSink>>>>,
}

impl Orchestrator {
    pub fn new(
        storage: PortableStorage,
        service_client: ServiceClient,
        modules: Arc<ModuleRegistry>,
    ) -> AppResult<Arc<Self>> {
        let (portable_writable, portable_warning) = storage.check_writable();
        if portable_writable {
            if let Err(err) = storage.ensure_layout() {
                warn!("Failed to initialize portable layout: {err}");
            }
        }

        let mut corrupt_details: Vec<String> = Vec::new();
        let mut settings = match storage.load_settings() {
            Ok(s) => s,
            Err(err) => {
                error!("Failed to parse settings config, backing up corrupt file: {err}");
                let bak = backup_corrupt_config_file(storage.base_dir(), &["settings.json"]);
                corrupt_details.push(format_corrupt_backup_detail("settings.json", &err, bak.as_deref()));
                AppSettings::default()
            }
        };
        if !is_isolated_test_mode() {
            if let Ok(actual_autostart) = autostart::is_autostart_enabled() {
                settings.autostart = actual_autostart;
            }
        }
        let mut profiles = storage.list_profiles().unwrap_or_default();
        // Never show stale persisted latency values from previous app sessions;
        // live auto-ping populates fresh RTT automatically upon connection.
        for p in &mut profiles {
            p.latency_ms = None;
        }
        let app_rules = match storage.load_app_rules() {
            Ok(rules) => rules,
            Err(err) => {
                error!("Failed to parse app rules config, backing up corrupt file: {err}");
                let bak = backup_corrupt_config_file(
                    storage.base_dir(),
                    &["app_rules.json", "apps.json", "app-rules.json"],
                );
                corrupt_details.push(format_corrupt_backup_detail("apps.json", &err, bak.as_deref()));
                Vec::new()
            }
        };
        let network_rules = match storage.load_network_rules() {
            Ok(rules) => rules,
            Err(err) => {
                error!("Failed to parse network rules config, backing up corrupt file: {err}");
                let bak = backup_corrupt_config_file(
                    storage.base_dir(),
                    &["network_rules.json", "rules.json", "network-rules.json"],
                );
                corrupt_details.push(format_corrupt_backup_detail("rules.json", &err, bak.as_deref()));
                Vec::new()
            }
        };

        let mut startup_warnings = Vec::new();
        if !corrupt_details.is_empty() {
            startup_warnings.push(HealthWarning {
                code: "CONFIG_PARSE_ERROR".to_string(),
                title: "Повреждён файл конфигурации (создана резервная копия .corrupt.bak)"
                    .to_string(),
                detail: corrupt_details.join("; "),
                severity: HealthSeverity::Warn,
            });
        }

        let interceptor: Arc<dyn AppInterceptor> =
            Arc::new(ProxiFyreInterceptor::new(service_client.clone()));
        let kill_switch = KillSwitchManager::new(service_client.clone());

        let initial_summaries: Vec<(String, String)> = profiles
            .iter()
            .map(|p| (p.id.clone(), p.name.clone()))
            .collect();
        let initial_light_rules = strip_app_rule_icons(&app_rules);
        let initial_minimize = settings.minimize_to_tray;
        let initial_handle = tokio::runtime::Handle::try_current().ok();

        let live = LiveRuntime {
            mihomo_version: None,
            mihomo_meets_min_version: true,
            interceptor_state: InterceptorState::default(),
            ..LiveRuntime::default()
        };

        let orchestrator = Arc::new_cyclic(|weak| Self {
            weak_self: weak.clone(),
            runtime_handle: StdMutex::new(initial_handle),
            storage,
            service_client,
            interceptor,
            kill_switch,
            modules,
            lifecycle_lock: Arc::new(AsyncMutex::new(())),
            persist_lock: AsyncMutex::new(()),
            update_lock: AsyncMutex::new(()),
            data: Arc::new(RwLock::new(OrchestratorData {
                settings,
                profiles,
                app_rules,
                network_rules,
                portable_writable,
                portable_warning,
            })),
            live: Arc::new(RwLock::new(live)),
            profile_summaries_cache: std::sync::RwLock::new(initial_summaries),
            app_rules_light_cache: Arc::new(std::sync::RwLock::new(initial_light_rules)),
            startup_warnings,
            minimize_to_tray_cache: AtomicBool::new(initial_minimize),
            last_service_connected: AtomicBool::new(false),
            reload_generation: Arc::new(AtomicU64::new(0)),
            udp_offload_cache: Arc::new(StdMutex::new(None)),
            net_watcher: StdMutex::new(None),
            event_sink: Arc::new(RwLock::new(None)),
        });

        Ok(orchestrator)
    }

    pub async fn set_event_sink(&self, sink: Arc<dyn RuntimeEventSink>) {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            if let Ok(mut guard) = self.runtime_handle.lock() {
                *guard = Some(handle);
            }
        }
        {
            let mut guard = self.event_sink.write().await;
            *guard = Some(sink);
        }

        if let Some(runner) = self.weak_self.upgrade() {
            if !is_isolated_test_mode() {
                if let Ok(mut guard) = self.net_watcher.lock() {
                    if guard.is_none() {
                        let weak = self.weak_self.clone();
                        match NetworkChangeWatcher::start(move || {
                            if let Some(orch) = weak.upgrade() {
                                let orch_clone = Arc::clone(&orch);
                                orch.spawn_async(async move {
                                    orch_clone.handle_network_change_event().await;
                                });
                            }
                        }) {
                            Ok(watcher) => *guard = Some(watcher),
                            Err(err) => warn!("Could not start physical adapter watcher: {err}"),
                        }
                    }
                }
            }

            let this = runner.clone();
            runner.spawn_async(async move {
                if this.live.read().await.mihomo_version.is_none() {
                    let settings = this.data.read().await.settings.clone();
                    let storage = this.storage.clone();
                    let probed = tokio::task::spawn_blocking(move || {
                        resolve_mihomo_binary(&settings, &storage)
                            .ok()
                            .and_then(|bin| probe_version(&bin).ok())
                    })
                    .await
                    .ok()
                    .flatten();

                    if let Some((ver, meets_min)) = probed {
                        let mut live = this.live.write().await;
                        if live.mihomo_version.is_none() {
                            live.mihomo_version = Some(ver);
                            live.mihomo_meets_min_version = meets_min;
                        }
                    }
                }

                let has_ks = {
                    let data = this.data.read().await;
                    KillSwitchManager::has_kill_switch_rules(&data.app_rules)
                        || KillSwitchManager::has_persistent_rules(&data.app_rules)
                };
                let should_reconcile_ks = if has_ks || !this.startup_warnings.is_empty() {
                    true
                } else {
                    let svc_client = this.service_client.clone();
                    tokio::task::spawn_blocking(move || svc_client.query_status(None).running)
                        .await
                        .unwrap_or(false)
                };
                if should_reconcile_ks {
                    this.reconcile_disconnected_kill_switch().await;
                }

                this.emit_status().await;
            });
        }
    }

    fn spawn_async<F>(&self, fut: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(fut);
        } else if let Some(handle) = self.runtime_handle.lock().ok().and_then(|g| g.clone()) {
            handle.spawn(fut);
        } else {
            warn!("Cannot spawn background orchestrator task: no active Tokio runtime handle");
        }
    }

    pub fn request_module_reload(self: &Arc<Self>, reason: &'static str) {
        self.schedule_background_reload(reason);
    }

    pub fn request_module_status_refresh(self: &Arc<Self>) {
        let this = Arc::clone(self);
        self.spawn_async(async move {
            this.emit_status().await;
        });
    }

    pub fn request_module_safety_disconnect(self: &Arc<Self>, reason: String) {
        self.reload_generation.fetch_add(1, Ordering::SeqCst);
        let this = Arc::clone(self);
        self.spawn_async(async move {
            this.reload_generation.fetch_add(1, Ordering::SeqCst);
            let _lifecycle_guard = this.lifecycle_lock.lock().await;
            let is_active = matches!(
                this.live.read().await.connection_state,
                ConnectionState::Connected | ConnectionState::Connecting | ConnectionState::Degraded
            );
            if !is_active {
                return;
            }
            warn!("Module triggered safety disconnect: {reason}");
            if let Err(err) = this.disconnect_locked(Some(reason)).await {
                warn!("Module safety disconnect error: {err}");
            }
        });
    }

    pub fn storage(&self) -> &PortableStorage {
        &self.storage
    }

    pub fn service_client(&self) -> &ServiceClient {
        &self.service_client
    }

    /// Fast connection state lookup for tray actions without blocking on SCM/Named Pipe I/O.
    pub async fn connection_state(&self) -> ConnectionState {
        self.live.read().await.connection_state
    }

    fn update_profile_summaries_cache(&self, profiles: &[Profile]) {
        let summaries: Vec<(String, String)> = profiles
            .iter()
            .map(|p| (p.id.clone(), p.name.clone()))
            .collect();
        let mut guard = self
            .profile_summaries_cache
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = summaries;
    }

    fn update_app_rules_cache(&self, rules: &[AppRule]) {
        let light = strip_app_rule_icons(rules);
        let mut guard = self
            .app_rules_light_cache
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = light;
    }

    /// Non-blocking snapshot for synchronous tray menu updates (never returns empty under async
    /// `data` write lock contention and never panics inside Tokio).
    pub fn try_profile_summaries(&self) -> Vec<(String, String)> {
        self.profile_summaries_cache
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// Non-blocking check for synchronous window close handler.
    pub fn try_minimize_to_tray(&self) -> bool {
        self.minimize_to_tray_cache.load(Ordering::Relaxed)
    }

    async fn emit_status(&self) {
        let status = self.get_status().await;
        if let Some(sink) = self.event_sink.read().await.clone() {
            sink.on_status_changed(&status);
        }
    }

    /// Emits a lightweight transition status immediately (without blocking on SCM, Named Pipe,
    /// or `netsh.exe`) so UI transitions like `Connecting` render in <1ms with zero lag.
    async fn emit_transition_status(&self) {
        let (
            active_profile_id,
            active_profile_name,
            active_protocol,
            standard_port,
            strict_port,
            portable_writable,
        ) = {
            let data = self.data.read().await;
            let active_profile = data
                .settings
                .active_profile_id
                .as_deref()
                .and_then(|id| data.profiles.iter().find(|p| p.id == id));
            (
                active_profile.map(|p| p.id.clone()),
                active_profile.map(|p| p.name.clone()),
                active_profile.map(|p| p.protocol.clone()),
                data.settings.standard_port,
                data.settings.strict_port,
                data.portable_writable,
            )
        };
        let status = {
            let live = self.live.read().await;
            let mut warnings = self.startup_warnings.clone();
            warnings.extend(live.interceptor_state.warnings.iter().cloned());
            if let Some(ref dns_warn) = live.protected_dns_warning {
                warnings.push(dns_warn.clone());
            }
            if let Some(ref dns_up_warn) = live.protected_dns_upstream_warning {
                warnings.push(dns_up_warn.clone());
            }
            if let Some(ref phys_warn) = live.physical_binding_warning {
                warnings.push(phys_warn.clone());
            }
            if let Some(ref ks_warn) = live.kill_switch_warning {
                warnings.push(ks_warn.clone());
            }
            warnings.extend(live.kill_switch_target_warnings.iter().cloned());
            RuntimeStatus {
                state: live.connection_state,
                active_profile_id,
                active_profile_name,
                active_protocol,
                mihomo_version: live.mihomo_version.clone(),
                mihomo_running: live.mihomo_process.is_some(),
                interceptor_active: live.interceptor_state.active,
                proxifyre_version: live.interceptor_state.version.clone(),
                service_connected: self.last_service_connected.load(Ordering::Relaxed)
                    || live.interceptor_state.active,
                kill_switch_active: live.kill_switch_blocked,
                standard_port,
                strict_port,
                portable_dir: self.storage.base_dir().display().to_string(),
                portable_writable,
                warnings,
                last_error: live.last_error.clone(),
            }
        };
        if let Some(sink) = self.event_sink.read().await.clone() {
            sink.on_status_changed(&status);
        }
    }

    async fn emit_applying(&self, applying: bool) {
        if let Some(sink) = self.event_sink.read().await.clone() {
            sink.on_applying_changed(applying);
        }
    }

    fn schedule_background_reload(self: &Arc<Self>, reason: &'static str) {
        info!("Scheduling background VPN reload ({reason})");
        self.schedule_background_reload_debounced(150, false);
    }

    /// Schedules a debounced, coalesced background reload when VPN is active so rapid UI
    /// toggles (e.g. enabling 5 apps in a row) return in <2ms and trigger ONE reload.
    fn schedule_background_reload_debounced(
        self: &Arc<Self>,
        debounce_ms: u64,
        reconcile_ks_when_idle: bool,
    ) {
        let generation = self.reload_generation.fetch_add(1, Ordering::SeqCst) + 1;
        let this = Arc::clone(self);

        self.spawn_async(async move {
            let initially_active = matches!(
                this.live.read().await.connection_state,
                ConnectionState::Connected | ConnectionState::Connecting | ConnectionState::Degraded
            );
            if initially_active {
                this.emit_applying(true).await;
            }
            if debounce_ms > 0 {
                tokio::time::sleep(Duration::from_millis(debounce_ms)).await;
            }

            // If another toggle or explicit connect/disconnect happened during debounce, let it win.
            if this.reload_generation.load(Ordering::SeqCst) != generation {
                return;
            }

            let is_active = matches!(
                this.live.read().await.connection_state,
                ConnectionState::Connected | ConnectionState::Connecting | ConnectionState::Degraded
            );
            if !is_active {
                if reconcile_ks_when_idle {
                    this.reconcile_disconnected_kill_switch().await;
                }
                if this.reload_generation.load(Ordering::SeqCst) == generation {
                    this.emit_applying(false).await;
                }
                this.emit_status().await;
                return;
            }

            if !initially_active {
                this.emit_applying(true).await;
            }

            if let Err(err) = this.reconnect_if_active().await {
                warn!("Background reload error: {err}");
            }

            if this.reload_generation.load(Ordering::SeqCst) == generation {
                this.emit_applying(false).await;
            }
        });
    }

    pub async fn get_status(&self) -> RuntimeStatus {
        // Snapshot `live` and `data` under separate short locks (never nested!) before any blocking I/O.
        // Snapshot `live` first so while `Connected`/`Degraded` (including mid-hot-reload server switch)
        // `active_profile_id` truthfully reflects the currently active tunnel session (`active_session_profile_id`).
        let (
            connection_state,
            active_session_profile_id,
            mihomo_version,
            mihomo_meets_min_version,
            mihomo_running,
            live_interceptor_version,
            live_runtime_warnings,
            kill_switch_blocked,
            last_error,
        ) = {
            let mut live = self.live.write().await;
            let mihomo_running = live
                .mihomo_process
                .as_mut()
                .map(|p| p.is_running())
                .unwrap_or(false);

            // Preserve runtime-specific warnings (e.g. APP_TARGET_UNRESOLVED, INTERCEPTOR_DEGRADED);
            // SCM-derived warnings are recomputed freshly below from `svc_status`.
            let mut runtime_warnings: Vec<HealthWarning> = live
                .interceptor_state
                .warnings
                .iter()
                .filter(|w| {
                    !matches!(
                        w.code.as_str(),
                        "PROXIFYRE_NOT_INSTALLED"
                            | "NDISRD_NOT_RUNNING"
                            | "PROXIFYRE_OLD_VERSION"
                            | "PROXIFYRE_AUTO_START"
                    )
                })
                .cloned()
                .collect();
            if matches!(
                live.connection_state,
                ConnectionState::Connected | ConnectionState::Degraded
            ) {
                if let Some(ref dns_warn) = live.protected_dns_warning {
                    runtime_warnings.push(dns_warn.clone());
                }
                if let Some(ref dns_up_warn) = live.protected_dns_upstream_warning {
                    runtime_warnings.push(dns_up_warn.clone());
                }
                if let Some(ref phys_warn) = live.physical_binding_warning {
                    runtime_warnings.push(phys_warn.clone());
                }
            }
            if let Some(ref ks_warn) = live.kill_switch_warning {
                runtime_warnings.push(ks_warn.clone());
            }
            runtime_warnings.extend(live.kill_switch_target_warnings.iter().cloned());

            (
                live.connection_state,
                live.active_session_profile_id.clone(),
                live.mihomo_version.clone(),
                live.mihomo_meets_min_version,
                mihomo_running,
                live.interceptor_state.version.clone(),
                runtime_warnings,
                live.kill_switch_blocked,
                live.last_error.clone(),
            )
        };

        let (
            active_profile_id,
            active_profile_name,
            active_protocol,
            standard_port,
            strict_port,
            ru_direct,
            settings_snap,
            portable_writable,
            portable_warning,
            has_enabled_apps,
            has_kill_switch_rules,
            has_persistent_kill_switch_rules,
            proxifyre_exe,
        ) = {
            let data = self.data.read().await;
            let effective_profile_id = if matches!(
                connection_state,
                ConnectionState::Connected | ConnectionState::Degraded
            ) {
                active_session_profile_id
                    .as_deref()
                    .or(data.settings.active_profile_id.as_deref())
            } else {
                data.settings.active_profile_id.as_deref()
            };
            let active_profile = effective_profile_id
                .and_then(|id| data.profiles.iter().find(|p| p.id == id));
            let proxifyre_exe =
                crate::infra::interceptor::proxifyre::resolve_proxifyre_exe_path(&data.settings);
            (
                active_profile.map(|p| p.id.clone()),
                active_profile.map(|p| p.name.clone()),
                active_profile.map(|p| p.protocol.clone()),
                data.settings.standard_port,
                data.settings.strict_port,
                data.settings.ru_direct,
                data.settings.clone(),
                data.portable_writable,
                data.portable_warning.clone(),
                data.app_rules.iter().any(|r| r.enabled),
                KillSwitchManager::has_kill_switch_rules(&data.app_rules),
                KillSwitchManager::has_persistent_rules(&data.app_rules),
                proxifyre_exe,
            )
        };

        // Run blocking Win32 SCM / Named Pipe / PE version / system proxy / UDP offload / GeoDB queries on the blocking pool.
        let svc_client = self.service_client.clone();
        let pf_exe_for_query = proxifyre_exe.clone();
        let storage_for_geo = self.storage.clone();
        let protected_dns_enabled = settings_snap.protected_dns;
        let check_udp_offload = has_enabled_apps;
        let isolated_test = is_isolated_test_mode();
        let udp_cache = Arc::clone(&self.udp_offload_cache);
        let (svc_status, pe_version, active_system_proxy, udp_offload_enabled, geodb_status) =
            tokio::task::spawn_blocking(move || {
                let status = svc_client.query_status(pf_exe_for_query.to_str());
                let pe_ver = if status.proxifyre_version.is_none() {
                    read_pe_file_version(&pf_exe_for_query)
                } else {
                    None
                };
                let sys_proxy = if isolated_test {
                    None
                } else {
                    read_windows_system_proxy()
                };
                let udp_offload = if check_udp_offload && !isolated_test {
                    let cached = udp_cache
                        .lock()
                        .ok()
                        .and_then(|g| *g)
                        .filter(|(ts, _)| ts.elapsed() < Duration::from_secs(15))
                        .map(|(_, val)| val);
                    match cached {
                        Some(val) => val,
                        None => {
                            let fresh = is_windows_udp_offload_enabled();
                            if let Ok(mut g) = udp_cache.lock() {
                                *g = Some((Instant::now(), fresh));
                            }
                            fresh
                        }
                    }
                } else {
                    false
                };
                let resolved_mihomo =
                    resolve_mihomo_binary(&settings_snap, &storage_for_geo).ok();
                let geodb = detect_runtime_or_bin_geodb_status(
                    &storage_for_geo,
                    resolved_mihomo.as_deref(),
                );
                (status, pe_ver, sys_proxy, udp_offload, geodb)
            })
            .await
            .unwrap_or_else(|_| {
                (
                    ServiceStatus::default(),
                    None,
                    None,
                    false,
                    GeoDbStatus::all_present(),
                )
            });

        let proxifyre_version = svc_status
            .proxifyre_version
            .clone()
            .or(pe_version)
            .or(live_interceptor_version);
        let interceptor_active = svc_status.proxifyre_running && svc_status.ndisrd_running;

        let mut warnings: Vec<HealthWarning> = self.startup_warnings.clone();
        if !portable_writable {
            warnings.push(HealthWarning {
                code: "PORTABLE_NOT_WRITABLE".to_string(),
                title: "Папка конфигурации недоступна для записи".to_string(),
                detail: portable_warning.unwrap_or_else(|| {
                    "Переместите папку Lark из защищённой директории (например, в C:\\Tools\\Lark)."
                        .to_string()
                }),
                severity: HealthSeverity::Error,
            });
        }

        if ru_direct && (!geodb_status.has_geosite || !geodb_status.has_any_geoip()) {
            warnings.push(HealthWarning {
                code: "GEODB_MISSING".to_string(),
                title: "Отсутствуют Geo-базы маршрутизации (GeoSite / GeoIP)".to_string(),
                detail: "Файлы geosite.dat / geoip.metadb не найдены: обход RU работает только для доменов .ru/.рф/.su. Загрузите Geo-базы в Настройках."
                    .to_string(),
                severity: HealthSeverity::Warn,
            });
        }

        if mihomo_version.is_some() && !mihomo_meets_min_version {
            warnings.push(HealthWarning {
                code: "MIHOMO_OLD_VERSION".to_string(),
                title: "Устаревшая версия ядра mihomo".to_string(),
                detail: format!(
                    "Обнаружена версия {}, для полной совместимости с AmneziaWG 3.1 и Reality PQ рекомендуется >= 1.19.34.",
                    mihomo_version.as_deref().unwrap_or("unknown")
                ),
                severity: HealthSeverity::Warn,
            });
        }

        if has_enabled_apps {
            if !svc_status.proxifyre_installed {
                warnings.push(HealthWarning {
                    code: "PROXIFYRE_NOT_INSTALLED".to_string(),
                    title: "Служба ProxiFyre не установлена".to_string(),
                    detail: "Установите ProxiFyre 2.9.0+ и драйвер WinpkFilter (ndisrd), чтобы работал per-app туннель."
                        .to_string(),
                    severity: HealthSeverity::Error,
                });
            }
            if !svc_status.ndisrd_running {
                warnings.push(HealthWarning {
                    code: "NDISRD_NOT_RUNNING".to_string(),
                    title: "Драйвер WinpkFilter (ndisrd) не запущен".to_string(),
                    detail: "Для перехвата трафика отдельных приложений требуется запущенный драйвер ndisrd."
                        .to_string(),
                    severity: HealthSeverity::Error,
                });
            }
            if let Some(ref ver) = proxifyre_version {
                if !crate::infra::interceptor::proxifyre::supports_recursive_globs(Some(ver)) {
                    warnings.push(HealthWarning {
                        code: "PROXIFYRE_OLD_VERSION".to_string(),
                        title: format!("Обнаружен ProxiFyre {ver} (рекомендуется 2.9.0+)"),
                        detail: format!(
                            "Установленная версия ProxiFyre {ver} не поддерживает рекурсивные шаблоны папок `**`. \
                             Lark использует совместимый перебор `.exe`-файлов; обновите ProxiFyre до 2.9.0+, \
                             чтобы обновляемые приложения подхватывались автоматически."
                        ),
                        severity: HealthSeverity::Warn,
                    });
                }
            }
            if svc_status
                .proxifyre_start_type
                .as_deref()
                .is_some_and(|st| st.eq_ignore_ascii_case("Automatic"))
            {
                warnings.push(HealthWarning {
                    code: "PROXIFYRE_AUTO_START".to_string(),
                    title: "У ProxiFyreService включён автозапуск (Automatic)".to_string(),
                    detail: "Автозапуск ProxiFyre может блокировать интернет после перезагрузки, пока Lark не запущен. \
                             Переустановите службу в «Настройках» или переподключите VPN, чтобы перевести его в Manual."
                        .to_string(),
                    severity: HealthSeverity::Warn,
                });
            }
        }

        warnings.extend(live_runtime_warnings);

        if has_enabled_apps && !svc_status.pipe_connected {
            let (code, title, detail) = if !svc_status.installed {
                (
                    "SERVICE_NOT_INSTALLED",
                    "Служба перехвата не установлена",
                    "Установите службу lark-service в Настройках для per-app туннелирования и Kill-Switch без UAC-запросов.",
                )
            } else if !svc_status.running {
                (
                    "SERVICE_STOPPED",
                    "Служба перехвата остановлена",
                    "Служба lark-service установлена, но остановлена. Нажмите «Переустановить» в Настройках.",
                )
            } else {
                (
                    "SERVICE_CALLER_MISMATCH",
                    "Служба привязана к другому экземпляру Lark",
                    "Служба lark-service запущена, но ожидает другой путь lark.exe. Нажмите «Переустановить» в Настройках, чтобы привязать текущий бинарник.",
                )
            };
            warnings.push(HealthWarning {
                code: code.to_string(),
                title: title.to_string(),
                detail: detail.to_string(),
                severity: HealthSeverity::Warn,
            });
        }

        if let Some(proxy_server) = active_system_proxy {
            warnings.push(HealthWarning {
                code: "WINDOWS_SYSTEM_PROXY_ACTIVE".to_string(),
                title: format!("Включён системный прокси Windows ({proxy_server})"),
                detail: "Глобальный системный прокси (например, от v2rayN) перехватывает браузеры и Electron-приложения в обход per-app режима Lark и может конфликтовать с портом 10808."
                    .to_string(),
                severity: HealthSeverity::Warn,
            });
        }

        if udp_offload_enabled {
            warnings.push(HealthWarning {
                code: "WINDOWS_UDP_OFFLOAD_ENABLED".to_string(),
                title: "Включён Windows UDP Offload (URO/USO)".to_string(),
                detail: "Аппаратный UDP Offload на Windows 11 конфликтует с WinpkFilter (ProxiFyre) и вызывает просадки скорости и таймауты WireGuard/AWG."
                    .to_string(),
                severity: HealthSeverity::Warn,
            });
        }

        if has_kill_switch_rules && !protected_dns_enabled {
            warnings.push(HealthWarning {
                code: "KS_DNS_UNPROTECTED".to_string(),
                title: "Kill-Switch активен без Защищённого DNS".to_string(),
                detail: "Системные DNS-запросы Windows (Dnscache / svchost.exe) идут в обход ProxiFyre. Включите «Защищённый DNS» в Настройках для полной защиты DNS-запросов приложений с Kill-Switch."
                    .to_string(),
                severity: HealthSeverity::Warn,
            });
        }

        if svc_status.pipe_connected
            && svc_status.firewall_profile_disabled
            && has_persistent_kill_switch_rules
        {
            warnings.push(HealthWarning {
                code: "FIREWALL_PROFILE_DISABLED".to_string(),
                title: "Брандмауэр Windows отключён на активном сетевом профиле".to_string(),
                detail: "Постоянный Kill-Switch (при закрытом Lark) использует правила Windows Defender Firewall и не сработает на отключённом профиле. Включите Брандмауэр Windows или держите Lark запущенным (динамический WFP-блок работает независимо)."
                    .to_string(),
                severity: HealthSeverity::Warn,
            });
        }

        warnings.extend(self.modules.health_warnings());

        self.last_service_connected
            .store(svc_status.pipe_connected, Ordering::Relaxed);

        RuntimeStatus {
            state: connection_state,
            active_profile_id,
            active_profile_name,
            active_protocol,
            mihomo_version,
            mihomo_running,
            interceptor_active,
            proxifyre_version,
            service_connected: svc_status.pipe_connected,
            kill_switch_active: kill_switch_blocked
                || svc_status.wfp_dynamic_active
                || (matches!(connection_state, ConnectionState::Connected)
                    && has_kill_switch_rules),
            standard_port,
            strict_port,
            portable_dir: self.storage.base_dir().to_string_lossy().to_string(),
            portable_writable,
            warnings,
            last_error,
        }
    }

    pub async fn connect(self: &Arc<Self>) -> AppResult<RuntimeStatus> {
        self.reload_generation.fetch_add(1, Ordering::SeqCst);
        let _lifecycle_guard = self.lifecycle_lock.lock().await;
        let res = self.connect_locked().await;
        self.emit_applying(false).await;
        res
    }

    /// Reconnects only if the VPN is currently active (`Connected` / `Connecting` / `Degraded`)
    /// **after** acquiring `lifecycle_lock`, eliminating races with a concurrent `disconnect()`.
    /// Prefers zero-downtime `PUT /configs?force=true` hot-reload (and WFP-shielded ProxiFyre
    /// reload when app rules change) before falling back to a full cold restart.
    async fn reconnect_if_active(self: &Arc<Self>) -> AppResult<bool> {
        let _lifecycle_guard = self.lifecycle_lock.lock().await;
        let is_active = matches!(
            self.live.read().await.connection_state,
            ConnectionState::Connected | ConnectionState::Connecting | ConnectionState::Degraded
        );
        if !is_active {
            return Ok(false);
        }
        if let Some(hot_res) = self.try_hot_reload_locked(false).await {
            hot_res?;
            return Ok(true);
        }
        self.connect_locked().await?;
        Ok(true)
    }

    /// Attempts a hot reload of the active `mihomo` session via `PUT /configs?force=true`:
    /// - When ProxiFyre inputs (`app_rules`, `log_level`, `excludes`, `virtual_interfaces`,
    ///   `proxifyre_dir`) are unchanged, `ProxiFyreService` is NOT touched at all (0 ms fail-open).
    /// - When ProxiFyre inputs changed (e.g. toggling an app), engages a transient WFP shield for
    ///   ALL active VPN apps (both Kill-Switch and regular) across the brief `ProxiFyreService`
    ///   restart so no app can fail-open.
    ///
    /// Returns `None` when a cold `connect_locked()` restart is required (e.g. port change,
    /// `protected_dns` toggle, `mihomo` binary change, degraded state, or controller reload failure).
    async fn try_hot_reload_locked(
        self: &Arc<Self>,
        force_close_connections: bool,
    ) -> Option<AppResult<RuntimeStatus>> {
        let (settings, profiles, app_rules, network_rules, profile) = {
            let data = self.data.read().await;
            let chosen = data
                .settings
                .active_profile_id
                .as_deref()
                .and_then(|id| data.profiles.iter().find(|p| p.id == id).cloned())
                .or_else(|| data.profiles.first().cloned())?;
            (
                data.settings.clone(),
                data.profiles.clone(),
                data.app_rules.clone(),
                data.network_rules.clone(),
                chosen,
            )
        };

        let bin_path = resolve_mihomo_binary(&settings, &self.storage).ok()?;

        let (
            client,
            api_port,
            api_secret,
            app_standard_port,
            app_strict_port,
            session_password,
            protected_dns_active,
            prev_proxifyre_sig,
            prev_profile_sig,
            prev_ks_sig,
            prev_routing_sig,
            prev_profile_id,
            prev_ks_blocked,
        ) = {
            let mut live = self.live.write().await;
            if live.connection_state != ConnectionState::Connected {
                return None;
            }
            let running = live
                .mihomo_process
                .as_mut()
                .map(|p| p.is_running())
                .unwrap_or(false);
            if !running {
                return None;
            }
            if live.live_standard_port != Some(settings.standard_port)
                || live.live_strict_port != Some(settings.strict_port)
                || live.live_protected_dns != settings.protected_dns
                || live.live_mihomo_bin.as_ref() != Some(&bin_path)
            {
                return None;
            }
            (
                live.mihomo_client.clone()?,
                live.api_port?,
                live.api_secret.clone()?,
                live.app_standard_port?,
                live.app_strict_port?,
                live.session_auth_password.clone()?,
                live.protected_dns_active,
                live.live_proxifyre_sig.clone(),
                live.live_profile_sig.clone(),
                live.live_ks_sig.clone(),
                live.live_routing_sig.clone(),
                live.active_session_profile_id.clone(),
                live.kill_switch_blocked,
            )
        };

        // Pre-connect safety check (e.g. optional module route collision / Full Tunnel / dialer-proxy)
        // BEFORE touching the live tunnel so a blocked change never disturbs the healthy connection.
        let modules_for_validate = Arc::clone(&self.modules);
        let profile_for_validate = profile.clone();
        let profiles_for_validate = profiles.clone();
        let validate_res = match tokio::task::spawn_blocking(move || {
            modules_for_validate
                .validate_before_connect_with_profiles(&profile_for_validate, &profiles_for_validate)
        })
        .await
        {
            Ok(res) => res,
            Err(e) => Err(AppError::ModuleBlocked(format!(
                "Module pre-connect check failed: {e}"
            ))),
        };
        if let Err(err) = validate_res {
            return Some(Err(err));
        }

        let modules_for_hooks = Arc::clone(&self.modules);
        let mut module_hooks = tokio::task::spawn_blocking(move || modules_for_hooks.collect_hooks())
            .await
            .unwrap_or_default();

        let (resolved_phys_alias, resolved_virt_aliases) = {
            let need_phys = settings.bind_physical_interface
                && module_hooks
                    .outbound_interface_override
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_none()
                && !is_loopback_server(&profile.server);
            let need_virt = app_rules.iter().any(|r| r.enabled);
            if need_phys || need_virt {
                let extra_kw = module_hooks.virtual_adapter_keywords.clone();
                tokio::task::spawn_blocking(move || {
                    let phys = if need_phys {
                        detect_physical_adapter(&extra_kw)
                            .ok()
                            .flatten()
                            .map(|a| a.alias)
                    } else {
                        None
                    };
                    let virt = if need_virt {
                        let mut v: Vec<String> = list_adapters(&extra_kw)
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|a| a.is_virtual)
                            .map(|a| a.alias)
                            .collect();
                        v.sort();
                        v.dedup();
                        v
                    } else {
                        Vec::new()
                    };
                    (phys, virt)
                })
                .await
                .unwrap_or((None, Vec::new()))
            } else {
                (None, Vec::new())
            }
        };

        if let Some(ref phys_alias) = resolved_phys_alias {
            module_hooks.outbound_interface_override = Some(phys_alias.clone());
        }
        let effective_bound_phys = if is_loopback_server(&profile.server) {
            None
        } else {
            module_hooks
                .outbound_interface_override
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };

        let next_proxifyre_sig = compute_proxifyre_signature(
            &settings,
            &app_rules,
            &module_hooks,
            &resolved_virt_aliases,
        );
        let proxifyre_changed = prev_proxifyre_sig.as_deref() != Some(next_proxifyre_sig.as_str());
        let next_profile_sig = compute_profile_signature(&profile);
        let profile_changed = force_close_connections
            || prev_profile_sig.as_deref() != Some(next_profile_sig.as_str())
            || prev_profile_id.as_deref() != Some(profile.id.as_str());
        let next_ks_sig = compute_ks_signature(&app_rules, &module_hooks);
        let ks_sig_changed = prev_ks_sig.as_deref() != Some(next_ks_sig.as_str());
        let next_routing_sig = compute_routing_signature(
            &settings,
            &app_rules,
            &network_rules,
            &module_hooks,
            effective_bound_phys.as_deref(),
        );
        let routing_sig_changed = prev_routing_sig.as_deref() != Some(next_routing_sig.as_str());

        let bin_for_geo = bin_path.clone();
        let storage_for_geo = self.storage.clone();
        let geo_db_status = tokio::task::spawn_blocking(move || {
            sync_geo_databases(&bin_for_geo, &storage_for_geo);
            detect_geodb_in_dirs(&[storage_for_geo.runtime_dir()])
        })
        .await
        .unwrap_or_else(|_| GeoDbStatus::all_present());

        let mut generated = match generate_mihomo_config_with_options(
            &MihomoConfigInput {
                profile: &profile,
                settings: &settings,
                app_rules: &app_rules,
                network_rules: &network_rules,
                module_hooks: &module_hooks,
                api_port,
                app_standard_port: Some(app_standard_port),
                app_strict_port: Some(app_strict_port),
                api_secret: &api_secret,
                session_auth_password: &session_password,
                external_profiles: &profiles,
            },
            geo_db_status,
            protected_dns_active,
        ) {
            Ok(cfg) => cfg,
            Err(err) => return Some(Err(err)),
        };

        let has_enabled_apps = app_rules.iter().any(|r| r.enabled);
        let has_ks = KillSwitchManager::has_kill_switch_rules(&app_rules);
        let mut ks_engaged_ok = false;
        let mut transient_shield_engaged = false;

        if proxifyre_changed {
            self.abort_watchdog().await;

            // Engage dynamic WFP shield for ALL enabled apps (KS + transient non-KS) BEFORE
            // restarting ProxiFyreService so zero packets fail-open during the 1-2s service reload.
            if has_ks || has_enabled_apps {
                let ks = self.kill_switch.clone();
                let rules_clone = app_rules.clone();
                let settings_clone = settings.clone();
                let hooks_clone = module_hooks.clone();
                let shield_res = tokio::task::spawn_blocking(move || {
                    ks.engage_reload_shield(&rules_clone, &settings_clone, &hooks_clone)
                })
                .await
                .map_err(|e| AppError::Firewall(format!("Kill-Switch shield worker failed: {e}")))
                .and_then(|r| r);

                match shield_res {
                    Ok(has_transient) => {
                        ks_engaged_ok = has_ks;
                        transient_shield_engaged = has_transient;
                        let mut live = self.live.write().await;
                        live.kill_switch_blocked = has_ks;
                        live.transient_shield_active = has_transient;
                    }
                    Err(err) => {
                        warn!(
                            "Hot-reload WFP shield failed for Kill-Switch apps, aborting reload fail-closed: {err}"
                        );
                        let wd = self.spawn_watchdog(false);
                        self.live.write().await.watchdog = Some(wd);
                        return Some(Err(err));
                    }
                }
            }
        }

        // Apply updated YAML in-memory via `PUT /configs?force=true` BEFORE writing
        // `runtime/mihomo.yaml` to disk, so external observers never see unapplied YAML.
        let mut reload_ok = false;
        let mut attempt_with_externals = true;
        loop {
            match client.reload_config_payload(&generated.yaml).await {
                Ok(()) => {
                    reload_ok = true;
                    break;
                }
                Err(err) => {
                    if attempt_with_externals && generated.profile_proxy_names.len() > 1 {
                        warn!(
                            "mihomo hot-reload failed with {} embedded profiles ({err}); retrying active profile only",
                            generated.profile_proxy_names.len()
                        );
                        attempt_with_externals = false;
                        if let Ok(minimal_cfg) = generate_mihomo_config_with_options(
                            &MihomoConfigInput {
                                profile: &profile,
                                settings: &settings,
                                app_rules: &app_rules,
                                network_rules: &network_rules,
                                module_hooks: &module_hooks,
                                api_port,
                                app_standard_port: Some(app_standard_port),
                                app_strict_port: Some(app_strict_port),
                                api_secret: &api_secret,
                                session_auth_password: &session_password,
                                external_profiles: &[],
                            },
                            geo_db_status,
                            protected_dns_active,
                        ) {
                            generated = minimal_cfg;
                            continue;
                        }
                    }
                    warn!(
                        "mihomo PUT /configs?force=true hot-reload failed ({err}); falling back to cold restart"
                    );
                    break;
                }
            }
        }

        if !reload_ok {
            // Fall back cleanly to `connect_locked()` (which preserves/reconciles any engaged shield).
            return None;
        }

        let mut final_state = ConnectionState::Connected;
        let mut updated_interceptor_state: Option<InterceptorState> = None;
        let mut last_error: Option<String> = None;
        let mut ks_still_blocked = false;

        if proxifyre_changed {
            if has_enabled_apps {
                let interceptor = Arc::clone(&self.interceptor);
                let rules_clone = app_rules.clone();
                let settings_clone = settings.clone();
                let pass_clone = session_password.clone();
                let hooks_clone = module_hooks.clone();
                let apply_res = tokio::task::spawn_blocking(move || {
                    interceptor.apply_and_start(
                        &rules_clone,
                        &settings_clone,
                        app_standard_port,
                        app_strict_port,
                        &pass_clone,
                        &hooks_clone,
                    )
                })
                .await
                .map_err(|e| AppError::Interceptor(format!("Interceptor worker failed: {e}")))
                .and_then(|r| r);

                match apply_res {
                    Ok(state) => {
                        let healthy = state.active && state.driver_running;
                        updated_interceptor_state = Some(state);
                        if healthy {
                            if ks_engaged_ok || transient_shield_engaged || prev_ks_blocked {
                                let ks = self.kill_switch.clone();
                                let rules_clone = app_rules.clone();
                                let settings_clone = settings.clone();
                                let hooks_clone = module_hooks.clone();
                                let release_res = tokio::task::spawn_blocking(move || {
                                    ks.release_while_connected(
                                        &rules_clone,
                                        &settings_clone,
                                        &hooks_clone,
                                    )
                                })
                                .await
                                .map_err(|e| {
                                    AppError::Firewall(format!(
                                        "Kill-Switch release worker failed: {e}"
                                    ))
                                })
                                .and_then(|r| r);

                                if let Err(err) = release_res {
                                    warn!("Failed to release dynamic Kill-Switch block after hot-reload: {err}");
                                    final_state = ConnectionState::Degraded;
                                    ks_still_blocked = ks_engaged_ok;
                                    last_error = Some(err.to_string());
                                }
                            }
                        } else {
                            final_state = ConnectionState::Degraded;
                            ks_still_blocked = ks_engaged_ok;
                            // Drop transient shield for non-KS apps while keeping real KS blocks intact.
                            if transient_shield_engaged {
                                let ks = self.kill_switch.clone();
                                let rules_clone = app_rules.clone();
                                let settings_clone = settings.clone();
                                let hooks_clone = module_hooks.clone();
                                let _ = tokio::task::spawn_blocking(move || {
                                    if has_ks {
                                        let _ = ks.engage_block(
                                            &rules_clone,
                                            &settings_clone,
                                            &hooks_clone,
                                        );
                                    } else {
                                        let _ = ks.release_while_connected(
                                            &rules_clone,
                                            &settings_clone,
                                            &hooks_clone,
                                        );
                                    }
                                })
                                .await;
                            }
                            last_error = Some(
                                if updated_interceptor_state
                                    .as_ref()
                                    .is_some_and(|s| !s.driver_running)
                                {
                                    "Драйвер WinpkFilter (ndisrd) не запущен — per-app перехват не активен"
                                        .to_string()
                                } else {
                                    "Служба ProxiFyre не активна — per-app перехват не активен"
                                        .to_string()
                                },
                            );
                        }
                    }
                    Err(err) => {
                        warn!("Per-app interceptor reload degraded: {err}");
                        final_state = ConnectionState::Degraded;
                        ks_still_blocked = ks_engaged_ok;
                        last_error = Some(err.to_string());
                        if transient_shield_engaged {
                            let ks = self.kill_switch.clone();
                            let rules_clone = app_rules.clone();
                            let settings_clone = settings.clone();
                            let hooks_clone = module_hooks.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                if has_ks {
                                    let _ = ks.engage_block(
                                        &rules_clone,
                                        &settings_clone,
                                        &hooks_clone,
                                    );
                                } else {
                                    let _ = ks.release_while_connected(
                                        &rules_clone,
                                        &settings_clone,
                                        &hooks_clone,
                                    );
                                }
                            })
                            .await;
                        }
                        let mut degraded_state = InterceptorState::default();
                        degraded_state.warnings.push(HealthWarning {
                            code: "INTERCEPTOR_DEGRADED".to_string(),
                            title: "Per-app перехват не активен".to_string(),
                            detail: err.to_string(),
                            severity: HealthSeverity::Warn,
                        });
                        updated_interceptor_state = Some(degraded_state);
                    }
                }
            } else {
                let interceptor = Arc::clone(&self.interceptor);
                let settings_stop = settings.clone();
                let _ =
                    tokio::task::spawn_blocking(move || interceptor.stop(&settings_stop)).await;
                updated_interceptor_state = Some(InterceptorState::default());

                // Always reconcile Kill-Switch state when the last KS app was disabled/removed
                // so stale ConnectedLeakGuard filters and `last_session_ks_targets` are cleared.
                if ks_engaged_ok || transient_shield_engaged || prev_ks_blocked || ks_sig_changed {
                    let ks = self.kill_switch.clone();
                    let rules_clone = app_rules.clone();
                    let settings_clone = settings.clone();
                    let hooks_clone = module_hooks.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ =
                            ks.release_while_connected(&rules_clone, &settings_clone, &hooks_clone);
                    })
                    .await;
                }
            }
        } else if ks_sig_changed {
            // Kill-Switch metadata changed without requiring a ProxiFyreService restart
            // (e.g. toggling `kill_switch_persistent` while connected): synchronize
            // `lark-service` persistent HKLM state & ConnectedLeakGuard in-place.
            let ks = self.kill_switch.clone();
            let rules_clone = app_rules.clone();
            let settings_clone = settings.clone();
            let hooks_clone = module_hooks.clone();
            let sync_res = tokio::task::spawn_blocking(move || {
                ks.release_while_connected(&rules_clone, &settings_clone, &hooks_clone)
            })
            .await
            .map_err(|e| AppError::Firewall(format!("Kill-Switch sync worker failed: {e}")))
            .and_then(|r| r);
            if let Err(err) = sync_res {
                warn!("Could not synchronize Kill-Switch policy during hot-reload: {err}");
                last_error = Some(err.to_string());
            }
        }

        if profile_changed || routing_sig_changed {
            // Active server/profile or routing/network rules changed: close existing streams so
            // long-lived connections immediately obey the updated rules/upstream (even when
            // ProxiFyre also reloaded in the same turn).
            if let Err(err) = client.close_all_connections().await {
                warn!("Could not close stale connections after hot config reload: {err}");
            }
        }

        // Persist the applied YAML snapshot to `runtime/mihomo.yaml` AFTER `PUT /configs?force=true`
        // (and stale-connection teardown / ProxiFyre sync) have completed.
        if let Err(err) = self.storage.write_runtime_mihomo_yaml(&generated.yaml) {
            warn!("Hot-reload succeeded in mihomo, but could not persist runtime/mihomo.yaml: {err}");
        }

        let modules_connected = Arc::clone(&self.modules);
        let profile_connected = profile.clone();
        let _ = tokio::task::spawn_blocking(move || {
            modules_connected.notify_connected(&profile_connected)
        })
        .await;

        let sibling_profile_ids: Vec<String> = profiles
            .iter()
            .filter(|p| p.id != profile.id && generated.profile_proxy_names.contains_key(&p.id))
            .map(|p| p.id.clone())
            .collect();

        let ks_target_warnings = if has_ks {
            let ks = self.kill_switch.clone();
            let rules_c = app_rules.clone();
            let settings_c = settings.clone();
            let hooks_c = module_hooks.clone();
            tokio::task::spawn_blocking(move || {
                ks.inspect_target_warnings(&rules_c, &settings_c, &hooks_c)
            })
            .await
            .unwrap_or_default()
        } else {
            Vec::new()
        };

        {
            let mut live = self.live.write().await;
            live.connection_state = final_state;
            live.active_session_profile_id = Some(profile.id.clone());
            live.proxy_name_map = generated.profile_proxy_names;
            live.bound_physical_interface = effective_bound_phys.clone();
            live.physical_binding_warning = build_physical_binding_warning(
                settings.bind_physical_interface,
                &profile.server,
                effective_bound_phys.as_deref(),
            );
            live.bound_virtual_interfaces = resolved_virt_aliases;
            live.live_proxifyre_sig = Some(next_proxifyre_sig);
            live.live_profile_sig = Some(next_profile_sig);
            live.live_ks_sig = Some(next_ks_sig);
            live.live_routing_sig = Some(next_routing_sig);
            live.kill_switch_blocked = ks_still_blocked;
            live.kill_switch_target_warnings = ks_target_warnings;
            if final_state == ConnectionState::Connected {
                live.kill_switch_warning = None;
            }
            live.transient_shield_active = false;
            live.last_error = last_error;
            if let Some(st) = updated_interceptor_state {
                live.interceptor_state = st;
            }
            if profile_changed {
                live.protected_dns_upstream_warning = None;
                if let Some(old_lp) = live.latency_poller.take() {
                    old_lp.abort();
                }
            }
        }

        if proxifyre_changed {
            let wd = self.spawn_watchdog(has_enabled_apps && final_state == ConnectionState::Degraded);
            self.live.write().await.watchdog = Some(wd);
        }
        if profile_changed {
            let lp = self.spawn_latency_poller(profile.id.clone(), sibling_profile_ids);
            self.live.write().await.latency_poller = Some(lp);
        }

        info!(
            "Hot-reloaded mihomo config seamlessly (profile='{}', proxifyre_restarted={}, profile_changed={})",
            profile.name, proxifyre_changed, profile_changed
        );

        let status = self.get_status().await;
        if let Some(sink) = self.event_sink.read().await.clone() {
            sink.on_status_changed(&status);
        }
        Some(Ok(status))
    }

    async fn connect_locked(self: &Arc<Self>) -> AppResult<RuntimeStatus> {
        self.abort_watchdog().await;
        let prev_state = self.live.read().await.connection_state;
        let was_already_active = matches!(
            prev_state,
            ConnectionState::Connected | ConnectionState::Degraded
        );

        let (settings, profiles, app_rules, network_rules, profile) = {
            let _persist_guard = self.persist_lock.lock().await;
            let (mut settings, profiles, app_rules, network_rules, chosen, need_save) = {
                let data = self.data.read().await;
                let chosen = data
                    .settings
                    .active_profile_id
                    .as_deref()
                    .and_then(|id| data.profiles.iter().find(|p| p.id == id).cloned())
                    .or_else(|| data.profiles.first().cloned())
                    .ok_or_else(|| {
                        AppError::NotFound(
                            "Нет доступных профилей серверов. Импортируйте профиль на вкладке «Серверы»."
                                .to_string(),
                        )
                    })?;
                let need_save = data.settings.active_profile_id.as_deref() != Some(chosen.id.as_str());
                (
                    data.settings.clone(),
                    data.profiles.clone(),
                    data.app_rules.clone(),
                    data.network_rules.clone(),
                    chosen,
                    need_save,
                )
            };

            if need_save {
                settings.active_profile_id = Some(chosen.id.clone());
                let storage = self.storage.clone();
                let settings_to_save = settings.clone();
                match tokio::task::spawn_blocking(move || storage.save_settings(&settings_to_save))
                    .await
                {
                    Ok(Ok(())) => {
                        self.data.write().await.settings.active_profile_id =
                            Some(chosen.id.clone());
                    }
                    Ok(Err(err)) => {
                        warn!("Could not persist fallback active_profile_id: {err}");
                    }
                    Err(err) => {
                        warn!(
                            "Settings save worker failed for fallback active_profile_id: {err}"
                        );
                    }
                }
            }

            (settings, profiles, app_rules, network_rules, chosen)
        };

        // Module pre-connect safety check (e.g. Full Tunnel / route collision / dialer-proxy) on blocking pool.
        let modules_for_validate = Arc::clone(&self.modules);
        let profile_for_validate = profile.clone();
        let profiles_for_validate = profiles.clone();
        let validate_res = tokio::task::spawn_blocking(move || {
            modules_for_validate
                .validate_before_connect_with_profiles(&profile_for_validate, &profiles_for_validate)
        })
        .await
        .map_err(|e| AppError::ModuleBlocked(format!("Module pre-connect check failed: {e}")))?;

        if let Err(err) = validate_res {
            self.record_connect_error(&err).await;
            return Err(err);
        }

        let modules_for_hooks = Arc::clone(&self.modules);
        let mut module_hooks = tokio::task::spawn_blocking(move || modules_for_hooks.collect_hooks())
            .await
            .unwrap_or_default();

        let (resolved_phys_alias, resolved_virt_aliases) = {
            let need_phys = settings.bind_physical_interface
                && module_hooks
                    .outbound_interface_override
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_none()
                && !is_loopback_server(&profile.server);
            let need_virt = app_rules.iter().any(|r| r.enabled);
            if need_phys || need_virt {
                let extra_kw = module_hooks.virtual_adapter_keywords.clone();
                tokio::task::spawn_blocking(move || {
                    let phys = if need_phys {
                        detect_physical_adapter(&extra_kw)
                            .ok()
                            .flatten()
                            .map(|a| a.alias)
                    } else {
                        None
                    };
                    let virt = if need_virt {
                        let mut v: Vec<String> = list_adapters(&extra_kw)
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|a| a.is_virtual)
                            .map(|a| a.alias)
                            .collect();
                        v.sort();
                        v.dedup();
                        v
                    } else {
                        Vec::new()
                    };
                    (phys, virt)
                })
                .await
                .unwrap_or((None, Vec::new()))
            } else {
                (None, Vec::new())
            }
        };

        if let Some(ref phys_alias) = resolved_phys_alias {
            info!("Binding mihomo outbound & DIRECT-PHYS to physical adapter '{phys_alias}'");
            module_hooks.outbound_interface_override = Some(phys_alias.clone());
        }
        let effective_bound_phys = if is_loopback_server(&profile.server) {
            None
        } else {
            module_hooks
                .outbound_interface_override
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };

        {
            let mut live = self.live.write().await;
            live.connection_state = ConnectionState::Connecting;
            live.last_error = None;
        }
        self.emit_transition_status().await;

        // Fail-closed: engage dynamic Kill-Switch block while transitioning, or clear any stale
        // Kill-Switch blocks when no Kill-Switch rules remain active. When reloading from an
        // already-active VPN session, also shield enabled non-KS apps transiently so they never
        // fail-open during the ProxiFyreService restart window.
        let has_ks = KillSwitchManager::has_kill_switch_rules(&app_rules);
        let has_enabled_apps_pre = app_rules.iter().any(|r| r.enabled);
        let mut ks_engaged_ok = false;
        let mut transient_shield_engaged = false;
        if has_ks || (was_already_active && has_enabled_apps_pre) {
            let ks = self.kill_switch.clone();
            let rules_clone = app_rules.clone();
            let settings_clone = settings.clone();
            let hooks_clone = module_hooks.clone();
            let use_reload_shield = was_already_active && has_enabled_apps_pre;
            let res = tokio::task::spawn_blocking(move || {
                if use_reload_shield {
                    ks.engage_reload_shield(&rules_clone, &settings_clone, &hooks_clone)
                } else {
                    ks.engage_block(&rules_clone, &settings_clone, &hooks_clone)
                        .map(|()| false)
                }
            })
            .await
            .map_err(|e| AppError::Firewall(format!("Kill-Switch worker failed: {e}")))
            .and_then(|r| r);

            if let Err(err) = res {
                let mihomo_still_alive = was_already_active
                    && self
                        .live
                        .write()
                        .await
                        .mihomo_process
                        .as_mut()
                        .is_some_and(|p| p.is_running());
                if mihomo_still_alive {
                    warn!(
                        "Pre-reload Kill-Switch shield failed while active tunnel is still running; preserving live session fail-closed: {err}"
                    );
                    {
                        let mut live = self.live.write().await;
                        live.connection_state = prev_state;
                        live.last_error = Some(err.to_string());
                        if has_ks {
                            live.kill_switch_warning =
                                Some(make_ks_engage_failed_warning(&err.to_string()));
                        }
                    }
                    let wd = self
                        .spawn_watchdog(has_enabled_apps_pre && prev_state == ConnectionState::Degraded);
                    self.live.write().await.watchdog = Some(wd);
                    self.emit_status().await;
                    return Err(err);
                }
                warn!("Pre-connect Kill-Switch engagement failed, aborting connect fail-closed: {err}");
                // If the reload shield failed (e.g. transient targets issue), still attempt a direct
                // `engage_block` for real KS targets during teardown.
                self.record_connect_error_with_ks(&err, use_reload_shield && has_ks)
                    .await;
                if has_ks && !self.live.read().await.kill_switch_blocked {
                    self.live.write().await.kill_switch_warning =
                        Some(make_ks_engage_failed_warning(&err.to_string()));
                    self.emit_status().await;
                }
                return Err(err);
            }
            let has_transient = res.unwrap_or(false);
            ks_engaged_ok = has_ks;
            transient_shield_engaged = has_transient;
            let mut live = self.live.write().await;
            live.kill_switch_blocked = has_ks;
            live.kill_switch_warning = None;
            live.transient_shield_active = has_transient;
        } else {
            let was_blocked = self.live.read().await.kill_switch_blocked
                || self.live.read().await.transient_shield_active;
            let ks = self.kill_switch.clone();
            let rules_clone = app_rules.clone();
            let settings_clone = settings.clone();
            let hooks_clone = module_hooks.clone();
            let res = tokio::task::spawn_blocking(move || {
                ks.release_while_connected(&rules_clone, &settings_clone, &hooks_clone)
            })
            .await;
            match res {
                Ok(Ok(())) => {
                    let mut live = self.live.write().await;
                    live.kill_switch_blocked = false;
                    live.transient_shield_active = false;
                }
                Ok(Err(err)) if was_blocked => {
                    warn!("Could not release stale Kill-Switch block on connect: {err}");
                }
                _ => {
                    if !was_blocked {
                        let mut live = self.live.write().await;
                        live.kill_switch_blocked = false;
                        live.transient_shield_active = false;
                    }
                }
            }
        }

        // Stop previous runtime cleanly before launching fresh mihomo instance.
        self.stop_streams_and_process().await;

        // Pre-flight check: verify both local proxy ports are free on TCP and UDP so mihomo never
        // starts half-bound when another client (e.g. v2rayN) is still holding 10808 or 10809.
        let std_port = settings.standard_port;
        let strict_port = settings.strict_port;
        let port_check = tokio::task::spawn_blocking(move || {
            for (label, port) in [("vpn-standard", std_port), ("vpn-strict", strict_port)] {
                let tcp_busy =
                    std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).is_err();
                let udp_busy =
                    std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port)).is_err();
                if tcp_busy || udp_busy {
                    let proto = if tcp_busy { "TCP" } else { "UDP" };
                    let owner_info = find_tcp_port_owner(port)
                        .map(|(pid, name)| format!("процессом {name} (PID {pid})"))
                        .unwrap_or_else(|| "другим процессом".to_string());
                    return Err(AppError::Mihomo(format!(
                        "Порт {proto} 127.0.0.1:{port} ({label}) уже занят {owner_info}. Закройте конфликтующий VPN/прокси-клиент (например, v2rayN) или измените порт в Настройках."
                    )));
                }
            }
            Ok(())
        })
        .await
        .map_err(|e| AppError::Mihomo(format!("Port pre-flight worker failed: {e}")))
        .and_then(|r| r);

        if let Err(err) = port_check {
            self.record_connect_error(&err).await;
            return Err(err);
        }

        // Optional Protected DNS pre-flight: verify lark-service pipe connectivity and 127.0.0.1:53
        // availability. Falls back gracefully with a warning instead of blocking VPN connectivity.
        let (enable_protected_dns, mut protected_dns_warning) = if settings.protected_dns {
            let svc_for_dns = self.service_client.clone();
            tokio::task::spawn_blocking(move || {
                let svc_st = svc_for_dns.query_status(None);
                if !svc_st.pipe_connected {
                    return (
                        false,
                        Some(HealthWarning {
                            code: "PROTECTED_DNS_SERVICE_UNAVAILABLE".to_string(),
                            title: "Защищённый DNS не активен (требуется lark-service)".to_string(),
                            detail: "Для переключения системного DNS через Windows NRPT установите и запустите службу lark-service на вкладке «Настройки → Компоненты». VPN подключён с обычным системным DNS."
                                .to_string(),
                            severity: HealthSeverity::Warn,
                        }),
                    );
                }
                let tcp_busy =
                    std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 53)).is_err();
                let udp_busy =
                    std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 53)).is_err();
                if tcp_busy || udp_busy {
                    let proto = if tcp_busy { "TCP" } else { "UDP" };
                    let owner_info = find_tcp_port_owner(53)
                        .map(|(pid, name)| format!("процессом {name} (PID {pid})"))
                        .unwrap_or_else(|| "другой службой или программой".to_string());
                    return (
                        false,
                        Some(HealthWarning {
                            code: "PROTECTED_DNS_PORT_BUSY".to_string(),
                            title: format!(
                                "Защищённый DNS не активен (порт {proto} 127.0.0.1:53 занят)"
                            ),
                            detail: format!(
                                "Локальный DNS-порт 127.0.0.1:53 уже занят {owner_info}. Закройте сторонний DNS-фильтр (например, AdGuard / YogaDNS / ICS) или отключите «Защищённый DNS». VPN подключён с обычным системным DNS."
                            ),
                            severity: HealthSeverity::Warn,
                        }),
                    );
                }
                (true, None)
            })
            .await
            .unwrap_or((false, None))
        } else {
            (false, None)
        };

        // Auto-clear stale loopback Windows System Proxy (e.g. left enabled by v2rayN)
        // so per-app interception works out-of-the-box in one click without extra prompts.
        if !is_isolated_test_mode() {
            let _ = tokio::task::spawn_blocking(|| {
                if let Some(proxy_server) = read_windows_system_proxy() {
                    let lower = proxy_server.to_ascii_lowercase();
                    if lower.contains("127.0.0.1") || lower.contains("localhost") {
                        if let Err(err) = disable_windows_system_proxy() {
                            warn!("Could not auto-disable loopback Windows system proxy: {err}");
                        } else {
                            info!("Auto-disabled stale loopback Windows system proxy ({proxy_server})");
                        }
                    }
                }
            })
            .await;
        }

        let bin_path = match resolve_mihomo_binary(&settings, &self.storage) {
            Ok(p) => p,
            Err(err) => {
                self.record_connect_error(&err).await;
                return Err(err);
            }
        };

        let cached_version = {
            let live = self.live.read().await;
            live.mihomo_version
                .clone()
                .map(|v| (v, live.mihomo_meets_min_version))
        };
        let (version, meets_min) = match cached_version {
            Some(pair) => pair,
            None => {
                let bin_for_probe = bin_path.clone();
                tokio::task::spawn_blocking(move || probe_version(&bin_for_probe))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_else(|| ("unknown".to_string(), true))
            }
        };

        let api_port = match pick_free_local_port() {
            Ok(p) => p,
            Err(err) => {
                self.record_connect_error(&err).await;
                return Err(err);
            }
        };
        let app_standard_port = match pick_distinct_free_port(&[
            settings.standard_port,
            settings.strict_port,
            api_port,
        ]) {
            Ok(p) => p,
            Err(err) => {
                self.record_connect_error(&err).await;
                return Err(err);
            }
        };
        let app_strict_port = match pick_distinct_free_port(&[
            settings.standard_port,
            settings.strict_port,
            api_port,
            app_standard_port,
        ]) {
            Ok(p) => p,
            Err(err) => {
                self.record_connect_error(&err).await;
                return Err(err);
            }
        };
        let api_secret = generate_random_secret();
        let session_password = generate_random_secret();

        // Sync Geo databases into runtime_dir BEFORE generating mihomo.yaml so rules and
        // `geodata-mode` match the exact GeoIP / GeoSite files available in runtime_dir.
        let bin_for_geo = bin_path.clone();
        let storage_for_geo = self.storage.clone();
        let geo_db_status = tokio::task::spawn_blocking(move || {
            sync_geo_databases(&bin_for_geo, &storage_for_geo);
            detect_geodb_in_dirs(&[storage_for_geo.runtime_dir()])
        })
        .await
        .unwrap_or_else(|_| GeoDbStatus::all_present());

        let mut generated = match generate_mihomo_config_with_options(
            &MihomoConfigInput {
                profile: &profile,
                settings: &settings,
                app_rules: &app_rules,
                network_rules: &network_rules,
                module_hooks: &module_hooks,
                api_port,
                app_standard_port: Some(app_standard_port),
                app_strict_port: Some(app_strict_port),
                api_secret: &api_secret,
                session_auth_password: &session_password,
                external_profiles: &profiles,
            },
            geo_db_status,
            enable_protected_dns,
        ) {
            Ok(cfg) => cfg,
            Err(err) => {
                self.record_connect_error(&err).await;
                return Err(err);
            }
        };

        let config_dir = self.storage.runtime_dir();
        let log_file = self.storage.mihomo_log_path();

        let (mut proc_handle, client) = {
            let mut attempt_with_externals = true;
            loop {
                let config_file = match self.storage.write_runtime_mihomo_yaml(&generated.yaml) {
                    Ok(path) => path,
                    Err(err) => {
                        self.record_connect_error(&err).await;
                        return Err(err);
                    }
                };

                let bin_for_spawn = bin_path.clone();
                let config_dir_for_spawn = config_dir.clone();
                let config_file_for_spawn = config_file.clone();
                let log_file_for_spawn = log_file.clone();

                let mut candidate_proc = match tokio::task::spawn_blocking(move || {
                    MihomoProcess::spawn(
                        &bin_for_spawn,
                        &config_dir_for_spawn,
                        &config_file_for_spawn,
                        &log_file_for_spawn,
                    )
                })
                .await
                .map_err(|e| AppError::Mihomo(format!("mihomo spawn worker failed: {e}")))
                .and_then(|r| r)
                {
                    Ok(p) => p,
                    Err(err) => {
                        self.record_connect_error(&err).await;
                        return Err(err);
                    }
                };

                let candidate_client = match MihomoClient::new(api_port, api_secret.clone()) {
                    Ok(c) => c,
                    Err(err) => {
                        let _ = tokio::task::spawn_blocking(move || candidate_proc.stop()).await;
                        self.record_connect_error(&err).await;
                        return Err(err);
                    }
                };

                match candidate_client
                    .wait_ready_with_check(Duration::from_secs(10), || candidate_proc.is_running())
                    .await
                {
                    Ok(_) => break (candidate_proc, candidate_client),
                    Err(wait_err) => {
                        tokio::time::sleep(Duration::from_millis(150)).await;
                        let exit_status = candidate_proc.try_exit_status();
                        let recent_logs = candidate_proc.recent_logs();
                        let _ = tokio::task::spawn_blocking(move || candidate_proc.stop()).await;

                        // If mihomo failed to start while inactive sibling profiles were embedded
                        // for background latency probing, retry once with ONLY the active profile
                        // so one malformed unused profile can never break VPN connectivity.
                        if attempt_with_externals && generated.profile_proxy_names.len() > 1 {
                            warn!(
                                "mihomo startup failed with {} embedded profiles; retrying with active profile only",
                                generated.profile_proxy_names.len()
                            );
                            attempt_with_externals = false;
                            if let Ok(minimal_cfg) = generate_mihomo_config_with_options(
                                &MihomoConfigInput {
                                    profile: &profile,
                                    settings: &settings,
                                    app_rules: &app_rules,
                                    network_rules: &network_rules,
                                    module_hooks: &module_hooks,
                                    api_port,
                                    app_standard_port: Some(app_standard_port),
                                    app_strict_port: Some(app_strict_port),
                                    api_secret: &api_secret,
                                    session_auth_password: &session_password,
                                    external_profiles: &[],
                                },
                                geo_db_status,
                                enable_protected_dns,
                            ) {
                                generated = minimal_cfg;
                                continue;
                            }
                        }

                        {
                            let mut live = self.live.write().await;
                            live.last_mihomo_logs = recent_logs.clone();
                        }

                        let detailed =
                            build_mihomo_startup_error(&wait_err, exit_status, &recent_logs);
                        self.record_connect_error(&detailed).await;
                        return Err(detailed);
                    }
                }
            }
        };

        // Verify no listener failed to bind asynchronously (mihomo logs `listen err:` without exiting).
        let startup_logs = proc_handle.recent_logs();
        if let Some(bind_err_line) = startup_logs
            .iter()
            .find(|line| line.contains("listen err:"))
            .cloned()
        {
            let _ = tokio::task::spawn_blocking(move || proc_handle.stop()).await;
            {
                let mut live = self.live.write().await;
                live.last_mihomo_logs = startup_logs;
            }
            let err = AppError::Mihomo(format!(
                "Не удалось открыть локальный порт прокси в mihomo: {bind_err_line}"
            ));
            self.record_connect_error(&err).await;
            return Err(err);
        }

        info!(
            "mihomo core ready (version {}, profile '{}', API port {})",
            version, profile.name, api_port
        );

        let mut protected_dns_active = false;
        if enable_protected_dns {
            if let Some(dns_err_line) = startup_logs
                .iter()
                .find(|line| line.contains("Start DNS server error"))
                .cloned()
            {
                warn!("mihomo Protected DNS listener failed to bind: {dns_err_line}");
                protected_dns_warning = Some(HealthWarning {
                    code: "PROTECTED_DNS_PORT_BUSY".to_string(),
                    title: "Защищённый DNS не активен (ошибка запуска DNS-сервера)".to_string(),
                    detail: format!(
                        "Ядро mihomo не смогло открыть 127.0.0.1:53 ({dns_err_line}). Системный DNS оставлен без изменений."
                    ),
                    severity: HealthSeverity::Warn,
                });
            } else {
                let svc_for_nrpt = self.service_client.clone();
                let dirty_path = self.storage.dirty_state_path().to_string_lossy().to_string();
                let nrpt_res = tokio::task::spawn_blocking(move || {
                    svc_for_nrpt.send_ok(ServiceRequest::SetNrptPolicy(NrptPolicyRequest {
                        enabled: true,
                        rules: vec![NrptZoneRule {
                            namespace: ".".to_string(),
                            dns_servers: vec!["127.0.0.1".to_string()],
                        }],
                        dirty_state_path: dirty_path,
                        scope: Some(NRPT_SCOPE_PROTECTED_DNS.to_string()),
                    }))
                })
                .await
                .map_err(|e| AppError::Service(format!("Protected DNS NRPT worker failed: {e}")))
                .and_then(|r| r);

                match nrpt_res {
                    Ok(msg) => {
                        info!("Protected DNS NRPT catch-all active (127.0.0.1:53 DoH): {msg}");
                        protected_dns_active = true;
                    }
                    Err(err) => {
                        warn!("Failed to apply Protected DNS NRPT rule: {err}");
                        protected_dns_warning = Some(HealthWarning {
                            code: "PROTECTED_DNS_NRPT_FAILED".to_string(),
                            title: "Не удалось применить NRPT для Защищённого DNS".to_string(),
                            detail: err.to_string(),
                            severity: HealthSeverity::Warn,
                        });
                    }
                }
            }
        }

        // Apply per-app interceptor when any app rules are enabled.
        let has_enabled_apps = app_rules.iter().any(|r| r.enabled);
        let mut final_state = ConnectionState::Connected;
        let mut interceptor_state = InterceptorState::default();
        let mut last_error: Option<String> = None;
        let mut ks_still_blocked = false;

        if has_enabled_apps {
            let interceptor = Arc::clone(&self.interceptor);
            let rules_clone = app_rules.clone();
            let settings_clone = settings.clone();
            let pass_clone = session_password.clone();
            let hooks_clone = module_hooks.clone();
            let apply_res = tokio::task::spawn_blocking(move || {
                interceptor.apply_and_start(
                    &rules_clone,
                    &settings_clone,
                    app_standard_port,
                    app_strict_port,
                    &pass_clone,
                    &hooks_clone,
                )
            })
            .await
            .map_err(|e| AppError::Interceptor(format!("Interceptor worker failed: {e}")))
            .and_then(|r| r);

            match apply_res {
                Ok(state) => {
                    interceptor_state = state;
                    if interceptor_state.active && interceptor_state.driver_running {
                        // Safe WFP-before-NDIS release: mihomo + ndisrd + ProxiFyre are verified live.
                        if ks_engaged_ok || transient_shield_engaged {
                            let ks = self.kill_switch.clone();
                            let rules_clone = app_rules.clone();
                            let settings_clone = settings.clone();
                            let hooks_clone = module_hooks.clone();
                            let release_res = tokio::task::spawn_blocking(move || {
                                ks.release_while_connected(
                                    &rules_clone,
                                    &settings_clone,
                                    &hooks_clone,
                                )
                            })
                            .await
                            .map_err(|e| {
                                AppError::Firewall(format!("Kill-Switch release worker failed: {e}"))
                            })
                            .and_then(|r| r);

                            if let Err(err) = release_res {
                                warn!("Failed to release dynamic Kill-Switch block: {err}");
                                final_state = ConnectionState::Degraded;
                                ks_still_blocked = ks_engaged_ok;
                                last_error = Some(err.to_string());
                            }
                        }
                    } else {
                        final_state = ConnectionState::Degraded;
                        ks_still_blocked = ks_engaged_ok;
                        if transient_shield_engaged {
                            let ks = self.kill_switch.clone();
                            let rules_clone = app_rules.clone();
                            let settings_clone = settings.clone();
                            let hooks_clone = module_hooks.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                if has_ks {
                                    let _ = ks.engage_block(
                                        &rules_clone,
                                        &settings_clone,
                                        &hooks_clone,
                                    );
                                } else {
                                    let _ = ks.release_while_connected(
                                        &rules_clone,
                                        &settings_clone,
                                        &hooks_clone,
                                    );
                                }
                            })
                            .await;
                        }
                        last_error = Some(if !interceptor_state.driver_running {
                            "Драйвер WinpkFilter (ndisrd) не запущен — per-app перехват не активен"
                                .to_string()
                        } else {
                            "Служба ProxiFyre не активна — per-app перехват не активен"
                                .to_string()
                        });
                    }
                }
                Err(err) => {
                    warn!("Per-app interceptor activation degraded: {err}");
                    final_state = ConnectionState::Degraded;
                    ks_still_blocked = ks_engaged_ok;
                    if transient_shield_engaged {
                        let ks = self.kill_switch.clone();
                        let rules_clone = app_rules.clone();
                        let settings_clone = settings.clone();
                        let hooks_clone = module_hooks.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            if has_ks {
                                let _ = ks.engage_block(&rules_clone, &settings_clone, &hooks_clone);
                            } else {
                                let _ = ks.release_while_connected(
                                    &rules_clone,
                                    &settings_clone,
                                    &hooks_clone,
                                );
                            }
                        })
                        .await;
                    }
                    last_error = Some(err.to_string());
                    interceptor_state.warnings.push(HealthWarning {
                        code: "INTERCEPTOR_DEGRADED".to_string(),
                        title: "Per-app перехват не активен".to_string(),
                        detail: err.to_string(),
                        severity: HealthSeverity::Warn,
                    });
                }
            }
        } else {
            let interceptor = Arc::clone(&self.interceptor);
            let settings_stop = settings.clone();
            let _ = tokio::task::spawn_blocking(move || interceptor.stop(&settings_stop)).await;
            if ks_engaged_ok || transient_shield_engaged {
                let ks = self.kill_switch.clone();
                let rules_clone = app_rules.clone();
                let settings_clone = settings.clone();
                let hooks_clone = module_hooks.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let _ = ks.release_while_connected(&rules_clone, &settings_clone, &hooks_clone);
                })
                .await;
            }
        }

        self.live.write().await.last_traffic = TrafficSample::default();

        // Start live WebSocket traffic & connections streams.
        let sink_traffic = self.event_sink.clone();
        let live_traffic = self.live.clone();
        let traffic_stream = client.spawn_traffic_stream(move |sample| {
            let merged = if let Ok(mut live_guard) = live_traffic.try_write() {
                live_guard.last_traffic.up_bytes_per_sec = sample.up_bytes_per_sec;
                live_guard.last_traffic.down_bytes_per_sec = sample.down_bytes_per_sec;
                if sample.total_upload > live_guard.last_traffic.total_upload {
                    live_guard.last_traffic.total_upload = sample.total_upload;
                }
                if sample.total_download > live_guard.last_traffic.total_download {
                    live_guard.last_traffic.total_download = sample.total_download;
                }
                live_guard.last_traffic.clone()
            } else {
                // Skip fallback total replacement on brief lock contention so totals never jump backward.
                return;
            };
            if let Ok(sink_guard) = sink_traffic.try_read() {
                if let Some(sink) = sink_guard.as_ref() {
                    sink.on_traffic_sample(&merged);
                }
            }
        });

        let rules_cache_for_conn = Arc::clone(&self.app_rules_light_cache);
        let sink_conn = self.event_sink.clone();
        let live_conn = self.live.clone();
        let connections_stream = client.spawn_connections_stream(
            move || {
                let arc = rules_cache_for_conn
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .clone();
                (*arc).clone()
            },
            move |snapshot| {
                let traffic_update = if let Ok(mut live_guard) = live_conn.try_write() {
                    live_guard.last_connections = snapshot.connections.clone();
                    live_guard.last_traffic.total_upload = live_guard
                        .last_traffic
                        .total_upload
                        .max(snapshot.total_upload);
                    live_guard.last_traffic.total_download = live_guard
                        .last_traffic
                        .total_download
                        .max(snapshot.total_download);
                    Some(live_guard.last_traffic.clone())
                } else {
                    None
                };

                if let Ok(sink_guard) = sink_conn.try_read() {
                    if let Some(sink) = sink_guard.as_ref() {
                        sink.on_connections_updated(&snapshot.connections);
                        if let Some(t) = traffic_update {
                            sink.on_traffic_sample(&t);
                        }
                    }
                }
            },
        );

        let modules_connected = Arc::clone(&self.modules);
        let profile_connected = profile.clone();
        let _ = tokio::task::spawn_blocking(move || {
            modules_connected.notify_connected(&profile_connected)
        })
        .await;

        let sibling_profile_ids: Vec<String> = profiles
            .iter()
            .filter(|p| {
                p.id != profile.id && generated.profile_proxy_names.contains_key(&p.id)
            })
            .map(|p| p.id.clone())
            .collect();
        let initially_degraded = has_enabled_apps && final_state == ConnectionState::Degraded;

        let live_proxifyre_sig = compute_proxifyre_signature(
            &settings,
            &app_rules,
            &module_hooks,
            &resolved_virt_aliases,
        );
        let live_profile_sig = compute_profile_signature(&profile);
        let live_ks_sig = compute_ks_signature(&app_rules, &module_hooks);
        let live_routing_sig = compute_routing_signature(
            &settings,
            &app_rules,
            &network_rules,
            &module_hooks,
            effective_bound_phys.as_deref(),
        );

        let ks_target_warnings = if has_ks {
            let ks = self.kill_switch.clone();
            let rules_c = app_rules.clone();
            let settings_c = settings.clone();
            let hooks_c = module_hooks.clone();
            tokio::task::spawn_blocking(move || {
                ks.inspect_target_warnings(&rules_c, &settings_c, &hooks_c)
            })
            .await
            .unwrap_or_default()
        } else {
            Vec::new()
        };

        {
            let mut live = self.live.write().await;
            if let Some(old_wd) = live.watchdog.take() {
                old_wd.abort();
            }
            if let Some(old_lp) = live.latency_poller.take() {
                old_lp.abort();
            }
            live.connection_state = final_state;
            live.mihomo_process = Some(proc_handle);
            live.mihomo_client = Some(client);
            live.mihomo_version = Some(version);
            live.mihomo_meets_min_version = meets_min;
            live.session_auth_password = Some(session_password);
            live.api_port = Some(api_port);
            live.api_secret = Some(api_secret);
            live.app_standard_port = Some(app_standard_port);
            live.app_strict_port = Some(app_strict_port);
            live.live_standard_port = Some(settings.standard_port);
            live.live_strict_port = Some(settings.strict_port);
            live.live_protected_dns = settings.protected_dns;
            live.live_mihomo_bin = Some(bin_path);
            live.live_proxifyre_sig = Some(live_proxifyre_sig);
            live.live_profile_sig = Some(live_profile_sig);
            live.live_ks_sig = Some(live_ks_sig);
            live.live_routing_sig = Some(live_routing_sig);
            live.active_session_profile_id = Some(profile.id.clone());
            live.proxy_name_map = generated.profile_proxy_names;
            live.traffic_stream = Some(traffic_stream);
            live.connections_stream = Some(connections_stream);
            live.interceptor_state = interceptor_state;
            live.kill_switch_blocked = ks_still_blocked;
            live.kill_switch_target_warnings = ks_target_warnings;
            if final_state == ConnectionState::Connected {
                live.kill_switch_warning = None;
            }
            live.transient_shield_active = false;
            live.bound_physical_interface = effective_bound_phys.clone();
            live.physical_binding_warning = build_physical_binding_warning(
                settings.bind_physical_interface,
                &profile.server,
                effective_bound_phys.as_deref(),
            );
            live.bound_virtual_interfaces = resolved_virt_aliases;
            live.protected_dns_active = protected_dns_active;
            live.protected_dns_warning = protected_dns_warning;
            live.protected_dns_upstream_warning = None;
            live.last_mihomo_logs.clear();
            live.last_error = last_error;
        }

        // Spawn background pollers AFTER committing `mihomo_client` and `connection_state`
        // so `AUTO_PING_INITIAL_DELAY` never sees `Connecting` or `mihomo_client: None`.
        let watchdog = self.spawn_watchdog(initially_degraded);
        let latency_poller = self.spawn_latency_poller(profile.id.clone(), sibling_profile_ids);
        {
            let mut live = self.live.write().await;
            live.watchdog = Some(watchdog);
            live.latency_poller = Some(latency_poller);
        }

        let status = self.get_status().await;
        if let Some(sink) = self.event_sink.read().await.clone() {
            sink.on_status_changed(&status);
        }
        Ok(status)
    }

    pub async fn disconnect(&self) -> AppResult<RuntimeStatus> {
        self.reload_generation.fetch_add(1, Ordering::SeqCst);
        let _lifecycle_guard = self.lifecycle_lock.lock().await;
        self.disconnect_locked(None).await
    }

    async fn disconnect_locked(&self, error_override: Option<String>) -> AppResult<RuntimeStatus> {
        self.abort_watchdog().await;

        let (settings, app_rules) = {
            let data = self.data.read().await;
            (data.settings.clone(), data.app_rules.clone())
        };
        let modules_hooks = Arc::clone(&self.modules);
        let module_hooks = tokio::task::spawn_blocking(move || modules_hooks.collect_hooks())
            .await
            .unwrap_or_default();

        // Re-engage fail-closed WFP block for Kill-Switch apps BEFORE tearing down Protected DNS,
        // mihomo, or ProxiFyre so KS apps never have a fail-open window during disconnect.
        let mut ks_blocked = false;
        let mut ks_error: Option<String> = None;
        let mut ks_warning: Option<HealthWarning> = None;
        if KillSwitchManager::has_kill_switch_rules(&app_rules) {
            let ks = self.kill_switch.clone();
            let rules_clone = app_rules.clone();
            let settings_clone = settings.clone();
            let hooks_clone = module_hooks.clone();
            let res = tokio::task::spawn_blocking(move || {
                ks.engage_block(&rules_clone, &settings_clone, &hooks_clone)
            })
            .await
            .map_err(|e| AppError::Firewall(format!("Kill-Switch worker failed: {e}")))
            .and_then(|r| r);

            if let Err(err) = res {
                warn!("Could not engage disconnect Kill-Switch block: {err}");
                let msg = err.to_string();
                ks_warning = Some(make_ks_engage_failed_warning(&msg));
                ks_error = Some(msg);
            } else {
                ks_blocked = true;
            }
        }

        self.stop_streams_and_process().await;

        let interceptor = Arc::clone(&self.interceptor);
        let settings_stop = settings.clone();
        if let Ok(Err(err)) = tokio::task::spawn_blocking(move || interceptor.stop(&settings_stop)).await {
            warn!("Interceptor stop warning: {err}");
        }

        let modules_disc = Arc::clone(&self.modules);
        let _ = tokio::task::spawn_blocking(move || modules_disc.notify_disconnected()).await;

        let final_error = match (error_override, ks_error) {
            (Some(reason), Some(ks_err)) => Some(format!("{reason} ({ks_err})")),
            (Some(reason), None) => Some(reason),
            (None, Some(ks_err)) => Some(ks_err),
            (None, None) => None,
        };

        {
            let mut live = self.live.write().await;
            live.connection_state = ConnectionState::Disconnected;
            live.interceptor_state.active = false;
            live.kill_switch_blocked = ks_blocked;
            live.kill_switch_warning = ks_warning;
            live.transient_shield_active = false;
            live.bound_physical_interface = None;
            live.physical_binding_warning = None;
            live.bound_virtual_interfaces.clear();
            live.protected_dns_active = false;
            live.protected_dns_warning = None;
            live.protected_dns_upstream_warning = None;
            live.session_auth_password = None;
            live.api_port = None;
            live.api_secret = None;
            live.app_standard_port = None;
            live.app_strict_port = None;
            live.live_standard_port = None;
            live.live_strict_port = None;
            live.live_protected_dns = false;
            live.live_mihomo_bin = None;
            live.live_proxifyre_sig = None;
            live.live_profile_sig = None;
            live.live_ks_sig = None;
            live.live_routing_sig = None;
            live.active_session_profile_id = None;
            live.proxy_name_map.clear();
            live.last_connections.clear();
            live.last_traffic = TrafficSample::default();
            live.last_error = final_error;
        }

        let status = self.get_status().await;
        if let Some(sink) = self.event_sink.read().await.clone() {
            sink.on_connections_updated(&[]);
            sink.on_traffic_sample(&TrafficSample::default());
            sink.on_applying_changed(false);
            sink.on_status_changed(&status);
        }
        Ok(status)
    }

    pub async fn shutdown(&self) {
        if let Ok(mut guard) = self.net_watcher.lock() {
            if let Some(mut watcher) = guard.take() {
                watcher.stop();
            }
        }
        self.reload_generation.fetch_add(1, Ordering::SeqCst);
        let _lifecycle_guard = self.lifecycle_lock.lock().await;
        self.abort_watchdog().await;

        let (settings, app_rules) = {
            let data = self.data.read().await;
            (data.settings.clone(), data.app_rules.clone())
        };
        let modules_hooks = Arc::clone(&self.modules);
        let module_hooks = tokio::task::spawn_blocking(move || modules_hooks.collect_hooks())
            .await
            .unwrap_or_default();

        // Apply persistent Kill-Switch policy BEFORE tearing down Protected DNS, mihomo,
        // or ProxiFyre so persistent-KS apps never have a fail-open leak window on exit.
        {
            let ks = self.kill_switch.clone();
            let rules_ks = app_rules.clone();
            let settings_ks = settings.clone();
            let hooks_ks = module_hooks.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if let Err(err) = ks.apply_shutdown_policy(&rules_ks, &settings_ks, &hooks_ks) {
                    warn!("Shutdown Kill-Switch policy error: {err}");
                }
            })
            .await;
        }

        self.stop_streams_and_process().await;

        let interceptor = Arc::clone(&self.interceptor);
        let modules_shutdown = Arc::clone(&self.modules);
        let _ = tokio::task::spawn_blocking(move || {
            let _ = interceptor.stop(&settings);
            modules_shutdown.notify_disconnected();
            modules_shutdown.notify_shutdown();
        })
        .await;
    }

    pub async fn switch_profile(self: &Arc<Self>, profile_id: &str) -> AppResult<RuntimeStatus> {
        self.reload_generation.fetch_add(1, Ordering::SeqCst);
        let _lifecycle_guard = self.lifecycle_lock.lock().await;
        let res = self.switch_profile_locked(profile_id).await;
        self.emit_applying(false).await;
        res
    }

    async fn switch_profile_locked(
        self: &Arc<Self>,
        profile_id: &str,
    ) -> AppResult<RuntimeStatus> {
        let (target_profile, all_profiles) = {
            let data = self.data.read().await;
            let chosen = data
                .profiles
                .iter()
                .find(|p| p.id == profile_id)
                .cloned()
                .ok_or_else(|| AppError::NotFound(format!("Профиль '{profile_id}' не найден")))?;
            (chosen, data.profiles.clone())
        };
        let is_active = matches!(
            self.live.read().await.connection_state,
            ConnectionState::Connected | ConnectionState::Connecting | ConnectionState::Degraded
        );

        // When already connected, validate the target profile (and any dialer-proxy underlay)
        // BEFORE mutating active_profile_id or disturbing the healthy connection.
        if is_active {
            let modules_validate = Arc::clone(&self.modules);
            let prof_validate = target_profile.clone();
            tokio::task::spawn_blocking(move || {
                modules_validate
                    .validate_before_connect_with_profiles(&prof_validate, &all_profiles)
            })
            .await
            .map_err(|e| AppError::ModuleBlocked(format!("Module pre-switch check failed: {e}")))??;
        }

        {
            let _persist_guard = self.persist_lock.lock().await;
            let mut updated_settings = {
                let data = self.data.read().await;
                if !data.profiles.iter().any(|p| p.id == profile_id) {
                    return Err(AppError::NotFound(format!(
                        "Профиль '{profile_id}' не найден"
                    )));
                }
                let mut s = data.settings.clone();
                s.active_profile_id = Some(profile_id.to_string());
                s
            };
            let storage = self.storage.clone();
            let settings_for_disk = updated_settings.clone();
            tokio::task::spawn_blocking(move || storage.save_settings(&settings_for_disk))
                .await
                .map_err(|e| AppError::Storage(format!("Settings save worker failed: {e}")))??;
            let mut data = self.data.write().await;
            updated_settings.active_profile_id = Some(profile_id.to_string());
            data.settings.active_profile_id = updated_settings.active_profile_id;
        }

        if is_active {
            // Try zero-downtime hot-reload first (keeps ProxiFyreService running continuously,
            // closes old proxied sockets so traffic immediately uses the newly chosen server).
            if let Some(hot_res) = self.try_hot_reload_locked(true).await {
                return hot_res;
            }

            let transitioning_to_new = {
                let mut live = self.live.write().await;
                if matches!(
                    live.connection_state,
                    ConnectionState::Connected | ConnectionState::Degraded
                ) {
                    live.connection_state = ConnectionState::Connecting;
                    live.last_error = None;
                    true
                } else {
                    false
                }
            };
            if transitioning_to_new {
                self.emit_transition_status().await;
            }

            self.connect_locked().await
        } else {
            {
                let mut live = self.live.write().await;
                if live.connection_state == ConnectionState::Error {
                    live.connection_state = ConnectionState::Disconnected;
                    live.last_error = None;
                }
            }
            let status = self.get_status().await;
            if let Some(sink) = self.event_sink.read().await.clone() {
                sink.on_status_changed(&status);
            }
            Ok(status)
        }
    }

    // ---- Profiles ----

    pub async fn list_profiles(&self) -> Vec<Profile> {
        self.data.read().await.profiles.clone()
    }

    pub async fn import_profiles(&self, input: &str) -> AppResult<Vec<Profile>> {
        let parsed = parse_import_input(input)?;
        for profile in &parsed {
            validate_profile_id(&profile.id)?;
        }

        {
            let _persist_guard = self.persist_lock.lock().await;
            let settings_to_save = {
                let data = self.data.read().await;
                if data.settings.active_profile_id.is_none() {
                    parsed.first().map(|first| {
                        let mut s = data.settings.clone();
                        s.active_profile_id = Some(first.id.clone());
                        s
                    })
                } else {
                    None
                }
            };

            let storage = self.storage.clone();
            let parsed_for_disk = parsed.clone();
            tokio::task::spawn_blocking(move || -> AppResult<()> {
                let mut written_ids: Vec<String> = Vec::with_capacity(parsed_for_disk.len());
                for profile in &parsed_for_disk {
                    if let Err(err) = storage.save_profile(profile) {
                        for id in &written_ids {
                            let _ = storage.delete_profile(id);
                        }
                        return Err(err);
                    }
                    written_ids.push(profile.id.clone());
                }
                if let Some(ref settings) = settings_to_save {
                    if let Err(err) = storage.save_settings(settings) {
                        for id in &written_ids {
                            let _ = storage.delete_profile(id);
                        }
                        return Err(err);
                    }
                }
                Ok(())
            })
            .await
            .map_err(|e| AppError::Storage(format!("Profile import worker failed: {e}")))??;

            let mut data = self.data.write().await;
            for profile in &parsed {
                data.profiles.push(profile.clone());
            }
            if data.settings.active_profile_id.is_none() {
                if let Some(first) = parsed.first() {
                    data.settings.active_profile_id = Some(first.id.clone());
                }
            }
            self.update_profile_summaries_cache(&data.profiles);
        }
        self.emit_status().await;
        Ok(parsed)
    }

    pub async fn save_profile(self: &Arc<Self>, mut profile: Profile) -> AppResult<Profile> {
        profile.id = profile.id.trim().to_string();
        if profile.id.is_empty() {
            profile.id = Uuid::new_v4().to_string();
        } else {
            validate_profile_id(&profile.id)?;
        }
        profile.updated_at = chrono::Utc::now().to_rfc3339();

        let is_active_profile = {
            let _persist_guard = self.persist_lock.lock().await;
            let storage = self.storage.clone();
            let profile_for_disk = profile.clone();
            tokio::task::spawn_blocking(move || storage.save_profile(&profile_for_disk))
                .await
                .map_err(|e| AppError::Storage(format!("Profile save worker failed: {e}")))??;

            let mut data = self.data.write().await;
            if let Some(existing) = data.profiles.iter_mut().find(|p| p.id == profile.id) {
                *existing = profile.clone();
            } else {
                data.profiles.push(profile.clone());
            }
            self.update_profile_summaries_cache(&data.profiles);
            data.settings.active_profile_id.as_deref() == Some(profile.id.as_str())
        };

        if is_active_profile {
            if !self.reconnect_if_active().await? {
                {
                    let mut live = self.live.write().await;
                    if live.connection_state == ConnectionState::Error {
                        live.connection_state = ConnectionState::Disconnected;
                        live.last_error = None;
                    }
                }
                self.emit_status().await;
            }
        } else {
            self.emit_status().await;
        }
        Ok(profile)
    }

    pub async fn profile_to_yaml(&self, profile_id: &str) -> AppResult<String> {
        let data = self.data.read().await;
        let profile = data
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .ok_or_else(|| AppError::NotFound(format!("Профиль '{profile_id}' не найден")))?;
        profile_to_yaml_snippet(profile)
    }

    pub async fn update_profile_yaml(
        self: &Arc<Self>,
        profile_id: &str,
        yaml: &str,
    ) -> AppResult<Profile> {
        let existing = {
            let data = self.data.read().await;
            data.profiles
                .iter()
                .find(|p| p.id == profile_id)
                .cloned()
                .ok_or_else(|| AppError::NotFound(format!("Профиль '{profile_id}' не найден")))?
        };
        let updated = update_profile_from_yaml(&existing, yaml)?;
        self.save_profile(updated).await
    }

    pub async fn delete_profile(self: &Arc<Self>, profile_id: &str) -> AppResult<()> {
        validate_profile_id(profile_id)?;
        let was_active = {
            let _persist_guard = self.persist_lock.lock().await;
            let (was_active, updated_settings) = {
                let data = self.data.read().await;
                let was_active = data.settings.active_profile_id.as_deref() == Some(profile_id);
                let updated = if was_active {
                    let mut s = data.settings.clone();
                    s.active_profile_id = data
                        .profiles
                        .iter()
                        .filter(|p| p.id != profile_id)
                        .map(|p| p.id.clone())
                        .next();
                    Some(s)
                } else {
                    None
                };
                (was_active, updated)
            };

            let storage = self.storage.clone();
            let id_owned = profile_id.to_string();
            tokio::task::spawn_blocking(move || -> AppResult<()> {
                storage.delete_profile(&id_owned)?;
                if let Some(ref settings) = updated_settings {
                    storage.save_settings(settings)?;
                }
                Ok(())
            })
            .await
            .map_err(|e| AppError::Storage(format!("Profile delete worker failed: {e}")))??;

            let mut data = self.data.write().await;
            data.profiles.retain(|p| p.id != profile_id);
            if data.settings.active_profile_id.as_deref() == Some(profile_id) {
                data.settings.active_profile_id = data.profiles.first().map(|p| p.id.clone());
            }
            self.update_profile_summaries_cache(&data.profiles);
            was_active
        };

        let needs_session_check = was_active
            || self.live.read().await.active_session_profile_id.as_deref() == Some(profile_id);
        if needs_session_check {
            let _lifecycle_guard = self.lifecycle_lock.lock().await;
            let session_matches_deleted = {
                let live = self.live.read().await;
                let active_conn = matches!(
                    live.connection_state,
                    ConnectionState::Connected
                        | ConnectionState::Connecting
                        | ConnectionState::Degraded
                );
                active_conn && live.active_session_profile_id.as_deref() == Some(profile_id)
            };
            if session_matches_deleted {
                self.reload_generation.fetch_add(1, Ordering::SeqCst);
                if let Err(err) = self.disconnect_locked(None).await {
                    warn!("Disconnect after delete_profile failed: {err}");
                }
            } else {
                if was_active {
                    let mut live = self.live.write().await;
                    if live.connection_state == ConnectionState::Error {
                        live.connection_state = ConnectionState::Disconnected;
                        live.last_error = None;
                    }
                }
                self.emit_status().await;
            }
        } else {
            self.emit_status().await;
        }
        Ok(())
    }

    pub async fn test_profile_delay(&self, profile_id: &str) -> AppResult<Option<u32>> {
        let profile = {
            let data = self.data.read().await;
            data.profiles
                .iter()
                .find(|p| p.id == profile_id)
                .cloned()
                .ok_or_else(|| AppError::NotFound(format!("Профиль '{profile_id}' не найден")))?
        };

        let (client, allocated_name) = {
            let live = self.live.read().await;
            (
                live.mihomo_client.clone(),
                live.proxy_name_map.get(&profile.id).cloned(),
            )
        };
        let latency = if let (Some(c), Some(proxy_name)) = (client, allocated_name) {
            let delay_url = effective_delay_test_url();
            // Query via mihomo's /proxies/{name}/delay when this exact profile is loaded in mihomo.
            // Never mask a failed proxy handshake/timeout (`Ok(None)`) with a raw TCP ping.
            match c
                .test_proxy_delay(&proxy_name, &delay_url, DELAY_TEST_TIMEOUT_MS)
                .await
            {
                Ok(ms) => ms,
                Err(AppError::NotFound(_)) => self.probe_server_tcp_safely(&profile).await,
                Err(_) => None,
            }
        } else {
            self.probe_server_tcp_safely(&profile).await
        };

        self.record_profile_latency(profile_id, latency).await;
        Ok(latency)
    }

    /// Performs a safe direct TCP latency probe when `mihomo` is disconnected (or the profile is
    /// not yet loaded in `mihomo`):
    /// 1. Validates optional module safety guards (`validate_before_connect`, e.g. Full Tunnel / route collision).
    /// 2. When physical binding is active, resolves hostnames strictly via IP-addressed DoH bound to
    ///    the physical adapter IPv4 (never OS `Dnscache`) and binds the probe TCP socket to that IPv4.
    async fn probe_server_tcp_safely(&self, profile: &Profile) -> Option<u32> {
        if is_loopback_server(&profile.server) {
            return tcp_ping_server(&profile.server, profile.port, None).await;
        }

        let (bind_phys_setting, all_profiles) = {
            let data = self.data.read().await;
            (data.settings.bind_physical_interface, data.profiles.clone())
        };
        let modules_ref = Arc::clone(&self.modules);
        let profile_clone = profile.clone();

        let precheck = tokio::task::spawn_blocking(move || {
            if let Err(err) = modules_ref
                .validate_before_connect_with_profiles(&profile_clone, &all_profiles)
            {
                warn!(
                    "Skipping raw TCP delay probe for '{}' ({}): blocked by module guard ({err})",
                    profile_clone.name, profile_clone.server
                );
                return None;
            }
            let hooks = modules_ref.collect_hooks();
            let wants_phys = bind_phys_setting
                || hooks
                    .outbound_interface_override
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
            if !wants_phys {
                return Some((false, None, false));
            }
            let adapters = list_adapters(&hooks.virtual_adapter_keywords).unwrap_or_default();
            let has_virtual = adapters.iter().any(|a| a.is_virtual);
            let phys_adapter = hooks
                .outbound_interface_override
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|alias| {
                    adapters
                        .iter()
                        .find(|a| a.alias.eq_ignore_ascii_case(alias))
                        .cloned()
                })
                .or_else(|| {
                    detect_physical_adapter(&hooks.virtual_adapter_keywords)
                        .ok()
                        .flatten()
                });
            let phys_v4 = phys_adapter.and_then(|a| {
                a.ipv4_addresses
                    .iter()
                    .filter_map(|s| s.parse::<Ipv4Addr>().ok())
                    .find(|ip| is_usable_unicast_ipv4(*ip))
            });
            Some((true, phys_v4, has_virtual))
        })
        .await
        .ok()
        .flatten();

        let (wants_phys, phys_v4, has_virtual) = precheck?;
        if wants_phys && phys_v4.is_none() && has_virtual {
            warn!(
                "Skipping raw TCP delay probe for '{}': physical binding active, virtual adapter present, and no physical IPv4 found",
                profile.server
            );
            return None;
        }

        tcp_ping_server(&profile.server, profile.port, phys_v4).await
    }

    async fn record_profile_latency(&self, profile_id: &str, latency: Option<u32>) {
        let mut updated = false;
        {
            let mut data = self.data.write().await;
            if let Some(p) = data.profiles.iter_mut().find(|p| p.id == profile_id) {
                p.latency_ms = latency;
                updated = true;
            }
        }
        if updated {
            if let Some(sink) = self.event_sink.read().await.clone() {
                let mut updates = HashMap::with_capacity(1);
                updates.insert(profile_id.to_string(), latency);
                sink.on_latencies_updated(&updates);
            }
        }
    }

    /// Probes a single profile loaded in the active `mihomo` runtime without falling back
    /// to raw TCP ping. Returns `None` if `mihomo` is no longer running, or `Some(latency_ms)`.
    async fn probe_loaded_profile_delay(&self, profile_id: &str) -> Option<Option<u32>> {
        let (client, allocated_name, still_active) = {
            let live = self.live.read().await;
            let active = matches!(
                live.connection_state,
                ConnectionState::Connected | ConnectionState::Degraded
            );
            (
                live.mihomo_client.clone(),
                live.proxy_name_map.get(profile_id).cloned(),
                active,
            )
        };
        if !still_active {
            return None;
        }
        let c = client?;
        let Some(proxy_name) = allocated_name else {
            return Some(None);
        };

        let delay_url = effective_delay_test_url();
        let latency = match c
            .test_proxy_delay(&proxy_name, &delay_url, DELAY_TEST_TIMEOUT_MS)
            .await
        {
            Ok(ms) => ms,
            Err(_) => None,
        };

        // Re-check that the session wasn't disconnected while the HTTP probe was in flight.
        let still_connected = {
            let live = self.live.read().await;
            matches!(
                live.connection_state,
                ConnectionState::Connected | ConnectionState::Degraded
            ) && live.mihomo_client.is_some()
        };
        if !still_connected {
            return None;
        }

        self.record_profile_latency(profile_id, latency).await;
        Some(latency)
    }

    async fn update_protected_dns_upstream_health(
        &self,
        probe_latency: Option<u32>,
        consecutive_failures: &mut u32,
    ) {
        if probe_latency.is_some() {
            *consecutive_failures = 0;
            let cleared = {
                let mut live = self.live.write().await;
                live.protected_dns_upstream_warning.take().is_some()
            };
            if cleared {
                self.emit_status().await;
            }
            return;
        }

        *consecutive_failures = consecutive_failures.saturating_add(1);
        if *consecutive_failures < 2 {
            return;
        }

        let updated = {
            let mut live = self.live.write().await;
            if live.protected_dns_active && live.protected_dns_upstream_warning.is_none() {
                live.protected_dns_upstream_warning = Some(HealthWarning {
                    code: "PROTECTED_DNS_UPSTREAM_DOWN".to_string(),
                    title: "Защищённый DNS: активный VPN-сервер не отвечает".to_string(),
                    detail: "Защищённый DNS (127.0.0.1:53) перенаправляет системные запросы через активный прокси, но сервер перестал отвечать. Переключите сервер или отключите VPN для восстановления DNS."
                        .to_string(),
                    severity: HealthSeverity::Error,
                });
                true
            } else {
                false
            }
        };
        if updated {
            self.emit_status().await;
        }
    }

    fn spawn_latency_poller(
        self: &Arc<Self>,
        active_profile_id: String,
        sibling_profile_ids: Vec<String>,
    ) -> JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            tokio::time::sleep(AUTO_PING_INITIAL_DELAY).await;
            let mut consecutive_active_failures: u32 = 0;

            // Measure the active server immediately so the Dashboard shows live RTT right away.
            let Some(initial_latency) = this.probe_loaded_profile_delay(&active_profile_id).await
            else {
                return;
            };
            this.update_protected_dns_upstream_health(
                initial_latency,
                &mut consecutive_active_failures,
            )
            .await;

            // For small personal server lists, also refresh sibling profiles once on connect
            // so the server dropdown and Servers tab show fresh RTT without manual clicks.
            if !sibling_profile_ids.is_empty()
                && sibling_profile_ids.len() <= AUTO_PING_MAX_SIBLINGS_ON_CONNECT
            {
                let this_ref = &this;
                stream::iter(sibling_profile_ids)
                    .map(|id| async move {
                        let _ = this_ref.probe_loaded_profile_delay(&id).await;
                    })
                    .buffer_unordered(4)
                    .collect::<Vec<()>>()
                    .await;
            }

            // Periodically refresh the active server's RTT while connected.
            let mut interval = tokio::time::interval(AUTO_PING_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await; // consume immediate first tick

            loop {
                interval.tick().await;
                let Some(latency) = this.probe_loaded_profile_delay(&active_profile_id).await
                else {
                    break;
                };
                this.update_protected_dns_upstream_health(
                    latency,
                    &mut consecutive_active_failures,
                )
                .await;
            }
        })
    }

    pub async fn test_all_delays(&self) -> AppResult<HashMap<String, Option<u32>>> {
        let ids: Vec<String> = self
            .data
            .read()
            .await
            .profiles
            .iter()
            .map(|p| p.id.clone())
            .collect();

        let results: Vec<(String, Option<u32>)> = stream::iter(ids)
            .map(|id| async move {
                let ms = self.test_profile_delay(&id).await.unwrap_or(None);
                (id, ms)
            })
            .buffer_unordered(6)
            .collect()
            .await;

        Ok(results.into_iter().collect())
    }

    // ---- Apps ----

    pub async fn list_running_apps(&self) -> AppResult<Vec<RunningProcessInfo>> {
        tokio::task::spawn_blocking(list_running_processes)
            .await
            .map_err(|e| AppError::Process(format!("Process scan worker failed: {e}")))?
    }

    pub async fn list_app_rules(&self) -> Vec<AppRule> {
        self.data.read().await.app_rules.clone()
    }

    pub async fn inspect_app_folder_scopes(&self) -> Vec<AppFolderScopeInfo> {
        let exact_rules: Vec<(String, String)> = {
            let data = self.data.read().await;
            data.app_rules
                .iter()
                .filter_map(|r| match &r.target {
                    AppTarget::ExactPath { path } => Some((r.id.clone(), path.clone())),
                    _ => None,
                })
                .collect()
        };

        if exact_rules.is_empty() {
            return Vec::new();
        }

        tokio::task::spawn_blocking(move || {
            exact_rules
                .into_iter()
                .filter_map(|(id, path)| inspect_app_folder_scope(&id, &path))
                .collect()
        })
        .await
        .unwrap_or_default()
    }

    /// Converts an `ExactPath` rule to a folder-wide `PathPrefix` rule and automatically merges
    /// any duplicate child `ExactPath` rules residing under that same folder (preserving the
    /// strictest `kill_switch` / `kill_switch_persistent` / `tcp_only` flags).
    pub async fn expand_app_rule_to_folder(
        self: &Arc<Self>,
        app_id: &str,
        folder_path: &str,
    ) -> AppResult<Vec<AppRule>> {
        let clean_folder = folder_path
            .trim()
            .trim_matches('"')
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_string();
        if clean_folder.is_empty() || clean_folder.len() <= 3 {
            return Err(AppError::Validation(
                "Некорректная папка приложения для расширения правила".to_string(),
            ));
        }

        let folder_lower_prefix = format!("{}\\", clean_folder.to_ascii_lowercase());
        let folder_lower_exact = clean_folder.to_ascii_lowercase();

        let next_rules = {
            let _persist_guard = self.persist_lock.lock().await;
            let current = self.data.read().await.app_rules.clone();
            let Some(mut primary) = current.iter().find(|r| r.id == app_id).cloned() else {
                return Err(AppError::NotFound(format!(
                    "Правило приложения '{app_id}' не найдено"
                )));
            };

            let mut merged_rules = Vec::with_capacity(current.len());
            let mut primary_slot_idx: Option<usize> = None;

            for rule in current {
                if rule.id == app_id {
                    primary_slot_idx = Some(merged_rules.len());
                    merged_rules.push(rule);
                    continue;
                }

                let absorbed = match &rule.target {
                    AppTarget::ExactPath { path } => {
                        let norm = path
                            .trim()
                            .trim_matches('"')
                            .replace('/', "\\")
                            .to_ascii_lowercase();
                        norm.starts_with(&folder_lower_prefix)
                    }
                    AppTarget::PathPrefix { prefix } => {
                        let norm = prefix
                            .trim()
                            .trim_matches('"')
                            .replace('/', "\\")
                            .trim_end_matches('\\')
                            .to_ascii_lowercase();
                        norm == folder_lower_exact || norm.starts_with(&folder_lower_prefix)
                    }
                    _ => false,
                };

                if absorbed {
                    primary.enabled |= rule.enabled;
                    primary.kill_switch |= rule.kill_switch;
                    primary.kill_switch_persistent |= rule.kill_switch_persistent;
                    primary.tcp_only |= rule.tcp_only;
                    primary.pinned |= rule.pinned;
                    if primary.icon_data_url.is_none() {
                        primary.icon_data_url = rule.icon_data_url;
                    }
                } else {
                    merged_rules.push(rule);
                }
            }

            primary.target = AppTarget::PathPrefix {
                prefix: clean_folder,
            };
            if let Some(idx) = primary_slot_idx {
                merged_rules[idx] = primary;
            }

            let storage = self.storage.clone();
            let rules_for_disk = merged_rules.clone();
            tokio::task::spawn_blocking(move || storage.save_app_rules(&rules_for_disk))
                .await
                .map_err(|e| AppError::Storage(format!("App rules save worker failed: {e}")))??;

            let mut data = self.data.write().await;
            data.app_rules = merged_rules.clone();
            self.update_app_rules_cache(&data.app_rules);
            merged_rules
        };

        self.schedule_background_reload_debounced(250, true);
        Ok(next_rules)
    }

    pub async fn save_app_rule(self: &Arc<Self>, mut rule: AppRule) -> AppResult<AppRule> {
        rule.id = rule.id.trim().to_string();
        if rule.id.is_empty() {
            rule.id = slugify_id(&rule.display_name);
        } else if rule.id.len() > 64
            || !rule
                .id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(AppError::Validation(
                "Некорректный идентификатор правила приложения".to_string(),
            ));
        }
        if rule.icon_data_url.is_none() {
            if let AppTarget::ExactPath { ref path } = rule.target {
                let p = path.clone();
                rule.icon_data_url =
                    tokio::task::spawn_blocking(move || extract_icon_data_url(&p))
                        .await
                        .ok()
                        .flatten();
            }
        }

        {
            let _persist_guard = self.persist_lock.lock().await;
            let mut next_rules = self.data.read().await.app_rules.clone();
            if let Some(existing) = next_rules.iter_mut().find(|r| r.id == rule.id) {
                *existing = rule.clone();
            } else {
                next_rules.push(rule.clone());
            }

            let storage = self.storage.clone();
            let rules_for_disk = next_rules.clone();
            tokio::task::spawn_blocking(move || storage.save_app_rules(&rules_for_disk))
                .await
                .map_err(|e| AppError::Storage(format!("App rules save worker failed: {e}")))??;

            let mut data = self.data.write().await;
            data.app_rules = next_rules;
            self.update_app_rules_cache(&data.app_rules);
        }

        self.schedule_background_reload_debounced(250, true);
        Ok(rule)
    }

    pub async fn delete_app_rule(self: &Arc<Self>, app_id: &str) -> AppResult<()> {
        {
            let _persist_guard = self.persist_lock.lock().await;
            let mut next_rules = self.data.read().await.app_rules.clone();
            next_rules.retain(|r| r.id != app_id);

            let storage = self.storage.clone();
            let rules_for_disk = next_rules.clone();
            tokio::task::spawn_blocking(move || storage.save_app_rules(&rules_for_disk))
                .await
                .map_err(|e| AppError::Storage(format!("App rules delete worker failed: {e}")))??;

            let mut data = self.data.write().await;
            data.app_rules = next_rules;
            self.update_app_rules_cache(&data.app_rules);
        }
        self.schedule_background_reload_debounced(250, true);
        Ok(())
    }

    /// Reconciles WFP / persistent Kill-Switch blocks whenever app rules are edited or deleted
    /// while VPN is disconnected so disabled/deleted Kill-Switch apps are never left permanently blocked
    /// and newly enabled Kill-Switch apps immediately block direct egress.
    async fn reconcile_disconnected_kill_switch(&self) {
        let _lifecycle_guard = self.lifecycle_lock.lock().await;
        let is_active = matches!(
            self.live.read().await.connection_state,
            ConnectionState::Connected | ConnectionState::Connecting | ConnectionState::Degraded
        );
        if is_active {
            return;
        }

        let (settings, app_rules) = {
            let data = self.data.read().await;
            (data.settings.clone(), data.app_rules.clone())
        };
        let was_blocked = self.live.read().await.kill_switch_blocked;
        let has_ks = KillSwitchManager::has_kill_switch_rules(&app_rules);
        let has_persistent = KillSwitchManager::has_persistent_rules(&app_rules);

        let modules_hooks = Arc::clone(&self.modules);
        let hooks = tokio::task::spawn_blocking(move || modules_hooks.collect_hooks())
            .await
            .unwrap_or_default();
        let ks = self.kill_switch.clone();

        let target_warnings = if has_ks || has_persistent {
            let ks_warn = self.kill_switch.clone();
            let rules_warn = app_rules.clone();
            let settings_warn = settings.clone();
            let hooks_warn = hooks.clone();
            tokio::task::spawn_blocking(move || {
                ks_warn.inspect_target_warnings(&rules_warn, &settings_warn, &hooks_warn)
            })
            .await
            .unwrap_or_default()
        } else {
            Vec::new()
        };
        self.live.write().await.kill_switch_target_warnings = target_warnings;

        if has_ks {
            let res = tokio::task::spawn_blocking(move || {
                ks.engage_block(&app_rules, &settings, &hooks)
            })
            .await;
            match res {
                Ok(Ok(())) => {
                    let mut live = self.live.write().await;
                    live.kill_switch_blocked = true;
                    live.kill_switch_warning = None;
                }
                Ok(Err(err)) => {
                    warn!("Disconnected Kill-Switch reconcile warning: {err}");
                    let mut live = self.live.write().await;
                    live.kill_switch_blocked = false;
                    live.kill_switch_warning = Some(make_ks_engage_failed_warning(&err.to_string()));
                }
                Err(err) => {
                    warn!("Disconnected Kill-Switch worker error: {err}");
                    let mut live = self.live.write().await;
                    live.kill_switch_blocked = false;
                    live.kill_switch_warning = Some(make_ks_engage_failed_warning(&err.to_string()));
                }
            }
        } else if has_persistent {
            let res = tokio::task::spawn_blocking(move || {
                ks.apply_shutdown_policy(&app_rules, &settings, &hooks)
            })
            .await;
            match res {
                Ok(Ok(())) => {
                    let mut live = self.live.write().await;
                    live.kill_switch_blocked = true;
                    live.kill_switch_warning = None;
                }
                Ok(Err(err)) => {
                    warn!("Disconnected persistent Kill-Switch sync warning: {err}");
                    let mut live = self.live.write().await;
                    live.kill_switch_blocked = false;
                    live.kill_switch_warning = Some(make_ks_engage_failed_warning(&err.to_string()));
                }
                Err(err) => {
                    warn!("Disconnected persistent Kill-Switch worker error: {err}");
                    let mut live = self.live.write().await;
                    live.kill_switch_blocked = false;
                    live.kill_switch_warning = Some(make_ks_engage_failed_warning(&err.to_string()));
                }
            }
        } else {
            // Even if `was_blocked` is false (e.g. after an app restart with previously saved
            // persistent KS rules), ensure any stale `Lark-Managed-KS-*` firewall rules are cleared
            // when no Kill-Switch / persistent rules remain.
            let res = tokio::task::spawn_blocking(move || {
                ks.release_while_connected(&app_rules, &settings, &hooks)
            })
            .await;
            match res {
                Ok(Ok(())) => {
                    let mut live = self.live.write().await;
                    live.kill_switch_blocked = false;
                    live.kill_switch_warning = None;
                }
                Ok(Err(err)) if was_blocked => {
                    warn!("Disconnected Kill-Switch release warning: {err}");
                }
                Err(err) if was_blocked => {
                    warn!("Disconnected Kill-Switch release worker error: {err}");
                }
                _ => {
                    if !was_blocked {
                        let mut live = self.live.write().await;
                        live.kill_switch_blocked = false;
                        live.kill_switch_warning = None;
                    }
                }
            }
        }
    }

    pub async fn create_app_rule_from_path(
        self: &Arc<Self>,
        path: &str,
        is_folder: bool,
    ) -> AppResult<AppRule> {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return Err(AppError::Validation("Путь не может быть пустым".to_string()));
        }

        let path_obj = Path::new(trimmed);
        let display_name = path_obj
            .file_stem()
            .or_else(|| path_obj.file_name())
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "App".to_string());

        let target = if is_folder {
            AppTarget::PathPrefix {
                prefix: trimmed.trim_end_matches(['\\', '/']).to_string(),
            }
        } else {
            normalize_target_for_path(trimmed, None)
        };

        let target_key = normalize_app_target_key(&target);
        let existing_match = {
            let data = self.data.read().await;
            data.app_rules
                .iter()
                .find(|r| normalize_app_target_key(&r.target) == target_key)
                .cloned()
        };
        if let Some(mut existing) = existing_match {
            if existing.enabled && existing.pinned && (is_folder || existing.icon_data_url.is_some())
            {
                return Ok(existing);
            }
            existing.enabled = true;
            existing.pinned = true;
            if existing.icon_data_url.is_none() && !is_folder {
                let owned = trimmed.to_string();
                existing.icon_data_url =
                    tokio::task::spawn_blocking(move || extract_icon_data_url(&owned))
                        .await
                        .ok()
                        .flatten();
            }
            return self.save_app_rule(existing).await;
        }

        let icon_data_url = if !is_folder {
            let owned = trimmed.to_string();
            tokio::task::spawn_blocking(move || extract_icon_data_url(&owned))
                .await
                .ok()
                .flatten()
        } else {
            None
        };

        let rule = AppRule {
            id: slugify_id(&display_name),
            display_name,
            target,
            enabled: true,
            kill_switch: false,
            kill_switch_persistent: false,
            tcp_only: false,
            pinned: true,
            icon_data_url,
        };
        self.save_app_rule(rule).await
    }

    // ---- Network Rules & Settings ----

    pub async fn list_network_rules(&self) -> Vec<NetworkRule> {
        self.data.read().await.network_rules.clone()
    }

    pub async fn save_network_rule(
        self: &Arc<Self>,
        mut rule: NetworkRule,
    ) -> AppResult<NetworkRule> {
        let trimmed = rule.value.trim();
        if trimmed.is_empty() {
            return Err(AppError::Validation(
                "Значение правила не может быть пустым".to_string(),
            ));
        }
        if trimmed.contains(',') || trimmed.chars().any(|c| c.is_control()) {
            return Err(AppError::Validation(
                "Значение правила не может содержать запятые или переносы строк".to_string(),
            ));
        }
        match rule.match_type {
            RuleMatchType::Domain | RuleMatchType::DomainSuffix | RuleMatchType::DomainKeyword => {
                if trimmed.contains("://")
                    || trimmed.contains('/')
                    || trimmed.chars().any(char::is_whitespace)
                {
                    return Err(AppError::Validation(
                        "Укажите домен без протокола (http/https), пробелов и пути ('/')"
                            .to_string(),
                    ));
                }
                if matches!(
                    rule.match_type,
                    RuleMatchType::Domain | RuleMatchType::DomainSuffix
                ) && normalize_domain_suffix(trimmed).is_empty()
                {
                    return Err(AppError::Validation(
                        "Домен или суффикс домена не может быть пустым".to_string(),
                    ));
                }
            }
            RuleMatchType::IpCidr => {
                if validate_and_normalize_ipv4_cidr(trimmed).is_none() {
                    return Err(AppError::Validation(format!(
                        "Некорректный IPv4 адрес или CIDR: '{trimmed}'"
                    )));
                }
            }
            RuleMatchType::IpCidr6 => {
                if validate_and_normalize_ipv6_cidr(trimmed).is_none() {
                    return Err(AppError::Validation(format!(
                        "Некорректный IPv6 адрес или CIDR: '{trimmed}'"
                    )));
                }
            }
        }
        rule.value = trimmed.to_string();
        if rule.id.trim().is_empty() {
            rule.id = Uuid::new_v4().to_string();
        }

        {
            let _persist_guard = self.persist_lock.lock().await;
            let mut next_rules = self.data.read().await.network_rules.clone();
            if let Some(existing) = next_rules.iter_mut().find(|r| r.id == rule.id) {
                *existing = rule.clone();
            } else {
                next_rules.push(rule.clone());
            }

            let storage = self.storage.clone();
            let rules_for_disk = next_rules.clone();
            tokio::task::spawn_blocking(move || storage.save_network_rules(&rules_for_disk))
                .await
                .map_err(|e| AppError::Storage(format!("Network rules save worker failed: {e}")))??;

            self.data.write().await.network_rules = next_rules;
        }

        self.schedule_background_reload_debounced(120, false);
        Ok(rule)
    }

    pub async fn delete_network_rule(self: &Arc<Self>, rule_id: &str) -> AppResult<()> {
        {
            let _persist_guard = self.persist_lock.lock().await;
            let mut next_rules = self.data.read().await.network_rules.clone();
            next_rules.retain(|r| r.id != rule_id);

            let storage = self.storage.clone();
            let rules_for_disk = next_rules.clone();
            tokio::task::spawn_blocking(move || storage.save_network_rules(&rules_for_disk))
                .await
                .map_err(|e| {
                    AppError::Storage(format!("Network rules delete worker failed: {e}"))
                })??;

            self.data.write().await.network_rules = next_rules;
        }
        self.schedule_background_reload_debounced(120, false);
        Ok(())
    }

    pub async fn get_settings(&self) -> AppSettings {
        self.data.read().await.settings.clone()
    }

    pub async fn update_settings(
        self: &Arc<Self>,
        mut settings: AppSettings,
    ) -> AppResult<AppSettings> {
        if settings.standard_port < 1024 || settings.strict_port < 1024 {
            return Err(AppError::Validation(
                "Порты локальных прокси должны быть в диапазоне 1024..65535".to_string(),
            ));
        }
        if settings.standard_port == settings.strict_port {
            return Err(AppError::Validation(
                "Порты vpn-standard и vpn-strict должны отличаться".to_string(),
            ));
        }

        let (autostart_changed, prev_std_port, prev_strict_port, prev_mihomo_path) = {
            let data = self.data.read().await;
            (
                data.settings.autostart != settings.autostart,
                data.settings.standard_port,
                data.settings.strict_port,
                data.settings.mihomo_path.clone(),
            )
        };

        // Pre-flight check any newly chosen local proxy port before persisting so a port collision
        // never overwrites working settings or tears down an active VPN session.
        // Allow swapping `standard_port` <-> `strict_port` while connected since our own mihomo
        // currently owns both previous ports.
        let is_active = matches!(
            self.live.read().await.connection_state,
            ConnectionState::Connected | ConnectionState::Connecting | ConnectionState::Degraded
        );
        let mut ports_to_probe = Vec::new();
        if settings.standard_port != prev_std_port
            && !(is_active && settings.standard_port == prev_strict_port)
        {
            ports_to_probe.push(("vpn-standard", settings.standard_port));
        }
        if settings.strict_port != prev_strict_port
            && !(is_active && settings.strict_port == prev_std_port)
        {
            ports_to_probe.push(("vpn-strict", settings.strict_port));
        }
        if !ports_to_probe.is_empty() {
            tokio::task::spawn_blocking(move || {
                for (label, port) in ports_to_probe {
                    let tcp_busy =
                        std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)).is_err();
                    let udp_busy =
                        std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, port)).is_err();
                    if tcp_busy || udp_busy {
                        let proto = if tcp_busy { "TCP" } else { "UDP" };
                        let owner_info = find_tcp_port_owner(port)
                            .map(|(pid, name)| format!("процессом {name} (PID {pid})"))
                            .unwrap_or_else(|| "другим процессом".to_string());
                        return Err(AppError::Validation(format!(
                            "Порт {proto} 127.0.0.1:{port} ({label}) уже занят {owner_info}. Выберите свободный порт."
                        )));
                    }
                }
                Ok(())
            })
            .await
            .map_err(|e| AppError::Network(format!("Port validation worker failed: {e}")))??;
        }

        if autostart_changed && !is_isolated_test_mode() {
            let enable = settings.autostart;
            tokio::task::spawn_blocking(move || autostart::set_autostart(enable))
                .await
                .map_err(|e| AppError::Service(format!("Autostart worker failed: {e}")))??;
        }

        let routing_changed = {
            let _persist_guard = self.persist_lock.lock().await;
            let routing_changed = {
                let data = self.data.read().await;
                // Always preserve backend-authoritative `active_profile_id` so stale frontend state
                // (e.g. after tray switch, import, or delete) can never wipe or revert the active server.
                settings.active_profile_id = data.settings.active_profile_id.clone();

                data.settings.ru_direct != settings.ru_direct
                    || data.settings.bind_physical_interface != settings.bind_physical_interface
                    || data.settings.protected_dns != settings.protected_dns
                    || data.settings.ipv6_policy != settings.ipv6_policy
                    || data.settings.block_quic != settings.block_quic
                    || data.settings.standard_port != settings.standard_port
                    || data.settings.strict_port != settings.strict_port
                    || data.settings.log_level != settings.log_level
                    || data.settings.mihomo_path != settings.mihomo_path
                    || data.settings.proxifyre_dir != settings.proxifyre_dir
            };

            let storage = self.storage.clone();
            let settings_for_disk = settings.clone();
            tokio::task::spawn_blocking(move || storage.save_settings(&settings_for_disk))
                .await
                .map_err(|e| AppError::Storage(format!("Settings save worker failed: {e}")))??;

            let mut data = self.data.write().await;
            data.settings = settings.clone();
            self.minimize_to_tray_cache
                .store(settings.minimize_to_tray, Ordering::Relaxed);
            routing_changed
        };

        // Re-probe mihomo version immediately if the binary path changed while disconnected.
        if settings.mihomo_path != prev_mihomo_path {
            let settings_probe = settings.clone();
            let storage_probe = self.storage.clone();
            let (ver, meets) = tokio::task::spawn_blocking(move || {
                resolve_mihomo_binary(&settings_probe, &storage_probe)
                    .ok()
                    .and_then(|bin| probe_version(&bin).ok())
                    .map(|(v, ok)| (Some(v), ok))
                    .unwrap_or((None, true))
            })
            .await
            .unwrap_or((None, true));
            let mut live = self.live.write().await;
            live.mihomo_version = ver;
            live.mihomo_meets_min_version = meets;
        }

        if routing_changed {
            let is_active = matches!(
                self.live.read().await.connection_state,
                ConnectionState::Connected | ConnectionState::Connecting | ConnectionState::Degraded
            );
            if is_active {
                self.schedule_background_reload_debounced(120, false);
            } else {
                {
                    let mut live = self.live.write().await;
                    if live.connection_state == ConnectionState::Error {
                        live.connection_state = ConnectionState::Disconnected;
                        live.last_error = None;
                    }
                }
                self.emit_transition_status().await;
            }
        } else {
            self.emit_transition_status().await;
        }

        Ok(settings)
    }

    // ---- Connections & Logs ----

    pub async fn list_connections(&self) -> AppResult<Vec<EnrichedConnection>> {
        let client = self.live.read().await.mihomo_client.clone();
        if let Some(c) = client {
            let rules = self
                .app_rules_light_cache
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            c.list_connections(&rules).await
        } else {
            Ok(Vec::new())
        }
    }

    pub async fn close_connection(&self, id: &str) -> AppResult<()> {
        let client = self.live.read().await.mihomo_client.clone();
        if let Some(c) = client {
            c.close_connection(id).await?;
        }
        Ok(())
    }

    pub async fn close_all_connections(&self) -> AppResult<()> {
        let client = self.live.read().await.mihomo_client.clone();
        if let Some(c) = client {
            c.close_all_connections().await?;
        }
        Ok(())
    }

    pub async fn get_logs(&self) -> Vec<String> {
        let live = self.live.read().await;
        live.mihomo_process
            .as_ref()
            .map(|p| p.recent_logs())
            .unwrap_or_else(|| live.last_mihomo_logs.clone())
    }

    // ---- Service & Diagnostics ----

    pub async fn get_service_status(&self) -> ServiceStatus {
        let settings = self.data.read().await.settings.clone();
        let exe = crate::infra::interceptor::proxifyre::resolve_proxifyre_exe_path(&settings);
        let client = self.service_client.clone();
        tokio::task::spawn_blocking(move || client.query_status(exe.to_str()))
            .await
            .unwrap_or_default()
    }

    pub async fn install_service(&self) -> AppResult<ServiceStatus> {
        let client = self.service_client.clone();
        tokio::task::spawn_blocking(move || client.install_service_elevated())
            .await
            .map_err(|e| AppError::Service(format!("Install worker error: {e}")))??;

        let mut status = self.get_service_status().await;
        for _ in 0..16 {
            if status.installed && status.running && status.pipe_connected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
            status = self.get_service_status().await;
        }
        self.emit_status().await;
        Ok(status)
    }

    pub async fn uninstall_service(&self) -> AppResult<ServiceStatus> {
        let client = self.service_client.clone();
        tokio::task::spawn_blocking(move || client.uninstall_service_elevated())
            .await
            .map_err(|e| AppError::Service(format!("Uninstall worker error: {e}")))??;

        let mut status = self.get_service_status().await;
        for _ in 0..20 {
            if !status.installed && !status.running && !status.pipe_connected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            status = self.get_service_status().await;
        }
        self.emit_status().await;
        Ok(status)
    }

    pub async fn run_udp_diagnostics(&self) -> AppResult<UdpDiagnosticsReport> {
        let is_active = {
            let mut live = self.live.write().await;
            matches!(
                live.connection_state,
                ConnectionState::Connected | ConnectionState::Degraded
            ) && live
                .mihomo_process
                .as_mut()
                .map(|p| p.is_running())
                .unwrap_or(false)
        };
        if !is_active {
            return Err(AppError::Validation(
                "Для диагностики UDP необходимо активное VPN-подключение.".to_string(),
            ));
        }
        let port = self.data.read().await.settings.standard_port;
        run_udp_diagnostics(port, None).await
    }

    pub async fn disable_system_proxy(&self) -> AppResult<RuntimeStatus> {
        if !is_isolated_test_mode() {
            tokio::task::spawn_blocking(disable_windows_system_proxy)
                .await
                .map_err(|e| AppError::Network(format!("System proxy worker failed: {e}")))??;
        }
        let status = self.get_status().await;
        if let Some(sink) = self.event_sink.read().await.clone() {
            sink.on_status_changed(&status);
        }
        Ok(status)
    }

    pub async fn disable_udp_offload(&self) -> AppResult<RuntimeStatus> {
        let svc_client = self.service_client.clone();
        let isolated = is_isolated_test_mode();
        tokio::task::spawn_blocking(move || {
            let pipe_res =
                svc_client.send_ok(lark_ipc::ServiceRequest::SetUdpOffload { enabled: false });
            if pipe_res.is_ok() || isolated {
                return Ok(());
            }
            disable_windows_udp_offload_elevated()
        })
        .await
        .map_err(|e| AppError::Network(format!("UDP offload worker failed: {e}")))??;

        if let Ok(mut g) = self.udp_offload_cache.lock() {
            *g = None;
        }

        let status = self.get_status().await;
        if let Some(sink) = self.event_sink.read().await.clone() {
            sink.on_status_changed(&status);
        }
        Ok(status)
    }

    // ---- On-Demand Component Updates (mihomo, ProxiFyre, GeoDB) ----

    async fn active_local_proxy_port(&self) -> Option<u16> {
        let is_connected = matches!(
            self.live.read().await.connection_state,
            ConnectionState::Connected | ConnectionState::Degraded
        );
        if is_connected {
            Some(self.data.read().await.settings.standard_port)
        } else {
            None
        }
    }

    pub async fn check_component_updates(
        &self,
    ) -> crate::infra::updater::ComponentsCheckReport {
        // Read `live` first and DROP it before acquiring `data` so AB-BA deadlocks are impossible.
        let (mut mihomo_ver, connected) = {
            let live = self.live.read().await;
            let connected = matches!(
                live.connection_state,
                ConnectionState::Connected | ConnectionState::Degraded
            );
            (live.mihomo_version.clone(), connected)
        };
        let settings = self.data.read().await.settings.clone();
        let proxy_port = if connected {
            Some(settings.standard_port)
        } else {
            None
        };

        if mihomo_ver.is_none() {
            let settings_for_probe = settings.clone();
            let storage_for_probe = self.storage.clone();
            if let Some((ver, meets_min)) = tokio::task::spawn_blocking(move || {
                resolve_mihomo_binary(&settings_for_probe, &storage_for_probe)
                    .ok()
                    .and_then(|bin| probe_version(&bin).ok())
            })
            .await
            .ok()
            .flatten()
            {
                let mut live = self.live.write().await;
                if live.mihomo_version.is_none() {
                    live.mihomo_version = Some(ver.clone());
                    live.mihomo_meets_min_version = meets_min;
                }
                mihomo_ver = live.mihomo_version.clone();
            }
        }

        let proxifyre_exe =
            crate::infra::interceptor::proxifyre::resolve_proxifyre_exe_path(&settings);
        let svc_client = self.service_client.clone();
        let (svc_status, proxifyre_ver) = tokio::task::spawn_blocking(move || {
            let status = svc_client.query_status(proxifyre_exe.to_str());
            let ver = status
                .proxifyre_version
                .clone()
                .or_else(|| read_pe_file_version(&proxifyre_exe));
            (status, ver)
        })
        .await
        .unwrap_or_else(|_| (ServiceStatus::default(), None));
        let ready_for_msi = svc_status.proxifyre_installed && svc_status.ndisrd_running;

        crate::infra::updater::check_component_updates(
            mihomo_ver,
            proxifyre_ver,
            ready_for_msi,
            self.storage.bin_dir(),
            proxy_port,
        )
        .await
    }

    pub async fn update_mihomo_component<F>(
        self: &Arc<Self>,
        on_progress: F,
    ) -> AppResult<crate::infra::updater::ComponentUpdateResult>
    where
        F: Fn(crate::infra::updater::ComponentProgressEvent) + Send + Sync + 'static,
    {
        let _update_guard = self.update_lock.lock().await;
        self.storage.ensure_writable()?;
        self.storage.ensure_layout()?;

        let downloads_dir = self.storage.runtime_dir().join("downloads");
        let bin_dir = self.storage.bin_dir();
        let proxy_port = self.active_local_proxy_port().await;

        let (staged_exe, version) = crate::infra::updater::download_and_stage_mihomo(
            &downloads_dir,
            &bin_dir,
            proxy_port,
            |ev| on_progress(ev),
        )
        .await?;

        on_progress(crate::infra::updater::ComponentProgressEvent {
            component: "mihomo".to_string(),
            stage: "installing".to_string(),
            message: format!("Установка mihomo {version}…"),
            downloaded_bytes: 0,
            total_bytes: None,
        });

        let _lifecycle_guard = self.lifecycle_lock.lock().await;
        self.abort_watchdog().await;

        let conn_state = self.live.read().await.connection_state;
        let was_connected = matches!(
            conn_state,
            ConnectionState::Connected | ConnectionState::Degraded
        );

        let (settings, app_rules) = {
            let data = self.data.read().await;
            (data.settings.clone(), data.app_rules.clone())
        };
        let has_ks = KillSwitchManager::has_kill_switch_rules(&app_rules);
        let has_apps = app_rules.iter().any(|r| r.enabled);

        // Preserve Kill-Switch fail-closed posture while briefly stopping mihomo for binary swap.
        // If engaging Kill-Switch fails, abort BEFORE stopping `mihomo.exe`!
        if has_ks {
            let modules_hooks = Arc::clone(&self.modules);
            let hooks = tokio::task::spawn_blocking(move || modules_hooks.collect_hooks())
                .await
                .unwrap_or_default();
            let ks = self.kill_switch.clone();
            let rules_c = app_rules.clone();
            let settings_c = settings.clone();
            let ks_res =
                tokio::task::spawn_blocking(move || ks.engage_block(&rules_c, &settings_c, &hooks))
                    .await
                    .map_err(|e| AppError::Firewall(format!("Kill-Switch worker failed: {e}")))
                    .and_then(|r| r);
            if let Err(err) = ks_res {
                let _ = std::fs::remove_file(&staged_exe);
                if was_connected {
                    let wd = self
                        .spawn_watchdog(has_apps && conn_state == ConnectionState::Degraded);
                    self.live.write().await.watchdog = Some(wd);
                }
                return Err(err);
            }
            self.live.write().await.kill_switch_blocked = true;
        }

        if was_connected {
            self.stop_streams_and_process().await;
        }

        let target_exe = bin_dir.join("mihomo.exe");
        let staged_for_swap = staged_exe.clone();
        let target_for_swap = target_exe.clone();
        let swap_res = tokio::task::spawn_blocking(move || {
            crate::infra::updater::replace_file_with_retry(&staged_for_swap, &target_for_swap)
        })
        .await
        .map_err(|e| AppError::Storage(format!("Ошибка потока установки mihomo: {e}")))
        .and_then(|r| r);

        if let Err(err) = swap_res {
            let _ = std::fs::remove_file(&staged_exe);
            if was_connected {
                let _ = self.connect_locked().await;
            }
            return Err(err);
        }

        // Reset custom mihomo_path so Lark uses the freshly updated bundled bin/mihomo.exe.
        {
            let _persist_guard = self.persist_lock.lock().await;
            let updated_settings = {
                let data = self.data.read().await;
                if data.settings.mihomo_path.is_some() {
                    let mut s = data.settings.clone();
                    s.mihomo_path = None;
                    Some(s)
                } else {
                    None
                }
            };
            if let Some(s) = updated_settings {
                let storage = self.storage.clone();
                match tokio::task::spawn_blocking(move || storage.save_settings(&s)).await {
                    Ok(Ok(())) => {
                        self.data.write().await.settings.mihomo_path = None;
                    }
                    Ok(Err(err)) => {
                        warn!("Could not persist cleared custom mihomo_path after update: {err}");
                    }
                    Err(err) => {
                        warn!(
                            "Settings save worker failed while clearing custom mihomo_path: {err}"
                        );
                    }
                }
            }
        }
        {
            let mut live = self.live.write().await;
            live.mihomo_version = Some(version.clone());
            live.mihomo_meets_min_version = true;
        }

        if was_connected {
            on_progress(crate::infra::updater::ComponentProgressEvent {
                component: "mihomo".to_string(),
                stage: "reconnecting".to_string(),
                message: "Переподключение VPN с новым ядром…".to_string(),
                downloaded_bytes: 0,
                total_bytes: None,
            });
            self.connect_locked().await?;
        } else {
            self.emit_status().await;
        }

        on_progress(crate::infra::updater::ComponentProgressEvent {
            component: "mihomo".to_string(),
            stage: "done".to_string(),
            message: format!("Ядро mihomo обновлено до {version}"),
            downloaded_bytes: 0,
            total_bytes: None,
        });

        Ok(crate::infra::updater::ComponentUpdateResult {
            component: "mihomo".to_string(),
            version: version.clone(),
            message: format!("Ядро mihomo обновлено до версии {version}"),
        })
    }

    pub async fn update_proxifyre_component<F>(
        self: &Arc<Self>,
        on_progress: F,
    ) -> AppResult<crate::infra::updater::ComponentUpdateResult>
    where
        F: Fn(crate::infra::updater::ComponentProgressEvent) + Send + Sync + 'static,
    {
        let _update_guard = self.update_lock.lock().await;
        let downloads_dir = if self.storage.check_writable().0 {
            self.storage.runtime_dir().join("downloads")
        } else {
            std::env::temp_dir().join("lark-downloads")
        };

        let svc_before = self.get_service_status().await;
        let prefer_msi = svc_before.proxifyre_installed && svc_before.ndisrd_running;
        let proxy_port = self.active_local_proxy_port().await;

        let (installer_path, is_msi, version) =
            crate::infra::updater::download_and_verify_proxifyre(
                &downloads_dir,
                prefer_msi,
                proxy_port,
                |ev| on_progress(ev),
            )
            .await?;

        let _lifecycle_guard = self.lifecycle_lock.lock().await;
        // Pause watchdog immediately after acquiring lifecycle_lock so it cannot falsely flag Degraded mid-upgrade.
        self.abort_watchdog().await;

        let conn_state = self.live.read().await.connection_state;
        let was_connected = matches!(
            conn_state,
            ConnectionState::Connected | ConnectionState::Degraded
        );
        let (settings, app_rules) = {
            let data = self.data.read().await;
            (data.settings.clone(), data.app_rules.clone())
        };
        let has_ks = KillSwitchManager::has_kill_switch_rules(&app_rules);
        let has_apps = app_rules.iter().any(|r| r.enabled);

        // Preserve Kill-Switch fail-closed posture BEFORE stopping ProxiFyreService so KS apps
        // have zero leak window while the elevated installer runs.
        // If engaging Kill-Switch fails, abort fail-closed BEFORE stopping ProxiFyreService!
        if has_ks {
            let modules_hooks = Arc::clone(&self.modules);
            let hooks = tokio::task::spawn_blocking(move || modules_hooks.collect_hooks())
                .await
                .unwrap_or_default();
            let ks = self.kill_switch.clone();
            let rules_c = app_rules.clone();
            let settings_c = settings.clone();
            let ks_res =
                tokio::task::spawn_blocking(move || ks.engage_block(&rules_c, &settings_c, &hooks))
                    .await
                    .map_err(|e| AppError::Firewall(format!("Kill-Switch worker failed: {e}")))
                    .and_then(|r| r);
            if let Err(err) = ks_res {
                let _ = std::fs::remove_file(&installer_path);
                if was_connected {
                    let wd = self
                        .spawn_watchdog(has_apps && conn_state == ConnectionState::Degraded);
                    self.live.write().await.watchdog = Some(wd);
                }
                return Err(err);
            }
            self.live.write().await.kill_switch_blocked = true;
        }

        // Stop ProxiFyreService cleanly before running MSI/setup so upgrade completes without reboot.
        if svc_before.proxifyre_running || was_connected {
            let interceptor = Arc::clone(&self.interceptor);
            let settings_stop = settings.clone();
            let _ = tokio::task::spawn_blocking(move || interceptor.stop(&settings_stop)).await;
        }

        on_progress(crate::infra::updater::ComponentProgressEvent {
            component: "proxifyre".to_string(),
            stage: "installing".to_string(),
            message: format!("Установка ProxiFyre {version} (подтвердите UAC)…"),
            downloaded_bytes: 0,
            total_bytes: None,
        });

        let installer_for_run = installer_path.clone();
        let install_res = tokio::task::spawn_blocking(move || {
            crate::infra::updater::run_elevated_proxifyre_installer(&installer_for_run, is_msi)
        })
        .await
        .map_err(|e| AppError::Interceptor(format!("Ошибка потока установщика ProxiFyre: {e}")))
        .and_then(|r| r);

        let _ = std::fs::remove_file(&installer_path);

        if let Err(err) = install_res {
            if was_connected && has_apps {
                let _ = self.connect_locked().await;
            } else {
                if was_connected {
                    let wd = self.spawn_watchdog(false);
                    self.live.write().await.watchdog = Some(wd);
                }
                self.emit_status().await;
            }
            return Err(err);
        }

        // Enforce Manual start type via LarkHelperService and reconnect if VPN was active.
        let interceptor = Arc::clone(&self.interceptor);
        let settings_stop2 = settings.clone();
        let _ = tokio::task::spawn_blocking(move || interceptor.stop(&settings_stop2)).await;

        if was_connected && has_apps {
            on_progress(crate::infra::updater::ComponentProgressEvent {
                component: "proxifyre".to_string(),
                stage: "reconnecting".to_string(),
                message: "Перезапуск перехватчика ProxiFyre…".to_string(),
                downloaded_bytes: 0,
                total_bytes: None,
            });
            self.connect_locked().await?;
        } else {
            if was_connected {
                let wd = self.spawn_watchdog(false);
                self.live.write().await.watchdog = Some(wd);
            }
            self.emit_status().await;
        }

        on_progress(crate::infra::updater::ComponentProgressEvent {
            component: "proxifyre".to_string(),
            stage: "done".to_string(),
            message: format!("ProxiFyre обновлён до v{version}"),
            downloaded_bytes: 0,
            total_bytes: None,
        });

        Ok(crate::infra::updater::ComponentUpdateResult {
            component: "proxifyre".to_string(),
            version: version.clone(),
            message: format!("ProxiFyre обновлён до версии v{version}"),
        })
    }

    pub async fn update_geodb_component<F>(
        self: &Arc<Self>,
        on_progress: F,
    ) -> AppResult<crate::infra::updater::ComponentUpdateResult>
    where
        F: Fn(crate::infra::updater::ComponentProgressEvent) + Send + Sync + 'static,
    {
        let _update_guard = self.update_lock.lock().await;
        self.storage.ensure_writable()?;
        self.storage.ensure_layout()?;

        let downloads_dir = self.storage.runtime_dir().join("downloads");
        let bin_dir = self.storage.bin_dir();
        let proxy_port = self.active_local_proxy_port().await;

        let tag = crate::infra::updater::download_and_install_geodb(
            &downloads_dir,
            &bin_dir,
            proxy_port,
            |ev| on_progress(ev),
        )
        .await?;

        let is_active = matches!(
            self.live.read().await.connection_state,
            ConnectionState::Connected | ConnectionState::Connecting | ConnectionState::Degraded
        );
        if is_active {
            on_progress(crate::infra::updater::ComponentProgressEvent {
                component: "geodb".to_string(),
                stage: "reconnecting".to_string(),
                message: "Применение обновлённых Geo-баз…".to_string(),
                downloaded_bytes: 0,
                total_bytes: None,
            });
            if !self.reconnect_if_active().await? {
                self.emit_status().await;
            }
        } else {
            self.emit_status().await;
        }

        on_progress(crate::infra::updater::ComponentProgressEvent {
            component: "geodb".to_string(),
            stage: "done".to_string(),
            message: format!("Geo-базы обновлены ({tag})"),
            downloaded_bytes: 0,
            total_bytes: None,
        });

        Ok(crate::infra::updater::ComponentUpdateResult {
            component: "geodb".to_string(),
            version: tag.clone(),
            message: format!("Geo-базы (geoip.metadb, geosite.dat) обновлены ({tag})"),
        })
    }

    // ---- Internal lifecycle helpers ----

    async fn abort_watchdog(&self) {
        let watchdog = self.live.write().await.watchdog.take();
        if let Some(handle) = watchdog {
            handle.abort();
        }
    }

    async fn record_connect_error(&self, err: &AppError) {
        self.record_connect_error_with_ks(err, true).await;
    }

    async fn record_connect_error_with_ks(&self, err: &AppError, try_engage_ks: bool) {
        let (settings, app_rules) = {
            let data = self.data.read().await;
            (data.settings.clone(), data.app_rules.clone())
        };
        let has_ks = KillSwitchManager::has_kill_switch_rules(&app_rules);
        let (mut ks_blocked, had_transient) = {
            let live = self.live.read().await;
            (live.kill_switch_blocked, live.transient_shield_active)
        };
        let mut ks_warning: Option<HealthWarning> = None;

        // Engage real Kill-Switch blocks BEFORE stopping mihomo/Protected DNS/ProxiFyre so KS
        // apps never experience a fail-open leak window during error teardown.
        if try_engage_ks && has_ks && (!ks_blocked || had_transient) {
            let modules_hooks = Arc::clone(&self.modules);
            let hooks = tokio::task::spawn_blocking(move || modules_hooks.collect_hooks())
                .await
                .unwrap_or_default();
            let ks = self.kill_switch.clone();
            let rules_ks = app_rules.clone();
            let settings_ks = settings.clone();
            match tokio::task::spawn_blocking(move || {
                ks.engage_block(&rules_ks, &settings_ks, &hooks)
            })
            .await
            {
                Ok(Ok(())) => {
                    ks_blocked = true;
                }
                Ok(Err(ks_err)) => {
                    ks_warning = Some(make_ks_engage_failed_warning(&ks_err.to_string()));
                }
                Err(join_err) => {
                    ks_warning = Some(make_ks_engage_failed_warning(&join_err.to_string()));
                }
            }
        }

        // Ensure no half-started mihomo or ProxiFyreService remains running pointing at a dead port
        // (which would blackhole intercepted apps while UI reports Error/Disconnected).
        self.stop_streams_and_process().await;

        if !has_ks && had_transient {
            // Never leave non-Kill-Switch apps blocked if a shielded reload failed.
            let modules_hooks = Arc::clone(&self.modules);
            let hooks = tokio::task::spawn_blocking(move || modules_hooks.collect_hooks())
                .await
                .unwrap_or_default();
            let ks = self.kill_switch.clone();
            let rules_ks = app_rules.clone();
            let settings_ks = settings.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = ks.release_while_connected(&rules_ks, &settings_ks, &hooks);
            })
            .await;
            ks_blocked = false;
        }

        let interceptor = Arc::clone(&self.interceptor);
        let settings_stop = settings.clone();
        let _ = tokio::task::spawn_blocking(move || interceptor.stop(&settings_stop)).await;

        let modules_disc = Arc::clone(&self.modules);
        let _ = tokio::task::spawn_blocking(move || modules_disc.notify_disconnected()).await;

        {
            let mut live = self.live.write().await;
            live.connection_state = ConnectionState::Error;
            live.interceptor_state.active = false;
            live.kill_switch_blocked = ks_blocked;
            if has_ks && !ks_blocked {
                live.kill_switch_warning = ks_warning
                    .or_else(|| Some(make_ks_engage_failed_warning(&err.to_string())));
            } else if ks_blocked || !has_ks {
                live.kill_switch_warning = None;
            }
            live.transient_shield_active = false;
            live.last_error = Some(err.to_string());
        }
        self.emit_status().await;
    }

    async fn clear_protected_dns_nrpt_best_effort(&self) {
        let svc = self.service_client.clone();
        let dirty_path = self.storage.dirty_state_path().to_string_lossy().to_string();
        let _ = tokio::task::spawn_blocking(move || {
            match svc.send_ok(ServiceRequest::SetNrptPolicy(NrptPolicyRequest {
                enabled: false,
                rules: Vec::new(),
                dirty_state_path: dirty_path,
                scope: Some(NRPT_SCOPE_PROTECTED_DNS.to_string()),
            })) {
                Ok(msg) => info!("Cleared Protected DNS NRPT scope: {msg}"),
                Err(err) => warn!("Could not clear Protected DNS NRPT scope: {err}"),
            }
        })
        .await;
    }

    async fn handle_network_change_event(self: &Arc<Self>) {
        let (is_active, prev_phys, prev_virt) = {
            let live = self.live.read().await;
            let active = matches!(
                live.connection_state,
                ConnectionState::Connected | ConnectionState::Degraded
            );
            (
                active,
                live.bound_physical_interface.clone(),
                live.bound_virtual_interfaces.clone(),
            )
        };
        if !is_active {
            return;
        }

        let (bind_phys, has_enabled_apps, active_server_is_loopback) = {
            let data = self.data.read().await;
            let is_loopback = data
                .settings
                .active_profile_id
                .as_deref()
                .and_then(|id| data.profiles.iter().find(|p| p.id == id))
                .is_some_and(|p| is_loopback_server(&p.server));
            (
                data.settings.bind_physical_interface,
                data.app_rules.iter().any(|r| r.enabled),
                is_loopback,
            )
        };
        if (!bind_phys || active_server_is_loopback) && !has_enabled_apps {
            return;
        }

        let modules_ref = Arc::clone(&self.modules);
        let probed = tokio::task::spawn_blocking(move || {
            let hooks = modules_ref.collect_hooks();
            let module_owns_iface = hooks
                .outbound_interface_override
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            let desired_phys = if active_server_is_loopback {
                None
            } else if module_owns_iface {
                hooks.outbound_interface_override.clone()
            } else if bind_phys {
                detect_physical_adapter(&hooks.virtual_adapter_keywords)
                    .ok()
                    .flatten()
                    .map(|a| a.alias)
            } else {
                None
            };
            let desired_virt = if has_enabled_apps {
                let mut v: Vec<String> = list_adapters(&hooks.virtual_adapter_keywords)
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|a| a.is_virtual)
                    .map(|a| a.alias)
                    .collect();
                v.sort();
                v.dedup();
                v
            } else {
                Vec::new()
            };
            (module_owns_iface, desired_phys, desired_virt)
        })
        .await;

        let Ok((module_owns_iface, desired_phys, desired_virt)) = probed else {
            return;
        };

        // Rebind on real physical adapter change (e.g. Wi-Fi <-> Ethernet); never unbind to None
        // during a transient Wi-Fi drop so traffic cannot fall open onto a virtual VPN adapter.
        let phys_drifted = !module_owns_iface
            && !active_server_is_loopback
            && bind_phys
            && desired_phys.is_some()
            && desired_phys != prev_phys;
        let virt_drifted = has_enabled_apps && desired_virt != prev_virt;

        if phys_drifted || virt_drifted {
            info!(
                "Network adapter change detected while connected (phys: {:?} -> {:?}, virt_changed: {}); scheduling reload",
                prev_phys, desired_phys, virt_drifted
            );
            self.schedule_background_reload("network_adapter_changed");
        }
    }

    async fn stop_streams_and_process(&self) {
        // Extract handles under a brief lock, then drop `live` BEFORE blocking process teardown.
        let (watchdog, latency_poller, traffic_stream, connections_stream, proc, had_protected_dns) = {
            let mut live = self.live.write().await;
            let watchdog = live.watchdog.take();
            let latency_poller = live.latency_poller.take();
            let traffic_stream = live.traffic_stream.take();
            let connections_stream = live.connections_stream.take();
            let had_protected_dns = live.protected_dns_active;
            live.protected_dns_active = false;
            live.protected_dns_warning = None;
            live.protected_dns_upstream_warning = None;
            live.bound_physical_interface = None;
            live.physical_binding_warning = None;
            live.bound_virtual_interfaces.clear();
            live.mihomo_client = None;
            live.session_auth_password = None;
            live.api_port = None;
            live.api_secret = None;
            live.app_standard_port = None;
            live.app_strict_port = None;
            live.live_standard_port = None;
            live.live_strict_port = None;
            live.live_protected_dns = false;
            live.live_mihomo_bin = None;
            live.live_proxifyre_sig = None;
            live.live_profile_sig = None;
            live.live_ks_sig = None;
            live.live_routing_sig = None;
            live.active_session_profile_id = None;
            live.proxy_name_map.clear();
            live.last_connections.clear();
            live.last_traffic = TrafficSample::default();
            let proc = live.mihomo_process.take();
            if let Some(ref p) = proc {
                live.last_mihomo_logs = p.recent_logs();
            }
            (
                watchdog,
                latency_poller,
                traffic_stream,
                connections_stream,
                proc,
                had_protected_dns,
            )
        };

        if let Some(handle) = watchdog {
            handle.abort();
        }
        if let Some(handle) = latency_poller {
            handle.abort();
        }
        if let Some(mut s) = traffic_stream {
            s.stop();
        }
        if let Some(mut s) = connections_stream {
            s.stop();
        }
        // Always release Protected DNS NRPT BEFORE stopping mihomo so Windows Dnscache
        // is never left pointing at a closed 127.0.0.1:53 port during teardown/reload.
        if had_protected_dns {
            self.clear_protected_dns_nrpt_best_effort().await;
        }
        if let Some(mut proc) = proc {
            let _ = tokio::task::spawn_blocking(move || proc.stop()).await;
        }
        if let Some(sink) = self.event_sink.read().await.clone() {
            sink.on_connections_updated(&[]);
            sink.on_traffic_sample(&TrafficSample::default());
        }
    }

    fn spawn_watchdog(self: &Arc<Self>, initially_degraded: bool) -> JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(3));
            interval.tick().await;
            let mut reported_interceptor_degraded = initially_degraded;

            loop {
                interval.tick().await;

                // Never race concurrently with `connect_locked`, `disconnect`, or `switch_profile`.
                let Ok(_lifecycle_guard) = this.lifecycle_lock.try_lock() else {
                    continue;
                };

                let (mihomo_alive, was_connected) = {
                    let mut live = this.live.write().await;
                    let connected = matches!(
                        live.connection_state,
                        ConnectionState::Connected | ConnectionState::Degraded
                    );
                    let alive = live
                        .mihomo_process
                        .as_mut()
                        .map(|p| p.is_running())
                        .unwrap_or(false);
                    (alive, connected)
                };

                if !was_connected {
                    break;
                }

                let (settings, app_rules) = {
                    let data = this.data.read().await;
                    (data.settings.clone(), data.app_rules.clone())
                };
                let has_ks = KillSwitchManager::has_kill_switch_rules(&app_rules);
                let has_apps = app_rules.iter().any(|r| r.enabled);

                let (interceptor_healthy, interceptor_driver_running) = if has_apps {
                    let interceptor = Arc::clone(&this.interceptor);
                    let settings_clone = settings.clone();
                    tokio::task::spawn_blocking(move || {
                        let st = interceptor.status(&settings_clone);
                        (st.active && st.driver_running, st.driver_running)
                    })
                    .await
                    .unwrap_or((false, false))
                } else {
                    (true, false)
                };

                if !mihomo_alive {
                    warn!("Watchdog detected mihomo process exit");
                    let had_protected_dns = this.live.read().await.protected_dns_active;
                    // Engage Kill-Switch FIRST (before releasing Protected DNS NRPT or stopping
                    // ProxiFyre) so KS apps never leak direct packets/DNS after mihomo crashes.
                    let mut ks_ok = false;
                    let mut ks_warning: Option<HealthWarning> = None;
                    if has_ks {
                        let ks = this.kill_switch.clone();
                        let modules_hooks = Arc::clone(&this.modules);
                        let hooks = tokio::task::spawn_blocking(move || modules_hooks.collect_hooks())
                            .await
                            .unwrap_or_default();
                        let rules_clone = app_rules.clone();
                        let settings_clone = settings.clone();
                        match tokio::task::spawn_blocking(move || {
                            ks.engage_block(&rules_clone, &settings_clone, &hooks)
                        })
                        .await
                        {
                            Ok(Ok(())) => ks_ok = true,
                            Ok(Err(e)) => {
                                warn!("Watchdog Kill-Switch engage failed: {e}");
                                ks_warning = Some(make_ks_engage_failed_warning(&e.to_string()));
                            }
                            Err(e) => {
                                warn!("Watchdog Kill-Switch worker error: {e}");
                                ks_warning = Some(make_ks_engage_failed_warning(&e.to_string()));
                            }
                        }
                    }
                    if had_protected_dns {
                        this.clear_protected_dns_nrpt_best_effort().await;
                    }
                    // Stop ProxiFyre so non-KS apps are not blackholed against the dead loopback port.
                    let interceptor = Arc::clone(&this.interceptor);
                    let settings_stop = settings.clone();
                    let _ = tokio::task::spawn_blocking(move || interceptor.stop(&settings_stop))
                        .await;

                    let modules_disc = Arc::clone(&this.modules);
                    let _ =
                        tokio::task::spawn_blocking(move || modules_disc.notify_disconnected())
                            .await;

                    let (latency_poller, traffic_stream, connections_stream) = {
                        let mut live = this.live.write().await;
                        if let Some(ref p) = live.mihomo_process {
                            live.last_mihomo_logs = p.recent_logs();
                        }
                        live.mihomo_process = None;
                        live.mihomo_client = None;
                        live.session_auth_password = None;
                        live.api_port = None;
                        live.api_secret = None;
                        live.app_standard_port = None;
                        live.app_strict_port = None;
                        live.live_standard_port = None;
                        live.live_strict_port = None;
                        live.live_protected_dns = false;
                        live.live_mihomo_bin = None;
                        live.live_proxifyre_sig = None;
                        live.live_profile_sig = None;
                        live.live_ks_sig = None;
                        live.live_routing_sig = None;
                        live.active_session_profile_id = None;
                        live.transient_shield_active = false;
                        live.proxy_name_map.clear();
                        let lp = live.latency_poller.take();
                        let ts = live.traffic_stream.take();
                        let cs = live.connections_stream.take();
                        live.last_connections.clear();
                        live.last_traffic = TrafficSample::default();
                        live.interceptor_state.active = false;
                        live.bound_physical_interface = None;
                        live.physical_binding_warning = None;
                        live.bound_virtual_interfaces.clear();
                        live.protected_dns_active = false;
                        live.protected_dns_warning = None;
                        live.protected_dns_upstream_warning = None;
                        live.connection_state = ConnectionState::Error;
                        live.kill_switch_blocked = ks_ok;
                        live.kill_switch_warning = ks_warning;
                        live.last_error = Some(if has_ks && !ks_ok {
                            "Процесс mihomo завершился (ошибка активации Kill-Switch)".to_string()
                        } else {
                            "Процесс mihomo неожиданно завершился".to_string()
                        });
                        (lp, ts, cs)
                    };
                    if let Some(handle) = latency_poller {
                        handle.abort();
                    }
                    if let Some(mut s) = traffic_stream {
                        s.stop();
                    }
                    if let Some(mut s) = connections_stream {
                        s.stop();
                    }
                    if let Some(sink) = this.event_sink.read().await.clone() {
                        sink.on_connections_updated(&[]);
                        sink.on_traffic_sample(&TrafficSample::default());
                    }
                    this.emit_status().await;
                    break;
                }

                if has_apps && !interceptor_healthy {
                    if !reported_interceptor_degraded {
                        reported_interceptor_degraded = true;
                        warn!("Watchdog detected interceptor degradation while per-app rules are active");
                        let mut ks_ok = false;
                        let mut ks_err_detail: Option<String> = None;
                        if has_ks {
                            let ks = this.kill_switch.clone();
                            let modules_hooks = Arc::clone(&this.modules);
                            let hooks =
                                tokio::task::spawn_blocking(move || modules_hooks.collect_hooks())
                                    .await
                                    .unwrap_or_default();
                            let rules_clone = app_rules.clone();
                            let settings_clone = settings.clone();
                            match tokio::task::spawn_blocking(move || {
                                ks.engage_block(&rules_clone, &settings_clone, &hooks)
                            })
                            .await
                            {
                                Ok(Ok(())) => ks_ok = true,
                                Ok(Err(e)) => {
                                    warn!("Watchdog Kill-Switch engage failed: {e}");
                                    ks_err_detail = Some(e.to_string());
                                }
                                Err(e) => {
                                    warn!("Watchdog Kill-Switch worker error: {e}");
                                    ks_err_detail = Some(e.to_string());
                                }
                            }
                        }
                        {
                            let mut live = this.live.write().await;
                            live.connection_state = ConnectionState::Degraded;
                            live.interceptor_state.active = false;
                            live.interceptor_state.driver_running = interceptor_driver_running;
                            if has_ks {
                                live.kill_switch_blocked = ks_ok;
                                live.kill_switch_warning = if ks_ok {
                                    None
                                } else {
                                    Some(make_ks_engage_failed_warning(
                                        ks_err_detail.as_deref().unwrap_or("unknown error"),
                                    ))
                                };
                            }
                            live.last_error = Some(if has_ks && !ks_ok {
                                match ks_err_detail {
                                    Some(detail) => format!(
                                        "Перехватчик ProxiFyre или драйвер ndisrd остановлен (ошибка активации Kill-Switch: {detail})"
                                    ),
                                    None => "Перехватчик ProxiFyre или драйвер ndisrd остановлен (ошибка активации Kill-Switch)".to_string(),
                                }
                            } else {
                                "Перехватчик ProxiFyre или драйвер ndisrd остановлен".to_string()
                            });
                        }
                        this.emit_status().await;
                    }
                } else if reported_interceptor_degraded {
                    let modules_hooks = Arc::clone(&this.modules);
                    let hooks =
                        tokio::task::spawn_blocking(move || modules_hooks.collect_hooks())
                            .await
                            .unwrap_or_default();

                    let recovered_state = if has_apps {
                        let session_params = {
                            let live = this.live.read().await;
                            match (
                                live.app_standard_port,
                                live.app_strict_port,
                                live.session_auth_password.clone(),
                            ) {
                                (Some(std_p), Some(strict_p), Some(pw)) => {
                                    Some((std_p, strict_p, pw))
                                }
                                _ => None,
                            }
                        };
                        let Some((std_port, strict_port, pass)) = session_params else {
                            warn!("Watchdog cannot re-apply ProxiFyre config without active session ports/password; staying Degraded");
                            continue;
                        };
                        let interceptor = Arc::clone(&this.interceptor);
                        let rules_clone = app_rules.clone();
                        let settings_clone = settings.clone();
                        let hooks_clone = hooks.clone();
                        let apply_res = tokio::task::spawn_blocking(move || {
                            interceptor.apply_and_start(
                                &rules_clone,
                                &settings_clone,
                                std_port,
                                strict_port,
                                &pass,
                                &hooks_clone,
                            )
                        })
                        .await
                        .map_err(|e| {
                            AppError::Interceptor(format!(
                                "Interceptor recovery worker failed: {e}"
                            ))
                        })
                        .and_then(|r| r);

                        match apply_res {
                            Ok(state) if state.active && state.driver_running => Some(state),
                            Ok(state) => {
                                warn!(
                                    "Watchdog ProxiFyre re-apply remained inactive (active={}, driver_running={}); staying Degraded",
                                    state.active, state.driver_running
                                );
                                let mut live = this.live.write().await;
                                live.interceptor_state = state;
                                live.connection_state = ConnectionState::Degraded;
                                continue;
                            }
                            Err(err) => {
                                warn!(
                                    "Watchdog ProxiFyre re-apply failed during recovery; staying Degraded: {err}"
                                );
                                let mut live = this.live.write().await;
                                live.connection_state = ConnectionState::Degraded;
                                live.last_error = Some(err.to_string());
                                continue;
                            }
                        }
                    } else {
                        None
                    };

                    let need_ks_release = has_ks || this.live.read().await.kill_switch_blocked;
                    if need_ks_release {
                        let ks = this.kill_switch.clone();
                        let rules_clone = app_rules.clone();
                        let settings_clone = settings.clone();
                        let hooks_clone = hooks.clone();
                        let release_res = tokio::task::spawn_blocking(move || {
                            ks.release_while_connected(&rules_clone, &settings_clone, &hooks_clone)
                        })
                        .await
                        .map_err(|e| {
                            AppError::Firewall(format!("Kill-Switch release worker failed: {e}"))
                        })
                        .and_then(|r| r);

                        if let Err(err) = release_res {
                            warn!(
                                "Watchdog could not release dynamic Kill-Switch after interceptor recovery: {err}"
                            );
                            continue;
                        }
                    }

                    info!("Watchdog detected ProxiFyre interceptor recovery; restoring Connected state");
                    {
                        let mut live = this.live.write().await;
                        live.kill_switch_blocked = false;
                        live.kill_switch_warning = None;
                        if let Some(state) = recovered_state {
                            live.interceptor_state = state;
                        } else {
                            live.interceptor_state.active = false;
                        }
                        live.interceptor_state
                            .warnings
                            .retain(|w| w.code != "INTERCEPTOR_DEGRADED");
                        live.connection_state = ConnectionState::Connected;
                        live.last_error = None;
                    }
                    reported_interceptor_degraded = false;
                    this.emit_status().await;
                }
            }
        })
    }
}

fn compute_proxifyre_signature(
    settings: &AppSettings,
    app_rules: &[AppRule],
    module_hooks: &crate::modules::ModuleHooksSnapshot,
    virtual_aliases: &[String],
) -> String {
    let enabled_apps: Vec<(&str, &AppTarget, bool)> = app_rules
        .iter()
        .filter(|r| r.enabled)
        .map(|r| (r.id.as_str(), &r.target, r.kill_switch))
        .collect();
    serde_json::to_string(&(
        &settings.proxifyre_dir,
        &settings.mihomo_path,
        &settings.log_level,
        enabled_apps,
        &module_hooks.interceptor_excludes,
        &module_hooks.block_inbound_interfaces,
        virtual_aliases,
    ))
    .unwrap_or_default()
}

fn compute_profile_signature(profile: &Profile) -> String {
    serde_json::to_string(&(
        &profile.id,
        &profile.protocol,
        &profile.server,
        profile.port,
        profile.supports_ipv6,
        &profile.extra_fields,
    ))
    .unwrap_or_default()
}

fn compute_ks_signature(
    app_rules: &[AppRule],
    module_hooks: &crate::modules::ModuleHooksSnapshot,
) -> String {
    let ks_rules: Vec<(&str, &AppTarget, bool, bool, bool)> = app_rules
        .iter()
        .filter(|r| r.kill_switch || r.kill_switch_persistent)
        .map(|r| {
            (
                r.id.as_str(),
                &r.target,
                r.enabled,
                r.kill_switch,
                r.kill_switch_persistent,
            )
        })
        .collect();
    serde_json::to_string(&(ks_rules, &module_hooks.block_inbound_interfaces)).unwrap_or_default()
}

fn compute_routing_signature(
    settings: &AppSettings,
    app_rules: &[AppRule],
    network_rules: &[NetworkRule],
    module_hooks: &crate::modules::ModuleHooksSnapshot,
    effective_bound_phys: Option<&str>,
) -> String {
    let tcp_only_ids: Vec<&str> = app_rules
        .iter()
        .filter(|r| r.enabled && r.tcp_only)
        .map(|r| r.id.as_str())
        .collect();
    let enabled_net_rules: Vec<(&RuleMatchType, &str, &crate::core::models::RuleAction)> =
        network_rules
            .iter()
            .filter(|r| r.enabled)
            .map(|r| (&r.match_type, r.value.as_str(), &r.action))
            .collect();
    serde_json::to_string(&(
        settings.ru_direct,
        settings.block_quic,
        settings.ipv6_policy,
        effective_bound_phys,
        tcp_only_ids,
        enabled_net_rules,
        &module_hooks.top_priority_direct_domains,
        &module_hooks.top_priority_dns_domains,
        &module_hooks.top_priority_direct_dns_servers,
    ))
    .unwrap_or_default()
}

fn build_physical_binding_warning(
    bind_physical_interface: bool,
    server: &str,
    effective_bound_phys: Option<&str>,
) -> Option<HealthWarning> {
    if bind_physical_interface && !is_loopback_server(server) && effective_bound_phys.is_none() {
        Some(HealthWarning {
            code: "PHYSICAL_ADAPTER_NOT_FOUND".to_string(),
            title: "Физический сетевой адаптер не обнаружен".to_string(),
            detail: "Привязка mihomo к физическому интерфейсу включена, но подходящий физический адаптер с рабочим IPv4 не найден — используется стандартная таблица маршрутизации Windows."
                .to_string(),
            severity: HealthSeverity::Warn,
        })
    } else {
        None
    }
}

fn make_ks_engage_failed_warning(detail: &str) -> HealthWarning {
    HealthWarning {
        code: "KILL_SWITCH_ENGAGE_FAILED".to_string(),
        title: "Kill-Switch не удалось активировать (возможна утечка трафика)".to_string(),
        detail: format!(
            "Не удалось применить блокировку WFP/Firewall для приложений с Kill-Switch ({detail}). Проверьте службу lark-service в Настройках."
        ),
        severity: HealthSeverity::Error,
    }
}

fn strip_app_rule_icons(rules: &[AppRule]) -> Arc<Vec<AppRule>> {
    Arc::new(
        rules
            .iter()
            .map(|r| {
                let mut light = r.clone();
                light.icon_data_url = None;
                light
            })
            .collect(),
    )
}

fn normalize_app_target_key(target: &AppTarget) -> String {
    let normalize_win_path = |s: &str| {
        s.trim()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_lowercase()
    };
    match target {
        AppTarget::ExactPath { path } => format!("exact:{}", normalize_win_path(path)),
        AppTarget::PathPrefix { prefix } => format!("prefix:{}", normalize_win_path(prefix)),
        other => serde_json::to_string(other)
            .unwrap_or_else(|_| format!("{other:?}"))
            .to_lowercase(),
    }
}

fn validate_profile_id(id: &str) -> AppResult<()> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed != id
        || matches!(trimmed, "." | "..")
        || trimmed.contains("..")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(AppError::Validation(format!(
            "Некорректный идентификатор профиля: '{id}'"
        )));
    }
    Ok(())
}

fn backup_corrupt_config_file(base_dir: &Path, candidate_names: &[&str]) -> Option<PathBuf> {
    let search_dirs = [
        base_dir.join("config"),
        base_dir.join("data"),
        base_dir.join("data").join("config"),
        base_dir.to_path_buf(),
    ];
    for dir in &search_dirs {
        for name in candidate_names {
            let src = dir.join(name);
            if src.is_file() {
                let bak = dir.join(format!("{name}.corrupt.bak"));
                if let Err(err) = std::fs::copy(&src, &bak) {
                    warn!(
                        "Could not copy corrupt config '{}' to '{}': {err}",
                        src.display(),
                        bak.display()
                    );
                    return None;
                }
                return Some(bak);
            }
        }
    }
    None
}

fn format_corrupt_backup_detail(
    default_name: &str,
    err: &AppError,
    backup_path: Option<&Path>,
) -> String {
    match backup_path.and_then(|p| p.file_name()).and_then(|n| n.to_str()) {
        Some(bak_name) => format!("{default_name} повреждён ({err}) — копия сохранена в {bak_name}"),
        None => format!("{default_name} повреждён ({err})"),
    }
}

fn non_empty_file_exists(path: &Path) -> bool {
    path.metadata().is_ok_and(|m| m.is_file() && m.len() > 0)
}

fn detect_geodb_in_dirs(dirs: &[PathBuf]) -> GeoDbStatus {
    let any_has = |name: &str| dirs.iter().any(|d| non_empty_file_exists(&d.join(name)));
    GeoDbStatus {
        has_geosite: any_has("geosite.dat"),
        has_mmdb: any_has("geoip.metadb") || any_has("Country.mmdb"),
        has_geoip_dat: any_has("geoip.dat"),
    }
}

fn detect_runtime_or_bin_geodb_status(
    storage: &PortableStorage,
    mihomo_bin: Option<&Path>,
) -> GeoDbStatus {
    let mut dirs = vec![storage.runtime_dir(), storage.bin_dir()];
    if let Some(parent) = mihomo_bin.and_then(Path::parent) {
        let p = parent.to_path_buf();
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    detect_geodb_in_dirs(&dirs)
}

fn build_mihomo_startup_error(
    wait_err: &AppError,
    exit_status: Option<std::process::ExitStatus>,
    recent_logs: &[String],
) -> AppError {
    let error_lines: Vec<&str> = recent_logs
        .iter()
        .map(String::as_str)
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("level=error")
                || lower.contains("level=fatal")
                || lower.contains("[stderr]")
                || lower.contains("error")
                || lower.contains("failed")
        })
        .collect();

    let excerpt: Vec<&str> = if !error_lines.is_empty() {
        error_lines
            .iter()
            .rev()
            .take(5)
            .rev()
            .copied()
            .collect()
    } else {
        recent_logs
            .iter()
            .rev()
            .take(5)
            .rev()
            .map(String::as_str)
            .collect()
    };

    let mut msg = match exit_status {
        Some(st) => format!("mihomo завершился при запуске ({st})"),
        None => wait_err.to_string(),
    };
    if !excerpt.is_empty() {
        msg.push_str(": ");
        msg.push_str(&excerpt.join(" | "));
    }
    AppError::Mihomo(msg)
}

fn pick_distinct_free_port(excluded: &[u16]) -> AppResult<u16> {
    for _ in 0..32 {
        let port = pick_free_local_port()?;
        if !excluded.contains(&port) {
            return Ok(port);
        }
    }
    Err(AppError::Mihomo(
        "Не удалось выделить свободный внутренний локальный порт для перехватчика".to_string(),
    ))
}

fn sync_geo_databases(mihomo_bin: &Path, storage: &PortableStorage) {
    const GEO_FILES: [&str; 4] = ["geosite.dat", "geoip.dat", "geoip.metadb", "Country.mmdb"];
    let runtime_dir = storage.runtime_dir();
    if std::fs::create_dir_all(&runtime_dir).is_err() {
        return;
    }

    let mut search_dirs = vec![storage.bin_dir()];
    if let Some(parent) = mihomo_bin.parent() {
        let p = parent.to_path_buf();
        if !search_dirs.contains(&p) {
            search_dirs.push(p);
        }
    }

    for file in GEO_FILES {
        let dest = runtime_dir.join(file);
        let dest_meta = dest.metadata().ok().filter(|m| m.is_file() && m.len() > 0);
        for dir in &search_dirs {
            let src = dir.join(file);
            let Ok(src_meta) = src.metadata() else {
                continue;
            };
            if !src_meta.is_file() || src_meta.len() == 0 {
                continue;
            }
            let up_to_date = dest_meta.as_ref().is_some_and(|dm| {
                dm.len() == src_meta.len()
                    && dm
                        .modified()
                        .ok()
                        .zip(src_meta.modified().ok())
                        .is_some_and(|(d_t, s_t)| d_t >= s_t)
            });
            if up_to_date {
                break;
            }
            if let Err(err) = std::fs::copy(&src, &dest) {
                warn!(
                    "Could not copy geo database '{}' to '{}': {err}",
                    src.display(),
                    dest.display()
                );
            }
            break;
        }
    }
}

async fn tcp_ping_server(server: &str, port: u16, bind_v4: Option<Ipv4Addr>) -> Option<u32> {
    let trimmed = server.trim().trim_matches(['[', ']']);
    if trimmed.is_empty() {
        return None;
    }

    // Fast path for loopback / literal IP without touching OS DNS.
    let target_ips: Vec<IpAddr> = if let Ok(ip) = trimmed.parse::<IpAddr>() {
        vec![ip]
    } else if trimmed.eq_ignore_ascii_case("localhost") || is_loopback_server(trimmed) {
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
    } else {
        // Never use OS `Dnscache` (`TcpStream::connect(&host)`) for non-loopback server domains
        // so pings never leak VPN server hostnames into local/ISP DNS.
        match resolve_hostname_via_doh_async(trimmed, bind_v4.map(IpAddr::V4), None).await {
            Ok(ips) if !ips.is_empty() => ips,
            _ => return None,
        }
    };

    let deadline = Duration::from_millis(u64::from(DELAY_TEST_TIMEOUT_MS));

    // When physical IPv4 binding is requested, probe IPv4 targets via a socket explicitly bound
    // to `bind_v4` (never falling back to an unbound IPv6 socket that could enter a VPN tunnel).
    if let Some(local_v4) = bind_v4 {
        let Some(target_v4) = target_ips.iter().find_map(|ip| match ip {
            IpAddr::V4(v4) => Some(*v4),
            IpAddr::V6(_) => None,
        }) else {
            return None;
        };
        let socket = tokio::net::TcpSocket::new_v4().ok()?;
        socket
            .bind(SocketAddr::new(IpAddr::V4(local_v4), 0))
            .ok()?;
        let start = std::time::Instant::now();
        return match tokio::time::timeout(
            deadline,
            socket.connect(SocketAddr::new(IpAddr::V4(target_v4), port)),
        )
        .await
        {
            Ok(Ok(_)) => Some(start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32),
            _ => None,
        };
    }

    let target_ip = target_ips
        .iter()
        .copied()
        .find(IpAddr::is_ipv4)
        .or_else(|| target_ips.first().copied())?;
    let start = std::time::Instant::now();
    match tokio::time::timeout(
        deadline,
        tokio::net::TcpStream::connect(SocketAddr::new(target_ip, port)),
    )
    .await
    {
        Ok(Ok(_)) => Some(start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32),
        _ => None,
    }
}

fn slugify_id(name: &str) -> String {
    let slug: String = name
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let trimmed = slug.trim_matches('-').to_string();
    if trimmed.is_empty() {
        format!("app-{}", &Uuid::new_v4().simple().to_string()[..8])
    } else {
        let suffix = &Uuid::new_v4().simple().to_string()[..4];
        format!("{trimmed}-{suffix}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_safe_profile_ids() {
        assert!(validate_profile_id("11111111-2222-3333-4444-555555555555").is_ok());
        assert!(validate_profile_id("node_1.prod").is_ok());
        assert!(validate_profile_id("").is_err());
        assert!(validate_profile_id("..").is_err());
        assert!(validate_profile_id("../escape").is_err());
        assert!(validate_profile_id("a..b").is_err());
        assert!(validate_profile_id("id with space").is_err());
    }

    #[test]
    fn normalizes_app_targets_case_insensitively_and_strips_icons() {
        let t1 = AppTarget::ExactPath {
            path: r"C:\Program Files\App\App.EXE".to_string(),
        };
        let t2 = AppTarget::ExactPath {
            path: "c:/program files/app/app.exe".to_string(),
        };
        assert_eq!(normalize_app_target_key(&t1), normalize_app_target_key(&t2));

        let p1 = AppTarget::PathPrefix {
            prefix: r"C:\Games\MyGame\".to_string(),
        };
        let p2 = AppTarget::PathPrefix {
            prefix: "c:/games/mygame".to_string(),
        };
        assert_eq!(normalize_app_target_key(&p1), normalize_app_target_key(&p2));

        let rules = vec![AppRule {
            id: "app-1".to_string(),
            display_name: "App".to_string(),
            target: t1,
            enabled: true,
            kill_switch: false,
            kill_switch_persistent: false,
            tcp_only: false,
            pinned: true,
            icon_data_url: Some("data:image/png;base64,AAAA".to_string()),
        }];
        let light = strip_app_rule_icons(&rules);
        assert!(light[0].icon_data_url.is_none());
        assert_eq!(light[0].id, "app-1");
    }

    #[test]
    fn backs_up_corrupt_config_and_detects_geodb_files() {
        let dir = std::env::temp_dir().join(format!("lark-orch-unit-{}", Uuid::new_v4()));
        let cfg_dir = dir.join("config");
        let bin_dir = dir.join("bin");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::create_dir_all(&bin_dir).unwrap();

        let corrupt_settings = cfg_dir.join("settings.json");
        std::fs::write(&corrupt_settings, "{corrupt json").unwrap();
        let bak = backup_corrupt_config_file(&dir, &["settings.json"]).unwrap();
        assert_eq!(bak.file_name().and_then(|s| s.to_str()), Some("settings.json.corrupt.bak"));
        assert_eq!(std::fs::read_to_string(&bak).unwrap(), "{corrupt json");

        let empty_geo = detect_geodb_in_dirs(std::slice::from_ref(&bin_dir));
        assert_eq!(
            empty_geo,
            GeoDbStatus {
                has_geosite: false,
                has_mmdb: false,
                has_geoip_dat: false,
            }
        );

        std::fs::write(bin_dir.join("geosite.dat"), b"geosite").unwrap();
        std::fs::write(bin_dir.join("geoip.dat"), b"geoip").unwrap();
        let dat_geo = detect_geodb_in_dirs(std::slice::from_ref(&bin_dir));
        assert_eq!(
            dat_geo,
            GeoDbStatus {
                has_geosite: true,
                has_mmdb: false,
                has_geoip_dat: true,
            }
        );

        // Runtime-only detection must stay empty until GeoDB files are actually synced into runtime_dir.
        let runtime_dir = dir.join("runtime");
        std::fs::create_dir_all(&runtime_dir).unwrap();
        assert_eq!(
            detect_geodb_in_dirs(std::slice::from_ref(&runtime_dir)),
            GeoDbStatus {
                has_geosite: false,
                has_mmdb: false,
                has_geoip_dat: false,
            }
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
