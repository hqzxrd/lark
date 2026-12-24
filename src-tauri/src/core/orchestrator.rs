use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use futures_util::stream::{self, StreamExt};
use tokio::sync::{Mutex as AsyncMutex, RwLock};
use tokio::task::JoinHandle;
use tracing::{info, warn};
use uuid::Uuid;

use crate::core::config_generator::{
    generate_mihomo_config, validate_and_normalize_ipv4_cidr, validate_and_normalize_ipv6_cidr,
    MihomoConfigInput,
};
use crate::core::error::{AppError, AppResult};
use crate::core::models::{
    AppRule, AppSettings, AppTarget, ConnectionState, EnrichedConnection, HealthSeverity,
    HealthWarning, NetworkRule, Profile, RuleMatchType, RunningProcessInfo, RuntimeStatus,
    ServiceStatus, TrafficSample, UdpDiagnosticsReport,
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
    disable_windows_system_proxy, disable_windows_udp_offload_elevated, find_tcp_port_owner,
    is_windows_udp_offload_enabled, read_windows_system_proxy, run_udp_diagnostics,
};
use crate::infra::processes::{
    extract_icon_data_url, list_running_processes, normalize_target_for_path,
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
    proxy_name_map: HashMap<String, String>,
    traffic_stream: Option<MihomoStreamHandle>,
    connections_stream: Option<MihomoStreamHandle>,
    watchdog: Option<JoinHandle<()>>,
    latency_poller: Option<JoinHandle<()>>,
    interceptor_state: InterceptorState,
    kill_switch_blocked: bool,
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
    storage: PortableStorage,
    service_client: ServiceClient,
    interceptor: Arc<dyn AppInterceptor>,
    kill_switch: KillSwitchManager,
    modules: Arc<ModuleRegistry>,
    /// Serializes `connect()`, `disconnect()`, and `shutdown()` to prevent concurrent
    /// `mihomo.exe` spawns or overlapping Kill-Switch/interceptor transitions.
    lifecycle_lock: Arc<AsyncMutex<()>>,
    data: Arc<RwLock<OrchestratorData>>,
    live: Arc<RwLock<LiveRuntime>>,
    /// Lock-free / contention-free caches for synchronous Tauri tray & close callbacks.
    profile_summaries_cache: std::sync::RwLock<Vec<(String, String)>>,
    minimize_to_tray_cache: AtomicBool,
    last_service_connected: AtomicBool,
    /// Monotonic generation counter for coalescing rapid rule/settings toggles into one background reload.
    reload_generation: Arc<AtomicU64>,
    /// Short-TTL cache for `netsh int udp show global` so rapid `get_status()` calls never
    /// spawn `netsh.exe` repeatedly during connect/disconnect/UI interactions.
    udp_offload_cache: Arc<StdMutex<Option<(Instant, bool)>>>,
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

        let mut settings = storage.load_settings().unwrap_or_default();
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
        let app_rules = storage.load_app_rules().unwrap_or_default();
        let network_rules = storage.load_network_rules().unwrap_or_default();

        // Probe mihomo version passively on startup if binary is already available.
        let (mihomo_version, mihomo_meets_min) = resolve_mihomo_binary(&settings, &storage)
            .ok()
            .and_then(|bin| probe_version(&bin).ok())
            .map(|(v, ok)| (Some(v), ok))
            .unwrap_or((None, true));

        let interceptor: Arc<dyn AppInterceptor> =
            Arc::new(ProxiFyreInterceptor::new(service_client.clone()));
        let kill_switch = KillSwitchManager::new(service_client.clone());

        let initial_summaries: Vec<(String, String)> = profiles
            .iter()
            .map(|p| (p.id.clone(), p.name.clone()))
            .collect();
        let initial_minimize = settings.minimize_to_tray;

        let live = LiveRuntime {
            mihomo_version,
            mihomo_meets_min_version: mihomo_meets_min,
            interceptor_state: InterceptorState::default(),
            ..LiveRuntime::default()
        };

        let orchestrator = Arc::new(Self {
            storage,
            service_client,
            interceptor,
            kill_switch,
            modules,
            lifecycle_lock: Arc::new(AsyncMutex::new(())),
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
            minimize_to_tray_cache: AtomicBool::new(initial_minimize),
            last_service_connected: AtomicBool::new(false),
            reload_generation: Arc::new(AtomicU64::new(0)),
            udp_offload_cache: Arc::new(StdMutex::new(None)),
            event_sink: Arc::new(RwLock::new(None)),
        });

        Ok(orchestrator)
    }

    pub async fn set_event_sink(&self, sink: Arc<dyn RuntimeEventSink>) {
        let mut guard = self.event_sink.write().await;
        *guard = Some(sink);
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
        let status = {
            let data = self.data.read().await;
            let live = self.live.read().await;
            let active_profile = data
                .settings
                .active_profile_id
                .as_deref()
                .and_then(|id| data.profiles.iter().find(|p| p.id == id));
            RuntimeStatus {
                state: live.connection_state,
                active_profile_id: active_profile.map(|p| p.id.clone()),
                active_profile_name: active_profile.map(|p| p.name.clone()),
                active_protocol: active_profile.map(|p| p.protocol.clone()),
                mihomo_version: live.mihomo_version.clone(),
                mihomo_running: live.mihomo_process.is_some(),
                interceptor_active: live.interceptor_state.active,
                proxifyre_version: live.interceptor_state.version.clone(),
                service_connected: self.last_service_connected.load(Ordering::Relaxed)
                    || live.interceptor_state.active,
                kill_switch_active: live.kill_switch_blocked,
                standard_port: data.settings.standard_port,
                strict_port: data.settings.strict_port,
                portable_dir: self.storage.base_dir().display().to_string(),
                portable_writable: data.portable_writable,
                warnings: live.interceptor_state.warnings.clone(),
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

    /// Schedules a debounced, coalesced background reload when VPN is active so rapid UI
    /// toggles (e.g. enabling 5 apps in a row) return in <2ms and trigger ONE reload.
    fn schedule_background_reload(self: &Arc<Self>, debounce_ms: u64, reconcile_ks_when_idle: bool) {
        let generation = self.reload_generation.fetch_add(1, Ordering::SeqCst) + 1;
        let this = Arc::clone(self);

        tokio::spawn(async move {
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
        // Snapshot state under short locks, then DROP all locks before any blocking SCM / Named Pipe I/O.
        let (
            active_profile_id,
            active_profile_name,
            active_protocol,
            standard_port,
            strict_port,
            portable_writable,
            portable_warning,
            has_enabled_apps,
            has_kill_switch_rules,
            proxifyre_exe,
            connection_state,
            mihomo_version,
            mihomo_meets_min_version,
            mihomo_running,
            live_interceptor_version,
            live_runtime_warnings,
            kill_switch_blocked,
            last_error,
        ) = {
            let data = self.data.read().await;
            let mut live = self.live.write().await;

            let active_profile = data
                .settings
                .active_profile_id
                .as_deref()
                .and_then(|id| data.profiles.iter().find(|p| p.id == id));

            let mihomo_running = live
                .mihomo_process
                .as_mut()
                .map(|p| p.is_running())
                .unwrap_or(false);

            let proxifyre_exe =
                crate::infra::interceptor::proxifyre::resolve_proxifyre_exe_path(&data.settings);

            // Preserve runtime-specific warnings (e.g. APP_TARGET_UNRESOLVED, INTERCEPTOR_DEGRADED);
            // SCM-derived warnings are recomputed freshly below from `svc_status`.
            let runtime_warnings: Vec<HealthWarning> = live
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

            (
                active_profile.map(|p| p.id.clone()),
                active_profile.map(|p| p.name.clone()),
                active_profile.map(|p| p.protocol.clone()),
                data.settings.standard_port,
                data.settings.strict_port,
                data.portable_writable,
                data.portable_warning.clone(),
                data.app_rules.iter().any(|r| r.enabled),
                KillSwitchManager::has_kill_switch_rules(&data.app_rules),
                proxifyre_exe,
                live.connection_state,
                live.mihomo_version.clone(),
                live.mihomo_meets_min_version,
                mihomo_running,
                live.interceptor_state.version.clone(),
                runtime_warnings,
                live.kill_switch_blocked,
                live.last_error.clone(),
            )
        };

        // Run blocking Win32 SCM / Named Pipe / PE version / system proxy / UDP offload queries on the blocking pool.
        let svc_client = self.service_client.clone();
        let pf_exe_for_query = proxifyre_exe.clone();
        let check_udp_offload = has_enabled_apps;
        let isolated_test = is_isolated_test_mode();
        let udp_cache = Arc::clone(&self.udp_offload_cache);
        let (svc_status, pe_version, active_system_proxy, udp_offload_enabled) =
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
                (status, pe_ver, sys_proxy, udp_offload)
            })
            .await
            .unwrap_or_else(|_| (ServiceStatus::default(), None, None, false));

        let proxifyre_version = svc_status
            .proxifyre_version
            .clone()
            .or(pe_version)
            .or(live_interceptor_version);
        let interceptor_active = svc_status.proxifyre_running && svc_status.ndisrd_running;

        let mut warnings: Vec<HealthWarning> = Vec::new();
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
    async fn reconnect_if_active(self: &Arc<Self>) -> AppResult<bool> {
        let _lifecycle_guard = self.lifecycle_lock.lock().await;
        let is_active = matches!(
            self.live.read().await.connection_state,
            ConnectionState::Connected | ConnectionState::Connecting | ConnectionState::Degraded
        );
        if !is_active {
            return Ok(false);
        }
        self.connect_locked().await?;
        Ok(true)
    }

    async fn connect_locked(self: &Arc<Self>) -> AppResult<RuntimeStatus> {
        let (settings, profiles, app_rules, network_rules, profile) = {
            let mut data = self.data.write().await;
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

            if data.settings.active_profile_id.as_deref() != Some(chosen.id.as_str()) {
                data.settings.active_profile_id = Some(chosen.id.clone());
                let _ = self.storage.save_settings(&data.settings);
            }

            (
                data.settings.clone(),
                data.profiles.clone(),
                data.app_rules.clone(),
                data.network_rules.clone(),
                chosen,
            )
        };

        // Module pre-connect safety check (e.g. Full Tunnel / route collision guards) on blocking pool.
        let modules_for_validate = Arc::clone(&self.modules);
        let profile_for_validate = profile.clone();
        let validate_res = tokio::task::spawn_blocking(move || {
            modules_for_validate.validate_before_connect(&profile_for_validate)
        })
        .await
        .map_err(|e| AppError::ModuleBlocked(format!("Module pre-connect check failed: {e}")))?;

        if let Err(err) = validate_res {
            self.record_connect_error(&err).await;
            return Err(err);
        }

        let modules_for_hooks = Arc::clone(&self.modules);
        let module_hooks = tokio::task::spawn_blocking(move || modules_for_hooks.collect_hooks())
            .await
            .unwrap_or_default();

        {
            let mut live = self.live.write().await;
            live.connection_state = ConnectionState::Connecting;
            live.last_error = None;
        }
        self.emit_transition_status().await;

        // Fail-closed: engage dynamic Kill-Switch block while transitioning, or clear any stale
        // Kill-Switch blocks when no Kill-Switch rules remain active.
        let has_ks = KillSwitchManager::has_kill_switch_rules(&app_rules);
        if has_ks {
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
                warn!("Could not engage pre-connect Kill-Switch block: {err}");
            } else {
                self.live.write().await.kill_switch_blocked = true;
            }
        } else {
            let was_blocked = self.live.read().await.kill_switch_blocked;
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
                    self.live.write().await.kill_switch_blocked = false;
                }
                Ok(Err(err)) if was_blocked => {
                    warn!("Could not release stale Kill-Switch block on connect: {err}");
                }
                _ => {
                    if !was_blocked {
                        self.live.write().await.kill_switch_blocked = false;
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
            Some(pair) if settings.mihomo_path.is_none() => pair,
            _ => {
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

        let mut generated = match generate_mihomo_config(&MihomoConfigInput {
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
        }) {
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
                let storage_for_geo = self.storage.clone();
                let config_dir_for_spawn = config_dir.clone();
                let config_file_for_spawn = config_file.clone();
                let log_file_for_spawn = log_file.clone();

                let mut candidate_proc = match tokio::task::spawn_blocking(move || {
                    sync_geo_databases(&bin_for_spawn, &storage_for_geo);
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
                            if let Ok(minimal_cfg) = generate_mihomo_config(&MihomoConfigInput {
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
                            }) {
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
                        if has_ks {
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
                                ks_still_blocked = true;
                                last_error = Some(err.to_string());
                            }
                        }
                    } else {
                        final_state = ConnectionState::Degraded;
                        ks_still_blocked = has_ks;
                    }
                }
                Err(err) => {
                    warn!("Per-app interceptor activation degraded: {err}");
                    final_state = ConnectionState::Degraded;
                    ks_still_blocked = has_ks;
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
        }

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

        let data_for_conn = self.data.clone();
        let sink_conn = self.event_sink.clone();
        let live_conn = self.live.clone();
        let connections_stream = client.spawn_connections_stream(
            move || {
                data_for_conn
                    .try_read()
                    .map(|d| d.app_rules.clone())
                    .unwrap_or_default()
            },
            move |snapshot| {
                let traffic_update = if let Ok(mut live_guard) = live_conn.try_write() {
                    live_guard.last_connections = snapshot.connections.clone();
                    live_guard.last_traffic.total_upload = snapshot.total_upload;
                    live_guard.last_traffic.total_download = snapshot.total_download;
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
        let watchdog = self.spawn_watchdog();
        let latency_poller = self.spawn_latency_poller(profile.id.clone(), sibling_profile_ids);

        {
            let mut live = self.live.write().await;
            live.connection_state = final_state;
            live.mihomo_process = Some(proc_handle);
            live.mihomo_client = Some(client);
            live.mihomo_version = Some(version);
            live.mihomo_meets_min_version = meets_min;
            live.session_auth_password = Some(session_password);
            live.proxy_name_map = generated.profile_proxy_names;
            live.traffic_stream = Some(traffic_stream);
            live.connections_stream = Some(connections_stream);
            live.watchdog = Some(watchdog);
            live.latency_poller = Some(latency_poller);
            live.interceptor_state = interceptor_state;
            live.kill_switch_blocked = ks_still_blocked;
            live.last_mihomo_logs.clear();
            live.last_error = last_error;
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

        let (settings, app_rules) = {
            let data = self.data.read().await;
            (data.settings.clone(), data.app_rules.clone())
        };
        let modules_hooks = Arc::clone(&self.modules);
        let module_hooks = tokio::task::spawn_blocking(move || modules_hooks.collect_hooks())
            .await
            .unwrap_or_default();

        self.stop_streams_and_process().await;

        // Re-engage fail-closed WFP block for Kill-Switch apps before stopping interceptor.
        let mut ks_blocked = false;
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
            } else {
                ks_blocked = true;
            }
        }

        let interceptor = Arc::clone(&self.interceptor);
        let settings_stop = settings.clone();
        if let Ok(Err(err)) = tokio::task::spawn_blocking(move || interceptor.stop(&settings_stop)).await {
            warn!("Interceptor stop warning: {err}");
        }

        let modules_disc = Arc::clone(&self.modules);
        let _ = tokio::task::spawn_blocking(move || modules_disc.notify_disconnected()).await;

        {
            let mut live = self.live.write().await;
            live.connection_state = ConnectionState::Disconnected;
            live.interceptor_state.active = false;
            live.kill_switch_blocked = ks_blocked;
            live.session_auth_password = None;
            live.proxy_name_map.clear();
            live.last_connections.clear();
            live.last_traffic = TrafficSample::default();
            live.last_error = None;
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
        self.reload_generation.fetch_add(1, Ordering::SeqCst);
        let _lifecycle_guard = self.lifecycle_lock.lock().await;

        let (settings, app_rules) = {
            let data = self.data.read().await;
            (data.settings.clone(), data.app_rules.clone())
        };
        let modules_hooks = Arc::clone(&self.modules);
        let module_hooks = tokio::task::spawn_blocking(move || modules_hooks.collect_hooks())
            .await
            .unwrap_or_default();

        self.stop_streams_and_process().await;

        // Apply persistent Kill-Switch policy BEFORE stopping ProxiFyre so persistent-KS apps
        // never have a fail-open leak window on exit.
        let interceptor = Arc::clone(&self.interceptor);
        let ks = self.kill_switch.clone();
        let modules_shutdown = Arc::clone(&self.modules);
        let _ = tokio::task::spawn_blocking(move || {
            if let Err(err) = ks.apply_shutdown_policy(&app_rules, &settings, &module_hooks) {
                warn!("Shutdown Kill-Switch policy error: {err}");
            }
            let _ = interceptor.stop(&settings);
            modules_shutdown.notify_disconnected();
            modules_shutdown.notify_shutdown();
        })
        .await;
    }

    pub async fn switch_profile(self: &Arc<Self>, profile_id: &str) -> AppResult<RuntimeStatus> {
        self.reload_generation.fetch_add(1, Ordering::SeqCst);
        let _lifecycle_guard = self.lifecycle_lock.lock().await;

        let (target_profile, is_active) = {
            let data = self.data.read().await;
            let found = data
                .profiles
                .iter()
                .find(|p| p.id == profile_id)
                .cloned()
                .ok_or_else(|| {
                    AppError::NotFound(format!("Профиль '{profile_id}' не найден"))
                })?;
            let active = matches!(
                self.live.read().await.connection_state,
                ConnectionState::Connected | ConnectionState::Connecting | ConnectionState::Degraded
            );
            (found, active)
        };

        // When already connected, validate the target profile BEFORE mutating active_profile_id
        // or disturbing the healthy connection (e.g. optional module route collision refusal).
        if is_active {
            let modules_validate = Arc::clone(&self.modules);
            let prof_validate = target_profile.clone();
            tokio::task::spawn_blocking(move || {
                modules_validate.validate_before_connect(&prof_validate)
            })
            .await
            .map_err(|e| AppError::ModuleBlocked(format!("Module pre-switch check failed: {e}")))??;
        }

        let transitioning_to_new = {
            let mut data = self.data.write().await;
            data.settings.active_profile_id = Some(profile_id.to_string());
            self.storage.save_settings(&data.settings)?;
            if is_active {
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
            } else {
                false
            }
        };
        if transitioning_to_new {
            self.emit_transition_status().await;
        }

        if is_active {
            let res = self.connect_locked().await;
            self.emit_applying(false).await;
            res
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
                sink.on_applying_changed(false);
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
        {
            let mut data = self.data.write().await;
            for profile in &parsed {
                self.storage.save_profile(profile)?;
                data.profiles.push(profile.clone());
            }
            if data.settings.active_profile_id.is_none() {
                if let Some(first) = parsed.first() {
                    data.settings.active_profile_id = Some(first.id.clone());
                    self.storage.save_settings(&data.settings)?;
                }
            }
            self.update_profile_summaries_cache(&data.profiles);
        }
        self.emit_status().await;
        Ok(parsed)
    }

    pub async fn save_profile(self: &Arc<Self>, mut profile: Profile) -> AppResult<Profile> {
        if profile.id.trim().is_empty() {
            profile.id = Uuid::new_v4().to_string();
        }
        profile.updated_at = chrono::Utc::now().to_rfc3339();
        self.storage.save_profile(&profile)?;

        let is_active_profile = {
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
        self.storage.delete_profile(profile_id)?;
        let (was_active, need_disconnect) = {
            let mut data = self.data.write().await;
            data.profiles.retain(|p| p.id != profile_id);
            self.update_profile_summaries_cache(&data.profiles);
            let was_active = data.settings.active_profile_id.as_deref() == Some(profile_id);
            if was_active {
                data.settings.active_profile_id = data.profiles.first().map(|p| p.id.clone());
                self.storage.save_settings(&data.settings)?;
            }
            let active_conn = matches!(
                self.live.read().await.connection_state,
                ConnectionState::Connected
                    | ConnectionState::Connecting
                    | ConnectionState::Degraded
            );
            (was_active, was_active && active_conn)
        };
        if need_disconnect {
            if let Err(err) = self.disconnect().await {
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
                Err(AppError::NotFound(_)) => tcp_ping_server(&profile.server, profile.port).await,
                Err(_) => None,
            }
        } else {
            tcp_ping_server(&profile.server, profile.port).await
        };

        self.record_profile_latency(profile_id, latency).await;
        Ok(latency)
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
    /// to raw TCP ping. Returns `false` if `mihomo` is no longer running.
    async fn probe_loaded_profile_delay(&self, profile_id: &str) -> bool {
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
            return false;
        }
        let Some(c) = client else {
            return false;
        };
        let Some(proxy_name) = allocated_name else {
            return true;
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
            return false;
        }

        self.record_profile_latency(profile_id, latency).await;
        true
    }

    fn spawn_latency_poller(
        self: &Arc<Self>,
        active_profile_id: String,
        sibling_profile_ids: Vec<String>,
    ) -> JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            tokio::time::sleep(AUTO_PING_INITIAL_DELAY).await;

            // Measure the active server immediately so the Dashboard shows live RTT right away.
            if !this.probe_loaded_profile_delay(&active_profile_id).await {
                return;
            }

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
                if !this.probe_loaded_profile_delay(&active_profile_id).await {
                    break;
                }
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
            let mut data = self.data.write().await;
            if let Some(existing) = data.app_rules.iter_mut().find(|r| r.id == rule.id) {
                *existing = rule.clone();
            } else {
                data.app_rules.push(rule.clone());
            }
            self.storage.save_app_rules(&data.app_rules)?;
        }

        self.schedule_background_reload(250, true);
        Ok(rule)
    }

    pub async fn delete_app_rule(self: &Arc<Self>, app_id: &str) -> AppResult<()> {
        {
            let mut data = self.data.write().await;
            data.app_rules.retain(|r| r.id != app_id);
            self.storage.save_app_rules(&data.app_rules)?;
        }
        self.schedule_background_reload(250, true);
        Ok(())
    }

    /// Reconciles WFP / persistent Kill-Switch blocks whenever app rules are edited or deleted
    /// while VPN is disconnected so disabled/deleted Kill-Switch apps are never left permanently blocked.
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

        if has_ks && was_blocked {
            let res = tokio::task::spawn_blocking(move || {
                ks.engage_block(&app_rules, &settings, &hooks)
            })
            .await;
            if let Ok(Err(err)) = res {
                warn!("Disconnected Kill-Switch reconcile warning: {err}");
            }
        } else if has_persistent {
            let res = tokio::task::spawn_blocking(move || {
                ks.apply_shutdown_policy(&app_rules, &settings, &hooks)
            })
            .await;
            match res {
                Ok(Ok(())) => {
                    self.live.write().await.kill_switch_blocked = true;
                }
                Ok(Err(err)) => warn!("Disconnected persistent Kill-Switch sync warning: {err}"),
                Err(err) => warn!("Disconnected persistent Kill-Switch worker error: {err}"),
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
                    self.live.write().await.kill_switch_blocked = false;
                }
                Ok(Err(err)) if was_blocked => {
                    warn!("Disconnected Kill-Switch release warning: {err}");
                }
                Err(err) if was_blocked => {
                    warn!("Disconnected Kill-Switch release worker error: {err}");
                }
                _ => {
                    if !was_blocked {
                        self.live.write().await.kill_switch_blocked = false;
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
            _ => {}
        }
        rule.value = trimmed.to_string();
        if rule.id.trim().is_empty() {
            rule.id = Uuid::new_v4().to_string();
        }

        {
            let mut data = self.data.write().await;
            if let Some(existing) = data.network_rules.iter_mut().find(|r| r.id == rule.id) {
                *existing = rule.clone();
            } else {
                data.network_rules.push(rule.clone());
            }
            self.storage.save_network_rules(&data.network_rules)?;
        }

        self.schedule_background_reload(120, false);
        Ok(rule)
    }

    pub async fn delete_network_rule(self: &Arc<Self>, rule_id: &str) -> AppResult<()> {
        {
            let mut data = self.data.write().await;
            data.network_rules.retain(|r| r.id != rule_id);
            self.storage.save_network_rules(&data.network_rules)?;
        }
        self.schedule_background_reload(120, false);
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
            let mut data = self.data.write().await;
            // Always preserve backend-authoritative `active_profile_id` so stale frontend state
            // (e.g. after tray switch, import, or delete) can never wipe or revert the active server.
            settings.active_profile_id = data.settings.active_profile_id.clone();

            let routing_changed = data.settings.ru_direct != settings.ru_direct
                || data.settings.ipv6_policy != settings.ipv6_policy
                || data.settings.block_quic != settings.block_quic
                || data.settings.standard_port != settings.standard_port
                || data.settings.strict_port != settings.strict_port
                || data.settings.log_level != settings.log_level
                || data.settings.mihomo_path != settings.mihomo_path
                || data.settings.proxifyre_dir != settings.proxifyre_dir;

            self.storage.save_settings(&settings)?;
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
                self.schedule_background_reload(120, false);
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
            let rules = self.data.read().await.app_rules.clone();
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
        let (mihomo_ver, proxy_port) = {
            let live = self.live.read().await;
            let connected = matches!(
                live.connection_state,
                ConnectionState::Connected | ConnectionState::Degraded
            );
            let port = if connected {
                Some(self.data.read().await.settings.standard_port)
            } else {
                None
            };
            (live.mihomo_version.clone(), port)
        };
        let svc_status = self.get_service_status().await;
        let proxifyre_ver = svc_status.proxifyre_version.clone();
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
        let was_connected = matches!(
            self.live.read().await.connection_state,
            ConnectionState::Connected | ConnectionState::Degraded
        );

        let (settings, app_rules) = {
            let data = self.data.read().await;
            (data.settings.clone(), data.app_rules.clone())
        };

        // Preserve Kill-Switch fail-closed posture while briefly stopping mihomo for binary swap.
        if was_connected && KillSwitchManager::has_kill_switch_rules(&app_rules) {
            let modules_hooks = Arc::clone(&self.modules);
            let hooks = tokio::task::spawn_blocking(move || modules_hooks.collect_hooks())
                .await
                .unwrap_or_default();
            let ks = self.kill_switch.clone();
            let rules_c = app_rules.clone();
            let settings_c = settings.clone();
            let _ = tokio::task::spawn_blocking(move || ks.engage_block(&rules_c, &settings_c, &hooks))
                .await;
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
            let mut data = self.data.write().await;
            if data.settings.mihomo_path.is_some() {
                data.settings.mihomo_path = None;
                let _ = self.storage.save_settings(&data.settings);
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
        let was_connected = matches!(
            self.live.read().await.connection_state,
            ConnectionState::Connected | ConnectionState::Degraded
        );
        let (settings, app_rules) = {
            let data = self.data.read().await;
            (data.settings.clone(), data.app_rules.clone())
        };
        let has_apps = app_rules.iter().any(|r| r.enabled);

        // Pause watchdog BEFORE stopping ProxiFyre so it cannot falsely flag Degraded mid-upgrade.
        if let Some(watchdog) = self.live.write().await.watchdog.take() {
            watchdog.abort();
        }

        // Preserve Kill-Switch fail-closed posture BEFORE stopping ProxiFyreService so KS apps
        // have zero leak window while the elevated installer runs.
        if was_connected && KillSwitchManager::has_kill_switch_rules(&app_rules) {
            let modules_hooks = Arc::clone(&self.modules);
            let hooks = tokio::task::spawn_blocking(move || modules_hooks.collect_hooks())
                .await
                .unwrap_or_default();
            let ks = self.kill_switch.clone();
            let rules_c = app_rules.clone();
            let settings_c = settings.clone();
            if let Ok(Ok(())) =
                tokio::task::spawn_blocking(move || ks.engage_block(&rules_c, &settings_c, &hooks))
                    .await
            {
                self.live.write().await.kill_switch_blocked = true;
            }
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
                    let wd = self.spawn_watchdog();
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
                let wd = self.spawn_watchdog();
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
            self.reconnect_if_active().await?;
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

    async fn record_connect_error(&self, err: &AppError) {
        // Ensure no half-started mihomo or ProxiFyreService remains running pointing at a dead port
        // (which would blackhole intercepted apps while UI reports Error/Disconnected).
        self.stop_streams_and_process().await;

        let (settings, app_rules) = {
            let data = self.data.read().await;
            (data.settings.clone(), data.app_rules.clone())
        };
        let has_ks = KillSwitchManager::has_kill_switch_rules(&app_rules);
        let mut ks_blocked = self.live.read().await.kill_switch_blocked;
        if has_ks && !ks_blocked {
            let modules_hooks = Arc::clone(&self.modules);
            let hooks = tokio::task::spawn_blocking(move || modules_hooks.collect_hooks())
                .await
                .unwrap_or_default();
            let ks = self.kill_switch.clone();
            let settings_ks = settings.clone();
            if let Ok(Ok(())) = tokio::task::spawn_blocking(move || {
                ks.engage_block(&app_rules, &settings_ks, &hooks)
            })
            .await
            {
                ks_blocked = true;
            }
        }

        let interceptor = Arc::clone(&self.interceptor);
        let settings_stop = settings.clone();
        let _ = tokio::task::spawn_blocking(move || interceptor.stop(&settings_stop)).await;

        {
            let mut live = self.live.write().await;
            live.connection_state = ConnectionState::Error;
            live.interceptor_state.active = false;
            live.kill_switch_blocked = ks_blocked;
            live.last_error = Some(err.to_string());
        }
        self.emit_status().await;
    }

    async fn stop_streams_and_process(&self) {
        // Extract handles under a brief lock, then drop `live` BEFORE blocking process teardown.
        let (watchdog, latency_poller, traffic_stream, connections_stream, proc) = {
            let mut live = self.live.write().await;
            let watchdog = live.watchdog.take();
            let latency_poller = live.latency_poller.take();
            let traffic_stream = live.traffic_stream.take();
            let connections_stream = live.connections_stream.take();
            live.mihomo_client = None;
            live.proxy_name_map.clear();
            live.last_connections.clear();
            live.last_traffic = TrafficSample::default();
            let proc = live.mihomo_process.take();
            if let Some(ref p) = proc {
                live.last_mihomo_logs = p.recent_logs();
            }
            (watchdog, latency_poller, traffic_stream, connections_stream, proc)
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
        if let Some(mut proc) = proc {
            let _ = tokio::task::spawn_blocking(move || proc.stop()).await;
        }
        if let Some(sink) = self.event_sink.read().await.clone() {
            sink.on_connections_updated(&[]);
            sink.on_traffic_sample(&TrafficSample::default());
        }
    }

    fn spawn_watchdog(self: &Arc<Self>) -> JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(3));
            interval.tick().await;
            let mut reported_interceptor_degraded = false;

            loop {
                interval.tick().await;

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

                let interceptor_healthy = if has_apps {
                    let interceptor = Arc::clone(&this.interceptor);
                    let settings_clone = settings.clone();
                    tokio::task::spawn_blocking(move || {
                        let st = interceptor.status(&settings_clone);
                        st.active && st.driver_running
                    })
                    .await
                    .unwrap_or(false)
                } else {
                    true
                };

                if !mihomo_alive {
                    warn!("Watchdog detected mihomo process exit");
                    let mut ks_ok = false;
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
                            Ok(Err(e)) => warn!("Watchdog Kill-Switch engage failed: {e}"),
                            Err(e) => warn!("Watchdog Kill-Switch worker error: {e}"),
                        }
                    }
                    // Stop ProxiFyre so non-KS apps are not blackholed against the dead loopback port.
                    let interceptor = Arc::clone(&this.interceptor);
                    let settings_stop = settings.clone();
                    let _ = tokio::task::spawn_blocking(move || interceptor.stop(&settings_stop))
                        .await;

                    let (latency_poller, traffic_stream, connections_stream) = {
                        let mut live = this.live.write().await;
                        if let Some(ref p) = live.mihomo_process {
                            live.last_mihomo_logs = p.recent_logs();
                        }
                        live.mihomo_process = None;
                        live.mihomo_client = None;
                        let lp = live.latency_poller.take();
                        let ts = live.traffic_stream.take();
                        let cs = live.connections_stream.take();
                        live.last_connections.clear();
                        live.last_traffic = TrafficSample::default();
                        live.interceptor_state.active = false;
                        live.connection_state = ConnectionState::Error;
                        live.kill_switch_blocked = ks_ok;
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
                                Ok(Err(e)) => warn!("Watchdog Kill-Switch engage failed: {e}"),
                                Err(e) => warn!("Watchdog Kill-Switch worker error: {e}"),
                            }
                        }
                        {
                            let mut live = this.live.write().await;
                            live.connection_state = ConnectionState::Degraded;
                            live.interceptor_state.active = false;
                            if has_ks {
                                live.kill_switch_blocked = ks_ok;
                            }
                            live.last_error = Some(
                                "Перехватчик ProxiFyre или драйвер ndisrd остановлен".to_string(),
                            );
                        }
                        this.emit_status().await;
                    }
                } else {
                    reported_interceptor_degraded = false;
                }
            }
        })
    }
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

async fn tcp_ping_server(server: &str, port: u16) -> Option<u32> {
    let trimmed = server.trim();
    let addr = if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    };
    let start = std::time::Instant::now();
    match tokio::time::timeout(
        Duration::from_millis(u64::from(DELAY_TEST_TIMEOUT_MS)),
        tokio::net::TcpStream::connect(&addr),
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
