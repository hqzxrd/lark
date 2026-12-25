//! Cold tunnel launch and shared session commit tail (`finalize_session_tail`).
//!
//! Resolves `mihomo`, allocates ports, spawns live streams, engages pre-connect protection,
//! and commits both cold connects and hot-reloads into `LiveRuntime`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lark_core::config_generator::{GeneratedMihomoConfig, ProtectedDnsMode};
use lark_core::diagnostics::Warning;
use lark_core::error::{AppError, AppResult};
use lark_core::models::ids::ProfileId;
use lark_core::models::{AppSettings, RuntimeStatus, TrafficSample};
use lark_core::session::{
    physical_binding_warning, ActiveSession, HotReloadPlan, ProtectedDnsState, SessionHealth, SessionSignatures,
    ShieldState, TeardownTrigger,
};
use tracing::{info, warn};

use crate::infra::interceptor::InterceptorState;
use crate::infra::mihomo::{MihomoClient, MihomoProcess};
use crate::services::blocking::run_blocking;
use crate::services::config::{probe_mihomo_binary_version, SessionInputs};
use crate::services::tunnel::adapters::{
    collect_hooks_and_adapters, compute_signatures, validate_profile_with_modules, PhysicalBindingLogMode,
    ResolvedSessionHooks,
};
use crate::services::tunnel::latency;
use crate::services::tunnel::mihomo_session::{
    allocate_session_ports, clear_stale_loopback_system_proxy, generate_session_config, launch_mihomo,
    resolve_mihomo_binary_async, spawn_live_streams, stop_mihomo_handles, sync_and_detect_runtime_geodb,
    verify_connect_proxy_ports_free, MihomoLaunchSpec,
};
use crate::services::tunnel::protected_dns::{activate_protected_dns_nrpt, preflight_protected_dns};
use crate::services::tunnel::protection::ProtectionOps;
use crate::services::tunnel::shared::TunnelShared;
use crate::services::tunnel::shield::{InterceptorApplyMode, InterceptorApplyOutcome, ShieldCoordinator};
use crate::services::tunnel::state::{ActiveSessionHandles, HotReloadCommit, SessionPorts};
use crate::services::tunnel::teardown::run_teardown;

struct LaunchedColdSession {
    binary_path: PathBuf,
    probed_version: Option<(String, bool)>,
    ports: SessionPorts,
    process: MihomoProcess,
    client: MihomoClient,
    applied_config: GeneratedMihomoConfig,
    enable_protected_dns: bool,
    initial_dns_warning: Option<Warning>,
}

pub(super) enum SessionCommitKind {
    ColdConnect {
        binary_path: PathBuf,
        probed_version: Option<(String, bool)>,
        handles: Box<ActiveSessionHandles>,
        protected_dns: ProtectedDnsState,
    },
    HotReload {
        hot_plan: HotReloadPlan,
        proxy_name_map: Option<HashMap<String, String>>,
        interceptor_state: Option<InterceptorState>,
    },
}

/// Coordinates cold `mihomo` tunnel launches and the shared post-apply commit tail.
#[derive(Clone)]
pub(super) struct SessionLauncher {
    shared: TunnelShared,
    shield: ShieldCoordinator,
}

impl SessionLauncher {
    pub(super) fn new(shared: TunnelShared, shield: ShieldCoordinator) -> Self {
        Self { shared, shield }
    }

    pub(super) async fn cold_connect_locked(
        &self,
        inputs: SessionInputs,
        initial_shield: ShieldState,
    ) -> AppResult<RuntimeStatus> {
        self.shared.live.abort_watchdog().await;
        let previous_protected_dns = self.shared.live.is_protected_dns_active().await;

        if let Err(err) = validate_profile_with_modules(
            &self.shared.modules,
            &inputs.profile,
            &inputs.profiles,
            "Module pre-connect check failed",
        )
        .await
        {
            self.shield
                .record_connect_error(&err, true, previous_protected_dns, initial_shield)
                .await;
            return Err(err);
        }

        let resolved_hooks = collect_hooks_and_adapters(
            &self.shared.modules,
            &inputs.settings,
            &inputs.profile,
            &inputs.app_rules,
            PhysicalBindingLogMode::LogSummary,
        )
        .await;

        let begin = self.shared.live.begin_connect().await;
        self.shared.status.emit_transition_status().await;

        let shield = self
            .shield
            .engage_pre_connect(
                &inputs,
                begin,
                previous_protected_dns,
                initial_shield,
                &resolved_hooks.module_hooks,
            )
            .await?;

        // Detach and tear down any prior active session cleanly before launching a fresh instance.
        let detached_previous = self.shared.live.detach_previous_for_restart().await;
        run_teardown(
            &self.shared,
            TeardownTrigger::ColdRestartPrevious,
            &inputs.settings,
            &inputs.app_rules,
            &resolved_hooks.module_hooks,
            previous_protected_dns,
            detached_previous,
        )
        .await;

        let launched = match self.launch_cold_session(&inputs, &resolved_hooks).await {
            Ok(launched) => launched,
            Err(err) => {
                // Single fail-closed rollback boundary for every pre-launch/spawn failure;
                // `previous_protected_dns` is already cleared by the teardown above.
                self.shield.record_connect_error(&err, true, false, shield).await;
                return Err(err);
            }
        };

        let LaunchedColdSession {
            binary_path,
            probed_version,
            ports,
            process,
            client,
            applied_config,
            enable_protected_dns,
            initial_dns_warning,
        } = launched;

        info!(
            "mihomo core ready (version {}, profile '{}', API port {})",
            probed_version
                .as_ref()
                .map_or("unknown", |(version, _)| version.as_str()),
            inputs.profile.name,
            ports.api_port
        );

        let startup_logs = process.recent_logs();
        let (protected_dns_active, protected_dns_warning) = if enable_protected_dns {
            activate_protected_dns_nrpt(
                self.shared.service_supervisor.client(),
                self.shared.dirty_state_path(),
                &startup_logs,
                initial_dns_warning,
            )
            .await
        } else {
            (false, initial_dns_warning)
        };
        let protected_dns = if !inputs.settings.protected_dns {
            ProtectedDnsState::Disabled
        } else if protected_dns_active {
            ProtectedDnsState::Active { upstream_down: false }
        } else {
            ProtectedDnsState::FailedToStart {
                warning: protected_dns_warning,
            }
        };

        let apply_outcome = self
            .shield
            .apply_and_reconcile(
                &inputs.app_rules,
                &inputs.settings,
                &resolved_hooks.module_hooks,
                &ports,
                shield,
                InterceptorApplyMode::Connect,
            )
            .await;

        self.shared.live.set_last_traffic(TrafficSample::default()).await;
        let runtime_handle = self.shared.try_runtime_handle();
        let (traffic_stream, connections_stream) = spawn_live_streams(
            &client,
            Arc::clone(&self.shared.live),
            Arc::clone(&self.shared.config),
            Arc::clone(&self.shared.event_sink),
            runtime_handle,
        );

        let handles = ActiveSessionHandles {
            process,
            client,
            ports,
            proxy_name_map: applied_config.profile_proxy_names,
            traffic_stream,
            connections_stream,
            latency_poller: None,
        };
        let signatures = compute_signatures(&inputs, &resolved_hooks);

        let status = self
            .finalize_session_tail(
                inputs,
                resolved_hooks,
                signatures,
                apply_outcome,
                SessionCommitKind::ColdConnect {
                    binary_path,
                    probed_version,
                    handles: Box::new(handles),
                    protected_dns,
                },
            )
            .await;
        Ok(status)
    }

    async fn launch_cold_session(
        &self,
        inputs: &SessionInputs,
        resolved_hooks: &ResolvedSessionHooks,
    ) -> AppResult<LaunchedColdSession> {
        verify_connect_proxy_ports_free(&inputs.settings).await?;

        let (enable_protected_dns, initial_dns_warning) =
            preflight_protected_dns(self.shared.service_supervisor.client(), inputs.settings.protected_dns).await;
        clear_stale_loopback_system_proxy().await;

        let binary_path = resolve_mihomo_binary_async(&inputs.settings, self.shared.config.storage()).await?;
        let probed_version = self.resolve_mihomo_version_cached(&binary_path).await;
        let ports = self.allocate_ports(&inputs.settings).await?;

        let geo_db_status = sync_and_detect_runtime_geodb(self.shared.config.storage(), &binary_path).await;
        let protected_dns_mode = ProtectedDnsMode::from_enabled(enable_protected_dns);
        let generated = generate_session_config(
            inputs,
            &resolved_hooks.module_hooks,
            &ports,
            geo_db_status,
            protected_dns_mode,
            &inputs.profiles,
        )?;

        let (process, client, applied_config) = launch_mihomo(
            MihomoLaunchSpec {
                storage: self.shared.config.storage(),
                inputs,
                module_hooks: &resolved_hooks.module_hooks,
                binary_path: &binary_path,
                ports: &ports,
                geo_db_status,
                protected_dns_mode,
            },
            generated,
        )
        .await?;

        Ok(LaunchedColdSession {
            binary_path,
            probed_version,
            ports,
            process,
            client,
            applied_config,
            enable_protected_dns,
            initial_dns_warning,
        })
    }

    /// Unified post-apply commit step shared by cold connect and hot-reload.
    pub(super) async fn finalize_session_tail(
        &self,
        inputs: SessionInputs,
        resolved_hooks: ResolvedSessionHooks,
        signatures: SessionSignatures,
        apply_outcome: InterceptorApplyOutcome,
        kind: SessionCommitKind,
    ) -> RuntimeStatus {
        let has_enabled_apps = inputs.app_rules.iter().any(|rule| rule.enabled);
        let has_kill_switch = ProtectionOps::has_kill_switch_rules(&inputs.app_rules);

        let modules_connected = Arc::clone(&self.shared.modules);
        let profile_connected = inputs.profile.clone();
        if let Err(err) = tokio::task::spawn_blocking(move || {
            modules_connected.notify_connected(&profile_connected);
        })
        .await
        {
            warn!("Module connect notification worker failed: {err}");
        }

        let active_proxy_names = match &kind {
            SessionCommitKind::ColdConnect { handles, .. } => Some(&handles.proxy_name_map),
            SessionCommitKind::HotReload { proxy_name_map, .. } => proxy_name_map.as_ref(),
        };
        let sibling_profile_ids: Vec<ProfileId> = inputs
            .profiles
            .iter()
            .filter(|profile| {
                profile.id != inputs.profile.id
                    && active_proxy_names.is_some_and(|map| map.contains_key(profile.id.as_str()))
            })
            .map(|profile| profile.id.clone())
            .collect();

        let target_warnings: Vec<Warning> = self
            .shared
            .protection
            .inspect_target_warnings(
                has_kill_switch,
                &inputs.app_rules,
                &inputs.settings,
                &resolved_hooks.module_hooks,
            )
            .await;

        let binding_warning = physical_binding_warning(
            inputs.settings.bind_physical_interface,
            &inputs.profile.server,
            resolved_hooks.bound_physical_interface.as_deref(),
        );
        let is_degraded = matches!(apply_outcome.health, SessionHealth::Degraded { .. });
        let profile_id = inputs.profile.id.clone();

        let (spawn_watchdog_flag, spawn_poller_flag) = match kind {
            SessionCommitKind::ColdConnect {
                binary_path,
                probed_version,
                handles,
                protected_dns,
            } => {
                let session = ActiveSession {
                    profile_id: profile_id.clone(),
                    mihomo_binary_path: binary_path,
                    configured_standard_port: inputs.settings.standard_port,
                    configured_strict_port: inputs.settings.strict_port,
                    protected_dns,
                    bound_physical_interface: resolved_hooks.bound_physical_interface,
                    physical_binding_warning: binding_warning,
                    bound_virtual_interfaces: resolved_hooks.virtual_interface_aliases,
                    signatures,
                    health: apply_outcome.health,
                    kill_switch_warning: None,
                    kill_switch_target_warnings: target_warnings,
                    last_error: apply_outcome.last_error,
                    handles: *handles,
                };
                if let Some((version, meets_min_version)) = probed_version {
                    self.shared.mihomo_version_cache.set(Some(version), meets_min_version);
                }
                let detached = self
                    .shared
                    .live
                    .commit_active(session, apply_outcome.interceptor_state)
                    .await;
                if let Some(old_handles) = detached {
                    stop_mihomo_handles(old_handles).await;
                }
                (true, true)
            }
            SessionCommitKind::HotReload {
                hot_plan,
                proxy_name_map,
                interceptor_state,
            } => {
                self.shared
                    .live
                    .commit_hot_reload(HotReloadCommit {
                        profile_id: profile_id.clone(),
                        proxy_name_map,
                        bound_physical_interface: resolved_hooks.bound_physical_interface,
                        physical_binding_warning: binding_warning,
                        bound_virtual_interfaces: resolved_hooks.virtual_interface_aliases,
                        signatures,
                        kill_switch_target_warnings: target_warnings,
                        health: apply_outcome.health,
                        last_error: apply_outcome.last_error,
                        restart_latency_poller: hot_plan.restart_latency_poller,
                        interceptor_state,
                    })
                    .await;
                (hot_plan.restart_watchdog, hot_plan.restart_latency_poller)
            }
        };

        if spawn_watchdog_flag {
            self.shield.respawn_watchdog(has_enabled_apps && is_degraded).await;
        }
        if spawn_poller_flag {
            let poller = latency::spawn_latency_poller(self.shared.clone(), profile_id, sibling_profile_ids);
            self.shared.live.replace_latency_poller(poller).await;
        }

        self.shared.status.emit_status().await
    }

    async fn resolve_mihomo_version_cached(&self, binary_path: &Path) -> Option<(String, bool)> {
        let cached = self.shared.mihomo_version_cache.snapshot();
        if let Some(version) = cached.version {
            return Some((version, cached.meets_min_version));
        }
        let probed = probe_mihomo_binary_version(binary_path.to_path_buf()).await;
        if probed.is_none() {
            warn!(
                "Could not probe mihomo binary version for '{}'; leaving version cache empty",
                binary_path.display()
            );
        }
        probed
    }

    async fn allocate_ports(&self, settings: &AppSettings) -> AppResult<SessionPorts> {
        let settings_clone = settings.clone();
        run_blocking(
            |err| AppError::Mihomo(format!("Port allocation worker failed: {err}")),
            move || allocate_session_ports(&settings_clone),
        )
        .await
    }
}
