use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use lark_core::config_generator::ProtectedDnsMode;
use lark_core::error::{AppError, AppResult};
use lark_core::models::{AppSettings, Profile, ProfileId, RuntimeStatus, TrafficSample};
use lark_core::session::{
    physical_binding_warning, ActiveSession, ProtectedDnsState, SessionHealth, ShieldState, TeardownTrigger,
};
use tracing::{info, warn};

use crate::infra::interceptor::InterceptorState;
use crate::services::blocking::{run_blocking, run_blocking_logged};
use crate::services::config::mihomo_probe::MihomoVersionSnapshot;
use crate::services::config::{probe_mihomo_binary_version, SessionInputs};
use crate::services::tunnel::adapters::ResolvedSessionHooks;
use crate::services::tunnel::controller::TunnelController;
use crate::services::tunnel::protection::ProtectionScope;
use crate::services::tunnel::shared::LifecycleGuard;
use crate::services::tunnel::shield::InterceptorApplyMode;
use crate::services::tunnel::state::{ActiveSessionHandles, SessionPorts};
use crate::services::tunnel::teardown::run_teardown;
use crate::services::tunnel::{adapters, latency, mihomo_session, protected_dns};

impl TunnelController {
    pub(super) async fn connect_cold(
        &self,
        _lock: &LifecycleGuard,
        inputs: SessionInputs,
        initial_shield: ShieldState,
    ) -> AppResult<RuntimeStatus> {
        self.shared.live.abort_watchdog().await;

        if let Err(err) = adapters::validate_profile(
            &self.shared.modules,
            &inputs.profile,
            &inputs.profiles,
            "Module pre-connect check failed",
        )
        .await
        {
            let previous_protected_dns = self.shared.live.is_protected_dns_active().await;
            let hooks = self.shared.collect_hooks().await;
            let scope = ProtectionScope::from_inputs(&inputs, &hooks);
            self.record_error(_lock, &err, true, previous_protected_dns, initial_shield, &scope)
                .await;
            return Err(err);
        }

        let resolved_hooks = adapters::resolve_hooks(&self.shared.modules, &inputs).await;
        let scope = ProtectionScope::from_inputs(&inputs, &resolved_hooks.module_hooks);
        self.restart_cold(_lock, inputs, resolved_hooks, scope, initial_shield)
            .await
    }

    // Cold transitions reuse hooks and adapters captured at the start under the same lifecycle lock.
    pub(super) async fn restart_cold(
        &self,
        _lock: &LifecycleGuard,
        inputs: SessionInputs,
        resolved_hooks: ResolvedSessionHooks,
        scope: ProtectionScope,
        initial_shield: ShieldState,
    ) -> AppResult<RuntimeStatus> {
        self.shared.live.abort_watchdog().await;
        if let Some(physical_alias) = resolved_hooks.binding.physical.as_deref() {
            info!("Binding mihomo outbound & DIRECT-PHYS to physical adapter '{physical_alias}'");
        }
        let previous_protected_dns = self.shared.live.is_protected_dns_active().await;
        let begin = self.shared.live.begin_connect().await;
        self.shared.status.emit_transition_status().await;

        let shield = self
            .engage_shield(_lock, &scope, begin, previous_protected_dns, initial_shield)
            .await?;

        // Keep the new shield engaged while previous session handles are torn down.
        let detached_previous = self.shared.live.detach_previous().await;
        run_teardown(
            _lock,
            &self.shared,
            TeardownTrigger::ColdRestartPrevious,
            &scope,
            previous_protected_dns,
            detached_previous,
        )
        .await;

        match self.launch_cold(_lock, inputs, resolved_hooks, &scope, shield).await {
            Ok(status) => Ok(status),
            Err(err) => {
                // Every pre-launch/spawn failure crosses one fail-closed rollback boundary;
                // `previous_protected_dns` is already cleared by the teardown above.
                self.record_error(_lock, &err, true, false, shield, &scope).await;
                Err(err)
            }
        }
    }

    async fn launch_cold(
        &self,
        _lock: &LifecycleGuard,
        inputs: SessionInputs,
        resolved_hooks: ResolvedSessionHooks,
        scope: &ProtectionScope,
        shield: ShieldState,
    ) -> AppResult<RuntimeStatus> {
        mihomo_session::verify_ports(&inputs.settings).await?;

        let (enable_protected_dns, initial_dns_warning) =
            protected_dns::preflight(self.shared.service_supervisor.client(), inputs.settings.protected_dns).await;
        mihomo_session::clear_stale_proxy().await;

        let binary_path = mihomo_session::resolve_binary(&inputs.settings, self.shared.config.storage()).await?;
        let probed_version = self.resolve_version(&binary_path).await;
        let ports = self.allocate_ports(&inputs.settings).await?;

        let geo_db_status = mihomo_session::sync_geodb(self.shared.config.storage(), &binary_path).await;
        let protected_dns_mode = ProtectedDnsMode::from_enabled(enable_protected_dns);
        let generate = |external_profiles| {
            mihomo_session::generate_config(
                &inputs,
                &resolved_hooks.module_hooks,
                &ports,
                geo_db_status,
                protected_dns_mode,
                external_profiles,
            )
        };
        let generated = generate(&inputs.profiles)?;

        let (process, client, applied_config) =
            mihomo_session::launch_mihomo(self.shared.config.storage(), &binary_path, &ports, generated, || {
                generate(&[]).ok()
            })
            .await?;

        info!(
            "mihomo core ready (version {}, profile '{}', API port {})",
            probed_version
                .as_ref()
                .and_then(|snapshot| snapshot.version.as_deref())
                .unwrap_or("unknown"),
            inputs.profile.name,
            ports.api_port
        );

        let startup_logs = process.recent_logs();
        let protected_dns = if !inputs.settings.protected_dns {
            ProtectedDnsState::Disabled
        } else {
            protected_dns::activate(
                self.shared.service_supervisor.client(),
                self.shared.dirty_state_path(),
                &startup_logs,
                enable_protected_dns,
                initial_dns_warning,
            )
            .await
        };

        let apply_outcome = self
            .apply_protection(_lock, scope, &ports, shield, InterceptorApplyMode::Connect)
            .await;

        self.shared.live.set_traffic(TrafficSample::default()).await;
        let runtime_handle = self.shared.runtime_handle();
        let (traffic_stream, connections_stream) = mihomo_session::spawn_streams(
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
        self.notify_connected(&inputs.profile).await;
        let sibling_profile_ids = sibling_profiles(&inputs, Some(&handles.proxy_name_map));
        let session = ActiveSession {
            profile_id: inputs.profile.id.clone(),
            mihomo_binary_path: binary_path,
            configured_standard_port: inputs.settings.standard_port,
            configured_strict_port: inputs.settings.strict_port,
            protected_dns,
            signatures: adapters::compute_signatures(&inputs, &resolved_hooks),
            kill_switch_target_warnings: self
                .shared
                .protection
                .target_warnings(scope.has_kill_switch(), scope)
                .await,
            physical_binding_warning: physical_binding_warning(
                inputs.settings.bind_physical_interface,
                &inputs.profile.server,
                resolved_hooks.binding.physical.as_deref(),
            ),
            bound_physical_interface: resolved_hooks.binding.physical,
            bound_virtual_interfaces: resolved_hooks.binding.virtual_aliases,
            health: apply_outcome.health,
            kill_switch_warning: None,
            last_error: apply_outcome.last_error,
            handles,
        };
        Ok(self
            .commit_cold(
                _lock,
                probed_version,
                session,
                apply_outcome.interceptor_state,
                scope.has_enabled_apps(),
                sibling_profile_ids,
            )
            .await)
    }

    pub(super) async fn notify_connected(&self, profile: &Profile) {
        let modules = Arc::clone(&self.shared.modules);
        let profile = profile.clone();
        let _ = run_blocking_logged("Module connect notification", move || {
            modules.notify_connected(&profile);
        })
        .await;
    }

    async fn commit_cold(
        &self,
        _lock: &LifecycleGuard,
        probed_version: Option<MihomoVersionSnapshot>,
        session: ActiveSession<ActiveSessionHandles>,
        interceptor_state: InterceptorState,
        has_enabled_apps: bool,
        sibling_profile_ids: Vec<ProfileId>,
    ) -> RuntimeStatus {
        let profile_id = session.profile_id.clone();
        let is_degraded = matches!(session.health, SessionHealth::Degraded { .. });
        if let Some(snapshot) = probed_version {
            self.shared
                .mihomo_version_cache
                .set(snapshot.version, snapshot.meets_min_version);
        }
        let detached = self.shared.live.commit(session, interceptor_state).await;
        if let Some(old_handles) = detached {
            mihomo_session::stop(old_handles).await;
        }

        self.respawn_watchdog(_lock, has_enabled_apps && is_degraded).await;
        let poller = latency::spawn_poller(self.shared.clone(), profile_id, sibling_profile_ids);
        self.shared.live.replace_poller(poller).await;
        self.shared.status.emit_status().await
    }

    async fn resolve_version(&self, binary_path: &Path) -> Option<MihomoVersionSnapshot> {
        let cached = self.shared.mihomo_version_cache.snapshot();
        if cached.version.is_some() {
            return Some(cached);
        }
        let Some((version, meets_min_version)) = probe_mihomo_binary_version(binary_path.to_path_buf()).await else {
            warn!(
                "Could not probe mihomo binary version for '{}'; leaving version cache empty",
                binary_path.display()
            );
            return None;
        };
        Some(MihomoVersionSnapshot {
            version: Some(version),
            meets_min_version,
        })
    }

    async fn allocate_ports(&self, settings: &AppSettings) -> AppResult<SessionPorts> {
        let settings_clone = settings.clone();
        run_blocking(
            |err| AppError::Mihomo(format!("Port allocation worker failed: {err}")),
            move || mihomo_session::allocate_ports(&settings_clone),
        )
        .await
    }
}

pub(super) fn sibling_profiles(
    inputs: &SessionInputs,
    proxy_name_map: Option<&HashMap<String, String>>,
) -> Vec<ProfileId> {
    inputs
        .profiles
        .iter()
        .filter(|profile| {
            profile.id != inputs.profile.id && proxy_name_map.is_some_and(|map| map.contains_key(profile.id.as_str()))
        })
        .map(|profile| profile.id.clone())
        .collect()
}
