//! Single owner of live VPN tunnel runtime state wrapped around `lark_core::session::TunnelPhase`.
//!
//! All mutable fields stay private behind one async `RwLock` and mutate only through narrow
//! transition methods so invalid phase combinations and lock-order hazards stay unrepresentable.

use std::collections::HashMap;

use lark_core::diagnostics::{AppErrorPayload, Warning};
use lark_core::models::{ConnectionState, ProfileId, TrafficSample};
use lark_core::session::{
    plan_transition, ActiveSession, DegradedReason, DesiredSession, ProtectedDnsState, SessionHealth,
    SessionSignatures, ShieldState, TransitionPlan, TransitionTrigger, TunnelPhase,
};
use tokio::sync::RwLock;
use tokio::task::JoinHandle;

use crate::infra::interceptor::InterceptorState;
use crate::infra::mihomo::{MihomoClient, MihomoProcess, MihomoStreamHandle};

/// Ephemeral local ports and credentials allocated for a single `mihomo` session.
#[derive(Clone)]
pub(crate) struct SessionPorts {
    pub api_port: u16,
    pub app_standard_port: u16,
    pub app_strict_port: u16,
    pub api_secret: String,
    pub session_password: String,
}

/// Process, API client, and streaming task handles owned by one live `mihomo` session.
pub(crate) struct ActiveSessionHandles {
    pub process: MihomoProcess,
    pub client: MihomoClient,
    pub ports: SessionPorts,
    pub proxy_name_map: HashMap<String, String>,
    pub traffic_stream: Option<MihomoStreamHandle>,
    pub connections_stream: Option<MihomoStreamHandle>,
    pub latency_poller: Option<JoinHandle<()>>,
}

impl ActiveSessionHandles {
    pub(crate) fn stop_handles(&mut self) {
        if let Some(handle) = self.latency_poller.take() {
            handle.abort();
        }
        if let Some(mut stream) = self.traffic_stream.take() {
            stream.stop();
        }
        if let Some(mut stream) = self.connections_stream.take() {
            stream.stop();
        }
    }

    pub(crate) fn replace_latency_poller(&mut self, handle: JoinHandle<()>) {
        if let Some(old) = self.latency_poller.replace(handle) {
            old.abort();
        }
    }
}

impl Drop for ActiveSessionHandles {
    fn drop(&mut self) {
        self.stop_handles();
    }
}

/// Outcome of transitioning [`LiveRuntime`] into `Connecting`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BeginConnectOutcome {
    pub previous_state: ConnectionState,
    pub was_already_active: bool,
}

/// Snapshot of handles and protection flags for the currently active session.
pub(crate) struct ActiveSessionContext {
    pub client: MihomoClient,
    pub ports: SessionPorts,
    pub protected_dns_active: bool,
    pub kill_switch_blocked: bool,
}

/// Explicit state recorded when transitioning [`LiveRuntime`] to `Disconnected`.
pub(crate) struct DisconnectOutcome {
    pub kill_switch_blocked: bool,
    pub kill_switch_warning: Option<Warning>,
    pub error_override: Option<AppErrorPayload>,
}

/// Domain fields applied atomically to the active session after a hot-reload succeeds.
pub(crate) struct HotReloadCommit {
    pub profile_id: ProfileId,
    pub proxy_name_map: Option<HashMap<String, String>>,
    pub bound_physical_interface: Option<String>,
    pub physical_binding_warning: Option<Warning>,
    pub bound_virtual_interfaces: Vec<String>,
    pub signatures: SessionSignatures,
    pub kill_switch_target_warnings: Vec<Warning>,
    pub health: SessionHealth,
    pub last_error: Option<AppErrorPayload>,
    pub restart_latency_poller: bool,
    pub interceptor_state: Option<InterceptorState>,
}

/// Live `mihomo` API client and allocated proxy name for a profile, if currently running.
pub(crate) struct LiveProxyTarget {
    pub client: MihomoClient,
    pub proxy_name: Option<String>,
}

/// Point-in-time view extracted from [`LiveRuntime`] for status evaluation.
pub(crate) struct LiveStatusView {
    pub connection_state: ConnectionState,
    pub active_session_profile_id: Option<ProfileId>,
    pub mihomo_running: bool,
    pub interceptor_active: bool,
    pub interceptor_version: Option<String>,
    pub kill_switch_blocked: bool,
    pub runtime_warnings: Vec<Warning>,
    pub last_error: Option<AppErrorPayload>,
}

#[derive(Default)]
struct RuntimeInner {
    phase: TunnelPhase<ActiveSessionHandles>,
    watchdog: Option<JoinHandle<()>>,
    interceptor_state: InterceptorState,
    last_traffic: TrafficSample,
    last_mihomo_logs: Vec<String>,
}

/// Encapsulated owner of live tunnel state, background handles, and recent diagnostics.
pub(crate) struct LiveRuntime {
    inner: RwLock<RuntimeInner>,
    startup_warnings: Vec<Warning>,
}

impl LiveRuntime {
    pub(crate) fn new(startup_warnings: Vec<Warning>) -> Self {
        Self {
            inner: RwLock::new(RuntimeInner::default()),
            startup_warnings,
        }
    }

    pub(crate) fn startup_warnings(&self) -> &[Warning] {
        &self.startup_warnings
    }

    pub(crate) async fn connection_state(&self) -> ConnectionState {
        self.inner.read().await.phase.connection_state()
    }

    pub(crate) async fn is_active(&self) -> bool {
        self.connection_state().await.is_active()
    }

    pub(crate) async fn needs_service_recovery(&self) -> bool {
        self.inner.read().await.phase.needs_service_recovery()
    }

    pub(crate) async fn is_active_session_for(&self, profile_id: &ProfileId) -> bool {
        let inner = self.inner.read().await;
        inner.phase.connection_state().is_active()
            && current_session(&inner.phase).is_some_and(|session| &session.profile_id == profile_id)
    }

    pub(crate) async fn is_running_and_alive(&self) -> bool {
        let mut inner = self.inner.write().await;
        match &mut inner.phase {
            TunnelPhase::Active(session) => session.handles.process.is_running(),
            TunnelPhase::Disconnected { .. } | TunnelPhase::Error { .. } | TunnelPhase::Connecting { .. } => false,
        }
    }

    pub(crate) async fn mihomo_client(&self) -> Option<MihomoClient> {
        let inner = self.inner.read().await;
        current_session(&inner.phase).map(|session| session.handles.client.clone())
    }

    pub(crate) async fn live_proxy_target(&self, profile_id: &ProfileId) -> Option<LiveProxyTarget> {
        let inner = self.inner.read().await;
        if !inner.phase.connection_state().is_running() {
            return None;
        }
        let session = inner.phase.active_session()?;
        Some(LiveProxyTarget {
            client: session.handles.client.clone(),
            proxy_name: session.handles.proxy_name_map.get(profile_id.as_str()).cloned(),
        })
    }

    pub(crate) async fn is_protected_dns_active(&self) -> bool {
        self.inner
            .read()
            .await
            .phase
            .active_session()
            .is_some_and(|session| session.protected_dns.is_active())
    }

    pub(crate) async fn is_kill_switch_blocked(&self) -> bool {
        self.inner.read().await.phase.is_kill_switch_blocked()
    }

    pub(crate) async fn recent_logs(&self) -> Vec<String> {
        let inner = self.inner.read().await;
        match current_session(&inner.phase) {
            Some(session) => session.handles.process.recent_logs(),
            None => inner.last_mihomo_logs.clone(),
        }
    }

    pub(crate) async fn set_last_traffic(&self, sample: TrafficSample) {
        self.inner.write().await.last_traffic = sample;
    }

    pub(crate) async fn abort_watchdog(&self) {
        if let Some(handle) = self.inner.write().await.watchdog.take() {
            handle.abort();
        }
    }

    pub(crate) async fn replace_watchdog(&self, handle: JoinHandle<()>) {
        if let Some(old) = self.inner.write().await.watchdog.replace(handle) {
            old.abort();
        }
    }

    pub(crate) async fn replace_latency_poller(&self, handle: JoinHandle<()>) {
        let mut inner = self.inner.write().await;
        if let Some(session) = inner.phase.active_session_mut() {
            session.handles.replace_latency_poller(handle);
        } else {
            handle.abort();
        }
    }

    pub(crate) async fn clear_idle_error(&self) {
        let mut inner = self.inner.write().await;
        if matches!(inner.phase, TunnelPhase::Error { .. }) {
            let previous_phase = std::mem::take(&mut inner.phase);
            if let TunnelPhase::Error {
                kill_switch_blocked,
                kill_switch_warning,
                kill_switch_target_warnings,
                ..
            } = previous_phase
            {
                inner.phase = TunnelPhase::Disconnected {
                    kill_switch_blocked,
                    kill_switch_warning,
                    kill_switch_target_warnings,
                    last_error: None,
                };
            }
        }
    }

    pub(crate) async fn begin_connect(&self) -> BeginConnectOutcome {
        let mut inner = self.inner.write().await;
        let previous_state = inner.phase.connection_state();
        let phase = std::mem::take(&mut inner.phase);
        let (next_phase, was_already_active) = phase.begin_connect();
        inner.phase = next_phase;
        BeginConnectOutcome {
            previous_state,
            was_already_active,
        }
    }

    pub(crate) async fn set_connecting_shield(&self, shield: ShieldState, kill_switch_warning: Option<Warning>) {
        let mut inner = self.inner.write().await;
        if let TunnelPhase::Connecting {
            shield: current_shield,
            kill_switch_warning: current_warning,
            ..
        } = &mut inner.phase
        {
            *current_shield = shield;
            *current_warning = kill_switch_warning;
        }
    }

    pub(crate) async fn rollback_shield_failure(
        &self,
        error: AppErrorPayload,
        kill_switch_blocked: bool,
        kill_switch_warning: Option<Warning>,
    ) -> (bool, ConnectionState) {
        let mut inner = self.inner.write().await;
        let previous_still_alive = match &mut inner.phase {
            TunnelPhase::Connecting {
                previous: Some(previous),
                ..
            } => previous.handles.process.is_running(),
            _ => false,
        };
        let phase = std::mem::take(&mut inner.phase);
        let (next_phase, detached) =
            phase.rollback_shield_failure(error, kill_switch_blocked, kill_switch_warning, previous_still_alive);
        let preserved_live_session = matches!(next_phase, TunnelPhase::Active(_));
        let resulting_state = next_phase.connection_state();
        if let Some(ref dead_previous) = detached {
            record_detached_session(&mut inner, dead_previous);
        }
        inner.phase = next_phase;
        drop(inner);
        if let Some(mut dead_previous) = detached {
            dead_previous.handles.stop_handles();
        }
        (preserved_live_session, resulting_state)
    }

    pub(crate) async fn detach_previous_for_restart(&self) -> Option<ActiveSessionHandles> {
        let mut inner = self.inner.write().await;
        let detached = match &mut inner.phase {
            TunnelPhase::Connecting { previous, .. } => previous.take().map(|session| *session),
            _ => None,
        }?;
        record_detached_session(&mut inner, &detached);
        Some(detached.handles)
    }

    pub(crate) async fn commit_active(
        &self,
        session: ActiveSession<ActiveSessionHandles>,
        interceptor_state: InterceptorState,
    ) -> Option<ActiveSessionHandles> {
        let mut inner = self.inner.write().await;
        inner.interceptor_state = interceptor_state;
        let phase = std::mem::take(&mut inner.phase);
        let (next_phase, detached) = phase.commit_active(session);
        inner.phase = next_phase;
        if let Some(previous) = detached {
            record_detached_session(&mut inner, &previous);
            return Some(previous.handles);
        }
        None
    }

    pub(crate) async fn record_reload_shield_failure(
        &self,
        error: AppErrorPayload,
        kill_switch_warning: Option<Warning>,
    ) {
        let mut inner = self.inner.write().await;
        if let Some(session) = inner.phase.active_session_mut() {
            session.last_error = Some(error);
            if kill_switch_warning.is_some() {
                session.kill_switch_warning = kill_switch_warning;
            }
        }
    }

    pub(crate) async fn commit_hot_reload(&self, commit: HotReloadCommit) {
        let mut inner = self.inner.write().await;
        if let Some(state) = commit.interceptor_state {
            inner.interceptor_state = state;
        }
        if let Some(session) = inner.phase.active_session_mut() {
            session.profile_id = commit.profile_id;
            if let Some(proxy_name_map) = commit.proxy_name_map {
                session.handles.proxy_name_map = proxy_name_map;
            }
            session.bound_physical_interface = commit.bound_physical_interface;
            session.physical_binding_warning = commit.physical_binding_warning;
            session.bound_virtual_interfaces = commit.bound_virtual_interfaces;
            session.signatures = commit.signatures;
            session.kill_switch_target_warnings = commit.kill_switch_target_warnings;
            session.health = commit.health;
            session.kill_switch_warning = None;
            session.last_error = commit.last_error;
            if commit.restart_latency_poller {
                if let ProtectedDnsState::Active { upstream_down } = &mut session.protected_dns {
                    *upstream_down = false;
                }
                if let Some(old_poller) = session.handles.latency_poller.take() {
                    old_poller.abort();
                }
            }
        }
    }

    pub(crate) async fn set_interceptor_state(&self, state: InterceptorState) {
        self.inner.write().await.interceptor_state = state;
    }

    pub(crate) async fn mark_degraded(
        &self,
        reason: DegradedReason,
        kill_switch_blocked: bool,
        kill_switch_warning: Option<Warning>,
        last_error: Option<AppErrorPayload>,
        interceptor_state: Option<InterceptorState>,
    ) -> bool {
        let mut inner = self.inner.write().await;
        if let Some(state) = interceptor_state {
            inner.interceptor_state = state;
        }
        inner
            .phase
            .mark_degraded(reason, kill_switch_blocked, kill_switch_warning, last_error)
    }

    pub(crate) async fn recover_healthy(&self, interceptor_state: Option<InterceptorState>) -> bool {
        let mut inner = self.inner.write().await;
        if let Some(state) = interceptor_state {
            inner.interceptor_state = state;
        }
        inner.phase.recover_healthy()
    }

    pub(crate) async fn set_protected_dns_upstream_down(&self, down: bool) -> bool {
        self.inner.write().await.phase.set_protected_dns_upstream_down(down)
    }

    pub(crate) async fn set_kill_switch_disconnected_state(
        &self,
        blocked: bool,
        warning: Option<Warning>,
        target_warnings: Vec<Warning>,
    ) {
        let mut inner = self.inner.write().await;
        match &mut inner.phase {
            TunnelPhase::Disconnected {
                kill_switch_blocked,
                kill_switch_warning,
                kill_switch_target_warnings,
                ..
            }
            | TunnelPhase::Error {
                kill_switch_blocked,
                kill_switch_warning,
                kill_switch_target_warnings,
                ..
            } => {
                *kill_switch_blocked = blocked;
                *kill_switch_warning = warning;
                *kill_switch_target_warnings = target_warnings;
            }
            TunnelPhase::Active(_) | TunnelPhase::Connecting { .. } => {
                inner.phase.set_kill_switch_target_warnings(target_warnings);
            }
        }
    }

    pub(crate) async fn fail_session(
        &self,
        error: AppErrorPayload,
        kill_switch_blocked: bool,
        kill_switch_warning: Option<Warning>,
    ) -> Option<ActiveSessionHandles> {
        let mut inner = self.inner.write().await;
        let phase = std::mem::take(&mut inner.phase);
        let (next_phase, detached) = phase.fail(error, kill_switch_blocked, kill_switch_warning);
        inner.phase = next_phase;
        if let Some(session) = detached {
            record_detached_session(&mut inner, &session);
            return Some(session.handles);
        }
        None
    }

    pub(crate) async fn disconnect_session(&self, outcome: DisconnectOutcome) -> Option<ActiveSessionHandles> {
        let mut inner = self.inner.write().await;
        let phase = std::mem::take(&mut inner.phase);
        let (next_phase, detached) = phase.disconnect(
            outcome.kill_switch_blocked,
            outcome.kill_switch_warning,
            outcome.error_override,
        );
        inner.phase = next_phase;
        if let Some(session) = detached {
            record_detached_session(&mut inner, &session);
            return Some(session.handles);
        }
        None
    }

    pub(crate) async fn plan_transition(&self, desired: &DesiredSession, trigger: TransitionTrigger) -> TransitionPlan {
        let mut inner = self.inner.write().await;
        let mihomo_alive = match &mut inner.phase {
            TunnelPhase::Active(session) => session.handles.process.is_running(),
            _ => false,
        };
        plan_transition(&inner.phase, mihomo_alive, desired, trigger)
    }

    pub(crate) async fn active_adapter_binding(&self) -> Option<(Option<String>, Vec<String>)> {
        let inner = self.inner.read().await;
        let session = inner.phase.active_session()?;
        Some((
            session.bound_physical_interface.clone(),
            session.bound_virtual_interfaces.clone(),
        ))
    }

    pub(crate) async fn active_session_context(&self) -> Option<ActiveSessionContext> {
        let inner = self.inner.read().await;
        let session = inner.phase.active_session()?;
        Some(ActiveSessionContext {
            client: session.handles.client.clone(),
            ports: session.handles.ports.clone(),
            protected_dns_active: session.protected_dns.is_active(),
            kill_switch_blocked: inner.phase.is_kill_switch_blocked(),
        })
    }

    pub(crate) async fn snapshot_for_status(&self) -> LiveStatusView {
        let mut inner = self.inner.write().await;
        let mihomo_running = match &mut inner.phase {
            TunnelPhase::Active(session) => session.handles.process.is_running(),
            TunnelPhase::Connecting {
                previous: Some(previous),
                ..
            } => previous.handles.process.is_running(),
            TunnelPhase::Disconnected { .. }
            | TunnelPhase::Error { .. }
            | TunnelPhase::Connecting { previous: None, .. } => false,
        };

        let phase_warnings = inner.phase.collect_session_warnings();
        let has_interceptor_degraded = phase_warnings
            .iter()
            .any(|warning| matches!(warning, Warning::InterceptorDegraded));

        // SCM-derived ProxiFyre warnings are recomputed freshly by `evaluate_warnings` when
        // probes are present; keep only runtime-specific interceptor diagnostics here.
        let mut runtime_warnings: Vec<Warning> = inner
            .interceptor_state
            .warnings
            .iter()
            .filter(|warning| {
                !matches!(
                    warning,
                    Warning::ProxifyreNotInstalled
                        | Warning::NdisrdNotRunning
                        | Warning::ProxifyreOldVersion { .. }
                        | Warning::ProxifyreAutoStart
                ) && !(has_interceptor_degraded && matches!(warning, Warning::InterceptorDegraded))
            })
            .cloned()
            .collect();
        runtime_warnings.extend(phase_warnings);

        let active_session_profile_id = current_session(&inner.phase).map(|session| session.profile_id.clone());
        let last_error = inner.phase.last_error().cloned();

        LiveStatusView {
            connection_state: inner.phase.connection_state(),
            active_session_profile_id,
            mihomo_running,
            interceptor_active: inner.interceptor_state.active,
            interceptor_version: inner.interceptor_state.version.clone(),
            kill_switch_blocked: inner.phase.is_kill_switch_blocked(),
            runtime_warnings,
            last_error,
        }
    }
}

fn current_session(phase: &TunnelPhase<ActiveSessionHandles>) -> Option<&ActiveSession<ActiveSessionHandles>> {
    match phase {
        TunnelPhase::Active(session) => Some(session),
        TunnelPhase::Connecting {
            previous: Some(previous),
            ..
        } => Some(previous),
        TunnelPhase::Disconnected { .. }
        | TunnelPhase::Error { .. }
        | TunnelPhase::Connecting { previous: None, .. } => None,
    }
}

fn record_detached_session(inner: &mut RuntimeInner, session: &ActiveSession<ActiveSessionHandles>) {
    inner.last_traffic = TrafficSample::default();
    inner.last_mihomo_logs = session.handles.process.recent_logs();
}
