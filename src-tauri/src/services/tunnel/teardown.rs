//! Fail-closed teardown executor bridging `lark_core::session::plan_teardown` to live services.
//!
//! Executes protection steps strictly in planned order, honors the plan's Kill-Switch failure
//! policy, and applies the `LiveRuntime` commit resolved by `lark_core::session::resolve_session_end`.

use std::future::Future;
use std::sync::Arc;

use lark_core::error::{AppError, AppResult};
use lark_core::session::{
    plan_teardown, resolve_session_end, KillSwitchFailurePolicy, KillSwitchOutcome, KillSwitchTeardownAction,
    ProtectionStep, SessionEndTransition, TeardownContext, TeardownPlan, TeardownTrigger,
};
use tracing::warn;

use crate::infra::interceptor::InterceptorState;
use crate::services::blocking::run_blocking_logged;
use crate::services::tunnel::protection::{DisconnectedKillSwitchMode, ProtectionScope};
use crate::services::tunnel::shared::{LifecycleGuard, TunnelShared};
use crate::services::tunnel::state::{ActiveSessionHandles, DisconnectOutcome};
use crate::services::tunnel::{mihomo_session, protected_dns};

/// Result of [`execute_plan`].
#[derive(Debug)]
pub(crate) enum TeardownResult {
    Completed,
    /// Kill-Switch failed under [`KillSwitchFailurePolicy::Abort`]; no later step ran.
    AbortedOnKillSwitch(AppError),
}

/// Side-effect boundary executed sequentially by [`execute_plan`].
pub(crate) trait TeardownExecutor {
    /// Applies the Kill-Switch action and reports whether protected targets are now blocked.
    fn apply_kill_switch(&mut self, action: KillSwitchTeardownAction) -> impl Future<Output = AppResult<bool>> + Send;

    fn clear_dns(&mut self) -> impl Future<Output = ()> + Send;

    fn commit_end(&mut self, kill_switch: &KillSwitchOutcome) -> impl Future<Output = ()> + Send;

    fn stop_mihomo(&mut self) -> impl Future<Output = ()> + Send;

    fn stop_interceptor(&mut self) -> impl Future<Output = ()> + Send;

    fn notify_disconnect(&mut self) -> impl Future<Output = ()> + Send;

    fn notify_shutdown(&mut self) -> impl Future<Output = ()> + Send;

    fn clear_streams(&mut self) -> impl Future<Output = ()> + Send;
}

/// Executes `plan.steps` strictly in order, tracking the Kill-Switch outcome for the commit step.
pub(crate) async fn execute_plan<E: TeardownExecutor>(plan: &TeardownPlan, executor: &mut E) -> TeardownResult {
    let mut kill_switch = KillSwitchOutcome::NotAttempted;

    for step in &plan.steps {
        match *step {
            ProtectionStep::ApplyKillSwitch(action) => match executor.apply_kill_switch(action).await {
                Ok(blocked) => kill_switch = KillSwitchOutcome::Applied { blocked },
                Err(err) => {
                    if plan.on_kill_switch_failure == KillSwitchFailurePolicy::Abort {
                        return TeardownResult::AbortedOnKillSwitch(err);
                    }
                    kill_switch = KillSwitchOutcome::Failed {
                        detail: err.to_string(),
                    };
                }
            },
            ProtectionStep::ClearProtectedDnsNrpt => executor.clear_dns().await,
            ProtectionStep::CommitSessionEnd => executor.commit_end(&kill_switch).await,
            ProtectionStep::StopMihomoHandles => executor.stop_mihomo().await,
            ProtectionStep::StopInterceptor => executor.stop_interceptor().await,
            ProtectionStep::NotifyModulesDisconnected => executor.notify_disconnect().await,
            ProtectionStep::NotifyModulesShutdown => executor.notify_shutdown().await,
            ProtectionStep::EmitClearedStreams => executor.clear_streams().await,
        }
    }

    TeardownResult::Completed
}

/// Plans and executes a fail-closed teardown for `trigger` against live services.
///
/// `detached_handles` carries a session already detached from `LiveRuntime` (cold restart).
pub(super) async fn run_teardown(
    _lock: &LifecycleGuard,
    shared: &TunnelShared,
    trigger: TeardownTrigger,
    scope: &ProtectionScope,
    had_protected_dns: bool,
    detached_handles: Option<ActiveSessionHandles>,
) -> TeardownResult {
    let context = TeardownContext {
        trigger,
        had_protected_dns,
        has_kill_switch_rules: scope.has_kill_switch(),
    };
    let plan = plan_teardown(&context);
    let mut executor = LiveTeardownExecutor {
        shared,
        context: &context,
        scope,
        detached_handles,
    };
    execute_plan(&plan, &mut executor).await
}

/// Live [`TeardownExecutor`] backed by [`TunnelShared`] and live service handles.
struct LiveTeardownExecutor<'a> {
    shared: &'a TunnelShared,
    context: &'a TeardownContext,
    scope: &'a ProtectionScope,
    detached_handles: Option<ActiveSessionHandles>,
}

impl TeardownExecutor for LiveTeardownExecutor<'_> {
    async fn apply_kill_switch(&mut self, action: KillSwitchTeardownAction) -> AppResult<bool> {
        let protection = &self.shared.protection;
        let result = match action {
            KillSwitchTeardownAction::EngageBlock => protection.engage(self.scope).await.map(|()| true),
            KillSwitchTeardownAction::ReconcileUserDisconnect => {
                protection
                    .reconcile_idle(self.scope, DisconnectedKillSwitchMode::RuntimeActive)
                    .await
            }
            KillSwitchTeardownAction::ReconcileAppShutdown => {
                protection
                    .reconcile_idle(self.scope, DisconnectedKillSwitchMode::AppShutdown)
                    .await
            }
        };
        if let Err(err) = &result {
            match action {
                KillSwitchTeardownAction::EngageBlock => {
                    warn!("Kill-Switch engage failed during teardown: {err}");
                }
                KillSwitchTeardownAction::ReconcileUserDisconnect => {
                    warn!("Could not reconcile disconnect Kill-Switch state: {err}");
                }
                KillSwitchTeardownAction::ReconcileAppShutdown => {
                    warn!("Shutdown Kill-Switch policy error: {err}");
                }
            }
        }
        result
    }

    async fn clear_dns(&mut self) {
        protected_dns::clear_nrpt(self.shared.service_supervisor.client(), self.shared.dirty_state_path()).await;
    }

    async fn commit_end(&mut self, kill_switch: &KillSwitchOutcome) {
        let Some(commit) = resolve_session_end(self.context, kill_switch) else {
            return;
        };
        let live = &self.shared.live;
        let detached = match commit.transition {
            SessionEndTransition::Disconnect { error } => {
                live.disconnect(DisconnectOutcome {
                    kill_switch_blocked: commit.kill_switch_blocked,
                    kill_switch_warning: commit.kill_switch_warning,
                    error_override: error,
                })
                .await
            }
            SessionEndTransition::Fail { error } => {
                live.fail(error, commit.kill_switch_blocked, commit.kill_switch_warning)
                    .await
            }
        };
        if commit.reset_interceptor_state {
            live.set_interceptor(InterceptorState::default()).await;
        }
        self.detached_handles = self.detached_handles.take().or(detached);
    }

    async fn stop_mihomo(&mut self) {
        if let Some(mut handles) = self.detached_handles.take() {
            handles.stop();
            mihomo_session::stop(handles).await;
        }
    }

    async fn stop_interceptor(&mut self) {
        self.shared.protection.stop_interceptor(self.scope.settings()).await;
    }

    async fn notify_disconnect(&mut self) {
        self.shared.notify_disconnect().await;
    }

    async fn notify_shutdown(&mut self) {
        let modules = Arc::clone(&self.shared.modules);
        let _ = run_blocking_logged("Module shutdown notification", move || modules.notify_shutdown()).await;
    }

    async fn clear_streams(&mut self) {
        self.shared.clear_streams().await;
    }
}
