//! Fail-closed teardown executor bridging `lark_core::session::plan_teardown` to live services.
//!
//! Executes protection steps strictly in planned order, honors the plan's Kill-Switch failure
//! policy, and applies the `LiveRuntime` commit resolved by `lark_core::session::resolve_session_end`.

use std::future::Future;
use std::sync::Arc;

use lark_core::error::{AppError, AppResult};
use lark_core::models::{AppRule, AppSettings};
use lark_core::session::{
    plan_teardown, resolve_session_end, KillSwitchFailurePolicy, KillSwitchOutcome, KillSwitchTeardownAction,
    ProtectionStep, SessionEndTransition, TeardownContext, TeardownPlan, TeardownTrigger,
};
use tracing::warn;

use crate::infra::interceptor::InterceptorState;
use crate::modules::ModuleHooksSnapshot;
use crate::services::tunnel::mihomo_session::stop_mihomo_handles;
use crate::services::tunnel::protected_dns::clear_protected_dns_nrpt_best_effort;
use crate::services::tunnel::protection::{DisconnectedKillSwitchMode, ProtectionOps};
use crate::services::tunnel::shared::TunnelShared;
use crate::services::tunnel::state::{ActiveSessionHandles, DisconnectOutcome};

/// Result of [`execute_teardown_plan`].
#[derive(Debug)]
pub(crate) enum TeardownResult {
    Completed,
    /// Kill-Switch failed under [`KillSwitchFailurePolicy::Abort`]; no later step ran.
    AbortedOnKillSwitch(AppError),
}

/// Side-effect boundary executed sequentially by [`execute_teardown_plan`].
pub(crate) trait TeardownExecutor {
    /// Applies the Kill-Switch action and reports whether protected targets are now blocked.
    fn apply_kill_switch(&mut self, action: KillSwitchTeardownAction) -> impl Future<Output = AppResult<bool>> + Send;

    fn clear_protected_dns_nrpt(&mut self) -> impl Future<Output = ()> + Send;

    fn commit_session_end(&mut self, kill_switch: &KillSwitchOutcome) -> impl Future<Output = ()> + Send;

    fn stop_mihomo_handles(&mut self) -> impl Future<Output = ()> + Send;

    fn stop_interceptor(&mut self) -> impl Future<Output = ()> + Send;

    fn notify_modules_disconnected(&mut self) -> impl Future<Output = ()> + Send;

    fn notify_modules_shutdown(&mut self) -> impl Future<Output = ()> + Send;

    fn emit_cleared_streams(&mut self) -> impl Future<Output = ()> + Send;
}

/// Executes `plan.steps` strictly in order, tracking the Kill-Switch outcome for the commit step.
pub(crate) async fn execute_teardown_plan<E: TeardownExecutor>(
    plan: &TeardownPlan,
    executor: &mut E,
) -> TeardownResult {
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
            ProtectionStep::ClearProtectedDnsNrpt => executor.clear_protected_dns_nrpt().await,
            ProtectionStep::CommitSessionEnd => executor.commit_session_end(&kill_switch).await,
            ProtectionStep::StopMihomoHandles => executor.stop_mihomo_handles().await,
            ProtectionStep::StopInterceptor => executor.stop_interceptor().await,
            ProtectionStep::NotifyModulesDisconnected => executor.notify_modules_disconnected().await,
            ProtectionStep::NotifyModulesShutdown => executor.notify_modules_shutdown().await,
            ProtectionStep::EmitClearedStreams => executor.emit_cleared_streams().await,
        }
    }

    TeardownResult::Completed
}

/// Plans and executes a fail-closed teardown for `trigger` against live services.
///
/// `detached_handles` carries a session already detached from `LiveRuntime` (cold restart).
pub(super) async fn run_teardown(
    shared: &TunnelShared,
    trigger: TeardownTrigger,
    settings: &AppSettings,
    app_rules: &[AppRule],
    module_hooks: &ModuleHooksSnapshot,
    had_protected_dns: bool,
    detached_handles: Option<ActiveSessionHandles>,
) -> TeardownResult {
    let context = TeardownContext {
        trigger,
        had_protected_dns,
        has_kill_switch_rules: ProtectionOps::has_kill_switch_rules(app_rules),
    };
    let plan = plan_teardown(&context);
    let mut executor = LiveTeardownExecutor {
        shared,
        context: &context,
        settings,
        app_rules,
        module_hooks,
        detached_handles,
    };
    execute_teardown_plan(&plan, &mut executor).await
}

/// Live [`TeardownExecutor`] backed by [`TunnelShared`] and live service handles.
struct LiveTeardownExecutor<'a> {
    shared: &'a TunnelShared,
    context: &'a TeardownContext,
    settings: &'a AppSettings,
    app_rules: &'a [AppRule],
    module_hooks: &'a ModuleHooksSnapshot,
    detached_handles: Option<ActiveSessionHandles>,
}

impl TeardownExecutor for LiveTeardownExecutor<'_> {
    async fn apply_kill_switch(&mut self, action: KillSwitchTeardownAction) -> AppResult<bool> {
        let protection = &self.shared.protection;
        let result = match action {
            KillSwitchTeardownAction::EngageBlock => protection
                .engage_block(self.app_rules, self.settings, self.module_hooks)
                .await
                .map(|()| true),
            KillSwitchTeardownAction::ReconcileUserDisconnect => {
                protection
                    .reconcile_disconnected(
                        self.app_rules,
                        self.settings,
                        self.module_hooks,
                        DisconnectedKillSwitchMode::RuntimeActive,
                    )
                    .await
            }
            KillSwitchTeardownAction::ReconcileAppShutdown => {
                protection
                    .reconcile_disconnected(
                        self.app_rules,
                        self.settings,
                        self.module_hooks,
                        DisconnectedKillSwitchMode::AppShutdown,
                    )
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

    async fn clear_protected_dns_nrpt(&mut self) {
        clear_protected_dns_nrpt_best_effort(self.shared.service_supervisor.client(), self.shared.dirty_state_path())
            .await;
    }

    async fn commit_session_end(&mut self, kill_switch: &KillSwitchOutcome) {
        let Some(commit) = resolve_session_end(self.context, kill_switch) else {
            return;
        };
        let live = &self.shared.live;
        let detached = match commit.transition {
            SessionEndTransition::Disconnect { error } => {
                live.disconnect_session(DisconnectOutcome {
                    kill_switch_blocked: commit.kill_switch_blocked,
                    kill_switch_warning: commit.kill_switch_warning,
                    error_override: error,
                })
                .await
            }
            SessionEndTransition::Fail { error } => {
                live.fail_session(error, commit.kill_switch_blocked, commit.kill_switch_warning)
                    .await
            }
        };
        if commit.reset_interceptor_state {
            live.set_interceptor_state(InterceptorState::default()).await;
        }
        self.detached_handles = self.detached_handles.take().or(detached);
    }

    async fn stop_mihomo_handles(&mut self) {
        if let Some(mut handles) = self.detached_handles.take() {
            handles.stop_handles();
            stop_mihomo_handles(handles).await;
        }
    }

    async fn stop_interceptor(&mut self) {
        self.shared.protection.stop_interceptor(self.settings).await;
    }

    async fn notify_modules_disconnected(&mut self) {
        self.shared.notify_modules_disconnected().await;
    }

    async fn notify_modules_shutdown(&mut self) {
        let modules_shutdown = Arc::clone(&self.shared.modules);
        if let Err(err) = tokio::task::spawn_blocking(move || modules_shutdown.notify_shutdown()).await {
            warn!("Module shutdown notification worker failed: {err}");
        }
    }

    async fn emit_cleared_streams(&mut self) {
        self.shared.emit_cleared_streams().await;
    }
}
