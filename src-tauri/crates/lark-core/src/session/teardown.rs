//! Pure, deterministic fail-closed teardown planner for VPN tunnel sessions.
//!
//! Converts a [`TeardownContext`] into an ordered [`TeardownPlan`] guaranteeing that Kill-Switch
//! policy is applied before Protected DNS NRPT, `mihomo`, or `ProxiFyre` are torn down, and
//! resolves the resulting `LiveRuntime` phase commit from the observed [`KillSwitchOutcome`].

use crate::diagnostics::{AppErrorPayload, ErrorCategory, Warning};

use super::state::{KillSwitchStatus, ShieldState};

/// Lifecycle event requiring partial or full tunnel teardown, with trigger-specific inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TeardownTrigger {
    /// Explicit user disconnect or module-requested safety disconnect.
    UserDisconnect {
        module_reason: Option<String>,
    },
    AppShutdown,
    WatchdogMihomoExited,
    UpgradePauseMihomo {
        session_was_active: bool,
    },
    UpgradePauseProxifyre,
    ConnectErrorRollback {
        error: AppErrorPayload,
        apply_disconnected_kill_switch: bool,
        shield: ShieldState,
    },
    /// Tear down a previous session already detached for a cold restart.
    ColdRestartPrevious,
}

/// Trigger plus session-wide protection flags evaluated by [`plan_teardown`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeardownContext {
    pub trigger: TeardownTrigger,
    pub had_protected_dns: bool,
    pub has_kill_switch_rules: bool,
}

/// Kill-Switch action executed at the start of teardown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillSwitchTeardownAction {
    EngageBlock,
    ReconcileUserDisconnect,
    ReconcileAppShutdown,
}

/// Ordered side-effect step emitted by [`plan_teardown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionStep {
    ApplyKillSwitch(KillSwitchTeardownAction),
    ClearProtectedDnsNrpt,
    /// Transitions `LiveRuntime` per [`resolve_session_end`] and detaches live handles.
    CommitSessionEnd,
    StopMihomoHandles,
    StopInterceptor,
    NotifyModulesDisconnected,
    NotifyModulesShutdown,
    EmitClearedStreams,
}

/// What the executor does when [`ProtectionStep::ApplyKillSwitch`] fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillSwitchFailurePolicy {
    /// Record the failure and finish cleanup (session is going down anyway).
    Continue,
    /// Stop immediately so live components are never stopped unprotected.
    Abort,
}

/// Ordered teardown steps plus the Kill-Switch failure policy for the trigger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeardownPlan {
    pub steps: Vec<ProtectionStep>,
    pub on_kill_switch_failure: KillSwitchFailurePolicy,
}

/// Observed result of the plan's [`ProtectionStep::ApplyKillSwitch`] step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KillSwitchOutcome {
    NotAttempted,
    Applied { blocked: bool },
    Failed { detail: String },
}

impl KillSwitchOutcome {
    fn is_blocked(&self) -> bool {
        matches!(self, Self::Applied { blocked: true })
    }

    fn failure_detail(&self) -> Option<&str> {
        match self {
            Self::Failed { detail } => Some(detail),
            Self::NotAttempted | Self::Applied { .. } => None,
        }
    }
}

/// `TunnelPhase` transition applied by [`ProtectionStep::CommitSessionEnd`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEndTransition {
    Disconnect { error: Option<AppErrorPayload> },
    Fail { error: AppErrorPayload },
}

/// Fully resolved `LiveRuntime` commit for a teardown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEndCommit {
    pub transition: SessionEndTransition,
    pub kill_switch: KillSwitchStatus,
    pub reset_interceptor_state: bool,
}

/// Plans the exact fail-closed teardown step sequence for `ctx`.
///
/// Invariants preserved across every trigger:
/// - Any required [`ProtectionStep::ApplyKillSwitch`] always runs strictly first.
/// - [`ProtectionStep::ClearProtectedDnsNrpt`] and [`ProtectionStep::CommitSessionEnd`] run
///   strictly before [`ProtectionStep::StopMihomoHandles`], so Windows `Dnscache` is never left
///   pointing at a closed loopback DNS port.
/// - [`ProtectionStep::CommitSessionEnd`] is emitted exactly when [`resolve_session_end`]
///   returns a commit for the same context.
/// - Upgrade pauses abort on Kill-Switch failure; every other trigger continues cleanup.
pub fn plan_teardown(ctx: &TeardownContext) -> TeardownPlan {
    let mut steps = Vec::new();
    let push_nrpt = |steps: &mut Vec<ProtectionStep>| {
        if ctx.had_protected_dns {
            steps.push(ProtectionStep::ClearProtectedDnsNrpt);
        }
    };
    let push_engage_block = |steps: &mut Vec<ProtectionStep>| {
        if ctx.has_kill_switch_rules {
            steps.push(ProtectionStep::ApplyKillSwitch(KillSwitchTeardownAction::EngageBlock));
        }
    };

    let on_kill_switch_failure = match &ctx.trigger {
        TeardownTrigger::UpgradePauseMihomo { .. } | TeardownTrigger::UpgradePauseProxifyre => {
            KillSwitchFailurePolicy::Abort
        }
        TeardownTrigger::UserDisconnect { .. }
        | TeardownTrigger::AppShutdown
        | TeardownTrigger::WatchdogMihomoExited
        | TeardownTrigger::ConnectErrorRollback { .. }
        | TeardownTrigger::ColdRestartPrevious => KillSwitchFailurePolicy::Continue,
    };

    match &ctx.trigger {
        TeardownTrigger::UserDisconnect { .. } => {
            steps.push(ProtectionStep::ApplyKillSwitch(
                KillSwitchTeardownAction::ReconcileUserDisconnect,
            ));
            push_nrpt(&mut steps);
            steps.extend([
                ProtectionStep::CommitSessionEnd,
                ProtectionStep::StopMihomoHandles,
                ProtectionStep::StopInterceptor,
                ProtectionStep::NotifyModulesDisconnected,
                ProtectionStep::EmitClearedStreams,
            ]);
        }
        TeardownTrigger::AppShutdown => {
            steps.push(ProtectionStep::ApplyKillSwitch(
                KillSwitchTeardownAction::ReconcileAppShutdown,
            ));
            push_nrpt(&mut steps);
            steps.extend([
                ProtectionStep::CommitSessionEnd,
                ProtectionStep::StopMihomoHandles,
                ProtectionStep::StopInterceptor,
                ProtectionStep::NotifyModulesDisconnected,
                ProtectionStep::NotifyModulesShutdown,
            ]);
        }
        TeardownTrigger::WatchdogMihomoExited => {
            push_engage_block(&mut steps);
            push_nrpt(&mut steps);
            steps.extend([
                ProtectionStep::StopInterceptor,
                ProtectionStep::NotifyModulesDisconnected,
                ProtectionStep::CommitSessionEnd,
                ProtectionStep::StopMihomoHandles,
                ProtectionStep::EmitClearedStreams,
            ]);
        }
        TeardownTrigger::UpgradePauseMihomo { session_was_active } => {
            push_engage_block(&mut steps);
            if *session_was_active {
                push_nrpt(&mut steps);
                steps.extend([
                    ProtectionStep::CommitSessionEnd,
                    ProtectionStep::StopMihomoHandles,
                    ProtectionStep::NotifyModulesDisconnected,
                    ProtectionStep::EmitClearedStreams,
                ]);
            }
        }
        TeardownTrigger::UpgradePauseProxifyre => {
            push_engage_block(&mut steps);
            steps.push(ProtectionStep::StopInterceptor);
        }
        TeardownTrigger::ConnectErrorRollback {
            apply_disconnected_kill_switch,
            shield,
            ..
        } => {
            if *apply_disconnected_kill_switch || ctx.has_kill_switch_rules || shield.is_any_engaged() {
                steps.push(ProtectionStep::ApplyKillSwitch(
                    KillSwitchTeardownAction::ReconcileUserDisconnect,
                ));
            }
            push_nrpt(&mut steps);
            steps.extend([
                ProtectionStep::CommitSessionEnd,
                ProtectionStep::StopMihomoHandles,
                ProtectionStep::StopInterceptor,
                ProtectionStep::NotifyModulesDisconnected,
                ProtectionStep::EmitClearedStreams,
            ]);
        }
        TeardownTrigger::ColdRestartPrevious => {
            push_nrpt(&mut steps);
            steps.push(ProtectionStep::StopMihomoHandles);
        }
    }

    TeardownPlan {
        steps,
        on_kill_switch_failure,
    }
}

/// Resolves the `LiveRuntime` commit for `ctx` after the Kill-Switch step produced `kill_switch`.
///
/// Returns `None` for triggers that keep the live session (`UpgradePauseProxifyre`), tear down an
/// already detached session (`ColdRestartPrevious`), or pause a `mihomo` upgrade while idle.
pub fn resolve_session_end(ctx: &TeardownContext, kill_switch: &KillSwitchOutcome) -> Option<SessionEndCommit> {
    let has_kill_switch = ctx.has_kill_switch_rules;
    let blocked_by_rules = has_kill_switch && kill_switch.is_blocked();
    let rule_failure = if has_kill_switch {
        kill_switch.failure_detail()
    } else {
        None
    };
    let rule_failure_warning = rule_failure.map(|detail| Warning::KillSwitchEngageFailed {
        detail: detail.to_string(),
    });

    match &ctx.trigger {
        TeardownTrigger::AppShutdown => Some(SessionEndCommit {
            transition: SessionEndTransition::Disconnect { error: None },
            kill_switch: KillSwitchStatus::default(),
            reset_interceptor_state: false,
        }),
        TeardownTrigger::UpgradePauseMihomo { session_was_active } => session_was_active.then_some(SessionEndCommit {
            transition: SessionEndTransition::Disconnect { error: None },
            kill_switch: KillSwitchStatus {
                blocked: has_kill_switch,
                warning: None,
            },
            reset_interceptor_state: false,
        }),
        TeardownTrigger::UserDisconnect { module_reason } => {
            let error = match (module_reason, rule_failure) {
                (Some(reason), Some(detail)) => Some(AppErrorPayload::ModuleBlocked {
                    detail: format!("{reason} ({detail})"),
                }),
                (Some(reason), None) => Some(AppErrorPayload::ModuleBlocked { detail: reason.clone() }),
                (None, Some(detail)) => Some(AppErrorPayload::Technical {
                    category: ErrorCategory::Firewall,
                    detail: detail.to_string(),
                }),
                (None, None) => None,
            };
            Some(SessionEndCommit {
                transition: SessionEndTransition::Disconnect { error },
                kill_switch: KillSwitchStatus {
                    blocked: blocked_by_rules,
                    warning: rule_failure_warning,
                },
                reset_interceptor_state: true,
            })
        }
        TeardownTrigger::WatchdogMihomoExited => Some(SessionEndCommit {
            transition: SessionEndTransition::Fail {
                error: AppErrorPayload::WatchdogMihomoExited {
                    kill_switch_failed: has_kill_switch && !blocked_by_rules,
                },
            },
            kill_switch: KillSwitchStatus {
                blocked: blocked_by_rules,
                warning: rule_failure_warning,
            },
            reset_interceptor_state: true,
        }),
        TeardownTrigger::ConnectErrorRollback { error, shield, .. } => {
            // Without a teardown Kill-Switch step the pre-connect shield is still in force.
            let kill_switch_blocked = match kill_switch {
                KillSwitchOutcome::NotAttempted => shield.kill_switch_engaged,
                KillSwitchOutcome::Applied { .. } | KillSwitchOutcome::Failed { .. } => blocked_by_rules,
            };
            let kill_switch_warning =
                (has_kill_switch && !kill_switch_blocked).then(|| Warning::KillSwitchEngageFailed {
                    detail: kill_switch
                        .failure_detail()
                        .map_or_else(|| error.to_string(), str::to_string),
                });
            Some(SessionEndCommit {
                transition: SessionEndTransition::Fail { error: error.clone() },
                kill_switch: KillSwitchStatus {
                    blocked: kill_switch_blocked,
                    warning: kill_switch_warning,
                },
                reset_interceptor_state: true,
            })
        }
        TeardownTrigger::UpgradePauseProxifyre | TeardownTrigger::ColdRestartPrevious => None,
    }
}
