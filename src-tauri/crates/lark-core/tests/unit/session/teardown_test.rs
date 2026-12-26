use crate::diagnostics::{AppErrorPayload, ErrorCategory, Warning};
use crate::session::state::{KillSwitchStatus, ShieldState};
use crate::session::teardown::{
    plan_teardown, resolve_session_end, KillSwitchFailurePolicy, KillSwitchOutcome, KillSwitchTeardownAction,
    ProtectionStep, SessionEndCommit, SessionEndTransition, TeardownContext, TeardownTrigger,
};

fn ctx(trigger: TeardownTrigger) -> TeardownContext {
    TeardownContext {
        trigger,
        had_protected_dns: true,
        has_kill_switch_rules: true,
    }
}

fn bare_ctx(trigger: TeardownTrigger) -> TeardownContext {
    TeardownContext {
        trigger,
        had_protected_dns: false,
        has_kill_switch_rules: false,
    }
}

fn connect_error() -> AppErrorPayload {
    AppErrorPayload::MihomoNotFound
}

fn kill_switch(blocked: bool, warning: Option<Warning>) -> KillSwitchStatus {
    KillSwitchStatus { blocked, warning }
}

fn connect_rollback(apply_disconnected_kill_switch: bool, shield: ShieldState) -> TeardownTrigger {
    TeardownTrigger::ConnectErrorRollback {
        error: connect_error(),
        apply_disconnected_kill_switch,
        shield,
    }
}

fn all_triggers() -> Vec<TeardownTrigger> {
    vec![
        TeardownTrigger::UserDisconnect { module_reason: None },
        TeardownTrigger::UserDisconnect {
            module_reason: Some("policy".to_string()),
        },
        TeardownTrigger::AppShutdown,
        TeardownTrigger::WatchdogMihomoExited,
        TeardownTrigger::UpgradePauseMihomo {
            session_was_active: true,
        },
        TeardownTrigger::UpgradePauseMihomo {
            session_was_active: false,
        },
        TeardownTrigger::UpgradePauseProxifyre,
        connect_rollback(false, ShieldState::default()),
        connect_rollback(
            true,
            ShieldState {
                kill_switch_engaged: true,
                transient_shield_engaged: false,
            },
        ),
        TeardownTrigger::ColdRestartPrevious,
    ]
}

fn position(steps: &[ProtectionStep], step: ProtectionStep) -> Option<usize> {
    steps.iter().position(|candidate| *candidate == step)
}

fn assert_fail_closed_invariants(steps: &[ProtectionStep]) {
    if let Some(kill_switch_idx) = steps
        .iter()
        .position(|step| matches!(step, ProtectionStep::ApplyKillSwitch(_)))
    {
        assert_eq!(
            kill_switch_idx, 0,
            "ApplyKillSwitch must always be the first step: {steps:?}"
        );
    }
    if let Some(mihomo_idx) = position(steps, ProtectionStep::StopMihomoHandles) {
        for before in [ProtectionStep::ClearProtectedDnsNrpt, ProtectionStep::CommitSessionEnd] {
            if let Some(idx) = position(steps, before) {
                assert!(idx < mihomo_idx, "{before:?} must precede StopMihomoHandles: {steps:?}");
            }
        }
    }
}

#[test]
fn every_trigger_preserves_fail_closed_ordering() {
    for trigger in all_triggers() {
        for context in [ctx(trigger.clone()), bare_ctx(trigger)] {
            assert_fail_closed_invariants(&plan_teardown(&context).steps);
        }
    }
}

#[test]
fn commit_step_is_emitted_exactly_when_session_end_resolves() {
    let outcomes = [
        KillSwitchOutcome::NotAttempted,
        KillSwitchOutcome::Applied { blocked: true },
        KillSwitchOutcome::Failed {
            detail: "wfp".to_string(),
        },
    ];
    for trigger in all_triggers() {
        for context in [ctx(trigger.clone()), bare_ctx(trigger)] {
            let has_commit = plan_teardown(&context)
                .steps
                .contains(&ProtectionStep::CommitSessionEnd);
            for outcome in &outcomes {
                assert_eq!(
                    has_commit,
                    resolve_session_end(&context, outcome).is_some(),
                    "context={context:?} outcome={outcome:?}"
                );
            }
        }
    }
}

#[test]
fn only_upgrade_pauses_abort_on_kill_switch_failure() {
    for trigger in all_triggers() {
        let expected = match trigger {
            TeardownTrigger::UpgradePauseMihomo { .. } | TeardownTrigger::UpgradePauseProxifyre => {
                KillSwitchFailurePolicy::Abort
            }
            _ => KillSwitchFailurePolicy::Continue,
        };
        assert_eq!(
            plan_teardown(&ctx(trigger.clone())).on_kill_switch_failure,
            expected,
            "trigger={trigger:?}"
        );
    }
}

#[test]
fn user_disconnect_sequence_and_dns_flag() {
    let trigger = TeardownTrigger::UserDisconnect { module_reason: None };
    assert_eq!(
        plan_teardown(&ctx(trigger.clone())).steps,
        vec![
            ProtectionStep::ApplyKillSwitch(KillSwitchTeardownAction::ReconcileUserDisconnect),
            ProtectionStep::ClearProtectedDnsNrpt,
            ProtectionStep::CommitSessionEnd,
            ProtectionStep::StopMihomoHandles,
            ProtectionStep::StopInterceptor,
            ProtectionStep::NotifyModulesDisconnected,
            ProtectionStep::EmitClearedStreams,
        ]
    );
    assert_eq!(
        plan_teardown(&bare_ctx(trigger)).steps,
        vec![
            ProtectionStep::ApplyKillSwitch(KillSwitchTeardownAction::ReconcileUserDisconnect),
            ProtectionStep::CommitSessionEnd,
            ProtectionStep::StopMihomoHandles,
            ProtectionStep::StopInterceptor,
            ProtectionStep::NotifyModulesDisconnected,
            ProtectionStep::EmitClearedStreams,
        ]
    );
}

#[test]
fn app_shutdown_sequence_and_dns_flag() {
    assert_eq!(
        plan_teardown(&ctx(TeardownTrigger::AppShutdown)).steps,
        vec![
            ProtectionStep::ApplyKillSwitch(KillSwitchTeardownAction::ReconcileAppShutdown),
            ProtectionStep::ClearProtectedDnsNrpt,
            ProtectionStep::CommitSessionEnd,
            ProtectionStep::StopMihomoHandles,
            ProtectionStep::StopInterceptor,
            ProtectionStep::NotifyModulesDisconnected,
            ProtectionStep::NotifyModulesShutdown,
        ]
    );
    assert_eq!(
        plan_teardown(&bare_ctx(TeardownTrigger::AppShutdown)).steps,
        vec![
            ProtectionStep::ApplyKillSwitch(KillSwitchTeardownAction::ReconcileAppShutdown),
            ProtectionStep::CommitSessionEnd,
            ProtectionStep::StopMihomoHandles,
            ProtectionStep::StopInterceptor,
            ProtectionStep::NotifyModulesDisconnected,
            ProtectionStep::NotifyModulesShutdown,
        ]
    );
}

#[test]
fn watchdog_mihomo_exited_sequence_variants() {
    assert_eq!(
        plan_teardown(&ctx(TeardownTrigger::WatchdogMihomoExited)).steps,
        vec![
            ProtectionStep::ApplyKillSwitch(KillSwitchTeardownAction::EngageBlock),
            ProtectionStep::ClearProtectedDnsNrpt,
            ProtectionStep::StopInterceptor,
            ProtectionStep::NotifyModulesDisconnected,
            ProtectionStep::CommitSessionEnd,
            ProtectionStep::StopMihomoHandles,
            ProtectionStep::EmitClearedStreams,
        ]
    );
    assert_eq!(
        plan_teardown(&bare_ctx(TeardownTrigger::WatchdogMihomoExited)).steps,
        vec![
            ProtectionStep::StopInterceptor,
            ProtectionStep::NotifyModulesDisconnected,
            ProtectionStep::CommitSessionEnd,
            ProtectionStep::StopMihomoHandles,
            ProtectionStep::EmitClearedStreams,
        ]
    );
}

#[test]
fn upgrade_pause_mihomo_preserves_interceptor_and_respects_active_state() {
    let active = TeardownTrigger::UpgradePauseMihomo {
        session_was_active: true,
    };
    let inactive = TeardownTrigger::UpgradePauseMihomo {
        session_was_active: false,
    };
    assert_eq!(
        plan_teardown(&ctx(active.clone())).steps,
        vec![
            ProtectionStep::ApplyKillSwitch(KillSwitchTeardownAction::EngageBlock),
            ProtectionStep::ClearProtectedDnsNrpt,
            ProtectionStep::CommitSessionEnd,
            ProtectionStep::StopMihomoHandles,
            ProtectionStep::NotifyModulesDisconnected,
            ProtectionStep::EmitClearedStreams,
        ]
    );
    assert_eq!(
        plan_teardown(&bare_ctx(active)).steps,
        vec![
            ProtectionStep::CommitSessionEnd,
            ProtectionStep::StopMihomoHandles,
            ProtectionStep::NotifyModulesDisconnected,
            ProtectionStep::EmitClearedStreams,
        ]
    );
    assert_eq!(
        plan_teardown(&ctx(inactive.clone())).steps,
        vec![ProtectionStep::ApplyKillSwitch(KillSwitchTeardownAction::EngageBlock)]
    );
    assert!(plan_teardown(&bare_ctx(inactive)).steps.is_empty());
}

#[test]
fn upgrade_pause_proxifyre_keeps_mihomo_and_dns_alive() {
    assert_eq!(
        plan_teardown(&ctx(TeardownTrigger::UpgradePauseProxifyre)).steps,
        vec![
            ProtectionStep::ApplyKillSwitch(KillSwitchTeardownAction::EngageBlock),
            ProtectionStep::StopInterceptor,
        ]
    );
    assert_eq!(
        plan_teardown(&bare_ctx(TeardownTrigger::UpgradePauseProxifyre)).steps,
        vec![ProtectionStep::StopInterceptor]
    );
}

#[test]
fn connect_error_rollback_triggers_kill_switch_on_any_relevant_flag() {
    let without_kill_switch = vec![
        ProtectionStep::CommitSessionEnd,
        ProtectionStep::StopMihomoHandles,
        ProtectionStep::StopInterceptor,
        ProtectionStep::NotifyModulesDisconnected,
        ProtectionStep::EmitClearedStreams,
    ];
    assert_eq!(
        plan_teardown(&bare_ctx(connect_rollback(false, ShieldState::default()))).steps,
        without_kill_switch
    );

    let with_kill_switch = vec![
        ProtectionStep::ApplyKillSwitch(KillSwitchTeardownAction::ReconcileUserDisconnect),
        ProtectionStep::ClearProtectedDnsNrpt,
        ProtectionStep::CommitSessionEnd,
        ProtectionStep::StopMihomoHandles,
        ProtectionStep::StopInterceptor,
        ProtectionStep::NotifyModulesDisconnected,
        ProtectionStep::EmitClearedStreams,
    ];
    let cases = [
        (connect_rollback(true, ShieldState::default()), false),
        (connect_rollback(false, ShieldState::default()), true),
        (
            connect_rollback(
                false,
                ShieldState {
                    kill_switch_engaged: true,
                    transient_shield_engaged: false,
                },
            ),
            false,
        ),
        (
            connect_rollback(
                false,
                ShieldState {
                    kill_switch_engaged: false,
                    transient_shield_engaged: true,
                },
            ),
            false,
        ),
    ];
    for (trigger, has_kill_switch_rules) in cases {
        let context = TeardownContext {
            trigger,
            had_protected_dns: true,
            has_kill_switch_rules,
        };
        assert_eq!(plan_teardown(&context).steps, with_kill_switch, "context={context:?}");
    }
}

#[test]
fn cold_restart_previous_only_releases_dns_then_stops_mihomo() {
    let plan = plan_teardown(&ctx(TeardownTrigger::ColdRestartPrevious));
    assert_eq!(
        plan.steps,
        vec![ProtectionStep::ClearProtectedDnsNrpt, ProtectionStep::StopMihomoHandles,]
    );
    assert_eq!(
        plan_teardown(&bare_ctx(TeardownTrigger::ColdRestartPrevious)).steps,
        vec![ProtectionStep::StopMihomoHandles]
    );
}

#[test]
fn app_shutdown_and_mihomo_upgrade_commit_clean_disconnect() {
    let applied = KillSwitchOutcome::Applied { blocked: true };
    assert_eq!(
        resolve_session_end(&ctx(TeardownTrigger::AppShutdown), &applied),
        Some(SessionEndCommit {
            transition: SessionEndTransition::Disconnect { error: None },
            kill_switch: kill_switch(false, None),
            reset_interceptor_state: false,
        })
    );
    assert_eq!(
        resolve_session_end(
            &ctx(TeardownTrigger::UpgradePauseMihomo {
                session_was_active: true,
            }),
            &applied,
        ),
        Some(SessionEndCommit {
            transition: SessionEndTransition::Disconnect { error: None },
            kill_switch: kill_switch(true, None),
            reset_interceptor_state: false,
        })
    );
}

#[test]
fn user_disconnect_commit_combines_module_reason_and_kill_switch_failure() {
    let failed = KillSwitchOutcome::Failed {
        detail: "wfp down".to_string(),
    };
    let warning = Some(Warning::KillSwitchEngageFailed {
        detail: "wfp down".to_string(),
    });

    let module_and_failure = resolve_session_end(
        &ctx(TeardownTrigger::UserDisconnect {
            module_reason: Some("policy".to_string()),
        }),
        &failed,
    );
    assert_eq!(
        module_and_failure,
        Some(SessionEndCommit {
            transition: SessionEndTransition::Disconnect {
                error: Some(AppErrorPayload::ModuleBlocked {
                    detail: "policy (wfp down)".to_string(),
                }),
            },
            kill_switch: kill_switch(false, warning.clone()),
            reset_interceptor_state: true,
        })
    );

    let failure_only = resolve_session_end(&ctx(TeardownTrigger::UserDisconnect { module_reason: None }), &failed);
    assert_eq!(
        failure_only.map(|commit| commit.transition),
        Some(SessionEndTransition::Disconnect {
            error: Some(AppErrorPayload::Technical {
                category: ErrorCategory::Firewall,
                detail: "wfp down".to_string(),
            }),
        })
    );

    let blocked = resolve_session_end(
        &ctx(TeardownTrigger::UserDisconnect { module_reason: None }),
        &KillSwitchOutcome::Applied { blocked: true },
    );
    assert_eq!(
        blocked,
        Some(SessionEndCommit {
            transition: SessionEndTransition::Disconnect { error: None },
            kill_switch: kill_switch(true, None),
            reset_interceptor_state: true,
        })
    );

    // Without Kill-Switch rules a reconcile failure is not surfaced and nothing stays blocked.
    let no_rules = resolve_session_end(
        &bare_ctx(TeardownTrigger::UserDisconnect { module_reason: None }),
        &failed,
    );
    assert_eq!(
        no_rules,
        Some(SessionEndCommit {
            transition: SessionEndTransition::Disconnect { error: None },
            kill_switch: kill_switch(false, None),
            reset_interceptor_state: true,
        })
    );
}

#[test]
fn watchdog_commit_reports_kill_switch_failure() {
    let failed = resolve_session_end(
        &ctx(TeardownTrigger::WatchdogMihomoExited),
        &KillSwitchOutcome::Failed {
            detail: "wfp down".to_string(),
        },
    );
    assert_eq!(
        failed,
        Some(SessionEndCommit {
            transition: SessionEndTransition::Fail {
                error: AppErrorPayload::WatchdogMihomoExited {
                    kill_switch_failed: true,
                },
            },
            kill_switch: kill_switch(
                false,
                Some(Warning::KillSwitchEngageFailed {
                    detail: "wfp down".to_string(),
                }),
            ),
            reset_interceptor_state: true,
        })
    );

    let no_rules = resolve_session_end(
        &bare_ctx(TeardownTrigger::WatchdogMihomoExited),
        &KillSwitchOutcome::NotAttempted,
    );
    assert_eq!(
        no_rules.map(|commit| commit.transition),
        Some(SessionEndTransition::Fail {
            error: AppErrorPayload::WatchdogMihomoExited {
                kill_switch_failed: false,
            },
        })
    );
}

#[test]
fn connect_rollback_commit_keeps_pre_connect_shield_when_kill_switch_not_attempted() {
    let shield = ShieldState {
        kill_switch_engaged: true,
        transient_shield_engaged: false,
    };
    let not_attempted = resolve_session_end(
        &TeardownContext {
            trigger: connect_rollback(false, shield),
            had_protected_dns: false,
            has_kill_switch_rules: true,
        },
        &KillSwitchOutcome::NotAttempted,
    );
    assert_eq!(
        not_attempted,
        Some(SessionEndCommit {
            transition: SessionEndTransition::Fail { error: connect_error() },
            kill_switch: kill_switch(true, None),
            reset_interceptor_state: true,
        })
    );

    let failed = resolve_session_end(
        &ctx(connect_rollback(true, shield)),
        &KillSwitchOutcome::Failed {
            detail: "wfp down".to_string(),
        },
    );
    assert_eq!(
        failed.map(|commit| (commit.kill_switch.blocked, commit.kill_switch.warning)),
        Some((
            false,
            Some(Warning::KillSwitchEngageFailed {
                detail: "wfp down".to_string(),
            })
        ))
    );

    // Reconcile succeeded but left targets unblocked: warn with the connect error as detail.
    let unblocked = resolve_session_end(
        &ctx(connect_rollback(true, ShieldState::default())),
        &KillSwitchOutcome::Applied { blocked: false },
    );
    assert_eq!(
        unblocked.and_then(|commit| commit.kill_switch.warning),
        Some(Warning::KillSwitchEngageFailed {
            detail: connect_error().to_string(),
        })
    );
}
