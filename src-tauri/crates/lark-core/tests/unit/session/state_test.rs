use std::path::PathBuf;

use crate::diagnostics::{AppErrorPayload, ErrorCategory, Warning};
use crate::hooks::ModuleHooksSnapshot;
use crate::models::ids::ProfileId;
use crate::models::{AppSettings, ConnectionState, HealthSeverity, Profile};
use crate::session::signatures::{SessionSignatures, SignatureInput};
use crate::session::state::{
    ActiveSession, DegradedReason, KillSwitchStatus, ProtectedDnsState, SessionHealth, ShieldState, TunnelPhase,
};

fn sample_signatures(profile_id: &str) -> SessionSignatures {
    let settings = AppSettings::default();
    let profile = Profile {
        id: profile_id.into(),
        name: "Example Profile".to_string(),
        protocol: "vless".to_string(),
        server: "198.51.100.1".to_string(),
        port: 443,
        supports_ipv6: false,
        source_format: None,
        subscription_url: None,
        latency_ms: None,
        extra_fields: serde_json::Map::new(),
        updated_at: "2026-01-01T00:00:00Z".to_string(),
    };
    let hooks = ModuleHooksSnapshot::default();
    SessionSignatures::compute(&SignatureInput {
        settings: &settings,
        profile: &profile,
        app_rules: &[],
        network_rules: &[],
        module_hooks: &hooks,
        bound_physical_interface: Some("Ethernet"),
        virtual_interface_aliases: &[],
    })
}

fn sample_session(profile_id: &str, health: SessionHealth) -> ActiveSession<()> {
    ActiveSession {
        profile_id: ProfileId::from(profile_id),
        mihomo_binary_path: PathBuf::from("C:\\Tools\\mihomo.exe"),
        configured_standard_port: 10808,
        configured_strict_port: 10809,
        protected_dns: ProtectedDnsState::Disabled,
        bound_physical_interface: Some("Ethernet".to_string()),
        physical_binding_warning: None,
        bound_virtual_interfaces: Vec::new(),
        signatures: sample_signatures(profile_id),
        health,
        kill_switch_warning: None,
        kill_switch_target_warnings: Vec::new(),
        last_error: None,
        handles: (),
    }
}

fn sample_error(detail: &str) -> AppErrorPayload {
    AppErrorPayload::Technical {
        category: ErrorCategory::Service,
        detail: detail.to_string(),
    }
}

fn sample_target_warning(app_name: &str) -> Warning {
    Warning::KillSwitchTargetUnresolved {
        app_name: app_name.to_string(),
        target: format!("C:\\Apps\\{app_name}.exe"),
    }
}

fn kill_switch(blocked: bool, warning: Option<Warning>) -> KillSwitchStatus {
    KillSwitchStatus { blocked, warning }
}

#[test]
fn shield_state_reports_any_engaged() {
    assert!(!ShieldState::default().is_any_engaged());
    assert!(ShieldState {
        kill_switch_engaged: true,
        transient_shield_engaged: false,
    }
    .is_any_engaged());
    assert!(ShieldState {
        kill_switch_engaged: false,
        transient_shield_engaged: true,
    }
    .is_any_engaged());
}

#[test]
fn disconnected_connecting_active_lifecycle_transitions() {
    let phase: TunnelPhase<()> = TunnelPhase::default();
    assert_eq!(phase.connection_state(), ConnectionState::Disconnected);
    assert!(!phase.is_kill_switch_blocked());
    assert!(phase.last_error().is_none());
    assert!(phase.active_session().is_none());

    let (connecting, was_active) = phase.begin_connect();
    assert!(!was_active);
    assert_eq!(connecting.connection_state(), ConnectionState::Connecting);
    assert!(!connecting.is_kill_switch_blocked());
    assert!(connecting.last_error().is_none());
    assert!(connecting.active_session().is_none());

    let (mut active, detached) = connecting.commit_active(sample_session("p1", SessionHealth::Healthy));
    assert!(detached.is_none());
    assert_eq!(active.connection_state(), ConnectionState::Connected);
    assert!(!active.is_kill_switch_blocked());
    assert!(active.last_error().is_none());
    assert_eq!(active.active_session().map(|s| s.profile_id.as_str()), Some("p1"));
    assert!(active.active_session_mut().is_some());
}

#[test]
fn begin_connect_from_error_and_connecting_preserves_fail_closed_state() {
    let warning = Warning::KillSwitchEngageFailed {
        detail: "pipe busy".to_string(),
    };
    let error = sample_error("startup failed");
    let phase: TunnelPhase<()> = TunnelPhase::Error {
        kill_switch: kill_switch(true, Some(warning.clone())),
        kill_switch_target_warnings: Vec::new(),
        last_error: error.clone(),
    };
    assert_eq!(phase.connection_state(), ConnectionState::Error);
    assert!(phase.is_kill_switch_blocked());
    assert_eq!(phase.last_error(), Some(&error));

    let (connecting, was_active) = phase.begin_connect();
    assert!(!was_active);
    assert_eq!(connecting.connection_state(), ConnectionState::Connecting);
    assert!(connecting.is_kill_switch_blocked());
    assert!(connecting.last_error().is_none());
    assert_eq!(connecting.collect_session_warnings(), vec![warning.clone()]);

    // Re-entering begin_connect while already Connecting preserves previous = None and shield.
    let (connecting_again, was_active_again) = connecting.begin_connect();
    assert!(!was_active_again);
    assert!(connecting_again.is_kill_switch_blocked());
    assert_eq!(connecting_again.collect_session_warnings(), vec![warning]);
}

#[test]
fn reconnect_rollback_on_shield_failure_preserves_live_healthy_tunnel_warning_and_error() {
    let mut prev = sample_session("p1", SessionHealth::Healthy);
    prev.last_error = Some(sample_error("prior error"));
    let initial = TunnelPhase::Active(Box::new(prev));
    let (connecting, was_active) = initial.begin_connect();
    assert!(was_active);
    assert_eq!(connecting.connection_state(), ConnectionState::Connecting);
    // `Connecting` hides the previous session's error until rollback completes.
    assert!(connecting.last_error().is_none());

    // Re-entering begin_connect during reconnect still reports was_already_active = true.
    let (connecting, was_active_again) = connecting.begin_connect();
    assert!(was_active_again);

    let shield_error = sample_error("shield failed");
    let shield_warning = Warning::KillSwitchEngageFailed {
        detail: "shield error".to_string(),
    };
    let (restored, detached) = connecting.rollback_shield_failure(
        shield_error.clone(),
        kill_switch(true, Some(shield_warning.clone())),
        true,
    );
    assert!(detached.is_none());
    assert_eq!(restored.connection_state(), ConnectionState::Connected);
    assert_eq!(restored.active_session().map(|s| s.profile_id.as_str()), Some("p1"));
    assert_eq!(restored.last_error(), Some(&shield_error));
    assert_eq!(restored.collect_session_warnings(), vec![shield_warning]);
}

#[test]
fn reconnect_rollback_updates_degraded_previous_warning_and_blocked_when_alive() {
    let prev = sample_session(
        "p1",
        SessionHealth::Degraded {
            reason: DegradedReason::InterceptorDown { driver_running: false },
            kill_switch_blocked: false,
        },
    );
    let (connecting, was_active) = TunnelPhase::Active(Box::new(prev)).begin_connect();
    assert!(was_active);

    let shield_error = sample_error("shield failed");
    let new_warning = Warning::KillSwitchEngageFailed {
        detail: "still blocked".to_string(),
    };
    let (restored, detached) =
        connecting.rollback_shield_failure(shield_error.clone(), kill_switch(true, Some(new_warning.clone())), true);
    assert!(detached.is_none());
    assert_eq!(restored.connection_state(), ConnectionState::Degraded);
    assert!(restored.is_kill_switch_blocked());
    assert_eq!(restored.last_error(), Some(&shield_error));
    assert_eq!(
        restored.collect_session_warnings(),
        vec![Warning::InterceptorDegraded, new_warning]
    );
}

#[test]
fn reconnect_rollback_preserves_warning_and_error_on_release_failed_session() {
    let prev = sample_session(
        "p1",
        SessionHealth::Degraded {
            reason: DegradedReason::KillSwitchReleaseFailed {
                detail: "pipe timeout".to_string(),
            },
            kill_switch_blocked: false,
        },
    );
    let (connecting, was_active) = TunnelPhase::Active(Box::new(prev)).begin_connect();
    assert!(was_active);

    let shield_error = sample_error("shield failed");
    let shield_warning = Warning::KillSwitchEngageFailed {
        detail: "re-engage failed".to_string(),
    };
    let (restored, detached) = connecting.rollback_shield_failure(
        shield_error.clone(),
        kill_switch(true, Some(shield_warning.clone())),
        true,
    );
    assert!(detached.is_none());
    assert_eq!(restored.connection_state(), ConnectionState::Degraded);
    assert!(restored.is_kill_switch_blocked());
    assert_eq!(restored.last_error(), Some(&shield_error));
    assert_eq!(restored.collect_session_warnings(), vec![shield_warning]);
}

#[test]
fn reconnect_rollback_on_shield_failure_transitions_to_error_when_previous_dead() {
    let mut prev = sample_session("p1", SessionHealth::Healthy);
    let target_warning = sample_target_warning("ExampleApp");
    prev.kill_switch_target_warnings = vec![target_warning.clone()];
    let (connecting, was_active) = TunnelPhase::Active(Box::new(prev)).begin_connect();
    assert!(was_active);

    let warning = Warning::KillSwitchEngageFailed {
        detail: "engage failed".to_string(),
    };
    let error = sample_error("shield failed");
    let (failed, detached) =
        connecting.rollback_shield_failure(error.clone(), kill_switch(true, Some(warning.clone())), false);
    assert_eq!(detached.map(|s| s.profile_id.into_inner()), Some("p1".to_string()));
    assert_eq!(failed.connection_state(), ConnectionState::Error);
    assert!(failed.is_kill_switch_blocked());
    assert!(failed.active_session().is_none());
    assert_eq!(failed.last_error(), Some(&error));
    assert_eq!(
        failed.collect_session_warnings(),
        vec![warning.clone(), target_warning.clone()]
    );
    match failed {
        TunnelPhase::Error {
            last_error,
            kill_switch,
            kill_switch_target_warnings,
            ..
        } => {
            assert_eq!(last_error, error);
            assert_eq!(kill_switch.warning, Some(warning));
            assert_eq!(kill_switch_target_warnings, vec![target_warning]);
        }
        other => panic!("expected Error phase, got {other:?}"),
    }
}

#[test]
fn commit_active_replaces_previous_session_and_returns_it() {
    let (connecting, _) = TunnelPhase::Active(Box::new(sample_session("old", SessionHealth::Healthy))).begin_connect();
    let (active, detached) = connecting.commit_active(sample_session("new", SessionHealth::Healthy));
    assert_eq!(detached.map(|s| s.profile_id.into_inner()), Some("old".to_string()));
    assert_eq!(active.active_session().map(|s| s.profile_id.as_str()), Some("new"));
}

#[test]
fn degraded_interceptor_and_release_failed_recover_healthy_and_clear_errors() {
    let mut disconnected: TunnelPhase<()> = TunnelPhase::default();
    assert!(!disconnected.mark_degraded(
        DegradedReason::InterceptorDown { driver_running: false },
        kill_switch(false, None),
        None,
    ));
    assert!(!disconnected.recover_healthy());

    let mut active = TunnelPhase::Active(Box::new(sample_session("p1", SessionHealth::Healthy)));
    assert!(!active.recover_healthy());

    let ks_warning = Warning::KillSwitchEngageFailed {
        detail: "interceptor down".to_string(),
    };
    let degraded_error = sample_error("interceptor stopped");
    assert!(active.mark_degraded(
        DegradedReason::InterceptorDown { driver_running: true },
        kill_switch(true, Some(ks_warning.clone())),
        Some(degraded_error.clone()),
    ));
    assert_eq!(active.connection_state(), ConnectionState::Degraded);
    assert!(active.is_kill_switch_blocked());
    assert_eq!(active.last_error(), Some(&degraded_error));
    assert_eq!(
        active.collect_session_warnings(),
        vec![Warning::InterceptorDegraded, ks_warning]
    );

    assert!(active.recover_healthy());
    assert_eq!(active.connection_state(), ConnectionState::Connected);
    assert!(!active.is_kill_switch_blocked());
    assert!(active.last_error().is_none());
    assert!(active.collect_session_warnings().is_empty());

    let release_error = sample_error("release timeout");
    assert!(active.mark_degraded(
        DegradedReason::KillSwitchReleaseFailed {
            detail: "pipe timeout".to_string(),
        },
        kill_switch(true, None),
        Some(release_error.clone()),
    ));
    assert_eq!(active.connection_state(), ConnectionState::Degraded);
    assert!(active.is_kill_switch_blocked());
    assert_eq!(active.last_error(), Some(&release_error));

    assert!(active.recover_healthy());
    assert_eq!(active.connection_state(), ConnectionState::Connected);
    assert!(!active.is_kill_switch_blocked());
    assert!(active.last_error().is_none());
}

#[test]
fn mark_degraded_preserves_existing_kill_switch_warning_and_error_when_none() {
    let mut active = TunnelPhase::Active(Box::new(sample_session("p1", SessionHealth::Healthy)));
    let ks_warning = Warning::KillSwitchEngageFailed {
        detail: "engage failed".to_string(),
    };
    let initial_error = sample_error("initial degraded error");
    assert!(active.mark_degraded(
        DegradedReason::InterceptorDown { driver_running: false },
        kill_switch(false, Some(ks_warning.clone())),
        Some(initial_error.clone()),
    ));

    // A follow-up degraded update with None warning/error must keep the prior diagnostics.
    assert!(active.mark_degraded(
        DegradedReason::InterceptorDown { driver_running: true },
        kill_switch(false, None),
        None,
    ));
    assert_eq!(active.last_error(), Some(&initial_error));
    assert_eq!(
        active.collect_session_warnings(),
        vec![Warning::InterceptorDegraded, ks_warning]
    );
}

#[test]
fn protected_dns_upstream_down_does_not_demote_health() {
    let mut disconnected: TunnelPhase<()> = TunnelPhase::default();
    assert!(!disconnected.set_protected_dns_upstream_down(true));

    let mut session = sample_session("p1", SessionHealth::Healthy);
    session.protected_dns = ProtectedDnsState::Active { upstream_down: false };
    let mut active = TunnelPhase::Active(Box::new(session));
    assert!(active.set_protected_dns_upstream_down(true));
    assert!(!active.set_protected_dns_upstream_down(true));
    assert_eq!(active.connection_state(), ConnectionState::Connected);
    assert_eq!(
        active.active_session().map(|s| &s.health),
        Some(&SessionHealth::Healthy)
    );
    assert_eq!(
        active.collect_session_warnings(),
        vec![Warning::ProtectedDnsUpstreamDown]
    );

    assert!(active.set_protected_dns_upstream_down(false));
    assert!(!active.set_protected_dns_upstream_down(false));
    assert!(active.collect_session_warnings().is_empty());
}

#[test]
fn protected_dns_upstream_down_ignored_when_protected_dns_inactive() {
    let mut active = TunnelPhase::Active(Box::new(sample_session("p1", SessionHealth::Healthy)));
    assert!(!active.set_protected_dns_upstream_down(true));
    assert!(active.collect_session_warnings().is_empty());
    assert_eq!(active.connection_state(), ConnectionState::Connected);

    let mut failed_session = sample_session("p1", SessionHealth::Healthy);
    failed_session.protected_dns = ProtectedDnsState::FailedToStart {
        warning: Some(Warning::ProtectedDnsServiceUnavailable),
    };
    assert!(failed_session.protected_dns.is_configured());
    assert!(!failed_session.protected_dns.is_active());
    assert_eq!(
        failed_session.protected_dns.warning(),
        Some(Warning::ProtectedDnsServiceUnavailable)
    );
    let mut failed = TunnelPhase::Active(Box::new(failed_session));
    assert!(!failed.set_protected_dns_upstream_down(true));
    assert_eq!(
        failed.collect_session_warnings(),
        vec![Warning::ProtectedDnsServiceUnavailable]
    );
}

#[test]
fn protected_dns_state_helpers_match_variants() {
    assert!(!ProtectedDnsState::Disabled.is_configured());
    assert!(!ProtectedDnsState::Disabled.is_active());
    assert_eq!(ProtectedDnsState::Disabled.warning(), None);

    let failed = ProtectedDnsState::FailedToStart {
        warning: Some(Warning::ProtectedDnsServiceUnavailable),
    };
    assert!(failed.is_configured());
    assert!(!failed.is_active());
    assert_eq!(failed.warning(), Some(Warning::ProtectedDnsServiceUnavailable));

    let active_ok = ProtectedDnsState::Active { upstream_down: false };
    assert!(active_ok.is_configured());
    assert!(active_ok.is_active());
    assert_eq!(active_ok.warning(), None);

    let active_down = ProtectedDnsState::Active { upstream_down: true };
    assert!(active_down.is_configured());
    assert!(active_down.is_active());
    assert_eq!(active_down.warning(), Some(Warning::ProtectedDnsUpstreamDown));
}

#[test]
fn fail_and_disconnect_detach_session_and_preserve_target_warnings() {
    let target_warning = sample_target_warning("ExampleApp");
    let mut session = sample_session("p1", SessionHealth::Healthy);
    session.kill_switch_target_warnings = vec![target_warning.clone()];
    let active = TunnelPhase::Active(Box::new(session));
    let err = sample_error("mihomo exited");
    let (failed, detached) = active.fail(err.clone(), kill_switch(true, None));
    assert_eq!(detached.map(|s| s.profile_id.into_inner()), Some("p1".to_string()));
    assert_eq!(failed.connection_state(), ConnectionState::Error);
    assert!(failed.is_kill_switch_blocked());
    assert_eq!(failed.last_error(), Some(&err));
    assert_eq!(failed.collect_session_warnings(), vec![target_warning.clone()]);

    let (connecting, _) = TunnelPhase::Active(Box::new(sample_session("p2", SessionHealth::Healthy))).begin_connect();
    let disconnect_err = sample_error("cleanup failed");
    let (mut disconnected, detached) = connecting.disconnect(kill_switch(true, None), Some(disconnect_err.clone()));
    assert_eq!(detached.map(|s| s.profile_id.into_inner()), Some("p2".to_string()));
    assert_eq!(disconnected.connection_state(), ConnectionState::Disconnected);
    assert!(disconnected.is_kill_switch_blocked());
    assert_eq!(disconnected.last_error(), Some(&disconnect_err));

    disconnected.set_kill_switch_target_warnings(vec![target_warning.clone()]);
    assert_eq!(disconnected.collect_session_warnings(), vec![target_warning]);
}

#[test]
fn collect_session_warnings_is_deterministic_across_all_phases() {
    let target_warning = sample_target_warning("ExampleApp");
    let mut session = sample_session(
        "p1",
        SessionHealth::Degraded {
            reason: DegradedReason::InterceptorDown { driver_running: false },
            kill_switch_blocked: true,
        },
    );
    session.kill_switch_warning = Some(Warning::KillSwitchEngageFailed {
        detail: "kill switch failed".to_string(),
    });
    session.physical_binding_warning = Some(Warning::PhysicalAdapterNotFound);
    session.protected_dns = ProtectedDnsState::Active { upstream_down: true };
    session.kill_switch_target_warnings = vec![
        target_warning.clone(),
        Warning::Module {
            module_code: "MOD_TEST".to_string(),
            severity: HealthSeverity::Warn,
            title: "Module notice".to_string(),
            detail: "Synthetic detail".to_string(),
        },
    ];

    let active = TunnelPhase::Active(Box::new(session));
    let expected = vec![
        Warning::PhysicalAdapterNotFound,
        Warning::ProtectedDnsUpstreamDown,
        target_warning.clone(),
        Warning::Module {
            module_code: "MOD_TEST".to_string(),
            severity: HealthSeverity::Warn,
            title: "Module notice".to_string(),
            detail: "Synthetic detail".to_string(),
        },
        Warning::InterceptorDegraded,
        Warning::KillSwitchEngageFailed {
            detail: "kill switch failed".to_string(),
        },
    ];
    assert_eq!(active.collect_session_warnings(), expected);

    // During reconnect, previous session warnings remain visible without duplicating kill_switch_warning.
    let (connecting, _) = active.begin_connect();
    assert_eq!(connecting.collect_session_warnings(), expected);

    let mut disconnected: TunnelPhase<()> = TunnelPhase::default();
    assert!(disconnected.collect_session_warnings().is_empty());
    disconnected.set_kill_switch_target_warnings(vec![target_warning.clone()]);
    assert_eq!(disconnected.collect_session_warnings(), vec![target_warning.clone()]);

    let (error_phase, _) = disconnected.fail(sample_error("boom"), kill_switch(false, None));
    assert_eq!(error_phase.collect_session_warnings(), vec![target_warning]);
}

#[test]
fn needs_service_recovery_detects_degraded_kill_switch_warning_and_dns_service_outage() {
    let disconnected: TunnelPhase<()> = TunnelPhase::default();
    assert!(!disconnected.needs_service_recovery());

    let (error_phase, _) = TunnelPhase::<()>::default().fail(sample_error("boom"), kill_switch(false, None));
    assert!(!error_phase.needs_service_recovery());

    let (connecting, _) = TunnelPhase::<()>::default().begin_connect();
    assert!(!connecting.needs_service_recovery());

    let healthy_disabled = TunnelPhase::Active(Box::new(sample_session("p1", SessionHealth::Healthy)));
    assert!(!healthy_disabled.needs_service_recovery());

    let mut upstream_down = sample_session("p1", SessionHealth::Healthy);
    upstream_down.protected_dns = ProtectedDnsState::Active { upstream_down: true };
    assert!(!TunnelPhase::Active(Box::new(upstream_down)).needs_service_recovery());

    let mut port_busy = sample_session("p1", SessionHealth::Healthy);
    port_busy.protected_dns = ProtectedDnsState::FailedToStart {
        warning: Some(Warning::ProtectedDnsPortBusy {
            protocol: "UDP".to_string(),
            owner: None,
        }),
    };
    assert!(!TunnelPhase::Active(Box::new(port_busy)).needs_service_recovery());

    let degraded = TunnelPhase::Active(Box::new(sample_session(
        "p1",
        SessionHealth::Degraded {
            reason: DegradedReason::InterceptorDown { driver_running: false },
            kill_switch_blocked: true,
        },
    )));
    assert!(degraded.needs_service_recovery());

    let mut ks_warning = sample_session("p1", SessionHealth::Healthy);
    ks_warning.kill_switch_warning = Some(Warning::KillSwitchEngageFailed {
        detail: "service unavailable".to_string(),
    });
    assert!(TunnelPhase::Active(Box::new(ks_warning)).needs_service_recovery());

    let mut dns_unavailable = sample_session("p1", SessionHealth::Healthy);
    dns_unavailable.protected_dns = ProtectedDnsState::FailedToStart {
        warning: Some(Warning::ProtectedDnsServiceUnavailable),
    };
    assert!(TunnelPhase::Active(Box::new(dns_unavailable)).needs_service_recovery());
}
