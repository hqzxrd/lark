//! Pure VPN session lifecycle state machine parameterized over runtime handles `S`.
//!
//! Encodes the four explicit tunnel phases (`Disconnected`, `Error`, `Connecting`, `Active`)
//! so invalid flag combinations are unrepresentable and fail-closed rollbacks are tested
//! synchronously with `S = ()`.

use std::path::PathBuf;

use crate::diagnostics::{AppErrorPayload, Warning};
use crate::models::ids::ProfileId;
use crate::models::ConnectionState;

use super::signatures::SessionSignatures;

/// Active WFP / Kill-Switch shielding state held during a tunnel transition.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShieldState {
    pub kill_switch_engaged: bool,
    pub transient_shield_engaged: bool,
}

impl ShieldState {
    pub const fn is_any_engaged(self) -> bool {
        self.kill_switch_engaged || self.transient_shield_engaged
    }
}

/// Explicit Protected DNS state for an active session.
///
/// Upstream outage tracking is only representable while [`ProtectedDnsState::Active`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtectedDnsState {
    Disabled,
    FailedToStart { warning: Option<Warning> },
    Active { upstream_down: bool },
}

impl ProtectedDnsState {
    pub const fn is_configured(&self) -> bool {
        !matches!(self, Self::Disabled)
    }

    pub const fn is_active(&self) -> bool {
        matches!(self, Self::Active { .. })
    }

    pub fn warning(&self) -> Option<Warning> {
        match self {
            Self::Disabled => None,
            Self::FailedToStart { warning } => warning.clone(),
            Self::Active { upstream_down: true } => Some(Warning::ProtectedDnsUpstreamDown),
            Self::Active { upstream_down: false } => None,
        }
    }
}

/// Reason why a live tunnel session is operating in a degraded state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DegradedReason {
    InterceptorDown { driver_running: bool },
    KillSwitchReleaseFailed { detail: String },
}

/// Health status of an [`ActiveSession`].
///
/// Protected DNS upstream outages are stored separately in [`ProtectedDnsState`] and do not
/// demote the session to [`SessionHealth::Degraded`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionHealth {
    Healthy,
    Degraded {
        reason: DegradedReason,
        kill_switch_blocked: bool,
    },
}

/// State owned exclusively by a live tunnel session.
#[derive(Debug)]
pub struct ActiveSession<S> {
    pub profile_id: ProfileId,
    pub mihomo_binary_path: PathBuf,
    pub configured_standard_port: u16,
    pub configured_strict_port: u16,
    pub protected_dns: ProtectedDnsState,
    pub bound_physical_interface: Option<String>,
    pub physical_binding_warning: Option<Warning>,
    pub bound_virtual_interfaces: Vec<String>,
    pub signatures: SessionSignatures,
    pub health: SessionHealth,
    pub kill_switch_warning: Option<Warning>,
    pub kill_switch_target_warnings: Vec<Warning>,
    pub last_error: Option<AppErrorPayload>,
    pub handles: S,
}

/// Explicit lifecycle phase of the VPN tunnel.
#[derive(Debug)]
pub enum TunnelPhase<S> {
    Disconnected {
        kill_switch_blocked: bool,
        kill_switch_warning: Option<Warning>,
        kill_switch_target_warnings: Vec<Warning>,
        last_error: Option<AppErrorPayload>,
    },
    Error {
        kill_switch_blocked: bool,
        kill_switch_warning: Option<Warning>,
        kill_switch_target_warnings: Vec<Warning>,
        last_error: AppErrorPayload,
    },
    Connecting {
        previous: Option<Box<ActiveSession<S>>>,
        shield: ShieldState,
        kill_switch_warning: Option<Warning>,
    },
    Active(Box<ActiveSession<S>>),
}

impl<S> Default for TunnelPhase<S> {
    fn default() -> Self {
        Self::Disconnected {
            kill_switch_blocked: false,
            kill_switch_warning: None,
            kill_switch_target_warnings: Vec::new(),
            last_error: None,
        }
    }
}

impl<S> TunnelPhase<S> {
    pub fn connection_state(&self) -> ConnectionState {
        match self {
            Self::Disconnected { .. } => ConnectionState::Disconnected,
            Self::Error { .. } => ConnectionState::Error,
            Self::Connecting { .. } => ConnectionState::Connecting,
            Self::Active(session) => match session.health {
                SessionHealth::Healthy => ConnectionState::Connected,
                SessionHealth::Degraded { .. } => ConnectionState::Degraded,
            },
        }
    }

    pub fn is_kill_switch_blocked(&self) -> bool {
        match self {
            Self::Disconnected {
                kill_switch_blocked, ..
            }
            | Self::Error {
                kill_switch_blocked, ..
            } => *kill_switch_blocked,
            Self::Connecting { shield, .. } => shield.kill_switch_engaged,
            Self::Active(session) => session_kill_switch_blocked(&session.health),
        }
    }

    /// Returns the last recorded error for the current phase.
    ///
    /// Always returns `None` while in [`TunnelPhase::Connecting`], matching `begin_connect`
    /// clearing the previous error when a new transition starts.
    pub fn last_error(&self) -> Option<&AppErrorPayload> {
        match self {
            Self::Disconnected { last_error, .. } => last_error.as_ref(),
            Self::Error { last_error, .. } => Some(last_error),
            Self::Connecting { .. } => None,
            Self::Active(session) => session.last_error.as_ref(),
        }
    }

    pub fn active_session(&self) -> Option<&ActiveSession<S>> {
        match self {
            Self::Active(session) => Some(session),
            Self::Disconnected { .. } | Self::Error { .. } | Self::Connecting { .. } => None,
        }
    }

    pub fn active_session_mut(&mut self) -> Option<&mut ActiveSession<S>> {
        match self {
            Self::Active(session) => Some(session),
            Self::Disconnected { .. } | Self::Error { .. } | Self::Connecting { .. } => None,
        }
    }

    /// Returns `true` when an active session is degraded or missing service-backed protection
    /// (Kill-Switch warning or Protected DNS unavailable) and should recover once `lark-service`
    /// reconnects.
    pub fn needs_service_recovery(&self) -> bool {
        let Some(session) = self.active_session() else {
            return false;
        };
        !matches!(session.health, SessionHealth::Healthy)
            || session.kill_switch_warning.is_some()
            || matches!(
                session.protected_dns,
                ProtectedDnsState::FailedToStart {
                    warning: Some(Warning::ProtectedDnsServiceUnavailable)
                }
            )
    }

    /// Updates Kill-Switch target diagnostics on the current phase or active session.
    pub fn set_kill_switch_target_warnings(&mut self, warnings: Vec<Warning>) {
        match self {
            Self::Disconnected {
                kill_switch_target_warnings,
                ..
            }
            | Self::Error {
                kill_switch_target_warnings,
                ..
            } => *kill_switch_target_warnings = warnings,
            Self::Active(session) => session.kill_switch_target_warnings = warnings,
            Self::Connecting {
                previous: Some(session),
                ..
            } => session.kill_switch_target_warnings = warnings,
            Self::Connecting { previous: None, .. } => {}
        }
    }

    /// Transitions into `Connecting`, returning `was_already_active = true` when reconnecting
    /// over a live session (preserving `previous` for fail-closed rollback).
    pub fn begin_connect(self) -> (Self, bool) {
        match self {
            Self::Active(session) => {
                let shield = ShieldState {
                    kill_switch_engaged: session_kill_switch_blocked(&session.health),
                    transient_shield_engaged: false,
                };
                let kill_switch_warning = session.kill_switch_warning.clone();
                (
                    Self::Connecting {
                        previous: Some(session),
                        shield,
                        kill_switch_warning,
                    },
                    true,
                )
            }
            Self::Connecting {
                previous,
                shield,
                kill_switch_warning,
            } => {
                let was_already_active = previous.is_some();
                (
                    Self::Connecting {
                        previous,
                        shield,
                        kill_switch_warning,
                    },
                    was_already_active,
                )
            }
            Self::Disconnected {
                kill_switch_blocked,
                kill_switch_warning,
                ..
            }
            | Self::Error {
                kill_switch_blocked,
                kill_switch_warning,
                ..
            } => (
                Self::Connecting {
                    previous: None,
                    shield: ShieldState {
                        kill_switch_engaged: kill_switch_blocked,
                        transient_shield_engaged: false,
                    },
                    kill_switch_warning,
                },
                false,
            ),
        }
    }

    /// Handles a pre-connect/reload shield failure fail-closed.
    ///
    /// When reconnecting over a live tunnel that is still running, restores the previous
    /// [`ActiveSession`] while preserving `error` and any `kill_switch_warning` regardless
    /// of whether the previous session was `Healthy` or `Degraded`. When the previous session
    /// is no longer alive, transitions to [`TunnelPhase::Error`] and returns it for cleanup.
    pub fn rollback_shield_failure(
        self,
        error: AppErrorPayload,
        kill_switch_blocked: bool,
        kill_switch_warning: Option<Warning>,
        previous_still_alive: bool,
    ) -> (Self, Option<ActiveSession<S>>) {
        match self {
            Self::Connecting {
                previous: Some(mut previous),
                ..
            } if previous_still_alive => {
                previous.last_error = Some(error);
                if kill_switch_warning.is_some() {
                    previous.kill_switch_warning = kill_switch_warning;
                }
                match &mut previous.health {
                    SessionHealth::Degraded {
                        kill_switch_blocked: previous_blocked,
                        ..
                    } => {
                        *previous_blocked = kill_switch_blocked;
                    }
                    SessionHealth::Healthy => {}
                }
                (Self::Active(previous), None)
            }
            other => {
                let (detached, kill_switch_target_warnings) = detach_session_and_target_warnings(other);
                (
                    Self::Error {
                        kill_switch_blocked,
                        kill_switch_warning,
                        kill_switch_target_warnings,
                        last_error: error,
                    },
                    detached,
                )
            }
        }
    }

    /// Installs a newly established active session, returning any replaced session for cleanup.
    pub fn commit_active(self, session: ActiveSession<S>) -> (Self, Option<ActiveSession<S>>) {
        let (detached, _) = detach_session_and_target_warnings(self);
        (Self::Active(Box::new(session)), detached)
    }

    /// Marks the active session degraded and updates its canonical Kill-Switch warning and error.
    /// Passing `None` preserves any existing warning or error so subsequent recovery probes never
    /// wipe out an earlier `KillSwitchEngageFailed` diagnostic. Returns `false` when no session is active.
    pub fn mark_degraded(
        &mut self,
        reason: DegradedReason,
        kill_switch_blocked: bool,
        kill_switch_warning: Option<Warning>,
        last_error: Option<AppErrorPayload>,
    ) -> bool {
        let Self::Active(session) = self else {
            return false;
        };
        session.health = SessionHealth::Degraded {
            reason,
            kill_switch_blocked,
        };
        if kill_switch_warning.is_some() {
            session.kill_switch_warning = kill_switch_warning;
        }
        if last_error.is_some() {
            session.last_error = last_error;
        }
        true
    }

    /// Restores a degraded active session back to [`SessionHealth::Healthy`], clearing
    /// stale Kill-Switch warning and error state.
    pub fn recover_healthy(&mut self) -> bool {
        let Self::Active(session) = self else {
            return false;
        };
        if matches!(session.health, SessionHealth::Healthy) {
            return false;
        }
        session.health = SessionHealth::Healthy;
        session.kill_switch_warning = None;
        session.last_error = None;
        true
    }

    /// Toggles the Protected DNS upstream outage flag on an active session without
    /// changing [`SessionHealth`]. Ignored when Protected DNS is not [`ProtectedDnsState::Active`].
    pub fn set_protected_dns_upstream_down(&mut self, down: bool) -> bool {
        let Self::Active(session) = self else {
            return false;
        };
        let ProtectedDnsState::Active { upstream_down } = &mut session.protected_dns else {
            return false;
        };
        if *upstream_down == down {
            return false;
        }
        *upstream_down = down;
        true
    }

    /// Transitions to [`TunnelPhase::Error`], returning any detached session for cleanup.
    pub fn fail(
        self,
        error: AppErrorPayload,
        kill_switch_blocked: bool,
        kill_switch_warning: Option<Warning>,
    ) -> (Self, Option<ActiveSession<S>>) {
        let (detached, kill_switch_target_warnings) = detach_session_and_target_warnings(self);
        (
            Self::Error {
                kill_switch_blocked,
                kill_switch_warning,
                kill_switch_target_warnings,
                last_error: error,
            },
            detached,
        )
    }

    /// Transitions to [`TunnelPhase::Disconnected`] even when an error override is recorded,
    /// returning any detached session for cleanup.
    pub fn disconnect(
        self,
        kill_switch_blocked: bool,
        kill_switch_warning: Option<Warning>,
        error_override: Option<AppErrorPayload>,
    ) -> (Self, Option<ActiveSession<S>>) {
        let (detached, kill_switch_target_warnings) = detach_session_and_target_warnings(self);
        (
            Self::Disconnected {
                kill_switch_blocked,
                kill_switch_warning,
                kill_switch_target_warnings,
                last_error: error_override,
            },
            detached,
        )
    }

    /// Collects all warnings owned by the current phase and session in deterministic order.
    pub fn collect_session_warnings(&self) -> Vec<Warning> {
        let mut warnings = Vec::new();
        match self {
            Self::Disconnected {
                kill_switch_warning,
                kill_switch_target_warnings,
                ..
            }
            | Self::Error {
                kill_switch_warning,
                kill_switch_target_warnings,
                ..
            } => {
                push_optional(&mut warnings, kill_switch_warning);
                warnings.extend(kill_switch_target_warnings.iter().cloned());
            }
            Self::Connecting {
                previous,
                kill_switch_warning,
                ..
            } => {
                if let Some(session) = previous {
                    append_session_warnings(&mut warnings, session, false);
                }
                push_optional(&mut warnings, kill_switch_warning);
            }
            Self::Active(session) => {
                append_session_warnings(&mut warnings, session, true);
            }
        }
        warnings
    }
}

fn detach_session_and_target_warnings<S>(phase: TunnelPhase<S>) -> (Option<ActiveSession<S>>, Vec<Warning>) {
    match phase {
        TunnelPhase::Active(session) => {
            let target_warnings = session.kill_switch_target_warnings.clone();
            (Some(*session), target_warnings)
        }
        TunnelPhase::Connecting {
            previous: Some(session),
            ..
        } => {
            let target_warnings = session.kill_switch_target_warnings.clone();
            (Some(*session), target_warnings)
        }
        TunnelPhase::Disconnected {
            kill_switch_target_warnings,
            ..
        }
        | TunnelPhase::Error {
            kill_switch_target_warnings,
            ..
        } => (None, kill_switch_target_warnings),
        TunnelPhase::Connecting { previous: None, .. } => (None, Vec::new()),
    }
}

fn session_kill_switch_blocked(health: &SessionHealth) -> bool {
    match health {
        SessionHealth::Healthy => false,
        SessionHealth::Degraded {
            kill_switch_blocked, ..
        } => *kill_switch_blocked,
    }
}

fn append_session_warnings<S>(
    warnings: &mut Vec<Warning>,
    session: &ActiveSession<S>,
    include_kill_switch_warning: bool,
) {
    push_optional(warnings, &session.physical_binding_warning);
    if let Some(warning) = session.protected_dns.warning() {
        warnings.push(warning);
    }
    warnings.extend(session.kill_switch_target_warnings.iter().cloned());

    if matches!(
        session.health,
        SessionHealth::Degraded {
            reason: DegradedReason::InterceptorDown { .. },
            ..
        }
    ) {
        warnings.push(Warning::InterceptorDegraded);
    }
    if include_kill_switch_warning {
        push_optional(warnings, &session.kill_switch_warning);
    }
}

fn push_optional(warnings: &mut Vec<Warning>, warning: &Option<Warning>) {
    if let Some(warning) = warning {
        warnings.push(warning.clone());
    }
}
