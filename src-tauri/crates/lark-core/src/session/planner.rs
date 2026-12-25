//! Pure transition planner and network adapter drift evaluator for VPN sessions.
//!
//! Converts current [`TunnelPhase`], desired session configuration, and trigger kind into
//! an explicit [`TransitionPlan`] (`NoOp`, `ColdRestart`, or targeted `HotReload`).

use std::path::PathBuf;

use crate::models::ids::ProfileId;

use super::signatures::SessionSignatures;
use super::state::{SessionHealth, TunnelPhase};

/// Event that initiated session reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionTrigger {
    Connect,
    ConfigChanged,
    ProfileSwitched,
    GeoDbUpdated,
    NetworkChanged,
}

/// Target session parameters evaluated against the currently running phase.
#[derive(Debug, Clone, PartialEq)]
pub struct DesiredSession {
    pub profile_id: ProfileId,
    pub mihomo_binary_path: PathBuf,
    pub standard_port: u16,
    pub strict_port: u16,
    pub protected_dns: bool,
    pub has_enabled_apps: bool,
    pub has_kill_switch_rules: bool,
    pub signatures: SessionSignatures,
}

/// Shielding actions required for a full cold tunnel restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColdRestartPlan {
    pub engage_kill_switch_block: bool,
    pub engage_reload_shield: bool,
}

/// Targeted actions for an in-place hot-reload of a healthy running session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotReloadPlan {
    pub reload_mihomo: bool,
    pub close_connections: bool,
    pub restart_interceptor: bool,
    pub engage_reload_shield: bool,
    pub sync_kill_switch_in_place: bool,
    pub kill_switch_changed: bool,
    pub restart_watchdog: bool,
    pub restart_latency_poller: bool,
}

/// Reconciliation plan produced by [`plan_transition`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionPlan {
    NoOp,
    ColdRestart(ColdRestartPlan),
    HotReload(HotReloadPlan),
}

/// Computes whether the active session can be left alone, hot-reloaded, or must cold-restart.
///
/// [`TransitionTrigger::GeoDbUpdated`] never collapses to [`TransitionPlan::NoOp`] because
/// updated GeoDB files on disk are not reflected in [`SessionSignatures`].
pub fn plan_transition<S>(
    phase: &TunnelPhase<S>,
    mihomo_alive: bool,
    desired: &DesiredSession,
    trigger: TransitionTrigger,
) -> TransitionPlan {
    let cold_restart = |was_running: bool| {
        TransitionPlan::ColdRestart(ColdRestartPlan {
            engage_kill_switch_block: desired.has_kill_switch_rules,
            engage_reload_shield: was_running && desired.has_enabled_apps,
        })
    };

    if trigger == TransitionTrigger::Connect {
        return cold_restart(matches!(phase, TunnelPhase::Active(_)));
    }

    let TunnelPhase::Active(current) = phase else {
        return cold_restart(false);
    };

    if current.health != SessionHealth::Healthy || !mihomo_alive {
        return cold_restart(true);
    }

    let runtime_binding_changed = current.configured_standard_port != desired.standard_port
        || current.configured_strict_port != desired.strict_port
        || current.protected_dns.is_configured() != desired.protected_dns
        || current.mihomo_binary_path != desired.mihomo_binary_path;
    if runtime_binding_changed {
        return cold_restart(true);
    }

    let proxifyre_changed = current.signatures.proxifyre != desired.signatures.proxifyre;
    let profile_changed = trigger == TransitionTrigger::ProfileSwitched
        || current.signatures.profile != desired.signatures.profile
        || current.profile_id != desired.profile_id;
    let kill_switch_changed = current.signatures.kill_switch != desired.signatures.kill_switch;
    let routing_changed = current.signatures.routing != desired.signatures.routing;

    let reload_mihomo =
        proxifyre_changed || profile_changed || routing_changed || trigger == TransitionTrigger::GeoDbUpdated;

    if !reload_mihomo && !kill_switch_changed {
        return TransitionPlan::NoOp;
    }

    // `mihomo`'s in-place `PUT /configs?force=true` recreates WireGuard/AmneziaWG devices inside
    // the same process while the previous UDP socket/handshake can still linger, causing ~2 min
    // peer-roaming stalls and DNS timeouts. Force a clean fail-closed cold restart whenever a
    // `mihomo` config reload touches a `wireguard` profile so the OS destroys the old socket first.
    let involves_wireguard = current.signatures.profile.protocol.eq_ignore_ascii_case("wireguard")
        || desired.signatures.profile.protocol.eq_ignore_ascii_case("wireguard");
    if reload_mihomo && involves_wireguard {
        return cold_restart(true);
    }

    TransitionPlan::HotReload(HotReloadPlan {
        reload_mihomo,
        close_connections: profile_changed || routing_changed,
        restart_interceptor: proxifyre_changed,
        engage_reload_shield: proxifyre_changed && (desired.has_kill_switch_rules || desired.has_enabled_apps),
        sync_kill_switch_in_place: !proxifyre_changed && kill_switch_changed,
        kill_switch_changed,
        restart_watchdog: proxifyre_changed,
        restart_latency_poller: profile_changed,
    })
}

/// Inputs used to detect meaningful network adapter changes while connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterDriftInput<'a> {
    pub module_owns_interface: bool,
    pub server_is_loopback: bool,
    pub bind_physical_interface: bool,
    pub has_enabled_apps: bool,
    pub current_physical_interface: Option<&'a str>,
    pub desired_physical_interface: Option<&'a str>,
    pub current_virtual_interfaces: &'a [String],
    pub desired_virtual_interfaces: &'a [String],
}

/// Outcome of comparing observed adapters against those bound to the active session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdapterDrift {
    pub physical_drifted: bool,
    pub virtual_drifted: bool,
}

impl AdapterDrift {
    pub const fn should_reload(&self) -> bool {
        self.physical_drifted || self.virtual_drifted
    }
}

/// Evaluates whether a network change requires reloading the active tunnel.
///
/// Never unbinds to `None` on transient physical adapter drops so outbound traffic cannot
/// fall open onto a virtual VPN adapter.
pub fn evaluate_adapter_drift(input: &AdapterDriftInput<'_>) -> AdapterDrift {
    let physical_drifted = !input.module_owns_interface
        && !input.server_is_loopback
        && input.bind_physical_interface
        && input.desired_physical_interface.is_some()
        && input.desired_physical_interface != input.current_physical_interface;
    let virtual_drifted =
        input.has_enabled_apps && input.desired_virtual_interfaces != input.current_virtual_interfaces;
    AdapterDrift {
        physical_drifted,
        virtual_drifted,
    }
}
