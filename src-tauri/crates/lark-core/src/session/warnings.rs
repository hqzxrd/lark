//! Pure evaluator producing ordered runtime [`Warning`] lists for both fast transition updates
//! and full status snapshots.
//!
//! Keeps warning policy free of OS, SCM, IPC, and filesystem I/O by accepting optional
//! [`SystemProbeSnapshot`] data collected by the shell.

use crate::config_generator::{is_loopback_server, GeoDbStatus};
use crate::diagnostics::Warning;
use crate::models::ServiceStatus;

/// Windows SCM start type string indicating `ProxiFyreService` launches automatically at boot.
pub const PROXIFYRE_START_TYPE_AUTOMATIC: &str = "Automatic";

pub const MIN_RECURSIVE_GLOB_VERSION: (u32, u32, u32) = (2, 9, 0);

/// Slow OS, IPC, and filesystem probe outputs supplied during full status evaluation.
#[derive(Debug, Clone, Copy)]
pub struct SystemProbeSnapshot<'a> {
    pub service_status: &'a ServiceStatus,
    pub proxifyre_version: Option<&'a str>,
    pub active_system_proxy: Option<&'a str>,
    pub udp_offload_enabled: bool,
    pub geodb_status: GeoDbStatus,
}

/// Non-probe runtime and configuration inputs for [`evaluate_warnings`].
#[derive(Debug, Clone, Copy)]
pub struct WarningEvalInput<'a> {
    pub startup_warnings: &'a [Warning],
    pub runtime_warnings: &'a [Warning],
    pub module_warnings: &'a [Warning],
    pub portable_writable: bool,
    pub portable_warning_detail: Option<&'a str>,
    pub ru_direct: bool,
    pub mihomo_version: Option<&'a str>,
    pub mihomo_meets_min_version: bool,
    pub has_enabled_apps: bool,
    pub has_kill_switch_rules: bool,
    pub has_persistent_kill_switch_rules: bool,
    pub protected_dns_enabled: bool,
}

/// Returns `true` when the given ProxiFyre version is `2.9.0+` and supports recursive `**` globs.
///
/// `None` and unparseable strings return `false`.
pub fn proxifyre_supports_recursive_globs(version: Option<&str>) -> bool {
    version
        .and_then(parse_semver_triple)
        .is_some_and(|triple| triple >= MIN_RECURSIVE_GLOB_VERSION)
}

/// Returns [`Warning::PhysicalAdapterNotFound`] when physical-interface binding is enabled for a
/// non-loopback server and no physical adapter could be resolved.
pub fn physical_binding_warning(
    bind_physical_interface: bool,
    server: &str,
    bound_physical_interface: Option<&str>,
) -> Option<Warning> {
    if !bind_physical_interface || is_loopback_server(server) || bound_physical_interface.is_some() {
        return None;
    }
    Some(Warning::PhysicalAdapterNotFound)
}

/// Evaluates warnings in deterministic order.
///
/// When `probes` is `None` (fast transition emission), only `startup_warnings`,
/// `runtime_warnings`, and `module_warnings` are emitted so no probe-dependent warnings flash or
/// block UI state transitions. When `probes` is `Some`, the full ordered warning set is produced.
pub fn evaluate_warnings(input: &WarningEvalInput<'_>, probes: Option<&SystemProbeSnapshot<'_>>) -> Vec<Warning> {
    let mut warnings = Vec::new();
    warnings.extend(input.startup_warnings.iter().cloned());

    let Some(probes) = probes else {
        warnings.extend(input.runtime_warnings.iter().cloned());
        warnings.extend(input.module_warnings.iter().cloned());
        return warnings;
    };

    append_core_environment_warnings(&mut warnings, input, probes);

    if input.has_enabled_apps {
        append_proxifyre_warnings(&mut warnings, probes.service_status, probes.proxifyre_version);
    }

    warnings.extend(input.runtime_warnings.iter().cloned());

    if input.has_enabled_apps && !probes.service_status.pipe_connected {
        warnings.push(service_disconnected_warning(probes.service_status));
    }

    append_os_and_kill_switch_warnings(&mut warnings, input, probes);
    warnings.extend(input.module_warnings.iter().cloned());
    warnings
}

fn append_core_environment_warnings(
    warnings: &mut Vec<Warning>,
    input: &WarningEvalInput<'_>,
    probes: &SystemProbeSnapshot<'_>,
) {
    if !input.portable_writable {
        warnings.push(Warning::PortableNotWritable {
            detail: input.portable_warning_detail.map(str::to_string),
        });
    }

    if input.ru_direct && (!probes.geodb_status.has_geosite || !probes.geodb_status.has_any_geoip()) {
        warnings.push(Warning::GeodbMissing);
    }

    if let Some(version) = input.mihomo_version {
        if !input.mihomo_meets_min_version {
            warnings.push(Warning::MihomoOldVersion {
                version: version.to_string(),
            });
        }
    }
}

fn append_proxifyre_warnings(
    warnings: &mut Vec<Warning>,
    service_status: &ServiceStatus,
    proxifyre_version: Option<&str>,
) {
    if !service_status.proxifyre_installed {
        warnings.push(Warning::ProxifyreNotInstalled);
    }

    if !service_status.ndisrd_running {
        warnings.push(Warning::NdisrdNotRunning);
    }

    if let Some(version) = proxifyre_version {
        if !proxifyre_supports_recursive_globs(Some(version)) {
            warnings.push(Warning::ProxifyreOldVersion {
                version: version.to_string(),
            });
        }
    }

    if service_status
        .proxifyre_start_type
        .as_deref()
        .is_some_and(|start_type| start_type.eq_ignore_ascii_case(PROXIFYRE_START_TYPE_AUTOMATIC))
    {
        warnings.push(Warning::ProxifyreAutoStart);
    }
}

fn service_disconnected_warning(service_status: &ServiceStatus) -> Warning {
    if !service_status.installed {
        Warning::ServiceNotInstalled
    } else if !service_status.running {
        Warning::ServiceStopped
    } else {
        Warning::ServiceCallerMismatch
    }
}

fn append_os_and_kill_switch_warnings(
    warnings: &mut Vec<Warning>,
    input: &WarningEvalInput<'_>,
    probes: &SystemProbeSnapshot<'_>,
) {
    if let Some(proxy_server) = probes.active_system_proxy {
        warnings.push(Warning::WindowsSystemProxyActive {
            proxy_server: proxy_server.to_string(),
        });
    }

    if probes.udp_offload_enabled {
        warnings.push(Warning::WindowsUdpOffloadEnabled);
    }

    if input.has_kill_switch_rules && !input.protected_dns_enabled {
        warnings.push(Warning::KillSwitchDnsUnprotected);
    }

    if probes.service_status.pipe_connected
        && probes.service_status.firewall_profile_disabled
        && input.has_persistent_kill_switch_rules
    {
        warnings.push(Warning::FirewallProfileDisabled);
    }
}

/// Parse a `major.minor.patch` version string (ignoring optional fourth component or suffix).
pub fn parse_semver_triple(version: &str) -> Option<(u32, u32, u32)> {
    let mut parts = version.trim().split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    let patch_raw = parts.next().unwrap_or("0");
    let patch_digits: String = patch_raw.chars().take_while(|ch| ch.is_ascii_digit()).collect();
    let patch = if patch_digits.is_empty() {
        0
    } else {
        patch_digits.parse::<u32>().ok()?
    };
    Some((major, minor, patch))
}
