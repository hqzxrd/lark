//! Shared module-hook resolution and network adapter probing for VPN sessions.
//!
//! Consolidates physical/virtual adapter detection (preserving PPPoE-safe heuristics,
//! sorting, and deduplication) so session launch and network-change checks never diverge.

use std::sync::Arc;

use tracing::info;

use crate::infra::network::{detect_physical_adapter, list_adapters};
use crate::modules::{ModuleHooksSnapshot, ModuleRegistry};
use crate::services::blocking::run_blocking;
use crate::services::config::SessionInputs;
use lark_core::config_generator::is_loopback_server;
use lark_core::error::{AppError, AppResult};
use lark_core::models::{AppRule, AppSettings, Profile};
use lark_core::session::{SessionSignatures, SignatureInput};

/// Controls whether resolved physical adapter binding is logged during hook collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PhysicalBindingLogMode {
    LogSummary,
    Silent,
}

/// Module hooks together with the resolved physical and virtual adapter bindings.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedSessionHooks {
    pub module_hooks: ModuleHooksSnapshot,
    pub bound_physical_interface: Option<String>,
    pub virtual_interface_aliases: Vec<String>,
}

/// Computes deterministic session signatures for comparing active and desired state.
pub(super) fn compute_signatures(inputs: &SessionInputs, resolved_hooks: &ResolvedSessionHooks) -> SessionSignatures {
    SessionSignatures::compute(&SignatureInput {
        settings: &inputs.settings,
        profile: &inputs.profile,
        app_rules: &inputs.app_rules,
        network_rules: &inputs.network_rules,
        module_hooks: &resolved_hooks.module_hooks,
        bound_physical_interface: resolved_hooks.bound_physical_interface.as_deref(),
        virtual_interface_aliases: &resolved_hooks.virtual_interface_aliases,
    })
}

/// Current network adapter probe result consumed by `lark_core::session::evaluate_adapter_drift`.
#[derive(Debug, Clone)]
pub(crate) struct NetworkAdapterProbe {
    pub module_owns_interface: bool,
    pub desired_physical: Option<String>,
    pub desired_virtual: Vec<String>,
}

/// Runs optional module validation before connecting or switching to `profile`.
pub(crate) async fn validate_profile_with_modules(
    modules: &Arc<ModuleRegistry>,
    profile: &Profile,
    all_profiles: &[Profile],
    context: &'static str,
) -> AppResult<()> {
    let modules_ref = Arc::clone(modules);
    let profile_clone = profile.clone();
    let profiles_clone = all_profiles.to_vec();
    run_blocking(
        |err| AppError::ModuleBlocked(format!("{context}: {err}")),
        move || modules_ref.validate_before_connect_with_profiles(&profile_clone, &profiles_clone),
    )
    .await
}

/// Collects module hooks and probes physical/virtual adapters needed for a session launch or reload.
pub(crate) async fn collect_hooks_and_adapters(
    modules: &Arc<ModuleRegistry>,
    settings: &AppSettings,
    profile: &Profile,
    app_rules: &[AppRule],
    log_mode: PhysicalBindingLogMode,
) -> ResolvedSessionHooks {
    let server_is_loopback = is_loopback_server(&profile.server);
    let bind_physical_interface = settings.bind_physical_interface;
    let need_virtual = app_rules.iter().any(|rule| rule.enabled);
    let modules_ref = Arc::clone(modules);

    let probed = tokio::task::spawn_blocking(move || {
        let mut module_hooks = modules_ref.collect_hooks();
        let module_owns_interface = normalize_interface_override(&module_hooks.outbound_interface_override).is_some();
        let need_physical = bind_physical_interface && !module_owns_interface && !server_is_loopback;

        let (detected_physical, virtual_interface_aliases) = if need_physical || need_virtual {
            probe_adapters_blocking(&module_hooks.virtual_adapter_keywords, need_physical, need_virtual)
        } else {
            (None, Vec::new())
        };

        if let Some(ref physical_alias) = detected_physical {
            module_hooks.outbound_interface_override = Some(physical_alias.clone());
        }

        (module_hooks, detected_physical, virtual_interface_aliases)
    })
    .await;

    let (module_hooks, detected_physical, virtual_interface_aliases) = probed.unwrap_or_default();

    if let Some(ref physical_alias) = detected_physical {
        if log_mode == PhysicalBindingLogMode::LogSummary {
            info!("Binding mihomo outbound & DIRECT-PHYS to physical adapter '{physical_alias}'");
        }
    }

    let bound_physical_interface = if server_is_loopback {
        None
    } else {
        normalize_interface_override(&module_hooks.outbound_interface_override)
    };

    ResolvedSessionHooks {
        module_hooks,
        bound_physical_interface,
        virtual_interface_aliases,
    }
}

/// Probes current network adapters to detect drift while a VPN session is active.
///
/// Returns `None` when neither physical binding nor per-app interception is active, or if
/// the blocking probe task fails.
pub(crate) async fn probe_network_adapters(
    modules: &Arc<ModuleRegistry>,
    bind_physical_interface: bool,
    server_is_loopback: bool,
    has_enabled_apps: bool,
) -> Option<NetworkAdapterProbe> {
    if (!bind_physical_interface || server_is_loopback) && !has_enabled_apps {
        return None;
    }

    let modules_ref = Arc::clone(modules);
    tokio::task::spawn_blocking(move || {
        let hooks = modules_ref.collect_hooks();
        let module_override = normalize_interface_override(&hooks.outbound_interface_override);
        let module_owns_interface = module_override.is_some();
        let need_physical = bind_physical_interface && !server_is_loopback && !module_owns_interface;

        let (detected_physical, desired_virtual) =
            probe_adapters_blocking(&hooks.virtual_adapter_keywords, need_physical, has_enabled_apps);

        let desired_physical = if server_is_loopback {
            None
        } else if module_owns_interface {
            module_override
        } else {
            detected_physical
        };

        NetworkAdapterProbe {
            module_owns_interface,
            desired_physical,
            desired_virtual,
        }
    })
    .await
    .ok()
}

fn normalize_interface_override(override_value: &Option<String>) -> Option<String> {
    override_value
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn probe_adapters_blocking(
    virtual_adapter_keywords: &[String],
    detect_physical: bool,
    list_virtual: bool,
) -> (Option<String>, Vec<String>) {
    let physical = if detect_physical {
        detect_physical_adapter(virtual_adapter_keywords)
            .ok()
            .flatten()
            .map(|adapter| adapter.alias)
    } else {
        None
    };

    let virtual_aliases = if list_virtual {
        let mut aliases: Vec<String> = list_adapters(virtual_adapter_keywords)
            .unwrap_or_default()
            .into_iter()
            .filter(|adapter| adapter.is_virtual)
            .map(|adapter| adapter.alias)
            .collect();
        aliases.sort();
        aliases.dedup();
        aliases
    } else {
        Vec::new()
    };

    (physical, virtual_aliases)
}
