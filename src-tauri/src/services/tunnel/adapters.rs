//! Adapter probing preserves PPPoE-safe detection and deterministic interface bindings.

use std::sync::Arc;

use crate::infra::network::{detect_physical_adapter, list_adapters};
use crate::modules::{ModuleHooksSnapshot, ModuleRegistry};
use crate::services::blocking::run_blocking;
use crate::services::config::SessionInputs;
use lark_core::config_generator::is_loopback_server;
use lark_core::error::{AppError, AppResult};
use lark_core::models::Profile;
use lark_core::session::{SessionSignatures, SignatureInput};

#[derive(Debug, Clone, Default)]
pub(crate) struct AdapterBinding {
    /// `None` means no physical interface is bound (disabled, loopback, or unresolved).
    pub physical: Option<String>,
    pub virtual_aliases: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ResolvedSessionHooks {
    pub module_hooks: ModuleHooksSnapshot,
    pub binding: AdapterBinding,
}

pub(super) fn compute_signatures(inputs: &SessionInputs, resolved_hooks: &ResolvedSessionHooks) -> SessionSignatures {
    SessionSignatures::compute(&SignatureInput {
        settings: &inputs.settings,
        profile: &inputs.profile,
        app_rules: &inputs.app_rules,
        network_rules: &inputs.network_rules,
        module_hooks: &resolved_hooks.module_hooks,
        bound_physical_interface: resolved_hooks.binding.physical.as_deref(),
        virtual_interface_aliases: &resolved_hooks.binding.virtual_aliases,
    })
}

#[derive(Debug, Clone)]
pub(crate) struct NetworkAdapterProbe {
    pub module_owns_interface: bool,
    pub desired_physical: Option<String>,
    pub desired_virtual: Vec<String>,
}

pub(crate) async fn validate_profile(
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

pub(crate) async fn resolve_hooks(modules: &Arc<ModuleRegistry>, inputs: &SessionInputs) -> ResolvedSessionHooks {
    let server_is_loopback = is_loopback_server(&inputs.profile.server);
    let bind_physical_interface = inputs.settings.bind_physical_interface;
    let need_virtual = inputs.app_rules.iter().any(|rule| rule.enabled);
    let modules_ref = Arc::clone(modules);

    let probed = tokio::task::spawn_blocking(move || {
        let mut module_hooks = modules_ref.collect_hooks();
        let module_owns_interface = normalize_override(&module_hooks.outbound_interface_override).is_some();
        let need_physical = bind_physical_interface && !module_owns_interface && !server_is_loopback;

        let binding = if need_physical || need_virtual {
            detect_bindings(&module_hooks.virtual_adapter_keywords, need_physical, need_virtual)
        } else {
            AdapterBinding::default()
        };

        if let Some(ref physical_alias) = binding.physical {
            module_hooks.outbound_interface_override = Some(physical_alias.clone());
        }

        (module_hooks, binding)
    })
    .await;

    let (module_hooks, binding) = probed.unwrap_or_default();

    let physical = if server_is_loopback {
        None
    } else {
        normalize_override(&module_hooks.outbound_interface_override)
    };

    ResolvedSessionHooks {
        module_hooks,
        binding: AdapterBinding {
            physical,
            virtual_aliases: binding.virtual_aliases,
        },
    }
}

/// Returns `None` when no adapter-dependent feature is active or the blocking probe fails.
pub(crate) async fn probe_adapters(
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
        let module_override = normalize_override(&hooks.outbound_interface_override);
        let module_owns_interface = module_override.is_some();
        let need_physical = bind_physical_interface && !server_is_loopback && !module_owns_interface;

        let binding = detect_bindings(&hooks.virtual_adapter_keywords, need_physical, has_enabled_apps);

        let desired_physical = if server_is_loopback {
            None
        } else if module_owns_interface {
            module_override
        } else {
            binding.physical
        };

        NetworkAdapterProbe {
            module_owns_interface,
            desired_physical,
            desired_virtual: binding.virtual_aliases,
        }
    })
    .await
    .ok()
}

fn normalize_override(override_value: &Option<String>) -> Option<String> {
    override_value
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn detect_bindings(virtual_adapter_keywords: &[String], detect_physical: bool, list_virtual: bool) -> AdapterBinding {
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

    AdapterBinding {
        physical,
        virtual_aliases,
    }
}
