//! Coordinates Kill-Switch rule resolution and WFP state transitions over `ServiceClient`.
//!
//! Keeps partial target resilience: unresolved rules emit warnings without dropping protection
//! for other valid targets, and refuses to report success if zero targets resolve when required.

use lark_core::diagnostics::Warning;
use lark_ipc::{KillSwitchStateRequest, KillSwitchTarget, ServiceRequest, ServiceResponse};
use tracing::{info, warn};

use crate::infra::interceptor::proxifyre::{resolve_proxifyre_exe_path, MAX_ENUM_EXES_PER_TARGET};
use crate::infra::service_client::{service_response_error, ServiceClient};
use crate::modules::ModuleHooksSnapshot;
use lark_core::error::{AppError, AppResult};
use lark_core::models::{AppRule, AppSettings};

use super::target_filter::{
    resolve_single_kill_switch_target, KillSwitchFilterContext, KillSwitchPersistence, ResolvedSingleTarget,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum EngageBlockScope {
    KillSwitchOnly,
    IncludeTransientNonKillSwitch,
}

struct UnresolvedTarget {
    app_name: String,
    rule_id: String,
}

struct ResolvedKillSwitchTargets {
    targets: Vec<KillSwitchTarget>,
    unresolved: Vec<UnresolvedTarget>,
    truncated: Vec<String>,
}

/// Coordinates Per-App Kill-Switch enforcement with `LarkHelperService` (dynamic WFP
/// session + opt-in persistent Windows Defender Firewall rules).
///
/// WFP `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6` executes inside `tcpip.sys` BEFORE the NDIS
/// LightWeight Filter (`ndisrd.sys` / `ProxiFyre`):
/// - `engage_block` blocks non-loopback connections while offline, switching, or degraded.
/// - `release_while_connected` tears down full blocks once `mihomo` + `ProxiFyre` + `ndisrd`
///   are verified healthy (retaining port-53 leak guards).
/// - `apply_shutdown_policy` clears dynamic blocks and keeps ONLY `kill_switch_persistent == true`.
#[derive(Debug, Clone, Default)]
pub struct KillSwitchManager {
    service_client: ServiceClient,
}

impl KillSwitchManager {
    pub fn new(service_client: ServiceClient) -> Self {
        Self { service_client }
    }

    pub fn has_kill_switch_rules(rules: &[AppRule]) -> bool {
        rules.iter().any(|r| r.enabled && r.kill_switch)
    }

    pub fn has_persistent_rules(rules: &[AppRule]) -> bool {
        rules
            .iter()
            .any(|r| r.enabled && r.kill_switch && r.kill_switch_persistent)
    }

    /// Inspects enabled Kill-Switch rules and returns non-blocking health warnings when
    /// any individual rule resolves to 0 executables or exceeds the enumeration cap.
    pub fn inspect_target_warnings(
        &self,
        rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
    ) -> Vec<Warning> {
        let resolved = self.resolve_targets_filtered(rules, Some(settings), Some(module_hooks));
        let mut warnings = Vec::new();
        for entry in resolved.unresolved {
            warnings.push(Warning::KillSwitchTargetUnresolved {
                app_name: entry.app_name,
                target: entry.rule_id,
            });
        }
        for app_name in resolved.truncated {
            warnings.push(Warning::KillSwitchTargetTruncated {
                app_name,
                limit: MAX_ENUM_EXES_PER_TARGET as u32,
                total: None,
            });
        }
        warnings
    }

    /// Resolve all enabled `AppRule`s with `kill_switch == true` into concrete targets.
    pub fn resolve_targets(&self, rules: &[AppRule]) -> Vec<KillSwitchTarget> {
        self.resolve_targets_filtered(rules, None, None).targets
    }

    /// Engage fail-closed blocking (non-loopback) for all valid Kill-Switch targets.
    pub fn engage_block(
        &self,
        rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
    ) -> AppResult<()> {
        self.apply_block(rules, settings, module_hooks, EngageBlockScope::KillSwitchOnly)
            .map(|_| ())
    }

    /// Engage fail-closed blocking for Kill-Switch targets plus a transient dynamic WFP
    /// shield for enabled non-Kill-Switch apps during brief `ProxiFyreService` reloads.
    pub fn engage_reload_shield(
        &self,
        rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
    ) -> AppResult<bool> {
        self.apply_block(
            rules,
            settings,
            module_hooks,
            EngageBlockScope::IncludeTransientNonKillSwitch,
        )
    }

    /// Release full outbound Kill-Switch blocks while VPN + `ProxiFyre` + `ndisrd` are healthy.
    pub fn release_while_connected(
        &self,
        rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
    ) -> AppResult<()> {
        let targets = self
            .resolve_targets_filtered(rules, Some(settings), Some(module_hooks))
            .targets;
        let blocked_loopback_ports = loopback_ports_for(&targets, settings);
        info!("KillSwitchManager::release_while_connected");

        self.send_kill_switch_request(KillSwitchStateRequest {
            block_active: false,
            targets,
            transient_targets: Vec::new(),
            block_inbound_interfaces: module_hooks.block_inbound_interfaces.clone(),
            blocked_loopback_ports,
        })
    }

    /// Apply shutdown policy when Lark exits: keeps ONLY `kill_switch_persistent == true` targets.
    pub fn apply_shutdown_policy(
        &self,
        rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
    ) -> AppResult<()> {
        let resolved = self
            .resolve_targets_filtered(rules, Some(settings), Some(module_hooks))
            .targets;
        let persistent_targets: Vec<KillSwitchTarget> = resolved.into_iter().filter(|t| t.persistent).collect();
        let keep_persistent = !persistent_targets.is_empty();
        let blocked_loopback_ports = loopback_ports_for(&persistent_targets, settings);
        info!(
            "KillSwitchManager::apply_shutdown_policy (keep_persistent={}, persistent_targets={})",
            keep_persistent,
            persistent_targets.len()
        );

        self.send_kill_switch_request(KillSwitchStateRequest {
            block_active: keep_persistent,
            targets: persistent_targets,
            transient_targets: Vec::new(),
            block_inbound_interfaces: Vec::new(),
            blocked_loopback_ports,
        })
    }

    fn resolve_targets_filtered(
        &self,
        rules: &[AppRule],
        settings: Option<&AppSettings>,
        module_hooks: Option<&ModuleHooksSnapshot>,
    ) -> ResolvedKillSwitchTargets {
        let mihomo_path = settings.and_then(|s| s.mihomo_path.as_deref());
        let proxifyre_exe_buf = settings.map(resolve_proxifyre_exe_path);
        let excludes: &[String] = module_hooks.map(|h| h.interceptor_excludes.as_slice()).unwrap_or(&[]);

        let mut targets = Vec::new();
        let mut unresolved = Vec::new();
        let mut truncated = Vec::new();

        let filter = KillSwitchFilterContext {
            mihomo_path,
            proxifyre_exe: proxifyre_exe_buf.as_deref(),
            interceptor_excludes: excludes,
        };
        for rule in rules.iter().filter(|r| r.enabled && r.kill_switch) {
            let ResolvedSingleTarget {
                target: resolved,
                truncated: was_truncated,
            } = resolve_single_kill_switch_target(
                rule.id.as_str(),
                &rule.target,
                KillSwitchPersistence::from_persistent(rule.kill_switch_persistent),
                &filter,
            );
            if was_truncated {
                truncated.push(rule.display_name.clone());
            }
            match resolved {
                Some(t) => targets.push(t),
                None => unresolved.push(UnresolvedTarget {
                    app_name: rule.display_name.clone(),
                    rule_id: rule.id.as_str().to_string(),
                }),
            }
        }

        ResolvedKillSwitchTargets {
            targets,
            unresolved,
            truncated,
        }
    }

    fn resolve_transient_targets(
        &self,
        rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
    ) -> Vec<KillSwitchTarget> {
        let mihomo_path = settings.mihomo_path.as_deref();
        let proxifyre_exe_buf = resolve_proxifyre_exe_path(settings);
        let excludes: &[String] = module_hooks.interceptor_excludes.as_slice();

        let filter = KillSwitchFilterContext {
            mihomo_path,
            proxifyre_exe: Some(proxifyre_exe_buf.as_path()),
            interceptor_excludes: excludes,
        };
        rules
            .iter()
            .filter(|r| r.enabled && !r.kill_switch)
            .filter_map(|rule| {
                resolve_single_kill_switch_target(
                    rule.id.as_str(),
                    &rule.target,
                    KillSwitchPersistence::SessionOnly,
                    &filter,
                )
                .target
            })
            .collect()
    }

    fn apply_block(
        &self,
        rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
        scope: EngageBlockScope,
    ) -> AppResult<bool> {
        let has_kill_switch_rules = Self::has_kill_switch_rules(rules);
        let resolved = self.resolve_targets_filtered(rules, Some(settings), Some(module_hooks));

        if has_kill_switch_rules && resolved.targets.is_empty() {
            return Err(missing_kill_switch_targets_error(&resolved.unresolved));
        }
        if !resolved.unresolved.is_empty() {
            let formatted = format_unresolved_targets(&resolved.unresolved);
            warn!(
                "Kill-Switch target resolution skipped {} unresolved rule(s) while blocking {} valid target(s): {}",
                resolved.unresolved.len(),
                resolved.targets.len(),
                formatted
            );
        }

        let include_transient = scope == EngageBlockScope::IncludeTransientNonKillSwitch;
        let transient_targets = if include_transient {
            self.resolve_transient_targets(rules, settings, module_hooks)
        } else {
            Vec::new()
        };
        let has_transient = !transient_targets.is_empty();
        let block_active = !resolved.targets.is_empty() || has_transient;
        let blocked_loopback_ports = loopback_ports_for(&resolved.targets, settings);

        info!(
            "KillSwitchManager::engage_block (active={}, targets={}, transient_targets={})",
            block_active,
            resolved.targets.len(),
            transient_targets.len()
        );

        let res = self.send_kill_switch_request(KillSwitchStateRequest {
            block_active,
            targets: resolved.targets,
            transient_targets,
            block_inbound_interfaces: module_hooks.block_inbound_interfaces.clone(),
            blocked_loopback_ports,
        });

        match res {
            Ok(()) => Ok(has_transient),
            Err(err) if !has_kill_switch_rules && include_transient => {
                warn!("Transient reload WFP shield skipped (helper unavailable?): {err}");
                Ok(false)
            }
            Err(err) => Err(err),
        }
    }

    fn send_kill_switch_request(&self, req: KillSwitchStateRequest) -> AppResult<()> {
        match self
            .service_client
            .send_request(ServiceRequest::SetKillSwitchState(req))?
        {
            ServiceResponse::Ok { .. } | ServiceResponse::Health(_) => Ok(()),
            ServiceResponse::Error { code, message } => {
                Err(service_response_error(&code, &message, AppError::Firewall))
            }
        }
    }
}

fn loopback_ports_for(targets: &[KillSwitchTarget], settings: &AppSettings) -> Vec<u16> {
    if !targets.is_empty() && settings.standard_port > 0 {
        vec![settings.standard_port]
    } else {
        Vec::new()
    }
}

fn format_unresolved_targets(unresolved: &[UnresolvedTarget]) -> String {
    unresolved
        .iter()
        .map(|entry| format!("'{}' ({})", entry.app_name, entry.rule_id))
        .collect::<Vec<_>>()
        .join(", ")
}

fn missing_kill_switch_targets_error(unresolved: &[UnresolvedTarget]) -> AppError {
    if !unresolved.is_empty() {
        AppError::Firewall(format!(
            "Kill-Switch target resolution failed (no valid executables or MSIX package family) for rule(s): {}",
            format_unresolved_targets(unresolved)
        ))
    } else {
        AppError::Firewall(
            "Kill-Switch is enabled, but zero target executables or MSIX packages were resolved".to_string(),
        )
    }
}
