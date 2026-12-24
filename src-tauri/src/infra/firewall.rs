use lark_ipc::{KillSwitchStateRequest, KillSwitchTarget, ServiceRequest, ServiceResponse};
use tracing::info;

use crate::core::error::{AppError, AppResult};
use crate::core::models::{AppRule, AppSettings, AppTarget};
use crate::infra::interceptor::proxifyre::{
    resolve_proxifyre_exe_path, resolve_target_executables,
};
use crate::infra::service_client::ServiceClient;
use crate::modules::ModuleHooksSnapshot;

/// Coordinates Per-App Kill-Switch enforcement with `LarkHelperService` (dynamic WFP
/// session + opt-in persistent Windows Defender Firewall rules).
///
/// Architectural note (Windows 11 outbound network stack order):
/// WFP `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6` executes inside `tcpip.sys` BEFORE the NDIS
/// LightWeight Filter (`ndisrd.sys` / `ProxiFyre`). Therefore:
/// - `engage_block` blocks non-loopback outbound connections whenever VPN or the
///   interceptor is offline, switching, or degraded.
/// - `release_while_connected` tears down outbound blocks once `mihomo` + `ProxiFyre`
///   + `ndisrd` are confirmed healthy so packets reach `ProxiFyre` at NDIS LWF.
/// - `apply_shutdown_policy` releases all dynamic blocks on app exit and keeps ONLY
///   targets explicitly marked `kill_switch_persistent == true`.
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

    /// Resolve all enabled `AppRule`s with `kill_switch == true` into concrete executable
    /// targets for WFP (`FwpmGetAppIdFromFileName0`) and Windows Firewall rules.
    ///
    /// Automatically expands `PathPrefix`, `WildcardPattern`, and `MsixPackageFamily`
    /// (both installed package folder and `extra_data_prefixes` such as auto-updating
    /// Squirrel/data folders) into concrete `.exe` paths on disk.
    pub fn resolve_targets(&self, rules: &[AppRule]) -> Vec<KillSwitchTarget> {
        let mut targets = Vec::new();

        for rule in rules.iter().filter(|r| r.enabled && r.kill_switch) {
            let executable_paths = resolve_target_executables(&rule.target);
            let package_family_name = match &rule.target {
                AppTarget::MsixPackageFamily {
                    package_family_name,
                    ..
                } => Some(package_family_name.clone()),
                _ => None,
            };

            if executable_paths.is_empty() && package_family_name.is_none() {
                continue;
            }

            targets.push(KillSwitchTarget {
                app_id: rule.id.clone(),
                executable_paths,
                package_family_name,
                persistent: rule.kill_switch_persistent,
            });
        }

        targets
    }

    fn send_kill_switch_request(&self, req: KillSwitchStateRequest) -> AppResult<()> {
        match self
            .service_client
            .send_request(ServiceRequest::SetKillSwitchState(req))?
        {
            ServiceResponse::Ok { .. } | ServiceResponse::Health(_) => Ok(()),
            ServiceResponse::Error { code, message } => {
                Err(AppError::Firewall(format!("[{code}] {message}")))
            }
        }
    }

    /// Engage fail-closed outbound blocking (non-loopback) for all Kill-Switch targets.
    /// Also ensures `ProxiFyre.exe` Inbound Allow rules and virtual interface inbound blocks
    /// are applied first inside `lark-service`.
    pub fn engage_block(
        &self,
        rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
    ) -> AppResult<()> {
        let targets = self.resolve_targets(rules);
        let proxifyre_exe = Some(
            resolve_proxifyre_exe_path(settings)
                .to_string_lossy()
                .to_string(),
        );

        let block_active = !targets.is_empty();
        info!(
            "KillSwitchManager::engage_block (active={}, targets={})",
            block_active,
            targets.len()
        );

        self.send_kill_switch_request(KillSwitchStateRequest {
            block_active,
            targets,
            proxifyre_exe_path: proxifyre_exe,
            block_inbound_interfaces: module_hooks.block_inbound_interfaces.clone(),
        })
    }

    /// Release all outbound Kill-Switch blocks while VPN + `ProxiFyre` + `ndisrd` are
    /// confirmed healthy so NDIS LWF receives intercepted packets without WFP rejection.
    pub fn release_while_connected(
        &self,
        rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
    ) -> AppResult<()> {
        let targets = self.resolve_targets(rules);
        let proxifyre_exe = Some(
            resolve_proxifyre_exe_path(settings)
                .to_string_lossy()
                .to_string(),
        );

        info!("KillSwitchManager::release_while_connected");

        self.send_kill_switch_request(KillSwitchStateRequest {
            block_active: false,
            targets,
            proxifyre_exe_path: proxifyre_exe,
            block_inbound_interfaces: module_hooks.block_inbound_interfaces.clone(),
        })
    }

    /// Apply shutdown policy when Lark exits:
    /// - Keeps persistent outbound blocks ONLY for targets with `kill_switch_persistent == true`.
    /// - Clears all dynamic blocks (and all non-persistent targets) so normal internet works.
    pub fn apply_shutdown_policy(
        &self,
        rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
    ) -> AppResult<()> {
        let persistent_targets: Vec<KillSwitchTarget> = self
            .resolve_targets(rules)
            .into_iter()
            .filter(|t| t.persistent)
            .collect();

        let proxifyre_exe = Some(
            resolve_proxifyre_exe_path(settings)
                .to_string_lossy()
                .to_string(),
        );

        let keep_persistent = !persistent_targets.is_empty();
        info!(
            "KillSwitchManager::apply_shutdown_policy (keep_persistent={}, persistent_targets={})",
            keep_persistent,
            persistent_targets.len()
        );

        self.send_kill_switch_request(KillSwitchStateRequest {
            block_active: keep_persistent,
            targets: persistent_targets,
            proxifyre_exe_path: proxifyre_exe,
            block_inbound_interfaces: module_hooks.block_inbound_interfaces.clone(),
        })
    }
}
