use std::path::Path;

use lark_ipc::{KillSwitchStateRequest, KillSwitchTarget, ServiceRequest, ServiceResponse};
use tracing::{info, warn};

use crate::core::error::{AppError, AppResult};
use crate::core::models::{AppRule, AppSettings, AppTarget, HealthSeverity, HealthWarning};
use crate::infra::interceptor::proxifyre::{
    resolve_proxifyre_exe_path, resolve_target_executables_detailed, sanitize_target_path,
    wildcard_matches_path,
};
use crate::infra::service_client::ServiceClient;
use crate::modules::ModuleHooksSnapshot;

const OWN_PROTECTED_BINARIES: &[&str] = &[
    "lark.exe",
    "mihomo.exe",
    "lark-service.exe",
    "lark-service.new.exe",
    "proxifyre.exe",
];

fn is_excluded_kill_switch_executable(
    exe_path: &str,
    mihomo_path: Option<&str>,
    proxifyre_exe: Option<&Path>,
    interceptor_excludes: &[String],
) -> bool {
    let clean_exe = sanitize_target_path(exe_path).replace('/', r"\");
    if clean_exe.is_empty() {
        return true;
    }
    let lower_exe = clean_exe.to_lowercase();
    let file_name = Path::new(&clean_exe)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let lower_file_name = file_name.to_lowercase();

    if OWN_PROTECTED_BINARIES
        .iter()
        .any(|own| lower_file_name == *own)
    {
        return true;
    }

    if let Ok(cur_exe) = std::env::current_exe() {
        let clean_cur = sanitize_target_path(&cur_exe.to_string_lossy()).replace('/', r"\");
        if !clean_cur.is_empty() && clean_cur.to_lowercase() == lower_exe {
            return true;
        }
    }

    if let Some(mihomo) = mihomo_path.map(str::trim).filter(|s| !s.is_empty()) {
        let clean_mihomo = sanitize_target_path(mihomo).replace('/', r"\");
        if !clean_mihomo.is_empty() && clean_mihomo.to_lowercase() == lower_exe {
            return true;
        }
    }

    if let Some(pf) = proxifyre_exe {
        let clean_pf = sanitize_target_path(&pf.to_string_lossy()).replace('/', r"\");
        if !clean_pf.is_empty() && clean_pf.to_lowercase() == lower_exe {
            return true;
        }
    }

    for raw_excl in interceptor_excludes {
        let pat = sanitize_target_path(raw_excl).replace('/', r"\");
        if pat.is_empty() {
            continue;
        }
        let lower_pat = pat.to_lowercase();

        if lower_pat.contains('*') || lower_pat.contains('?') {
            if wildcard_matches_path(&lower_pat, &lower_exe) {
                return true;
            }
        } else if let Some(bare_after_slash) = lower_pat.strip_prefix('\\') {
            if !bare_after_slash.contains('\\') {
                if lower_file_name == bare_after_slash || lower_exe.ends_with(&lower_pat) {
                    return true;
                }
            } else if lower_exe.ends_with(&lower_pat) {
                return true;
            }
        } else if !lower_pat.contains('\\') {
            if lower_file_name == lower_pat {
                return true;
            }
        } else if !Path::new(&lower_pat).is_absolute() {
            if lower_pat.ends_with('\\') {
                if lower_exe.contains(&format!(r"\{lower_pat}")) {
                    return true;
                }
            } else if lower_exe.ends_with(&format!(r"\{lower_pat}"))
                || lower_exe.contains(&format!(r"\{lower_pat}\"))
            {
                return true;
            }
        } else if lower_pat.ends_with('\\') {
            if lower_exe.starts_with(&lower_pat) {
                return true;
            }
        } else if lower_exe == lower_pat || lower_exe.starts_with(&format!(r"{lower_pat}\")) {
            return true;
        }
    }

    false
}

fn resolve_single_kill_switch_target(
    app_id: &str,
    target: &AppTarget,
    persistent: bool,
    mihomo_path: Option<&str>,
    proxifyre_exe: Option<&Path>,
    interceptor_excludes: &[String],
) -> (Option<KillSwitchTarget>, bool) {
    let (raw_exes, truncated) = resolve_target_executables_detailed(target);
    let executable_paths: Vec<String> = raw_exes
        .into_iter()
        .filter(|exe| {
            !is_excluded_kill_switch_executable(
                exe,
                mihomo_path,
                proxifyre_exe,
                interceptor_excludes,
            )
        })
        .collect();

    let package_family_name = match target {
        AppTarget::MsixPackageFamily {
            package_family_name,
            ..
        } => {
            let trimmed = package_family_name.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
        _ => None,
    };

    if executable_paths.is_empty() && package_family_name.is_none() {
        return (None, truncated);
    }

    (
        Some(KillSwitchTarget {
            app_id: app_id.to_string(),
            executable_paths,
            package_family_name,
            persistent,
        }),
        truncated,
    )
}

/// Coordinates Per-App Kill-Switch enforcement with `LarkHelperService` (dynamic WFP
/// session + opt-in persistent Windows Defender Firewall rules).
///
/// Architectural note (Windows 11 outbound network stack order):
/// WFP `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6` executes inside `tcpip.sys` BEFORE the NDIS
/// LightWeight Filter (`ndisrd.sys` / `ProxiFyre`). Therefore:
/// - `engage_block` blocks non-loopback outbound/inbound connections whenever VPN or the
///   interceptor is offline, switching, or degraded.
/// - `release_while_connected` tears down full blocks (retaining port-53 leak guards)
///   once `mihomo` + `ProxiFyre` + `ndisrd` are confirmed healthy so packets reach
///   `ProxiFyre` at NDIS LWF.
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

    fn resolve_targets_filtered(
        &self,
        rules: &[AppRule],
        settings: Option<&AppSettings>,
        module_hooks: Option<&ModuleHooksSnapshot>,
    ) -> (Vec<KillSwitchTarget>, Vec<String>, Vec<String>) {
        let mihomo_path = settings.and_then(|s| s.mihomo_path.as_deref());
        let pf_exe_buf = settings.map(resolve_proxifyre_exe_path);
        let excludes: &[String] = module_hooks
            .map(|h| h.interceptor_excludes.as_slice())
            .unwrap_or(&[]);

        let mut targets = Vec::new();
        let mut unresolved = Vec::new();
        let mut truncated_rules = Vec::new();

        for rule in rules.iter().filter(|r| r.enabled && r.kill_switch) {
            let (resolved, truncated) = resolve_single_kill_switch_target(
                &rule.id,
                &rule.target,
                rule.kill_switch_persistent,
                mihomo_path,
                pf_exe_buf.as_deref(),
                excludes,
            );
            if truncated {
                truncated_rules.push(format!("'{}'", rule.display_name));
            }
            match resolved {
                Some(t) => targets.push(t),
                None => unresolved.push(format!("'{}' ({})", rule.display_name, rule.id)),
            }
        }

        (targets, unresolved, truncated_rules)
    }

    /// Inspects enabled Kill-Switch rules and returns non-blocking health warnings when
    /// any individual rule resolves to 0 executables (`KS_TARGET_UNRESOLVED`) or exceeds
    /// the folder/wildcard enumeration cap (`KS_TARGET_TRUNCATED`), without disturbing
    /// healthy Kill-Switch targets.
    pub fn inspect_target_warnings(
        &self,
        rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
    ) -> Vec<HealthWarning> {
        let (_, unresolved, truncated) =
            self.resolve_targets_filtered(rules, Some(settings), Some(module_hooks));
        let mut warnings = Vec::new();
        if !unresolved.is_empty() {
            warnings.push(HealthWarning {
                code: "KS_TARGET_UNRESOLVED".to_string(),
                title: "Kill-Switch: не найдены исполняемые файлы для части правил".to_string(),
                detail: format!(
                    "Следующие правила с Kill-Switch не удалось сопоставить ни с одним .exe (остальные правила работают): {}. Проверьте путь к приложению.",
                    unresolved.join(", ")
                ),
                severity: HealthSeverity::Warn,
            });
        }
        if !truncated.is_empty() {
            warnings.push(HealthWarning {
                code: "KS_TARGET_TRUNCATED".to_string(),
                title: "Kill-Switch: папка правила превысила лимит сканирования .exe".to_string(),
                detail: format!(
                    "Правила {} содержат слишком много подпапок или .exe-файлов (лимит 256 / глубина 8) — часть дочерних бинарников может быть не покрыта WFP. Сузьте путь до конкретной папки приложения.",
                    truncated.join(", ")
                ),
                severity: HealthSeverity::Warn,
            });
        }
        warnings
    }

    /// Resolve all enabled `AppRule`s with `kill_switch == true` into concrete executable
    /// targets for WFP (`FwpmGetAppIdFromFileName0`) and Windows Firewall rules.
    ///
    /// Automatically expands `PathPrefix`, `WildcardPattern`, and `MsixPackageFamily`
    /// into concrete `.exe` paths while excluding Lark's own core binaries.
    pub fn resolve_targets(&self, rules: &[AppRule]) -> Vec<KillSwitchTarget> {
        self.resolve_targets_filtered(rules, None, None).0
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

    fn resolve_transient_non_ks_targets(
        &self,
        rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
    ) -> Vec<KillSwitchTarget> {
        let mihomo_path = settings.mihomo_path.as_deref();
        let pf_exe_buf = resolve_proxifyre_exe_path(settings);
        let excludes: &[String] = module_hooks.interceptor_excludes.as_slice();

        let mut targets = Vec::new();
        for rule in rules.iter().filter(|r| r.enabled && !r.kill_switch) {
            if let (Some(t), _) = resolve_single_kill_switch_target(
                &rule.id,
                &rule.target,
                false,
                mihomo_path,
                Some(pf_exe_buf.as_path()),
                excludes,
            ) {
                targets.push(t);
            }
        }
        targets
    }

    /// Engage fail-closed blocking (non-loopback) for all valid Kill-Switch targets.
    /// Never fails open on healthy targets if one individual rule has 0 resolved executables;
    /// logs a warning for skipped unresolved rules and fails before IPC only when Kill-Switch
    /// rules are enabled yet zero targets resolved overall.
    pub fn engage_block(
        &self,
        rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
    ) -> AppResult<()> {
        self.engage_block_internal(rules, settings, module_hooks, false)
            .map(|_| ())
    }

    /// Engage fail-closed blocking for all Kill-Switch targets PLUS a transient dynamic WFP
    /// shield for already-enabled non-Kill-Switch VPN apps during brief ProxiFyreService reloads
    /// so ordinary apps never fail-open while `ProxiFyreService` restarts.
    ///
    /// Returns `Ok(true)` if transient non-KS targets were included in the dynamic WFP block.
    /// When no Kill-Switch rules exist and the helper service is unreachable, degrades gracefully
    /// to `Ok(false)` with a warning rather than aborting normal VPN reloads.
    pub fn engage_reload_shield(
        &self,
        rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
    ) -> AppResult<bool> {
        self.engage_block_internal(rules, settings, module_hooks, true)
    }

    fn engage_block_internal(
        &self,
        rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
        include_transient_non_ks: bool,
    ) -> AppResult<bool> {
        let has_ks_rules = Self::has_kill_switch_rules(rules);
        let (targets, unresolved, _) =
            self.resolve_targets_filtered(rules, Some(settings), Some(module_hooks));

        if has_ks_rules && targets.is_empty() {
            if !unresolved.is_empty() {
                return Err(AppError::Firewall(format!(
                    "Kill-Switch target resolution failed (no valid executables or MSIX package family) for rule(s): {}",
                    unresolved.join(", ")
                )));
            }
            return Err(AppError::Firewall(
                "Kill-Switch is enabled, but zero target executables or MSIX packages were resolved"
                    .to_string(),
            ));
        }
        if !unresolved.is_empty() {
            warn!(
                "Kill-Switch target resolution skipped {} unresolved rule(s) while blocking {} valid target(s): {}",
                unresolved.len(),
                targets.len(),
                unresolved.join(", ")
            );
        }

        let transient_targets = if include_transient_non_ks {
            self.resolve_transient_non_ks_targets(rules, settings, module_hooks)
        } else {
            Vec::new()
        };
        let has_transient = !transient_targets.is_empty();

        let proxifyre_exe = Some(
            resolve_proxifyre_exe_path(settings)
                .to_string_lossy()
                .to_string(),
        );

        let block_active = !targets.is_empty() || has_transient;
        info!(
            "KillSwitchManager::engage_block (active={}, targets={}, transient_targets={})",
            block_active,
            targets.len(),
            transient_targets.len()
        );

        let blocked_loopback_ports = if !targets.is_empty() && settings.standard_port > 0 {
            vec![settings.standard_port]
        } else {
            Vec::new()
        };

        let res = self.send_kill_switch_request(KillSwitchStateRequest {
            block_active,
            targets,
            transient_targets,
            proxifyre_exe_path: proxifyre_exe,
            block_inbound_interfaces: module_hooks.block_inbound_interfaces.clone(),
            blocked_loopback_ports,
        });

        match res {
            Ok(()) => Ok(has_transient),
            Err(err) if !has_ks_rules && include_transient_non_ks => {
                warn!("Transient reload WFP shield skipped (helper unavailable?): {err}");
                Ok(false)
            }
            Err(err) => Err(err),
        }
    }

    /// Release full outbound Kill-Switch blocks while VPN + `ProxiFyre` + `ndisrd` are
    /// confirmed healthy so NDIS LWF receives intercepted packets without WFP rejection.
    pub fn release_while_connected(
        &self,
        rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
    ) -> AppResult<()> {
        let (targets, _, _) =
            self.resolve_targets_filtered(rules, Some(settings), Some(module_hooks));
        let proxifyre_exe = Some(
            resolve_proxifyre_exe_path(settings)
                .to_string_lossy()
                .to_string(),
        );

        let blocked_loopback_ports = if !targets.is_empty() && settings.standard_port > 0 {
            vec![settings.standard_port]
        } else {
            Vec::new()
        };

        info!("KillSwitchManager::release_while_connected");

        self.send_kill_switch_request(KillSwitchStateRequest {
            block_active: false,
            targets,
            transient_targets: Vec::new(),
            proxifyre_exe_path: proxifyre_exe,
            block_inbound_interfaces: module_hooks.block_inbound_interfaces.clone(),
            blocked_loopback_ports,
        })
    }

    /// Apply shutdown policy when Lark exits:
    /// - Keeps persistent blocks ONLY for targets with `kill_switch_persistent == true`.
    /// - Clears all dynamic blocks (and all non-persistent targets) so normal internet works.
    /// - Passes empty `block_inbound_interfaces` so disconnected virtual interface rules remain cleaned up.
    pub fn apply_shutdown_policy(
        &self,
        rules: &[AppRule],
        settings: &AppSettings,
        module_hooks: &ModuleHooksSnapshot,
    ) -> AppResult<()> {
        let (resolved, _, _) =
            self.resolve_targets_filtered(rules, Some(settings), Some(module_hooks));
        let persistent_targets: Vec<KillSwitchTarget> =
            resolved.into_iter().filter(|t| t.persistent).collect();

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

        let blocked_loopback_ports = if keep_persistent && settings.standard_port > 0 {
            vec![settings.standard_port]
        } else {
            Vec::new()
        };

        self.send_kill_switch_request(KillSwitchStateRequest {
            block_active: keep_persistent,
            targets: persistent_targets,
            transient_targets: Vec::new(),
            proxifyre_exe_path: proxifyre_exe,
            block_inbound_interfaces: Vec::new(),
            blocked_loopback_ports,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_own_binaries_and_module_excludes_without_overmatching_skylark() {
        let module_excludes = vec![
            r"C:\Modules\Amnezia\**".to_string(),
            r"\sing-box.exe".to_string(),
            "custom-tunnel.exe".to_string(),
        ];
        let pf_exe = Path::new(r"D:\Tools\ProxiFyre\ProxiFyre.exe");

        assert!(is_excluded_kill_switch_executable(
            r"C:\Portable\Lark\lark.exe",
            None,
            Some(pf_exe),
            &module_excludes
        ));
        assert!(is_excluded_kill_switch_executable(
            r"C:\Portable\Lark\bin\mihomo.exe",
            None,
            Some(pf_exe),
            &module_excludes
        ));
        assert!(is_excluded_kill_switch_executable(
            r"C:\ProgramData\Lark\Helper\lark-service.exe",
            None,
            Some(pf_exe),
            &module_excludes
        ));
        assert!(is_excluded_kill_switch_executable(
            r"D:\Tools\ProxiFyre\ProxiFyre.exe",
            None,
            Some(pf_exe),
            &module_excludes
        ));
        assert!(is_excluded_kill_switch_executable(
            r"C:\Modules\Amnezia\bin\awg.exe",
            None,
            Some(pf_exe),
            &module_excludes
        ));
        assert!(is_excluded_kill_switch_executable(
            r"C:\Anywhere\sing-box.exe",
            None,
            Some(pf_exe),
            &module_excludes
        ));
        assert!(is_excluded_kill_switch_executable(
            r"C:\Anywhere\custom-tunnel.exe",
            None,
            Some(pf_exe),
            &module_excludes
        ));

        // Unrelated binaries containing "lark.exe" as a substring MUST NOT be excluded!
        assert!(!is_excluded_kill_switch_executable(
            r"C:\Games\Skylark\skylark.exe",
            None,
            Some(pf_exe),
            &module_excludes
        ));

        // A target pointing solely at mihomo.exe resolves to `None` after self-exclusion.
        let bad_target = AppTarget::ExactPath {
            path: r"C:\Portable\Lark\bin\mihomo.exe".to_string(),
        };
        assert!(resolve_single_kill_switch_target(
            "bad-self",
            &bad_target,
            false,
            None,
            Some(pf_exe),
            &module_excludes
        )
        .0
        .is_none());
    }

    #[test]
    fn excludes_unicode_filenames_and_relative_multi_segment_patterns() {
        let module_excludes = vec![
            "Тест.exe".to_string(),
            r"\Туннель.exe".to_string(),
            r"bin\awg.exe".to_string(),
            r"Amnezia\Sub\".to_string(),
        ];

        assert!(is_excluded_kill_switch_executable(
            r"C:\Apps\ТЕСТ.exe",
            None,
            None,
            &module_excludes
        ));
        assert!(is_excluded_kill_switch_executable(
            r"C:\Apps\туннель.exe",
            None,
            None,
            &module_excludes
        ));
        assert!(is_excluded_kill_switch_executable(
            r"C:\Tools\bin\awg.exe",
            None,
            None,
            &module_excludes
        ));
        assert!(!is_excluded_kill_switch_executable(
            r"C:\Tools\mybin\awg.exe",
            None,
            None,
            &module_excludes
        ));
        assert!(is_excluded_kill_switch_executable(
            r"C:\Modules\amnezia\sub\helper.exe",
            None,
            None,
            &module_excludes
        ));
    }
}
