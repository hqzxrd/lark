//! `ProxiFyre` implementation of [`super::AppInterceptor`] driven via `lark-service`.
//!
//! Resolves binary/config paths, detects recursive glob support from PE version info, builds
//! exclusion lists, and sends apply/stop requests over the privileged Named Pipe.

mod exclusions;
mod msix_paths;
mod target_resolution;

use std::path::PathBuf;
use std::sync::Mutex;

use lark_core::diagnostics::Warning;
use lark_ipc::{
    InterceptorApplyRequest, InterceptorProxyEntry, ServiceRequest, ServiceResponse, PROXIFYRE_CONFIG_FILENAME,
    PROXIFYRE_START_TYPE_AUTOMATIC,
};
use tracing::info;

use crate::infra::interceptor::{AppInterceptor, InterceptorApplyParams, InterceptorState};
use crate::infra::service_client::{read_pe_file_version, service_response_error, ServiceClient};
use crate::modules::ModuleHooksSnapshot;
use crate::sync::MutexExt;
use lark_core::config_generator::{APP_USER_PREFIX, LOOPBACK_IPV4};
use lark_core::error::{AppError, AppResult};
use lark_core::models::{AppRule, AppSettings, AppTarget};

use self::exclusions::build_excludes;

#[cfg(test)]
pub(crate) use self::exclusions::build_excludes_core;
pub use self::msix_paths::resolve_msix_install_paths;
pub(crate) use self::target_resolution::MAX_ENUM_EXES_PER_TARGET;
#[cfg(test)]
pub(crate) use self::target_resolution::MAX_KILLSWITCH_ENUM_DEPTH;
pub use self::target_resolution::{
    enumerate_executables_under, enumerate_executables_under_detailed, expand_windows_env_vars,
    resolve_target_executables, resolve_target_executables_detailed, translate_target_to_app_names, GlobCapability,
};
pub(crate) use self::target_resolution::{sanitize_target_path, wildcard_matches_path};
pub use lark_core::session::{
    parse_semver_triple, proxifyre_supports_recursive_globs as supports_recursive_globs, MIN_RECURSIVE_GLOB_VERSION,
};
pub use lark_ipc::DEFAULT_PROXIFYRE_DIR;

/// Resolve the configured or default `ProxiFyre` installation directory.
pub fn resolve_proxifyre_dir(settings: &AppSettings) -> PathBuf {
    settings
        .proxifyre_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_PROXIFYRE_DIR))
}

pub fn resolve_proxifyre_exe_path(settings: &AppSettings) -> PathBuf {
    resolve_proxifyre_dir(settings).join("ProxiFyre.exe")
}

pub fn resolve_proxifyre_config_path(settings: &AppSettings) -> PathBuf {
    resolve_proxifyre_dir(settings).join(PROXIFYRE_CONFIG_FILENAME)
}

/// `AppInterceptor` implementation delegating `ProxiFyre` configuration and service
/// lifecycle to `LarkHelperService` over Named Pipe IPC.
pub struct ProxiFyreInterceptor {
    service_client: ServiceClient,
    last_config_path: Mutex<Option<String>>,
}

impl ProxiFyreInterceptor {
    pub fn new(service_client: ServiceClient) -> Self {
        Self {
            service_client,
            last_config_path: Mutex::new(None),
        }
    }
}

impl Default for ProxiFyreInterceptor {
    fn default() -> Self {
        Self::new(ServiceClient::new())
    }
}

impl AppInterceptor for ProxiFyreInterceptor {
    fn name(&self) -> &'static str {
        "ProxiFyre"
    }

    fn apply_and_start(&self, params: InterceptorApplyParams<'_>) -> AppResult<InterceptorState> {
        let exe_path = resolve_proxifyre_exe_path(params.settings);
        let config_path = resolve_proxifyre_config_path(params.settings);
        let exe_str = exe_path.to_string_lossy().to_string();
        let config_str = config_path.to_string_lossy().to_string();

        *self.last_config_path.lock_unpoisoned() = Some(config_str.clone());

        let detected_version = read_pe_file_version(&exe_path)
            .or_else(|| self.service_client.query_status(Some(&exe_str)).proxifyre_version);
        let recursive_globs = supports_recursive_globs(detected_version.as_deref());
        let glob_capability = GlobCapability::from_recursive_support(recursive_globs);

        let mut warnings = Vec::new();
        if let Some(w) = build_version_warning(detected_version.as_deref()) {
            warnings.push(w);
        }

        let proxies = build_proxy_entries(&params, glob_capability, &mut warnings);
        let excludes = build_excludes(params.settings, params.module_hooks, recursive_globs);
        let start_service = !proxies.is_empty();
        let virtual_interface_aliases = collect_virtual_aliases(start_service, params.module_hooks);

        let apply_req = InterceptorApplyRequest {
            proxifyre_config_path: config_str,
            proxifyre_exe_path: exe_str,
            log_level: params.settings.log_level.clone(),
            excludes,
            proxies,
            start_service,
            block_inbound_interfaces: params.module_hooks.block_inbound_interfaces.clone(),
            virtual_interface_aliases,
        };

        info!(
            "Sending ApplyInterceptorConfig to lark-service (groups={}, start={})",
            apply_req.proxies.len(),
            apply_req.start_service
        );

        match self
            .service_client
            .send_request(ServiceRequest::ApplyInterceptorConfig(apply_req))?
        {
            ServiceResponse::Ok { .. } | ServiceResponse::Health(_) => {}
            ServiceResponse::Error { code, message } => {
                return Err(service_response_error(&code, &message, AppError::Interceptor));
            }
        }

        let mut state = self.status(params.settings);
        for w in warnings {
            if !state.warnings.contains(&w) {
                state.warnings.push(w);
            }
        }
        Ok(state)
    }

    fn stop(&self, settings: &AppSettings) -> AppResult<()> {
        let config_path = self.last_config_path.lock_unpoisoned().clone().or_else(|| {
            let resolved = resolve_proxifyre_config_path(settings);
            resolved.to_str().map(str::to_string)
        });

        match self.service_client.send_request(ServiceRequest::StopInterceptor {
            proxifyre_config_path: config_path,
        })? {
            ServiceResponse::Ok { .. } | ServiceResponse::Health(_) => Ok(()),
            ServiceResponse::Error { code, message } => {
                Err(service_response_error(&code, &message, AppError::Interceptor))
            }
        }
    }

    fn status(&self, settings: &AppSettings) -> InterceptorState {
        let exe_path = resolve_proxifyre_exe_path(settings);
        let exe_str = exe_path.to_string_lossy().to_string();

        let svc_status = self.service_client.query_status(Some(&exe_str));
        let version = svc_status
            .proxifyre_version
            .clone()
            .or_else(|| read_pe_file_version(&exe_path));

        let mut warnings = Vec::new();
        if !svc_status.proxifyre_installed {
            warnings.push(Warning::ProxifyreNotInstalled);
        }
        if !svc_status.ndisrd_running {
            warnings.push(Warning::NdisrdNotRunning);
        }
        if let Some(ver_warn) = build_version_warning(version.as_deref()) {
            warnings.push(ver_warn);
        }
        if svc_status
            .proxifyre_start_type
            .as_deref()
            .is_some_and(|st| st.eq_ignore_ascii_case(PROXIFYRE_START_TYPE_AUTOMATIC))
        {
            warnings.push(Warning::ProxifyreAutoStart);
        }

        InterceptorState {
            active: svc_status.proxifyre_running && svc_status.ndisrd_running,
            version,
            driver_running: svc_status.ndisrd_running,
            warnings,
        }
    }
}

fn build_proxy_entries(
    params: &InterceptorApplyParams<'_>,
    glob_capability: GlobCapability,
    warnings: &mut Vec<Warning>,
) -> Vec<InterceptorProxyEntry> {
    let mut proxies = Vec::new();
    for rule in params.rules.iter().filter(|r| r.enabled) {
        let Some(entry) = build_single_proxy_entry(rule, params, glob_capability, warnings) else {
            continue;
        };
        proxies.push(entry);
    }
    proxies
}

fn build_single_proxy_entry(
    rule: &AppRule,
    params: &InterceptorApplyParams<'_>,
    glob_capability: GlobCapability,
    warnings: &mut Vec<Warning>,
) -> Option<InterceptorProxyEntry> {
    let app_names = translate_target_to_app_names(&rule.target, glob_capability);
    if app_names.is_empty() {
        let target = match &rule.target {
            AppTarget::ExactPath { path } => path.clone(),
            AppTarget::PathPrefix { prefix } => prefix.clone(),
            AppTarget::WildcardPattern { pattern } => pattern.clone(),
            AppTarget::MsixPackageFamily {
                package_family_name, ..
            } => package_family_name.clone(),
        };
        warnings.push(Warning::AppTargetUnresolved {
            app_name: rule.display_name.clone(),
            target,
        });
        return None;
    }

    let rule_id = rule.id.as_str().trim();
    if rule_id.is_empty() {
        return None;
    }
    let port = if rule.kill_switch {
        params.app_strict_port
    } else {
        params.app_standard_port
    };

    // Always capture BOTH TCP and UDP in ProxiFyre even when `tcp_only == true`!
    // Omitting "UDP" would let UDP/QUIC/WebRTC bypass ProxiFyre direct to ISP;
    // `config_generator` emits `AND,((IN-USER,app:<id>),(NETWORK,UDP)),REJECT` inside mihomo.
    Some(InterceptorProxyEntry {
        app_names,
        socks5_proxy_endpoint: format!("{LOOPBACK_IPV4}:{port}"),
        username: Some(format!("{APP_USER_PREFIX}{rule_id}")),
        password: Some(params.session_password.to_string()),
        supported_protocols: vec!["TCP".to_string(), "UDP".to_string()],
    })
}

fn collect_virtual_aliases(start_service: bool, module_hooks: &ModuleHooksSnapshot) -> Vec<String> {
    if !start_service {
        return Vec::new();
    }
    crate::infra::network::list_adapters(&module_hooks.virtual_adapter_keywords)
        .map(|adapters| {
            adapters
                .into_iter()
                .filter(|a| a.is_virtual)
                .map(|a| a.alias)
                .collect::<Vec<String>>()
        })
        .unwrap_or_default()
}

fn build_version_warning(version: Option<&str>) -> Option<Warning> {
    let ver = version?;
    let triple = parse_semver_triple(ver)?;
    if triple >= MIN_RECURSIVE_GLOB_VERSION {
        return None;
    }
    Some(Warning::ProxifyreOldVersion {
        version: ver.to_string(),
    })
}
