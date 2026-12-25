//! Orchestrates applying validated ProxiFyre configs and stopping `ProxiFyreService`.
//! Writes `app-config.json` atomically before starting or restarting, and ensures
//! `Manual` start type is maintained on both apply and stop paths.

use std::path::Path;

use lark_ipc::{InterceptorApplyRequest, PROXIFYRE_CONFIG_FILENAME, PROXIFYRE_SERVICE_NAME};
use tracing::{info, warn};
use windows_service::service::{ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::constants::SERVICE_STOP_TIMEOUT_DEFAULT;
use crate::error::{ServiceError, ServiceResult};
use crate::installer::{stop_service_with_deadline, StopTimeoutPolicy};

use super::config::{
    convert_proxy_entry, normalize_log_level, resolve_validated_config_path, validate_apply_request,
    write_config_atomic, ProxiFyreAppConfigJson, ProxiFyreDnsConfig, ProxiFyreProxyJson, PROXIFYRE_DNS_MODE_DIRECT,
};
use super::scm::{ensure_manual_start_type, wait_for_service_state};

const DEFAULT_STOP_EXCLUDES: &[&str] = &[r"\mihomo.exe", r"\lark.exe", r"\lark-service.exe", r"\ProxiFyre.exe"];

/// Write `app-config.json` atomically (ALWAYS with `dns.mode = "Direct"` and `bypassLan = true`),
/// enforce `Manual` start type on `ProxiFyreService`, and start/restart or stop the service cleanly.
pub fn apply_config(req: &InterceptorApplyRequest) -> ServiceResult<String> {
    validate_apply_request(req)?;
    let config_path = resolve_validated_config_path(Some(&req.proxifyre_config_path))?
        .ok_or_else(|| ServiceError::Validation("proxifyre_config_path must not be empty".to_string()))?;

    if !ensure_manual_start_type()? {
        return Err(ServiceError::ProxiFyre(format!(
            "{PROXIFYRE_SERVICE_NAME} is not installed on this system"
        )));
    }

    let proxies: Vec<ProxiFyreProxyJson> = req
        .proxies
        .iter()
        .filter(|p| !p.app_names.is_empty())
        .map(convert_proxy_entry)
        .collect();

    let app_config = ProxiFyreAppConfigJson {
        log_level: normalize_log_level(&req.log_level),
        bypass_lan: true,
        dns: ProxiFyreDnsConfig {
            mode: PROXIFYRE_DNS_MODE_DIRECT,
        },
        excludes: req.excludes.clone(),
        proxies,
    };

    let should_run = req.start_service && !app_config.proxies.is_empty();
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| ServiceError::ProxiFyre(format!("Failed to open ServiceManager: {e}")))?;
    let service = manager
        .open_service(
            PROXIFYRE_SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP,
        )
        .map_err(|e| ServiceError::ProxiFyre(format!("Failed to open {PROXIFYRE_SERVICE_NAME}: {e}")))?;

    // Stop ProxiFyreService BEFORE atomically replacing app-config.json.
    stop_service_with_deadline(&service, SERVICE_STOP_TIMEOUT_DEFAULT, StopTimeoutPolicy::Fail)?;
    write_config_atomic(&config_path, &app_config)?;

    if should_run {
        service
            .start::<&str>(&[])
            .map_err(|e| ServiceError::ProxiFyre(format!("Failed to start {PROXIFYRE_SERVICE_NAME}: {e}")))?;
        wait_for_service_state(&service, ServiceState::Running, SERVICE_STOP_TIMEOUT_DEFAULT)?;
        info!(
            "Applied ProxiFyre config ({} proxy group(s)) and started {PROXIFYRE_SERVICE_NAME}",
            app_config.proxies.len()
        );
        return Ok(format!(
            "Applied ProxiFyre config ({} group(s)) and started service",
            app_config.proxies.len()
        ));
    }

    info!("Applied ProxiFyre config and stopped {PROXIFYRE_SERVICE_NAME} (no active proxies)");
    Ok(format!("Stopped {PROXIFYRE_SERVICE_NAME} (no active proxy groups)"))
}

/// Stop `ProxiFyreService`, enforce `Manual` start type, and optionally clear active proxies
/// in `app-config.json` so a stale config can never hijack traffic if started unexpectedly.
pub fn stop_service(config_path: Option<&str>) -> ServiceResult<String> {
    let should_attempt_stop = match ensure_manual_start_type() {
        Ok(v) => v,
        Err(e) => {
            warn!("Could not enforce Manual start type on {PROXIFYRE_SERVICE_NAME} (will still attempt stop): {e}");
            true
        }
    };

    if should_attempt_stop {
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .map_err(|e| ServiceError::ProxiFyre(format!("Failed to open ServiceManager: {e}")))?;
        if let Ok(service) = manager.open_service(
            PROXIFYRE_SERVICE_NAME,
            ServiceAccess::QUERY_STATUS | ServiceAccess::STOP,
        ) {
            stop_service_with_deadline(&service, SERVICE_STOP_TIMEOUT_DEFAULT, StopTimeoutPolicy::Fail)?;
        }
    }

    let candidate_config = match resolve_validated_config_path(config_path) {
        Ok(p) => p,
        Err(e) => {
            warn!("Ignoring invalid proxifyre_config_path during stop_service ({e}); checking SCM config path");
            resolve_validated_config_path(None).unwrap_or(None)
        }
    };

    if let Some(path) = candidate_config {
        clear_proxifyre_config_if_exists(&path);
    }

    Ok(format!("{PROXIFYRE_SERVICE_NAME} stopped and set to Manual"))
}

fn clear_proxifyre_config_if_exists(path: &str) {
    if !Path::new(path).exists() {
        return;
    }
    let safe_empty = ProxiFyreAppConfigJson {
        log_level: "Info".to_string(),
        bypass_lan: true,
        dns: ProxiFyreDnsConfig {
            mode: PROXIFYRE_DNS_MODE_DIRECT,
        },
        excludes: DEFAULT_STOP_EXCLUDES.iter().map(|&s| s.to_string()).collect(),
        proxies: Vec::new(),
    };
    if let Err(e) = write_config_atomic(path, &safe_empty) {
        warn!("Failed to clear ProxiFyre {PROXIFYRE_CONFIG_FILENAME} on stop: {e}");
    }
}
