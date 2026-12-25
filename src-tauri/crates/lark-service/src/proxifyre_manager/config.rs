//! Validation, path checking, and atomic JSON serialization for ProxiFyre `app-config.json`.
//! Enforces `dns.mode = "Direct"` and `bypassLan = true` so OS DNS and LAN routes stay intact.

use std::net::SocketAddr;
use std::path::{Component, Path};

use lark_ipc::{
    InterceptorApplyRequest, InterceptorProxyEntry, DEFAULT_PROXIFYRE_DIR, PROXIFYRE_CONFIG_FILENAME,
    PROXIFYRE_SERVICE_NAME,
};
use serde::Serialize;

use crate::error::{ServiceError, ServiceResult};
use crate::secure_fs::{normalize_path_for_cmp, reject_reparse_points_in_ancestors, write_file_atomic_secure};

use super::scm::resolve_scm_proxifyre_exe;

const DEFAULT_PROXIFYRE_CONFIG: &str = r"C:\Program Files\ProxiFyre\app-config.json";
pub(super) const PROXIFYRE_DNS_MODE_DIRECT: &str = "Direct";
const PROTOCOL_TCP: &str = "TCP";
const PROTOCOL_UDP: &str = "UDP";
const ADDR_FAMILY_IPV4: &str = "IPv4";
const ADDR_FAMILY_IPV6: &str = "IPv6";
pub(crate) const MAX_PROXIES: usize = 64;
pub(crate) const MAX_APP_NAMES: usize = 2048;
pub(crate) const MAX_EXCLUDES: usize = 256;
pub(crate) const MAX_ALIAS_LIST: usize = 64;
pub(crate) const MAX_TEXT_ENTRY_LEN: usize = 32_767;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ProxiFyreDnsConfig {
    /// ALWAYS `"Direct"` — `"Proxy"` intercepts OS-wide port 53 (`Dnscache`) and breaks LAN/private DNS.
    pub(super) mode: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ProxiFyreProxyJson {
    pub(super) app_names: Vec<String>,
    pub(super) socks5_proxy_endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) password: Option<String>,
    pub(super) socks5_transport: &'static str,
    pub(super) supported_protocols: Vec<String>,
    pub(super) supported_address_families: Vec<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ProxiFyreAppConfigJson {
    pub(super) log_level: String,
    /// Always `true` so RFC1918 LAN / private routes bypass the SOCKS5 proxy.
    pub(super) bypass_lan: bool,
    pub(super) dns: ProxiFyreDnsConfig,
    pub(super) excludes: Vec<String>,
    pub(super) proxies: Vec<ProxiFyreProxyJson>,
}

pub(crate) fn validate_apply_request(req: &InterceptorApplyRequest) -> ServiceResult<()> {
    if req.proxies.len() > MAX_PROXIES {
        return Err(ServiceError::Validation(format!(
            "Too many proxy entries ({} > {MAX_PROXIES})",
            req.proxies.len()
        )));
    }
    if req.excludes.len() > MAX_EXCLUDES {
        return Err(ServiceError::Validation(format!(
            "Too many excludes ({} > {MAX_EXCLUDES})",
            req.excludes.len()
        )));
    }
    if req.block_inbound_interfaces.len() > MAX_ALIAS_LIST {
        return Err(ServiceError::Validation(format!(
            "Too many block_inbound_interfaces ({} > {MAX_ALIAS_LIST})",
            req.block_inbound_interfaces.len()
        )));
    }
    if req.virtual_interface_aliases.len() > MAX_ALIAS_LIST {
        return Err(ServiceError::Validation(format!(
            "Too many virtual_interface_aliases ({} > {MAX_ALIAS_LIST})",
            req.virtual_interface_aliases.len()
        )));
    }
    for exclude in &req.excludes {
        validate_text_entry(exclude, "exclude")?;
    }
    let mut total_apps = 0usize;
    for proxy in &req.proxies {
        total_apps = total_apps.saturating_add(proxy.app_names.len());
        if total_apps > MAX_APP_NAMES {
            return Err(ServiceError::Validation(format!(
                "Too many app_names ({total_apps} > {MAX_APP_NAMES})"
            )));
        }
        validate_proxy_entry(proxy)?;
    }
    Ok(())
}

/// Normalize log level strictly to values accepted by ProxiFyre `ConfigurationLogLevel`.
pub(super) fn normalize_log_level(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "none" | "off" | "silent" | "error" | "err" => "Error".to_string(),
        "warn" | "warning" => "Warning".to_string(),
        "debug" => "Debug".to_string(),
        "trace" | "all" => "All".to_string(),
        _ => "Info".to_string(),
    }
}

pub(crate) fn validate_proxifyre_config_path_with_scm_dir(
    config_path: &str,
    scm_dir: Option<&Path>,
) -> ServiceResult<()> {
    let target = Path::new(config_path);
    if !target.is_absolute() {
        return Err(ServiceError::Validation(format!(
            "proxifyre_config_path must be absolute: '{config_path}'"
        )));
    }
    if target.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ServiceError::Validation(format!(
            "proxifyre_config_path must not contain parent traversal: '{config_path}'"
        )));
    }
    let name_ok = target
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case(PROXIFYRE_CONFIG_FILENAME));
    if !name_ok {
        return Err(ServiceError::Validation(format!(
            "proxifyre_config_path must point to {PROXIFYRE_CONFIG_FILENAME}: '{config_path}'"
        )));
    }
    if let Some(expected_dir) = scm_dir {
        let Some(target_dir) = target.parent() else {
            return Err(ServiceError::Validation(format!(
                "proxifyre_config_path has no parent directory: '{config_path}'"
            )));
        };
        if normalize_path_for_cmp(target_dir) != normalize_path_for_cmp(expected_dir) {
            return Err(ServiceError::Validation(format!(
                "proxifyre_config_path '{}' must reside inside {PROXIFYRE_SERVICE_NAME} directory '{}'",
                config_path,
                expected_dir.display()
            )));
        }
    }
    reject_reparse_points_in_ancestors(target)
}

pub(super) fn write_config_atomic(config_path: &str, config: &ProxiFyreAppConfigJson) -> ServiceResult<()> {
    let scm_exe = resolve_scm_proxifyre_exe();
    let scm_dir = scm_exe.as_deref().and_then(Path::parent);
    validate_proxifyre_config_path_with_scm_dir(config_path, scm_dir)?;

    let json = serde_json::to_string_pretty(config).map_err(|e| {
        ServiceError::ProxiFyre(format!(
            "Failed to serialize ProxiFyre {PROXIFYRE_CONFIG_FILENAME}: {e}"
        ))
    })?;
    write_file_atomic_secure(Path::new(config_path), json.as_bytes()).map_err(|e| {
        ServiceError::ProxiFyre(format!(
            "Failed to atomically replace ProxiFyre config '{config_path}': {e}"
        ))
    })
}

pub(super) fn resolve_validated_config_path(requested: Option<&str>) -> ServiceResult<Option<String>> {
    let scm_exe = resolve_scm_proxifyre_exe();
    let scm_dir = scm_exe.as_deref().and_then(Path::parent);

    if let Some(raw) = requested.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(remapped) = remap_default_config_to_scm_dir(raw, scm_dir)? {
            return Ok(Some(remapped));
        }
        validate_proxifyre_config_path_with_scm_dir(raw, scm_dir)?;
        return Ok(Some(raw.to_string()));
    }

    if let Some(dir) = scm_dir {
        if let Some(s) = dir.join(PROXIFYRE_CONFIG_FILENAME).to_str() {
            validate_proxifyre_config_path_with_scm_dir(s, Some(dir))?;
            return Ok(Some(s.to_string()));
        }
    }
    Ok(None)
}

fn remap_default_config_to_scm_dir(raw: &str, scm_dir: Option<&Path>) -> ServiceResult<Option<String>> {
    let Some(dir) = scm_dir else {
        return Ok(None);
    };
    if !raw.eq_ignore_ascii_case(DEFAULT_PROXIFYRE_CONFIG) {
        return Ok(None);
    }
    if normalize_path_for_cmp(dir) == normalize_path_for_cmp(Path::new(DEFAULT_PROXIFYRE_DIR)) {
        return Ok(None);
    }
    let Some(s) = dir.join(PROXIFYRE_CONFIG_FILENAME).to_str().map(str::to_string) else {
        return Ok(None);
    };
    validate_proxifyre_config_path_with_scm_dir(&s, Some(dir))?;
    Ok(Some(s))
}

pub(super) fn convert_proxy_entry(entry: &InterceptorProxyEntry) -> ProxiFyreProxyJson {
    let protocols = if entry.supported_protocols.is_empty() {
        vec![PROTOCOL_TCP.to_string(), PROTOCOL_UDP.to_string()]
    } else {
        entry.supported_protocols.clone()
    };

    ProxiFyreProxyJson {
        app_names: entry.app_names.clone(),
        socks5_proxy_endpoint: entry.socks5_proxy_endpoint.clone(),
        username: entry.username.clone(),
        password: entry.password.clone(),
        socks5_transport: PROTOCOL_TCP,
        supported_protocols: protocols,
        // Always capture both IPv4 and IPv6 so IPv6 never bypasses the proxy via Happy Eyeballs.
        supported_address_families: vec![ADDR_FAMILY_IPV4.to_string(), ADDR_FAMILY_IPV6.to_string()],
    }
}

fn validate_text_entry(value: &str, label: &str) -> ServiceResult<()> {
    if value.len() > MAX_TEXT_ENTRY_LEN || value.contains('\0') || value.contains('\r') || value.contains('\n') {
        return Err(ServiceError::Validation(format!(
            "Invalid characters or length in {label}: '{value}'"
        )));
    }
    Ok(())
}

fn validate_proxy_entry(entry: &InterceptorProxyEntry) -> ServiceResult<()> {
    let addr: SocketAddr = entry.socks5_proxy_endpoint.trim().parse().map_err(|_| {
        ServiceError::Validation(format!(
            "Invalid socks5_proxy_endpoint address: '{}'",
            entry.socks5_proxy_endpoint
        ))
    })?;
    if addr.port() == 0 {
        return Err(ServiceError::Validation(
            "socks5_proxy_endpoint port must be greater than 0".to_string(),
        ));
    }
    for proto in &entry.supported_protocols {
        if !proto.eq_ignore_ascii_case(PROTOCOL_TCP) && !proto.eq_ignore_ascii_case(PROTOCOL_UDP) {
            return Err(ServiceError::Validation(format!(
                "Unsupported proxy protocol: '{proto}'"
            )));
        }
    }
    for app_name in &entry.app_names {
        validate_text_entry(app_name, "app_name")?;
    }
    Ok(())
}
