//! Network routing rules and application settings CRUD, port conflict probing, and autostart sync.

use std::net::{Ipv4Addr, TcpListener, UdpSocket};

use lark_core::config_generator::{
    normalize_domain_suffix, validate_and_normalize_ipv4_cidr, validate_and_normalize_ipv6_cidr,
};
use lark_core::diagnostics::{AppErrorPayload, NetworkRuleInvalidReason, PortOwner, PortRole};
use lark_core::error::{AppError, AppResult};
use lark_core::models::{AppSettings, NetworkRule, NetworkRuleId, RuleMatchType};
use uuid::Uuid;

use crate::infra::autostart;
use crate::infra::network::find_tcp_port_owner;
use crate::services::blocking::{is_isolated_test_mode, run_blocking};
use crate::services::config::service::ConfigService;
use crate::services::config::{resolve_and_probe_mihomo, ResolvedMihomoBinary};
use crate::services::tunnel::IdleKillSwitchPolicy;

const DEBOUNCE_RULES_MS: u64 = 120;
const DEBOUNCE_SETTINGS_MS: u64 = 120;
const MIN_UNPRIVILEGED_PORT: u16 = 1024;

struct BusyLocalPort {
    role: PortRole,
    port: u16,
    protocol: &'static str,
    owner: Option<PortOwner>,
}

impl ConfigService {
    // --- Network rules ---

    pub async fn list_network_rules(&self) -> Vec<NetworkRule> {
        self.store.read().await.network_rules.clone()
    }

    pub async fn save_network_rule(&self, mut rule: NetworkRule) -> AppResult<NetworkRule> {
        validate_network_rule(&rule)?;
        rule.value = rule.value.trim().to_string();
        if rule.id.as_str().trim().is_empty() {
            rule.id = NetworkRuleId::new(Uuid::new_v4().to_string());
        }

        let rule_for_save = rule.clone();
        self.store
            .mutate_network_rules("Network rules save worker failed", |rules| {
                if let Some(existing) = rules.iter_mut().find(|r| r.id == rule_for_save.id) {
                    *existing = rule_for_save;
                } else {
                    rules.push(rule_for_save);
                }
            })
            .await?;

        self.tunnel
            .schedule_background_reload_debounced(DEBOUNCE_RULES_MS, IdleKillSwitchPolicy::Skip);
        Ok(rule)
    }

    pub async fn delete_network_rule(&self, rule_id: &str) -> AppResult<()> {
        let rule_id_owned = rule_id.to_string();
        self.store
            .mutate_network_rules("Network rules delete worker failed", |rules| {
                rules.retain(|r| r.id.as_str() != rule_id_owned);
            })
            .await?;
        self.tunnel
            .schedule_background_reload_debounced(DEBOUNCE_RULES_MS, IdleKillSwitchPolicy::Skip);
        Ok(())
    }

    // --- Settings ---

    pub async fn get_settings(&self) -> AppSettings {
        self.store.settings().await
    }

    pub async fn update_settings(&self, mut next: AppSettings) -> AppResult<AppSettings> {
        validate_settings_ports(&next)?;

        let (autostart_changed, prev_std_port, prev_strict_port, prev_mihomo_path) = {
            let data = self.store.read().await;
            (
                data.settings.autostart != next.autostart,
                data.settings.standard_port,
                data.settings.strict_port,
                data.settings.mihomo_path.clone(),
            )
        };

        let is_active = self.tunnel.connection_state().await.is_active();
        probe_newly_chosen_ports(&next, prev_std_port, prev_strict_port, is_active).await?;

        if autostart_changed && !is_isolated_test_mode() {
            let enable = next.autostart;
            run_blocking(
                |err| AppError::Service(format!("Autostart worker failed: {err}")),
                move || autostart::set_autostart(enable),
            )
            .await?;
        }

        let routing_changed = self.store.persist_settings(&mut next).await?;

        // Re-probe mihomo version immediately if the binary path changed.
        if next.mihomo_path != prev_mihomo_path {
            self.reprobe_mihomo_version(&next).await;
        }

        if routing_changed {
            if self.tunnel.connection_state().await.is_active() {
                self.tunnel
                    .schedule_background_reload_debounced(DEBOUNCE_SETTINGS_MS, IdleKillSwitchPolicy::Skip);
            } else {
                self.tunnel.clear_idle_error().await;
                self.status.emit_transition_status().await;
            }
        } else {
            self.status.emit_transition_status().await;
        }

        Ok(next)
    }

    async fn reprobe_mihomo_version(&self, settings: &AppSettings) {
        match resolve_and_probe_mihomo(settings, self.store.storage()).await {
            Ok(ResolvedMihomoBinary {
                version,
                meets_min_version,
                ..
            }) => {
                self.mihomo_version_cache.set(Some(version), meets_min_version);
            }
            Err(_) => {
                self.mihomo_version_cache.clear();
            }
        }
    }
}

fn validate_network_rule(rule: &NetworkRule) -> AppResult<()> {
    let trimmed = rule.value.trim();
    if trimmed.is_empty() {
        return Err(AppError::Coded(AppErrorPayload::InvalidNetworkRule {
            reason: NetworkRuleInvalidReason::Empty,
            value: None,
        }));
    }
    if trimmed.contains(',') || trimmed.chars().any(char::is_control) {
        return Err(AppError::Coded(AppErrorPayload::InvalidNetworkRule {
            reason: NetworkRuleInvalidReason::BadChars,
            value: None,
        }));
    }
    match rule.match_type {
        RuleMatchType::Domain | RuleMatchType::DomainSuffix | RuleMatchType::DomainKeyword => {
            if trimmed.contains("://") || trimmed.contains('/') || trimmed.chars().any(char::is_whitespace) {
                return Err(AppError::Coded(AppErrorPayload::InvalidNetworkRule {
                    reason: NetworkRuleInvalidReason::BadDomain,
                    value: None,
                }));
            }
            if matches!(rule.match_type, RuleMatchType::Domain | RuleMatchType::DomainSuffix)
                && normalize_domain_suffix(trimmed).is_empty()
            {
                return Err(AppError::Coded(AppErrorPayload::InvalidNetworkRule {
                    reason: NetworkRuleInvalidReason::EmptySuffix,
                    value: None,
                }));
            }
        }
        RuleMatchType::IpCidr => {
            if validate_and_normalize_ipv4_cidr(trimmed).is_none() {
                return Err(AppError::Coded(AppErrorPayload::InvalidNetworkRule {
                    reason: NetworkRuleInvalidReason::InvalidIpv4Cidr,
                    value: Some(trimmed.to_string()),
                }));
            }
        }
        RuleMatchType::IpCidr6 => {
            if validate_and_normalize_ipv6_cidr(trimmed).is_none() {
                return Err(AppError::Coded(AppErrorPayload::InvalidNetworkRule {
                    reason: NetworkRuleInvalidReason::InvalidIpv6Cidr,
                    value: Some(trimmed.to_string()),
                }));
            }
        }
    }
    Ok(())
}

fn validate_settings_ports(settings: &AppSettings) -> AppResult<()> {
    if settings.standard_port < MIN_UNPRIVILEGED_PORT || settings.strict_port < MIN_UNPRIVILEGED_PORT {
        return Err(AppError::Coded(AppErrorPayload::InvalidPortRange));
    }
    if settings.standard_port == settings.strict_port {
        return Err(AppError::Coded(AppErrorPayload::PortsMustDiffer));
    }
    Ok(())
}

async fn probe_newly_chosen_ports(
    settings: &AppSettings,
    prev_std_port: u16,
    prev_strict_port: u16,
    is_active: bool,
) -> AppResult<()> {
    // Allow swapping `standard_port` <-> `strict_port` while connected since our own mihomo
    // currently owns both previous ports.
    let mut ports_to_probe = Vec::new();
    if settings.standard_port != prev_std_port && !(is_active && settings.standard_port == prev_strict_port) {
        ports_to_probe.push((PortRole::Standard, settings.standard_port));
    }
    if settings.strict_port != prev_strict_port && !(is_active && settings.strict_port == prev_std_port) {
        ports_to_probe.push((PortRole::Strict, settings.strict_port));
    }
    if ports_to_probe.is_empty() {
        return Ok(());
    }

    run_blocking(
        |err| AppError::Network(format!("Port validation worker failed: {err}")),
        move || {
            if let Some(busy) = find_busy_local_port(&ports_to_probe) {
                return Err(AppError::Coded(AppErrorPayload::PortBusy {
                    protocol: busy.protocol.to_string(),
                    port: busy.port,
                    role: busy.role,
                    owner: busy.owner,
                }));
            }
            Ok(())
        },
    )
    .await
}

fn find_busy_local_port(ports: &[(PortRole, u16)]) -> Option<BusyLocalPort> {
    for &(role, port) in ports {
        let tcp_busy = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_err();
        let udp_busy = UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).is_err();
        if tcp_busy || udp_busy {
            let protocol = if tcp_busy { "TCP" } else { "UDP" };
            let owner = find_tcp_port_owner(port).map(|(pid, process_name)| PortOwner { process_name, pid });
            return Some(BusyLocalPort {
                role,
                port,
                protocol,
                owner,
            });
        }
    }
    None
}
