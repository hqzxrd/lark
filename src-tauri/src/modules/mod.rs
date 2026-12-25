use std::sync::Arc;

use crate::core::error::AppResult;
use crate::core::models::{HealthWarning, Profile};

#[cfg(feature = "local-modules")]
pub mod local;

/// Hook contributions collected from all active optional modules when building
/// `runtime/mihomo.yaml`, `ProxiFyre` config, or connecting to a server.
#[derive(Debug, Clone, Default)]
pub struct ModuleHooksSnapshot {
    /// Domains forced to `DIRECT` at the very top of `mihomo` rules (above `vpn-strict` and `RU -> Direct`).
    pub top_priority_direct_domains: Vec<String>,
    /// Optional subset of `top_priority_direct_domains` that should resolve via
    /// `top_priority_direct_dns_servers` in `mihomo` `dns.nameserver-policy`.
    /// When `None`, falls back to `top_priority_direct_domains`; when `Some(list)`, only those
    /// domains use module DNS (so public domains aren't sent to private module DNS).
    pub top_priority_dns_domains: Option<Vec<String>>,
    /// Optional DNS server IPs (e.g. dynamically read from an active third-party VPN adapter)
    /// used by `mihomo` `dns.nameserver-policy` to resolve `top_priority_direct_domains`
    /// without breaking split-horizon private domains or looping into `127.0.0.1:53`.
    pub top_priority_direct_dns_servers: Vec<String>,
    /// Executable paths / directory globs excluded from per-app interception.
    pub interceptor_excludes: Vec<String>,
    /// Optional physical network adapter alias to pin outbound `mihomo` sockets (`interface-name`).
    pub outbound_interface_override: Option<String>,
    /// Interface aliases where wildcard inbound exposure must be blocked via Windows Firewall.
    pub block_inbound_interfaces: Vec<String>,
    /// Force `allow-lan: false` and `bind-address: 127.0.0.1` regardless of other settings.
    pub enforce_loopback_only: bool,
    /// Additional virtual adapter name keywords to ignore when discovering the physical adapter.
    pub virtual_adapter_keywords: Vec<String>,
}

/// Extension point for optional feature modules.
/// Core orchestration interacts strictly through this trait so optional modules never leak into core.
pub trait FeatureModule: Send + Sync {
    fn id(&self) -> &'static str;

    fn collect_hooks(&self) -> ModuleHooksSnapshot {
        ModuleHooksSnapshot::default()
    }

    /// Invoked before opening a tunnel to `profile`. Return `Err(AppError::ModuleBlocked(...))`
    /// to prevent unsafe routing collisions.
    fn validate_before_connect(&self, _profile: &Profile) -> AppResult<()> {
        Ok(())
    }

    /// Invoked before opening a tunnel to `profile`, supplying the full profile list so modules
    /// can also inspect chained `dialer-proxy` underlay hops.
    fn validate_before_connect_with_profiles(
        &self,
        profile: &Profile,
        _all_profiles: &[Profile],
    ) -> AppResult<()> {
        self.validate_before_connect(profile)
    }

    /// Invoked after a tunnel connects cleanly.
    fn on_connected(&self, _profile: &Profile) {}

    /// Invoked when the tunnel disconnects or stops.
    fn on_disconnected(&self) {}

    /// Invoked once when Lark exits cleanly so modules can tear down system-level rules (e.g. NRPT).
    fn on_shutdown(&self) {}

    /// Passive health warnings surfaced on the dashboard / tray.
    fn health_warnings(&self) -> Vec<HealthWarning> {
        Vec::new()
    }
}

#[derive(Default)]
pub struct ModuleRegistry {
    modules: Vec<Arc<dyn FeatureModule>>,
}

impl ModuleRegistry {
    pub fn new() -> Self {
        Self {
            modules: Vec::new(),
        }
    }

    pub fn register(&mut self, module: Arc<dyn FeatureModule>) {
        self.modules.push(module);
    }

    pub fn collect_hooks(&self) -> ModuleHooksSnapshot {
        let mut combined = ModuleHooksSnapshot::default();
        let mut any_explicit_dns_domains = false;
        let mut merged_dns_domains = Vec::new();
        for module in &self.modules {
            let h = module.collect_hooks();
            match h.top_priority_dns_domains {
                Some(dns_domains) => {
                    any_explicit_dns_domains = true;
                    merged_dns_domains.extend(dns_domains);
                }
                None => {
                    merged_dns_domains.extend(h.top_priority_direct_domains.iter().cloned());
                }
            }
            combined
                .top_priority_direct_domains
                .extend(h.top_priority_direct_domains);
            for dns_ip in h.top_priority_direct_dns_servers {
                if !combined
                    .top_priority_direct_dns_servers
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(&dns_ip))
                {
                    combined.top_priority_direct_dns_servers.push(dns_ip);
                }
            }
            combined.interceptor_excludes.extend(h.interceptor_excludes);
            combined
                .block_inbound_interfaces
                .extend(h.block_inbound_interfaces);
            combined
                .virtual_adapter_keywords
                .extend(h.virtual_adapter_keywords);
            if combined.outbound_interface_override.is_none() {
                combined.outbound_interface_override = h.outbound_interface_override;
            }
            if h.enforce_loopback_only {
                combined.enforce_loopback_only = true;
            }
        }
        if any_explicit_dns_domains {
            combined.top_priority_dns_domains = Some(merged_dns_domains);
        }
        combined
    }

    pub fn validate_before_connect(&self, profile: &Profile) -> AppResult<()> {
        for module in &self.modules {
            module.validate_before_connect(profile)?;
        }
        Ok(())
    }

    pub fn validate_before_connect_with_profiles(
        &self,
        profile: &Profile,
        all_profiles: &[Profile],
    ) -> AppResult<()> {
        for module in &self.modules {
            module.validate_before_connect_with_profiles(profile, all_profiles)?;
        }
        Ok(())
    }

    pub fn notify_connected(&self, profile: &Profile) {
        for module in &self.modules {
            module.on_connected(profile);
        }
    }

    pub fn notify_disconnected(&self) {
        for module in &self.modules {
            module.on_disconnected();
        }
    }

    pub fn notify_shutdown(&self) {
        for module in &self.modules {
            module.on_shutdown();
        }
    }

    pub fn health_warnings(&self) -> Vec<HealthWarning> {
        let mut out = Vec::new();
        for module in &self.modules {
            out.extend(module.health_warnings());
        }
        out
    }

    pub fn is_empty(&self) -> bool {
        self.modules.is_empty()
    }
}
