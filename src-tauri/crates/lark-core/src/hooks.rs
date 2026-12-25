//! Optional feature-module extension contract for `lark-core`.
//! Defines [`FeatureModule`] and [`ModuleHooksSnapshot`] so core routing, config generation,
//! and pre-connect checks integrate optional modules without depending on concrete implementations.

use crate::diagnostics::Warning;
use crate::error::AppResult;
use crate::models::Profile;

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
    fn validate_before_connect_with_profiles(&self, profile: &Profile, _all_profiles: &[Profile]) -> AppResult<()> {
        self.validate_before_connect(profile)
    }

    /// Invoked after a tunnel connects cleanly.
    fn on_connected(&self, _profile: &Profile) {}

    /// Invoked when the tunnel disconnects or stops.
    fn on_disconnected(&self) {}

    /// Invoked once when Lark exits cleanly so modules can tear down system-level rules (e.g. NRPT).
    fn on_shutdown(&self) {}

    /// Passive health warnings surfaced on the dashboard / tray.
    fn health_warnings(&self) -> Vec<Warning> {
        Vec::new()
    }
}
