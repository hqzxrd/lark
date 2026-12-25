//! In-memory registry dispatching lifecycle hooks and guards across optional feature modules.
//!
//! Merges module hook snapshots in registration order without coupling core services to
//! concrete module implementations.

use std::sync::Arc;

use lark_core::diagnostics::Warning;

use lark_core::error::AppResult;
use lark_core::models::Profile;

use super::types::{FeatureModule, ModuleHooksSnapshot};

#[derive(Default)]
pub struct ModuleRegistry {
    modules: Vec<Arc<dyn FeatureModule>>,
}

impl ModuleRegistry {
    pub fn new() -> Self {
        Self { modules: Vec::new() }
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
            combined.block_inbound_interfaces.extend(h.block_inbound_interfaces);
            combined.virtual_adapter_keywords.extend(h.virtual_adapter_keywords);
            if combined.outbound_interface_override.is_none() {
                combined.outbound_interface_override = h.outbound_interface_override;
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

    pub fn validate_before_connect_with_profiles(&self, profile: &Profile, all_profiles: &[Profile]) -> AppResult<()> {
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

    pub fn health_warnings(&self) -> Vec<Warning> {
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
