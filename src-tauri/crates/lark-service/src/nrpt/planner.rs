//! Pure validation and generation-tagged planning for scoped NRPT policy rules.
//! Maintains the in-memory `ScopedNrptCache` per `NrptScope` without touching the registry.

use std::net::IpAddr;
use std::sync::{Mutex, MutexGuard, OnceLock};

use lark_ipc::{NrptPolicyRequest, NrptScope, NRPT_MANAGED_TAG, NRPT_PROTECTED_DNS_TAG, NRPT_ROOT_SUBKEY};

use crate::error::{ServiceError, ServiceResult};
use crate::sync::MutexExt;

pub(crate) const MAX_NRPT_RULES: usize = 256;
pub(crate) const MAX_DNS_SERVERS_PER_RULE: usize = 16;
pub(super) const NRPT_CATCH_ALL_NAMESPACE: &str = ".";
const MAX_NAMESPACE_LEN: usize = 255;
const NRPT_SUBKEY_PREFIX_MODULE: &str = "Lark-NRPT";
const NRPT_SUBKEY_PREFIX_PROTECTED_DNS: &str = "Lark-NRPT-ProtectedDns";

fn subkey_prefix(scope: NrptScope) -> &'static str {
    match scope {
        NrptScope::Module => NRPT_SUBKEY_PREFIX_MODULE,
        NrptScope::ProtectedDns => NRPT_SUBKEY_PREFIX_PROTECTED_DNS,
    }
}

fn comment_tag(scope: NrptScope) -> &'static str {
    match scope {
        NrptScope::Module => NRPT_MANAGED_TAG,
        NrptScope::ProtectedDns => NRPT_PROTECTED_DNS_TAG,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NrptRuleSpec {
    pub(crate) namespace: String,
    pub(crate) dns_servers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PlannedNrptSubkey {
    pub(crate) registry_path: String,
    pub(crate) subkey_name: String,
    pub(crate) comment_tag: &'static str,
    pub(crate) namespace: String,
    pub(crate) dns_servers: Vec<String>,
}

pub(crate) struct ValidatedNrptRequest {
    pub(crate) scope: NrptScope,
    pub(crate) rules: Vec<NrptRuleSpec>,
}

#[derive(Default)]
pub(super) struct ScopedNrptCache {
    pub(super) module_rules: Vec<NrptRuleSpec>,
    pub(super) protected_dns_rules: Vec<NrptRuleSpec>,
    pub(super) generation: u64,
}

impl ScopedNrptCache {
    pub(super) fn rules_mut(&mut self, scope: NrptScope) -> &mut Vec<NrptRuleSpec> {
        match scope {
            NrptScope::Module => &mut self.module_rules,
            NrptScope::ProtectedDns => &mut self.protected_dns_rules,
        }
    }
}

pub(super) fn lock_nrpt_cache() -> MutexGuard<'static, ScopedNrptCache> {
    static CACHE: OnceLock<Mutex<ScopedNrptCache>> = OnceLock::new();
    CACHE
        .get_or_init(|| Mutex::new(ScopedNrptCache::default()))
        .lock_unpoisoned()
}

pub(super) fn nrpt_subkey_name(scope: NrptScope, generation: Option<u64>, idx: usize) -> String {
    let prefix = subkey_prefix(scope);
    match generation {
        Some(g) => format!("{prefix}-g{g}-{idx}"),
        None => format!("{prefix}-{idx}"),
    }
}

pub(super) fn nrpt_subkey_path(subkey_name: &str) -> String {
    format!(r"{NRPT_ROOT_SUBKEY}\{subkey_name}")
}

pub(crate) fn validate_nrpt_request(req: &NrptPolicyRequest) -> ServiceResult<ValidatedNrptRequest> {
    let scope = req.scope;
    if !req.enabled || req.rules.is_empty() {
        return Ok(ValidatedNrptRequest {
            scope,
            rules: Vec::new(),
        });
    }
    if req.rules.len() > MAX_NRPT_RULES {
        return Err(ServiceError::Validation(format!(
            "Too many NRPT rules requested ({} > {MAX_NRPT_RULES})",
            req.rules.len()
        )));
    }

    let mut rules = Vec::with_capacity(req.rules.len());
    for rule in &req.rules {
        rules.push(NrptRuleSpec {
            namespace: validate_namespace(&rule.namespace)?,
            dns_servers: validate_dns_servers(&rule.dns_servers)?,
        });
    }
    Ok(ValidatedNrptRequest { scope, rules })
}

pub(super) fn compose_scoped_nrpt_plan_with_gen(
    module_rules: &[NrptRuleSpec],
    protected_dns_rules: &[NrptRuleSpec],
    generation: Option<u64>,
) -> Vec<PlannedNrptSubkey> {
    let protected_has_catch_all = protected_dns_rules
        .iter()
        .any(|rule| rule.namespace == NRPT_CATCH_ALL_NAMESPACE);
    let mut plan = Vec::with_capacity(module_rules.len() + protected_dns_rules.len());

    append_scope_nrpt_plan(
        &mut plan,
        NrptScope::Module,
        module_rules,
        generation,
        protected_has_catch_all,
    );
    append_scope_nrpt_plan(
        &mut plan,
        NrptScope::ProtectedDns,
        protected_dns_rules,
        generation,
        false,
    );
    plan
}

#[cfg(test)]
pub(crate) fn compose_scoped_nrpt_plan(
    module_rules: &[NrptRuleSpec],
    protected_dns_rules: &[NrptRuleSpec],
) -> Vec<PlannedNrptSubkey> {
    compose_scoped_nrpt_plan_with_gen(module_rules, protected_dns_rules, None)
}

fn append_scope_nrpt_plan(
    out: &mut Vec<PlannedNrptSubkey>,
    scope: NrptScope,
    rules: &[NrptRuleSpec],
    generation: Option<u64>,
    suppress_catch_all: bool,
) {
    let comment_tag = comment_tag(scope);
    for (idx, rule) in rules.iter().enumerate() {
        if suppress_catch_all && rule.namespace == NRPT_CATCH_ALL_NAMESPACE {
            // Suppress module catch-all while Protected DNS owns `.` -> `127.0.0.1`
            // so Dnscache never evaluates two competing `.` NRPT rules.
            continue;
        }
        let subkey_name = nrpt_subkey_name(scope, generation, idx);
        out.push(PlannedNrptSubkey {
            registry_path: nrpt_subkey_path(&subkey_name),
            subkey_name,
            comment_tag,
            namespace: rule.namespace.clone(),
            dns_servers: rule.dns_servers.clone(),
        });
    }
}

fn validate_namespace(ns: &str) -> ServiceResult<String> {
    let trimmed = ns.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_NAMESPACE_LEN {
        return Err(ServiceError::Validation(format!(
            "Invalid NRPT namespace length: '{trimmed}'"
        )));
    }
    if trimmed.contains('\0')
        || trimmed.contains("..")
        || (trimmed != NRPT_CATCH_ALL_NAMESPACE && trimmed.ends_with('.'))
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(ServiceError::Validation(format!(
            "Invalid characters in NRPT namespace: '{trimmed}'"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_dns_servers(servers: &[String]) -> ServiceResult<Vec<String>> {
    if servers.is_empty() {
        return Err(ServiceError::Validation(
            "NRPT rule must specify at least one DNS server IP".to_string(),
        ));
    }
    if servers.len() > MAX_DNS_SERVERS_PER_RULE {
        return Err(ServiceError::Validation(format!(
            "Too many DNS servers in NRPT rule ({} > {MAX_DNS_SERVERS_PER_RULE})",
            servers.len()
        )));
    }
    let mut out = Vec::with_capacity(servers.len());
    for raw in servers {
        let trimmed = raw.trim();
        let parsed: IpAddr = trimmed.parse().map_err(|_| {
            ServiceError::Validation(format!("Invalid DNS server IP address in NRPT rule: '{trimmed}'"))
        })?;
        out.push(parsed.to_string());
    }
    Ok(out)
}
