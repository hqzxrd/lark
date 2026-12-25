//! Scoped Windows NRPT (Name Resolution Policy Table) management for `lark-service`.
//! Separates `ProtectedDns` and `Module` rules so updates replace cleanly without leaks.

mod planner;
mod policy;

#[cfg(test)]
pub(crate) use self::planner::{
    compose_scoped_nrpt_plan, validate_nrpt_request, NrptRuleSpec, MAX_DNS_SERVERS_PER_RULE, MAX_NRPT_RULES,
};
pub use self::policy::{apply_policy, clear_managed_rules, count_managed_rules, flush_dns_cache};
