//! Kill-Switch target filtering and IPC delegation to `lark-service` WFP rules.

mod manager;
mod target_filter;

pub use self::manager::KillSwitchManager;
#[cfg(test)]
pub(crate) use self::target_filter::{
    is_excluded_kill_switch_executable, resolve_single_kill_switch_target, KillSwitchFilterContext,
    KillSwitchPersistence,
};
