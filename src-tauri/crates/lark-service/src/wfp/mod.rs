//! Windows Filtering Platform (WFP) and Windows Firewall COM management.
//! Keeps Kill-Switch filters (`LARK_WFP_SUBLAYER_GUID`), dynamic inbound isolation
//! (`LARK_WFP_INBOUND_SUBLAYER_GUID`), and ProxiFyre Firewall rules strictly separated.

mod constants;
mod engine;
mod ffi;
mod firewall_com;
mod firewall_rules;
mod inbound_isolation;
mod kill_switch_filters;
mod kill_switch_transaction;
mod manager;
mod target_paths;

#[cfg(test)]
pub(crate) use self::constants::{
    CONNECTED_KILL_SWITCH_BLOCKED_V4_SUBNETS, CONNECTED_KILL_SWITCH_BLOCKED_V6_SUBNETS, LARK_WFP_INBOUND_SUBLAYER_GUID,
    LARK_WFP_SUBLAYER_GUID, NON_LOOPBACK_V4_RANGES, NON_LOOPBACK_V6_RANGES, PROXIFYRE_ALLOWED_INBOUND_REMOTES,
    PROXIFYRE_BLOCKED_LAN_REMOTES, WFP_WEIGHT_KILL_SWITCH_BLOCK, WFP_WEIGHT_KILL_SWITCH_LOOPBACK_PORT_BLOCK,
    WFP_WEIGHT_LOOPBACK_PERMIT,
};
#[cfg(test)]
pub(crate) use self::ffi::interface_alias_to_luid;
pub use self::firewall_com::is_any_active_firewall_profile_disabled;
#[cfg(test)]
pub(crate) use self::firewall_com::FwComSession;
#[cfg(test)]
pub(crate) use self::firewall_rules::derive_package_sid_string;
#[cfg(test)]
pub(crate) use self::manager::validate_kill_switch_request;
pub use self::manager::WfpManager;
#[cfg(test)]
pub(crate) use self::target_paths::{validate_executable_path, validate_interface_alias, validate_safe_path};
