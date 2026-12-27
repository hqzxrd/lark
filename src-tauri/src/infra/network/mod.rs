//! Host networking probes: adapter detection, DoH, STUN, UDP offload/diagnostics, and watcher.

mod adapters;
mod doh;
mod port_owner;
mod stun;
mod system_proxy;
mod udp_diagnostics;
mod udp_offload;
mod watcher;

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

#[cfg(test)]
pub(crate) use adapters::{adapter_has_usable_ipv4, is_virtual_adapter_name};
pub use adapters::{detect_physical_adapter, list_adapters};
pub use doh::{resolve_hostname_via_doh_async, DohResolveError};
pub use port_owner::find_tcp_port_owner;
#[cfg(test)]
pub(crate) use stun::{
    build_stun_binding_request, parse_stun_binding_response, STUN_ATTR_PADDING_OPT, STUN_ATTR_SOFTWARE,
    STUN_ATTR_XOR_MAPPED_ADDRESS, STUN_BINDING_SUCCESS, STUN_MAGIC_COOKIE,
};
pub use system_proxy::{disable_windows_system_proxy, read_windows_system_proxy};
pub use udp_diagnostics::{run_udp_diagnostics, Socks5Auth};
#[cfg(all(windows, test))]
pub(crate) use udp_offload::system32_dir;
pub use udp_offload::{disable_windows_udp_offload_elevated, is_windows_udp_offload_enabled};
pub use watcher::NetworkChangeWatcher;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AdapterInfo {
    pub alias: String,
    pub description: String,
    pub if_index: u32,
    pub ipv4_addresses: Vec<String>,
    pub dns_servers: Vec<String>,
    pub has_default_route: bool,
    pub is_virtual: bool,
}

/// Returns `true` if `ip` is a usable unicast IPv4 address (not unspecified, loopback,
/// multicast, broadcast, or APIPA link-local `169.254.0.0/16`).
pub fn is_usable_unicast_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() && !ip.is_broadcast() && !ip.is_link_local()
}
