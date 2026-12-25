//! Enumerates Windows network adapters and selects the active physical uplink.
//!
//! Preserves PPPoE and non-`HardwareInterface` adapters and supports module-supplied virtual
//! adapter keywords so VPN/virtual interfaces are never chosen as the physical binding target.

use std::net::Ipv4Addr;

use lark_core::error::AppResult;

use super::{is_usable_unicast_ipv4, AdapterInfo};

/// Generic virtual / tunnel / corporate VPN / loopback adapter keywords.
/// Optional modules may supply additional keywords via `extra_virtual_keywords`.
const GENERIC_VIRTUAL_KEYWORDS: &[&str] = &[
    "hyper-v",
    "vethernet",
    "wintun",
    "wireguard",
    "tap-",
    "tap0901",
    "openvpn",
    "loopback",
    "vmware",
    "virtualbox",
    "teredo",
    "isatap",
    "cisco anyconnect",
    "cisco secure client",
    "anyconnect",
    "vpnva",
    "pangp",
    "palo alto",
    "globalprotect",
    "fortinet",
    "fortissl",
    "forticlient",
    "tailscale",
    "zerotier",
    "vipnet",
    "continent",
    "континент",
    "check point",
    "checkpoint",
    "juniper",
    "pulse secure",
    "ivanti",
    "zscaler",
    "cloudflare",
    "amnezia",
    "sing-box",
    "tun2socks",
    "nekoray",
    "nekobox",
    "hiddify",
    "outline",
    "radmin vpn",
    "hamachi",
    "nordlynx",
    "protonvpn",
    "mullvad",
    "clash",
    // Native Windows VPN WAN Miniports (intentionally excludes `pppoe` broadband ISP connections).
    "wan miniport (ikev2)",
    "wan miniport (sstp)",
    "wan miniport (l2tp)",
    "wan miniport (pptp)",
    "ras async",
];

/// Lists active (`OperStatus == Up`) network adapters using Win32 `GetAdaptersAddresses`
/// and `GetIpForwardTable2`.
pub fn list_adapters(extra_virtual_keywords: &[String]) -> AppResult<Vec<AdapterInfo>> {
    #[cfg(windows)]
    {
        win_adapters::list_adapters(extra_virtual_keywords)
    }
    #[cfg(not(windows))]
    {
        let _ = extra_virtual_keywords;
        Ok(Vec::new())
    }
}

pub(crate) fn adapter_has_usable_ipv4(adapter: &AdapterInfo) -> bool {
    adapter
        .ipv4_addresses
        .iter()
        .filter_map(|s| s.parse::<Ipv4Addr>().ok())
        .any(is_usable_unicast_ipv4)
}

/// Detects the primary active physical network adapter (non-virtual, with a usable non-APIPA
/// unicast IPv4 address and preferably an IPv4 default route `0.0.0.0/0`).
pub fn detect_physical_adapter(extra_virtual_keywords: &[String]) -> AppResult<Option<AdapterInfo>> {
    let adapters = list_adapters(extra_virtual_keywords)?;

    if let Some(best) = adapters
        .iter()
        .find(|a| !a.is_virtual && a.has_default_route && adapter_has_usable_ipv4(a))
    {
        return Ok(Some(best.clone()));
    }

    Ok(adapters
        .into_iter()
        .find(|a| !a.is_virtual && adapter_has_usable_ipv4(a)))
}

pub(crate) fn is_virtual_adapter_name(alias: &str, description: &str, extra_virtual_keywords: &[String]) -> bool {
    let alias_lower = alias.to_ascii_lowercase();
    let desc_lower = description.to_ascii_lowercase();

    for kw in GENERIC_VIRTUAL_KEYWORDS {
        if alias_lower.contains(kw) || desc_lower.contains(kw) {
            return true;
        }
    }

    for kw in extra_virtual_keywords {
        let trimmed = kw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let kw_lower = trimmed.to_ascii_lowercase();
        if alias_lower.contains(&kw_lower) || desc_lower.contains(&kw_lower) {
            return true;
        }
    }

    false
}

#[cfg(windows)]
mod win_adapters {
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, ERROR_SUCCESS, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GetIfEntry2, GetIpForwardTable2, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX,
        IF_TYPE_PROP_VIRTUAL, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH, MIB_IF_ROW2,
        MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
    };

    use crate::infra::win32::iphelper::MibTableGuard;
    use lark_core::error::{AppError, AppResult};

    use super::super::{is_usable_unicast_ipv4, AdapterInfo};
    use super::is_virtual_adapter_name;

    struct RankedAdapter {
        has_usable_ipv4: bool,
        is_hardware: bool,
        sort_metric: u32,
        info: AdapterInfo,
    }

    pub fn list_adapters(extra_virtual_keywords: &[String]) -> AppResult<Vec<AdapterInfo>> {
        const MAX_ADAPTERS_BUFFER_BYTES: u32 = 32 * 1024 * 1024;
        const MAX_ADAPTERS_WALK: usize = 1024;
        let default_route_metrics = collect_default_route_metrics();
        let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;

        // Allocate `Vec<u64>` so the backing buffer is guaranteed 8-byte aligned for
        // `IP_ADAPTER_ADDRESSES_LH` on x86_64 Windows.
        let mut buf_size: u32 = 16 * 1024;
        let mut buffer = vec![0u64; (buf_size as usize).div_ceil(std::mem::size_of::<u64>())];

        let mut status;
        let mut current_size: u32;
        let mut attempts = 0;
        loop {
            let byte_cap = buffer.len().saturating_mul(std::mem::size_of::<u64>());
            current_size = u32::try_from(byte_cap).unwrap_or(MAX_ADAPTERS_BUFFER_BYTES);
            // SAFETY: `buffer` is 8-byte aligned and writable for `current_size` bytes.
            status = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC.0 as u32,
                    flags,
                    None,
                    Some(buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                    &mut current_size,
                )
            };

            if status == ERROR_BUFFER_OVERFLOW.0 && attempts < 3 {
                attempts += 1;
                buf_size = current_size.saturating_add(4096).min(MAX_ADAPTERS_BUFFER_BYTES);
                buffer.resize((buf_size as usize).div_ceil(std::mem::size_of::<u64>()), 0);
                continue;
            }
            break;
        }

        if status == ERROR_NO_DATA.0 {
            return Ok(Vec::new());
        }
        if status != NO_ERROR.0 {
            return Err(AppError::Network(format!(
                "GetAdaptersAddresses failed with Win32 error {status}"
            )));
        }
        if (current_size as usize) < std::mem::size_of::<IP_ADAPTER_ADDRESSES_LH>() {
            return Ok(Vec::new());
        }

        let mut entries: Vec<RankedAdapter> = Vec::new();
        let mut cur = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        let mut walked = 0usize;

        while !cur.is_null() && walked < MAX_ADAPTERS_WALK {
            walked += 1;
            // SAFETY: `cur` walks the valid 8-byte aligned linked list inside `buffer`
            // populated by `GetAdaptersAddresses`.
            let adapter = unsafe { &*cur };

            if adapter.OperStatus == IfOperStatusUp {
                entries.push(build_adapter_entry(
                    adapter,
                    &default_route_metrics,
                    extra_virtual_keywords,
                ));
            }

            cur = adapter.Next;
        }

        entries.sort_by(|a, b| {
            a.info
                .is_virtual
                .cmp(&b.info.is_virtual)
                .then_with(|| b.info.has_default_route.cmp(&a.info.has_default_route))
                .then_with(|| b.has_usable_ipv4.cmp(&a.has_usable_ipv4))
                .then_with(|| b.is_hardware.cmp(&a.is_hardware))
                .then_with(|| a.sort_metric.cmp(&b.sort_metric))
                .then_with(|| a.info.if_index.cmp(&b.info.if_index))
        });

        Ok(entries.into_iter().map(|entry| entry.info).collect())
    }

    fn build_adapter_entry(
        adapter: &IP_ADAPTER_ADDRESSES_LH,
        default_route_metrics: &HashMap<u32, u32>,
        extra_virtual_keywords: &[String],
    ) -> RankedAdapter {
        // SAFETY: `Anonymous1.Anonymous` is the standard `(Length, IfIndex)` view for IPv4.
        let if_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
        let alias = pwstr_to_string(adapter.FriendlyName);
        let description = pwstr_to_string(adapter.Description);

        let mut ipv4_addresses = Vec::new();
        let mut has_usable_v4 = false;
        let mut u_ptr = adapter.FirstUnicastAddress;
        while !u_ptr.is_null() {
            // SAFETY: Walking unicast address linked list owned by the `GetAdaptersAddresses` buffer.
            let unicast = unsafe { &*u_ptr };
            if let Some(ip) = extract_ipv4(unicast.Address) {
                if is_usable_unicast_ipv4(ip) {
                    has_usable_v4 = true;
                }
                let s = ip.to_string();
                if !ipv4_addresses.contains(&s) {
                    ipv4_addresses.push(s);
                }
            }
            u_ptr = unicast.Next;
        }

        let mut dns_servers = Vec::new();
        let mut d_ptr = adapter.FirstDnsServerAddress;
        while !d_ptr.is_null() {
            // SAFETY: Walking DNS server linked list owned by the `GetAdaptersAddresses` buffer.
            let dns = unsafe { &*d_ptr };
            if let Some(ip_str) = extract_dns_ip(dns.Address) {
                if !dns_servers.contains(&ip_str) {
                    dns_servers.push(ip_str);
                }
            }
            d_ptr = dns.Next;
        }

        let route_metric = default_route_metrics.get(&if_index).copied();
        let has_default_route = route_metric.is_some();
        // Classify loopback, tunnel, proprietary virtual (53), and known VPN/virtual names
        // (never blank-rejecting IF_TYPE_PPP so broadband PPPoE ISP connections stay physical).
        let is_virtual = adapter.IfType == IF_TYPE_SOFTWARE_LOOPBACK
            || adapter.IfType == IF_TYPE_TUNNEL
            || adapter.IfType == IF_TYPE_PROP_VIRTUAL
            || is_virtual_adapter_name(&alias, &description, extra_virtual_keywords);

        // Query `HardwareInterface` bit via `GetIfEntry2` strictly as a sort tie-breaker
        // preference (never hard-excluding software/tethered/PPPoE/VM adapters).
        let is_hardware = {
            let mut row = MIB_IF_ROW2 {
                InterfaceLuid: adapter.Luid,
                ..Default::default()
            };
            // SAFETY: `row` is zero-initialized with a valid `InterfaceLuid` from `GetAdaptersAddresses`.
            let rc = unsafe { GetIfEntry2(&mut row) };
            if rc == ERROR_SUCCESS {
                (row.InterfaceAndOperStatusFlags._bitfield & 0x01) != 0
            } else {
                false
            }
        };

        let sort_metric = route_metric.unwrap_or(u32::MAX).saturating_add(adapter.Ipv4Metric);

        RankedAdapter {
            has_usable_ipv4: has_usable_v4,
            is_hardware,
            sort_metric,
            info: AdapterInfo {
                alias,
                description,
                if_index,
                ipv4_addresses,
                dns_servers,
                has_default_route,
                is_virtual,
            },
        }
    }

    fn collect_default_route_metrics() -> HashMap<u32, u32> {
        let mut metrics: HashMap<u32, u32> = HashMap::new();
        let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();

        // SAFETY: `table_ptr` is initialized by `GetIpForwardTable2` and freed by `MibTableGuard`.
        let err = unsafe { GetIpForwardTable2(AF_INET, &mut table_ptr) };
        if err != ERROR_SUCCESS || table_ptr.is_null() {
            return metrics;
        }
        let _guard = MibTableGuard(table_ptr);

        // SAFETY: `NumEntries` specifies the exact number of `MIB_IPFORWARD_ROW2` items in `Table`.
        let count = unsafe { (*table_ptr).NumEntries as usize };
        if count == 0 {
            return metrics;
        }
        // SAFETY: `GetIpForwardTable2` allocates `NumEntries` contiguous `MIB_IPFORWARD_ROW2`
        // entries at `Table` that remain valid until `_guard` drops.
        let rows = unsafe {
            let rows_ptr = std::ptr::addr_of!((*table_ptr).Table) as *const MIB_IPFORWARD_ROW2;
            std::slice::from_raw_parts(rows_ptr, count)
        };

        for row in rows {
            if row.DestinationPrefix.PrefixLength == 0 {
                metrics
                    .entry(row.InterfaceIndex)
                    .and_modify(|m| *m = (*m).min(row.Metric))
                    .or_insert(row.Metric);
            }
        }

        metrics
    }

    fn pwstr_to_string(ptr: windows::core::PWSTR) -> String {
        if ptr.0.is_null() {
            return String::new();
        }
        // SAFETY: Win32 `IP_ADAPTER_ADDRESSES_LH` strings are NUL-terminated UTF-16.
        unsafe { ptr.to_string() }.unwrap_or_default()
    }

    fn extract_ipv4(address: SOCKET_ADDRESS) -> Option<Ipv4Addr> {
        let sockaddr = address.lpSockaddr;
        let len = address.iSockaddrLength;
        if sockaddr.is_null() || len < std::mem::size_of::<SOCKADDR_IN>() as i32 {
            return None;
        }
        // SAFETY: `iSockaddrLength >= size_of::<SOCKADDR_IN>()` and we use `read_unaligned`
        // to avoid any alignment UB between `SOCKADDR` (align 2) and `SOCKADDR_IN` (align 4).
        unsafe {
            let base = std::ptr::read_unaligned(sockaddr as *const SOCKADDR);
            if base.sa_family != AF_INET {
                return None;
            }
            let addr_in = std::ptr::read_unaligned(sockaddr as *const SOCKADDR_IN);
            let b = addr_in.sin_addr.S_un.S_un_b;
            Some(Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4))
        }
    }

    fn extract_dns_ip(address: SOCKET_ADDRESS) -> Option<String> {
        let sockaddr = address.lpSockaddr;
        let len = address.iSockaddrLength;
        if sockaddr.is_null() || len < std::mem::size_of::<SOCKADDR>() as i32 {
            return None;
        }
        // SAFETY: Checking `iSockaddrLength` and `sa_family` before reading `SOCKADDR_IN`
        // or `SOCKADDR_IN6` via `read_unaligned`.
        unsafe {
            let family = std::ptr::read_unaligned(sockaddr as *const SOCKADDR).sa_family;
            if family == AF_INET {
                if len < std::mem::size_of::<SOCKADDR_IN>() as i32 {
                    return None;
                }
                let addr_in = std::ptr::read_unaligned(sockaddr as *const SOCKADDR_IN);
                let b = addr_in.sin_addr.S_un.S_un_b;
                return Some(Ipv4Addr::new(b.s_b1, b.s_b2, b.s_b3, b.s_b4).to_string());
            }
            if family == AF_INET6 {
                if len < std::mem::size_of::<SOCKADDR_IN6>() as i32 {
                    return None;
                }
                let addr_in6 = std::ptr::read_unaligned(sockaddr as *const SOCKADDR_IN6);
                let bytes = addr_in6.sin6_addr.u.Byte;
                let ip = Ipv6Addr::from(bytes);
                // Filter out Windows legacy site-local dummy DNSv6 placeholders (`fec0:0:0:ffff::*`).
                if bytes[0] == 0xfe
                    && bytes[1] == 0xc0
                    && bytes[2..6] == [0, 0, 0, 0]
                    && bytes[6] == 0xff
                    && bytes[7] == 0xff
                {
                    return None;
                }
                return Some(ip.to_string());
            }
        }
        None
    }
}
