//! Shared WFP sublayer GUIDs, filter weights, Firewall rule prefixes, and blocked subnets.
//! Preserves exact `Lark-Managed-*` prefix strings and sublayer GUID separation invariants.

use windows::core::GUID;

// Note: Rust `concat!` only accepts literals, so these prefix constants cannot directly
// reference `lark_ipc::FIREWALL_RULE_PREFIX`; they intentionally share the `Lark-Managed-` prefix.
pub(super) const PROXIFYRE_RULE_PREFIX: &str = "Lark-Managed-ProxiFyre-";
pub(super) const PROXIFYRE_TCP_IN_RULE: &str = "Lark-Managed-ProxiFyre-TCP-In";
pub(super) const PROXIFYRE_UDP_IN_RULE: &str = "Lark-Managed-ProxiFyre-UDP-In";
pub(super) const PROXIFYRE_LAN_BLOCK_IN_RULE: &str = "Lark-Managed-ProxiFyre-LAN-Block-In";
pub(super) const PROXIFYRE_VIRTUAL_IF_BLOCK_PREFIX: &str = "Lark-Managed-ProxiFyre-VirtIf-Block-";
pub(super) const PERSISTENT_KILL_SWITCH_PREFIX: &str = "Lark-Managed-KS-";
pub(super) const INBOUND_BLOCK_PREFIX: &str = "Lark-Managed-InboundBlock-";

pub(super) const FIREWALL_RULES_REG_SUBKEY: &str =
    r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
pub(super) const FIREWALL_RULE_NAME_PREFIX: &str = "Name=";

/// Remote IP ranges explicitly BLOCKED from connecting inbound to `ProxiFyre.exe`'s listeners.
pub(crate) const PROXIFYRE_BLOCKED_LAN_REMOTES: &str = "LocalSubnet,0.0.0.0-0.255.255.255,10.0.0.0-10.255.255.255,100.64.0.0-100.127.255.255,169.254.0.0-169.254.255.255,172.16.0.0-172.31.255.255,192.168.0.0-192.168.255.255,224.0.0.0-255.255.255.255,fc00::/7,fe80::/10,ff00::/8";

/// Strictly scoped `RemoteAddresses` permitted on `ProxiFyre.exe` TCP/UDP Inbound Allow rules:
/// public unicast IPv4/IPv6 ranges (and IPv4 loopback within `100.128.0.0-169.253.255.255`).
/// Note: IPv6 loopback (`::1/128`) is intentionally omitted because Windows Firewall does not
/// filter loopback traffic and `INetFwRule::SetRemoteAddresses` rejects `::1` with `E_INVALIDARG`.
pub(crate) const PROXIFYRE_ALLOWED_INBOUND_REMOTES: &str = "1.0.0.0-9.255.255.255,11.0.0.0-100.63.255.255,100.128.0.0-169.253.255.255,169.255.0.0-172.15.255.255,172.32.0.0-192.167.255.255,192.169.0.0-223.255.255.255,2000::/3";

/// Fixed sublayer GUID owned by Lark's dynamic WFP session for Kill-Switch filters.
pub(crate) const LARK_WFP_SUBLAYER_GUID: GUID = GUID::from_u128(0x8e4c_7a21_5b39_4d12_a91f_3c6e_2b74_9f01);

/// Dedicated second dynamic WFP sublayer GUID for ephemeral inbound-isolation hardening.
/// Kept strictly separate from `LARK_WFP_SUBLAYER_GUID`.
pub(crate) const LARK_WFP_INBOUND_SUBLAYER_GUID: GUID = GUID::from_u128(0x9f5d_8b32_6c4a_4e23_b02e_4d7f_3c85_a012);

/// WFP filter weights (strictly within FWP_UINT8 range `0..=15`):
/// `10 < 12 < 14 <= 15`.
pub(crate) const WFP_WEIGHT_KILL_SWITCH_BLOCK: u8 = 10;
pub(crate) const WFP_WEIGHT_LOOPBACK_PERMIT: u8 = 12;
pub(crate) const WFP_WEIGHT_KILL_SWITCH_LOOPBACK_PORT_BLOCK: u8 = 14;

pub(super) const DNS_PORT: u16 = 53;

/// IPv4 loopback `127.0.0.0/8` in host byte order for WFP `FWP_V4_ADDR_AND_MASK`.
pub(super) const LOOPBACK_V4_ADDR: u32 = 0x7F00_0000;
pub(super) const LOOPBACK_V4_MASK: u32 = 0xFF00_0000;
/// IPv6 loopback `::1/128` in network byte order for WFP `FWP_V6_ADDR_AND_MASK`.
pub(super) const LOOPBACK_V6_ADDR: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
pub(super) const LOOPBACK_V6_PREFIX_LEN: u8 = 128;

/// Non-loopback IPv4 ranges for persistent Windows Firewall rules (`127.0.0.0/8` excluded).
pub(crate) const NON_LOOPBACK_V4_RANGES: &str = "0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255";
/// Non-loopback IPv6 ranges for persistent Windows Firewall rules (`::1/128` excluded).
pub(crate) const NON_LOOPBACK_V6_RANGES: &str = "::/128,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff";

/// IPv4 CIDR subnet blocked by connected-state Kill-Switch and ProxiFyre inbound isolation.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BlockedV4Subnet {
    pub(crate) addr: u32,
    pub(crate) mask: u32,
    pub(crate) label: &'static str,
}

/// IPv6 CIDR subnet blocked by connected-state Kill-Switch and ProxiFyre inbound isolation.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BlockedV6Subnet {
    pub(crate) addr: [u8; 16],
    pub(crate) prefix_len: u8,
    pub(crate) label: &'static str,
}

/// Non-loopback IPv4 private / CGNAT / link-local / 0/8 / multicast / broadcast subnets
/// in HOST byte order for WFP `FWP_V4_ADDR_AND_MASK`.
pub(crate) const CONNECTED_KILL_SWITCH_BLOCKED_V4_SUBNETS: &[BlockedV4Subnet] = &[
    BlockedV4Subnet {
        addr: 0x0000_0000,
        mask: 0xFF00_0000,
        label: "0.0.0.0/8",
    },
    BlockedV4Subnet {
        addr: 0x0A00_0000,
        mask: 0xFF00_0000,
        label: "10.0.0.0/8",
    },
    BlockedV4Subnet {
        addr: 0x6440_0000,
        mask: 0xFFC0_0000,
        label: "100.64.0.0/10",
    },
    BlockedV4Subnet {
        addr: 0xA9FE_0000,
        mask: 0xFFFF_0000,
        label: "169.254.0.0/16",
    },
    BlockedV4Subnet {
        addr: 0xAC10_0000,
        mask: 0xFFF0_0000,
        label: "172.16.0.0/12",
    },
    BlockedV4Subnet {
        addr: 0xC0A8_0000,
        mask: 0xFFFF_0000,
        label: "192.168.0.0/16",
    },
    BlockedV4Subnet {
        addr: 0xE000_0000,
        mask: 0xE000_0000,
        label: "224.0.0.0/3",
    },
];

/// Non-loopback IPv6 unspecified, ULA, link-local, and multicast subnets in network byte order.
pub(crate) const CONNECTED_KILL_SWITCH_BLOCKED_V6_SUBNETS: &[BlockedV6Subnet] = &[
    BlockedV6Subnet {
        addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        prefix_len: 128,
        label: "::/128",
    },
    BlockedV6Subnet {
        addr: [0xFC, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        prefix_len: 7,
        label: "fc00::/7",
    },
    BlockedV6Subnet {
        addr: [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        prefix_len: 10,
        label: "fe80::/10",
    },
    BlockedV6Subnet {
        addr: [0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        prefix_len: 8,
        label: "ff00::/8",
    },
];

pub(super) const MAX_KILL_SWITCH_TARGETS: usize = 512;
pub(super) const MAX_KILL_SWITCH_EXES_PER_TARGET: usize = 512;
pub(super) const MAX_BLOCKED_LOOPBACK_PORTS: usize = 64;
pub(super) const MAX_INTERFACE_ALIASES: usize = 64;
pub(super) const MAX_PACKAGE_FAMILY_LEN: usize = 256;
pub(super) const MAX_INTERFACE_ALIAS_LEN: usize = 128;
pub(super) const MAX_RULE_TOKEN_LEN: usize = 48;
