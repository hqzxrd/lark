//! Shared YAML keys, listener/proxy names, GeoDB filenames, and fallback subnet/DNS tables
//! used across the `config_generator` submodules.

use std::net::{Ipv4Addr, Ipv6Addr};

pub const DIRECT_PHYS_PROXY_NAME: &str = "DIRECT-PHYS";
pub const LISTENER_VPN_STANDARD: &str = "vpn-standard";
pub const LISTENER_VPN_STRICT: &str = "vpn-strict";
pub const LISTENER_VPN_APP_STANDARD: &str = "vpn-app-standard";
pub const LISTENER_VPN_APP_STRICT: &str = "vpn-app-strict";

pub const PROXY_GROUP_NAME: &str = "PROXY";
pub const ACTION_DIRECT: &str = "DIRECT";
pub const ACTION_REJECT: &str = "REJECT";

pub const LOOPBACK_IPV4: &str = "127.0.0.1";
pub const DNS_LISTEN_ADDR: &str = "127.0.0.1:53";
pub const APP_USER_PREFIX: &str = "app:";

pub const GEOSITE_DAT_FILENAME: &str = "geosite.dat";
pub const GEOIP_DAT_FILENAME: &str = "geoip.dat";
pub const GEOIP_METADB_FILENAME: &str = "geoip.metadb";
pub const COUNTRY_MMDB_FILENAME: &str = "Country.mmdb";
pub const GEO_FILES: [&str; 4] = [
    GEOSITE_DAT_FILENAME,
    GEOIP_DAT_FILENAME,
    GEOIP_METADB_FILENAME,
    COUNTRY_MMDB_FILENAME,
];

// Shared YAML field names used across builder, dns, listeners, proxies, and rules.
pub(super) const KEY_NAME: &str = "name";
pub(super) const KEY_TYPE: &str = "type";
pub(super) const KEY_PORT: &str = "port";
pub(super) const KEY_PROXIES: &str = "proxies";
pub(super) const KEY_PROXY_GROUPS: &str = "proxy-groups";
pub(super) const KEY_LISTEN: &str = "listen";
pub(super) const KEY_LISTENERS: &str = "listeners";
pub(super) const KEY_DNS: &str = "dns";
pub(super) const KEY_ENABLE: &str = "enable";
pub(super) const KEY_IPV6: &str = "ipv6";
pub(super) const KEY_INTERFACE_NAME: &str = "interface-name";
pub(super) const KEY_DIALER_PROXY: &str = "dialer-proxy";
pub(super) const KEY_OVERRIDE_DESTINATION: &str = "override-destination";
pub(super) const KEY_PORTS: &str = "ports";
pub(super) const KEY_SNIFFER: &str = "sniffer";
pub(super) const KEY_RULES: &str = "rules";

// Encrypted DNS upstream URLs (DoT / DoH).
pub(super) const DOT_UPSTREAMS: &[&str] = &["tls://1.1.1.1", "tls://8.8.8.8"];
pub(super) const DOH_UPSTREAMS: &[&str] = &["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"];
pub(super) const DOH_RU_YANDEX_URL: &str = "https://common.dot.dns.yandex.net/dns-query";
pub(super) const DOH_RU_FALLBACK_URL: &str = "https://1.1.1.1/dns-query";

pub(super) const RU_POLICY_KEY_WITH_GEOSITE: &str = "+.ru,+.xn--p1ai,+.su,geosite:category-ru";
pub(super) const RU_POLICY_KEY_SUFFIX_ONLY: &str = "+.ru,+.xn--p1ai,+.su";

pub(super) const SNIFFER_SKIP_DOMAINS: &[&str] = &["Mijia Cloud", "+.push.apple.com"];

pub(super) const RESERVED_PROXY_NAMES: &[&str] = &[
    "direct",
    "direct-phys",
    "reject",
    "reject-drop",
    "pass",
    "compatible",
    "proxy",
    ".",
    "..",
];

pub(super) const DEFAULT_WG_DNS_SERVERS: &[&str] = &["1.1.1.1", "1.0.0.1"];

pub(super) const LOCAL_OR_INTRANET_DOMAIN_SUFFIXES: &[&str] = &[
    "localhost",
    "local",
    "lan",
    "home",
    "home.arpa",
    "internal",
    "intranet",
    "corp",
    "localdomain",
    "arpa",
    "ts.net",
    "priv",
    "private",
];

pub(super) const KEYWORD_LOCAL_SUFFIXES: &[&str] = &[
    ".local",
    ".lan",
    ".home.arpa",
    ".internal",
    ".intranet",
    ".localdomain",
    ".ts.net",
];

pub(super) const NON_PUBLIC_V4: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(10, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(172, 16, 0, 0), 12),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

pub(super) const NON_PUBLIC_V6: &[(Ipv6Addr, u8)] = &[
    (Ipv6Addr::UNSPECIFIED, 128),
    (Ipv6Addr::LOCALHOST, 128),
    (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
    (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),
];

pub(super) const FALLBACK_PRIVATE_V4_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "169.254.0.0/16",
];

pub(super) const FALLBACK_PRIVATE_V6_CIDRS: &[&str] = &["::1/128", "fc00::/7", "fe80::/10"];

pub(super) const RU_DIRECT_SUFFIXES: &[&str] = &["ru", "xn--p1ai", "su"];
