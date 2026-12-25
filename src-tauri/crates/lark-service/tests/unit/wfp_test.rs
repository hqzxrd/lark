use std::net::{Ipv4Addr, Ipv6Addr};

use crate::secure_fs::strip_extended_prefix;
use crate::wfp::{
    derive_package_sid_string, interface_alias_to_luid, is_any_active_firewall_profile_disabled, FwComSession,
    CONNECTED_KILL_SWITCH_BLOCKED_V4_SUBNETS, CONNECTED_KILL_SWITCH_BLOCKED_V6_SUBNETS, LARK_WFP_INBOUND_SUBLAYER_GUID,
    LARK_WFP_SUBLAYER_GUID, NON_LOOPBACK_V4_RANGES, NON_LOOPBACK_V6_RANGES, PROXIFYRE_ALLOWED_INBOUND_REMOTES,
    PROXIFYRE_BLOCKED_LAN_REMOTES, WFP_WEIGHT_KILL_SWITCH_BLOCK, WFP_WEIGHT_KILL_SWITCH_LOOPBACK_PORT_BLOCK,
    WFP_WEIGHT_LOOPBACK_PERMIT,
};

#[test]
fn derives_valid_appcontainer_sid_for_msix_pfn() {
    let sid = derive_package_sid_string("Microsoft.WindowsCalculator_8wekyb3d8bbwe");
    assert!(
        sid.as_deref().is_some_and(|s| s.starts_with("S-1-15-2-")),
        "expected AppContainer SID S-1-15-2-..., got: {sid:?}"
    );
}

#[test]
fn com_firewall_session_opens_cleanly_and_strips_extended_prefixes() {
    assert_eq!(
        strip_extended_prefix(r#" "\\?\C:\Program Files\App\app.exe" "#),
        r"C:\Program Files\App\app.exe"
    );
    let session = FwComSession::open().expect("FwComSession::open failed");
    for (name, ranges) in [
        ("PROXIFYRE_BLOCKED_LAN_REMOTES", PROXIFYRE_BLOCKED_LAN_REMOTES),
        ("PROXIFYRE_ALLOWED_INBOUND_REMOTES", PROXIFYRE_ALLOWED_INBOUND_REMOTES),
        ("NON_LOOPBACK_V4_RANGES", NON_LOOPBACK_V4_RANGES),
        ("NON_LOOPBACK_V6_RANGES", NON_LOOPBACK_V6_RANGES),
    ] {
        assert!(
            session.validate_remote_addresses(ranges).is_ok(),
            "INetFwRule::SetRemoteAddresses rejected {name}: {:?}",
            session.validate_remote_addresses(ranges).err()
        );
    }
    let _ = is_any_active_firewall_profile_disabled();
    const {
        assert!(WFP_WEIGHT_KILL_SWITCH_BLOCK < WFP_WEIGHT_LOOPBACK_PERMIT);
        assert!(WFP_WEIGHT_LOOPBACK_PERMIT < WFP_WEIGHT_KILL_SWITCH_LOOPBACK_PORT_BLOCK);
        assert!(WFP_WEIGHT_KILL_SWITCH_LOOPBACK_PORT_BLOCK <= 15);
    }
    assert_ne!(LARK_WFP_SUBLAYER_GUID, LARK_WFP_INBOUND_SUBLAYER_GUID);
    assert!(
        interface_alias_to_luid("Loopback Pseudo-Interface 1").is_some(),
        "ConvertInterfaceAliasToLuid should resolve Windows loopback interface"
    );
}

#[test]
fn proxifyre_inbound_remote_allowlist_excludes_all_private_lan_cgnat_and_link_local_ips() {
    let allowed_v4_ranges: Vec<(u32, u32)> = PROXIFYRE_ALLOWED_INBOUND_REMOTES
        .split(',')
        .filter_map(|part| {
            let (lo, hi) = part.split_once('-')?;
            let a = u32::from(lo.parse::<Ipv4Addr>().ok()?);
            let b = u32::from(hi.parse::<Ipv4Addr>().ok()?);
            assert!(a <= b, "inverted IPv4 range: {part}");
            Some((a, b))
        })
        .collect();
    assert_eq!(allowed_v4_ranges.len(), 6);

    let is_allowed_v4 = |ip: Ipv4Addr| -> bool {
        let n = u32::from(ip);
        allowed_v4_ranges.iter().any(|&(lo, hi)| n >= lo && n <= hi)
    };

    for allowed_ip in [
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(77, 88, 8, 8),
        Ipv4Addr::new(140, 82, 121, 4),
        Ipv4Addr::new(223, 255, 255, 254),
    ] {
        assert!(is_allowed_v4(allowed_ip), "expected {allowed_ip} to be allowed");
    }

    for blocked_ip in [
        Ipv4Addr::new(0, 0, 0, 0),
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 255, 255, 254),
        Ipv4Addr::new(100, 64, 0, 1),
        Ipv4Addr::new(100, 100, 100, 100),
        Ipv4Addr::new(169, 254, 1, 1),
        Ipv4Addr::new(172, 16, 0, 1),
        Ipv4Addr::new(172, 31, 255, 254),
        Ipv4Addr::new(192, 168, 0, 1),
        Ipv4Addr::new(192, 168, 1, 100),
        Ipv4Addr::new(224, 0, 0, 251),
        Ipv4Addr::new(255, 255, 255, 255),
    ] {
        assert!(
            !is_allowed_v4(blocked_ip),
            "private/LAN/CGNAT/multicast IP {blocked_ip} must NOT be in PROXIFYRE_ALLOWED_INBOUND_REMOTES"
        );
    }
    assert!(PROXIFYRE_BLOCKED_LAN_REMOTES.contains("LocalSubnet"));
}

#[test]
fn connected_kill_switch_blocked_subnets_cover_private_lan_cgnat_multicast_and_exclude_loopback_and_public() {
    let is_v4_blocked = |ip: Ipv4Addr| -> bool {
        let n = u32::from(ip);
        CONNECTED_KILL_SWITCH_BLOCKED_V4_SUBNETS
            .iter()
            .any(|subnet| (n & subnet.mask) == subnet.addr)
    };

    for ip in [
        Ipv4Addr::new(0, 0, 0, 0),
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 10, 0, 53),
        Ipv4Addr::new(100, 64, 0, 1),
        Ipv4Addr::new(100, 127, 255, 254),
        Ipv4Addr::new(169, 254, 1, 1),
        Ipv4Addr::new(172, 16, 0, 1),
        Ipv4Addr::new(172, 31, 255, 254),
        Ipv4Addr::new(192, 168, 0, 1),
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(224, 0, 0, 251),
        Ipv4Addr::new(239, 255, 255, 250),
        Ipv4Addr::new(255, 255, 255, 255),
    ] {
        assert!(
            is_v4_blocked(ip),
            "expected IPv4 {ip} to be blocked in connected Kill-Switch"
        );
    }

    for ip in [
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(127, 0, 0, 53),
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(8, 8, 8, 8),
        Ipv4Addr::new(198, 51, 100, 7),
        Ipv4Addr::new(100, 63, 255, 255),
        Ipv4Addr::new(100, 128, 0, 1),
        Ipv4Addr::new(172, 15, 255, 255),
        Ipv4Addr::new(172, 32, 0, 1),
        Ipv4Addr::new(223, 255, 255, 254),
    ] {
        assert!(!is_v4_blocked(ip), "expected IPv4 {ip} to remain permitted");
    }

    let is_v6_blocked = |ip: Ipv6Addr| -> bool {
        let n = u128::from(ip);
        CONNECTED_KILL_SWITCH_BLOCKED_V6_SUBNETS.iter().any(|subnet| {
            let net = u128::from_be_bytes(subnet.addr);
            let mask = if subnet.prefix_len == 0 {
                0u128
            } else if subnet.prefix_len >= 128 {
                !0u128
            } else {
                !0u128 << (128 - u32::from(subnet.prefix_len))
            };
            (n & mask) == (net & mask)
        })
    };

    for ip6 in [
        Ipv6Addr::UNSPECIFIED,
        "fc00::1".parse::<Ipv6Addr>().unwrap(),
        "fd12:3456:789a::1".parse::<Ipv6Addr>().unwrap(),
        "fe80::1".parse::<Ipv6Addr>().unwrap(),
        "ff02::fb".parse::<Ipv6Addr>().unwrap(),
    ] {
        assert!(is_v6_blocked(ip6), "expected IPv6 {ip6} to be blocked");
    }
    for ip6 in [
        Ipv6Addr::LOCALHOST,
        "2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap(),
        "2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap(),
    ] {
        assert!(!is_v6_blocked(ip6), "expected IPv6 {ip6} to remain permitted");
    }
}
