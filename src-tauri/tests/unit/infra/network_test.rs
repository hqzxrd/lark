#[cfg(windows)]
use std::net::Ipv6Addr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use crate::infra::network::{
    adapter_has_usable_ipv4, build_stun_binding_request, is_virtual_adapter_name, parse_stun_binding_response,
    run_udp_diagnostics, AdapterInfo, Socks5Auth, STUN_ATTR_PADDING_OPT, STUN_ATTR_SOFTWARE,
    STUN_ATTR_XOR_MAPPED_ADDRESS, STUN_BINDING_SUCCESS, STUN_MAGIC_COOKIE,
};
#[cfg(windows)]
use crate::infra::network::{detect_physical_adapter, find_tcp_port_owner, list_adapters, system32_dir};

#[test]
fn classifies_generic_and_extra_virtual_adapters() {
    assert!(is_virtual_adapter_name(
        "vEthernet (WSL)",
        "Hyper-V Virtual Ethernet Adapter",
        &[]
    ));
    assert!(is_virtual_adapter_name("wg0", "WireGuard Tunnel", &[]));
    assert!(is_virtual_adapter_name("Ethernet 3", "Wintun Userspace Tunnel", &[]));
    for (alias, desc) in [
        ("Ethernet 4", "Fortinet SSL VPN Virtual Ethernet Adapter"),
        ("Ethernet 5", "PANGP Virtual Ethernet Adapter"),
        ("OpenVPN DCO", "OpenVPN Data Channel Offload"),
        ("Cisco", "Cisco Secure Client Virtual Miniport Adapter for Windows x64"),
        ("ViPNet", "ViPNet VPN Adapter"),
        ("Tailscale", "Tailscale Tunnel"),
        ("IKEv2 VPN", "WAN Miniport (IKEv2)"),
        ("SSTP VPN", "WAN Miniport (SSTP)"),
        ("L2TP VPN", "WAN Miniport (L2TP)"),
    ] {
        assert!(
            is_virtual_adapter_name(alias, desc, &[]),
            "expected virtual classification for {alias} / {desc}"
        );
    }
    for (alias, desc) in [
        ("Wi-Fi", "Intel(R) Wi-Fi 6E AX211 160MHz"),
        ("Ethernet", "Realtek PCIe GbE Family Controller"),
        ("Ethernet 2", "Broadcom NetXtreme Gigabit Ethernet"),
        (
            "Беспроводная сеть",
            "Qualcomm Atheros QCA61x4A Wireless Network Adapter",
        ),
        ("Broadband", "WAN Miniport (PPPOE)"),
    ] {
        assert!(
            !is_virtual_adapter_name(alias, desc, &[]),
            "physical NIC / PPPoE must NOT be classified as virtual: {alias} / {desc}"
        );
    }

    let apipa_adapter = AdapterInfo {
        alias: "Ethernet".to_string(),
        description: "Realtek PCIe".to_string(),
        if_index: 3,
        ipv4_addresses: vec!["169.254.12.34".to_string()],
        dns_servers: Vec::new(),
        has_default_route: false,
        is_virtual: false,
    };
    assert!(!adapter_has_usable_ipv4(&apipa_adapter));
    let real_adapter = AdapterInfo {
        ipv4_addresses: vec!["169.254.12.34".to_string(), "192.168.1.25".to_string()],
        ..apipa_adapter
    };
    assert!(adapter_has_usable_ipv4(&real_adapter));

    let extra = vec!["custom-vpn-adapter".to_string()];
    assert!(is_virtual_adapter_name(
        "Ethernet 2",
        "Custom-VPN-Adapter Virtual Miniport",
        &extra
    ));
}

#[test]
fn stun_request_sizes_and_xor_mapped_decoding() {
    let tx_id = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    assert_eq!(build_stun_binding_request(&tx_id, 20).len(), 20);
    assert_eq!(build_stun_binding_request(&tx_id, 1200).len(), 1200);
    assert_eq!(build_stun_binding_request(&tx_id, 1350).len(), 1352);
    let pkt_1400 = build_stun_binding_request(&tx_id, 1400);
    assert_eq!(pkt_1400.len(), 1400);

    let attr_len = u16::from_be_bytes([pkt_1400[2], pkt_1400[3]]) as usize;
    assert_eq!(20 + attr_len, 1400);
    let mut pos = 20usize;
    while pos < pkt_1400.len() {
        let atype = u16::from_be_bytes([pkt_1400[pos], pkt_1400[pos + 1]]);
        let alen = u16::from_be_bytes([pkt_1400[pos + 2], pkt_1400[pos + 3]]) as usize;
        let padded = (alen + 3) & !3;
        let tlv_total = 4 + padded;
        if atype == STUN_ATTR_SOFTWARE {
            assert!(tlv_total <= 64, "SOFTWARE TLV exceeded 64 bytes: {tlv_total}");
        } else {
            assert_eq!(atype, STUN_ATTR_PADDING_OPT);
            assert_eq!(atype, 0x80FF);
            assert!(tlv_total <= 512, "padding TLV exceeded 512 bytes: {tlv_total}");
        }
        pos += tlv_total;
    }
    assert_eq!(pos, 1400);

    let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
    let port: u16 = 54321;
    let xport = port ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    let ip = [203u8, 0, 113, 5];

    let mut resp = Vec::new();
    resp.extend_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
    resp.extend_from_slice(&12u16.to_be_bytes());
    resp.extend_from_slice(&cookie);
    resp.extend_from_slice(&tx_id);
    resp.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    resp.extend_from_slice(&8u16.to_be_bytes());
    resp.extend_from_slice(&[0x00, 0x01]);
    resp.extend_from_slice(&xport.to_be_bytes());
    for i in 0..4 {
        resp.push(ip[i] ^ cookie[i]);
    }

    let decoded = parse_stun_binding_response(&resp, &tx_id).expect("decoded XOR-MAPPED-ADDRESS");
    assert_eq!(
        decoded,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)), 54321)
    );
}

#[cfg(windows)]
#[test]
fn live_windows_list_adapters_and_detect_physical_smoke() {
    let start = std::time::Instant::now();
    let adapters = list_adapters(&[]).expect("list_adapters should succeed");
    let physical = detect_physical_adapter(&[]).expect("detect_physical_adapter should succeed");
    let elapsed = start.elapsed();

    println!(
        "[LIVE NETWORK] adapters={}, elapsed={:?}, physical={:?}",
        adapters.len(),
        elapsed,
        physical
            .as_ref()
            .map(|a| (&a.alias, &a.ipv4_addresses, a.has_default_route))
    );
    for a in &adapters {
        println!(
            "  adapter: alias={:?} if_index={} virtual={} default_route={} ipv4={:?} dns={:?}",
            a.alias, a.if_index, a.is_virtual, a.has_default_route, a.ipv4_addresses, a.dns_servers
        );
    }

    let sys32 = system32_dir().expect("system32_dir");
    assert!(sys32.join("netsh.exe").is_file());

    let udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind udp4");
    let udp_port = udp.local_addr().unwrap().port();
    let owner = find_tcp_port_owner(udp_port).expect("find udp4 owner");
    assert_eq!(owner.pid, std::process::id());
    drop(udp);

    if let Ok(tcp6) = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
        let tcp6_port = tcp6.local_addr().unwrap().port();
        let owner6 = find_tcp_port_owner(tcp6_port).expect("find tcp6 owner");
        assert_eq!(owner6.pid, std::process::id());
    }
}

fn build_stun_xor_mapped_response(tx_id: &[u8; 12], mapped: SocketAddr) -> Vec<u8> {
    let IpAddr::V4(ip) = mapped.ip() else {
        panic!("test helper supports IPv4 only");
    };
    let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
    let xport = mapped.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    let ip_octets = ip.octets();

    let mut resp = Vec::with_capacity(32);
    resp.extend_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
    resp.extend_from_slice(&12u16.to_be_bytes());
    resp.extend_from_slice(&cookie);
    resp.extend_from_slice(tx_id);
    resp.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    resp.extend_from_slice(&8u16.to_be_bytes());
    resp.extend_from_slice(&[0x00, 0x01]);
    resp.extend_from_slice(&xport.to_be_bytes());
    for i in 0..4 {
        resp.push(ip_octets[i] ^ cookie[i]);
    }
    resp
}

fn parse_socks5_udp_domain_request(packet: &[u8]) -> Option<(String, &[u8])> {
    if packet.len() < 7 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 || packet[3] != 0x03 {
        return None;
    }
    let host_len = packet[4] as usize;
    let host_end = 5 + host_len;
    let payload_start = host_end + 2;
    if packet.len() < payload_start {
        return None;
    }
    let host = std::str::from_utf8(&packet[5..host_end]).ok()?.to_string();
    Some((host, &packet[payload_start..]))
}

#[tokio::test]
async fn run_udp_diagnostics_reports_unreachable_for_closed_port() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind temp port");
    let closed_port = listener.local_addr().expect("local addr").port();
    drop(listener);

    let report = run_udp_diagnostics(closed_port, None)
        .await
        .expect("unreachable returns report");
    assert!(!report.socks_reachable);
    assert_eq!(report.nat_type, "Unreachable");
    assert!(!report.mtu_1200_ok);
    assert!(!report.mtu_1350_ok);
    assert!(!report.mtu_1400_ok);
    assert!(report.mapped_address.is_none());
}

#[tokio::test]
async fn run_udp_diagnostics_reports_udp_associate_failed_on_bad_greeting_or_rejected_auth() {
    for reply in [[0x04u8, 0x00], [0x05, 0xFF]] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind mock socks");
        let port = listener.local_addr().expect("local addr").port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut greeting = [0u8; 3];
            let _ = stream.read_exact(&mut greeting).await;
            let _ = stream.write_all(&reply).await;
        });

        let report = run_udp_diagnostics(port, None)
            .await
            .expect("bad greeting returns report");
        let _ = server.await;
        assert!(report.socks_reachable);
        assert_eq!(report.nat_type, "UDP Associate Failed");
        assert!(report.mapped_address.is_none());
    }

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind mock socks");
    let port = listener.local_addr().expect("local addr").port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut greeting = [0u8; 4];
        stream.read_exact(&mut greeting).await.expect("read greeting");
        stream.write_all(&[0x05, 0x02]).await.expect("select userpass");
        let mut buf = [0u8; 64];
        let _ = stream.read(&mut buf).await;
        stream.write_all(&[0x01, 0x01]).await.expect("reject auth");
    });

    let report = run_udp_diagnostics(
        port,
        Some(Socks5Auth {
            username: "user".to_string(),
            password: "wrong".to_string(),
        }),
    )
    .await
    .expect("rejected auth returns report");
    let _ = server.await;
    assert!(report.socks_reachable);
    assert_eq!(report.nat_type, "UDP Associate Failed");
    assert!(report.mapped_address.is_none());
}

#[tokio::test]
async fn run_udp_diagnostics_succeeds_with_loopback_socks5_and_stun_relay() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind mock socks");
    let socks_port = listener.local_addr().expect("local addr").port();
    let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind mock relay");
    let relay_port = relay.local_addr().expect("relay addr").port();
    let mapped_endpoint = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 54321);

    let tcp_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut greeting = [0u8; 3];
        stream.read_exact(&mut greeting).await.expect("read greeting");
        assert_eq!(greeting, [0x05, 0x01, 0x00]);
        stream.write_all(&[0x05, 0x00]).await.expect("reply no auth");

        let mut assoc = [0u8; 10];
        stream.read_exact(&mut assoc).await.expect("read assoc");
        assert_eq!(assoc[..4], [0x05, 0x03, 0x00, 0x01]);
        let port_bytes = relay_port.to_be_bytes();
        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, port_bytes[0], port_bytes[1]])
            .await
            .expect("reply assoc ok");

        // Keep control socket open until the client drops it.
        let mut eof = [0u8; 1];
        let _ = stream.read(&mut eof).await;
    });

    let udp_task = tokio::spawn(async move {
        let mut recv_buf = [0u8; 2048];
        let mut seen_sizes = Vec::new();
        // Expect 2 baseline probes (one per STUN endpoint) + 3 padded MTU probes (1200, 1352, 1400).
        for _ in 0..5 {
            let (len, from) = relay.recv_from(&mut recv_buf).await.expect("relay recv");
            let (_host, stun_req) = parse_socks5_udp_domain_request(&recv_buf[..len]).expect("valid socks5 udp");
            assert!(stun_req.len() >= 20);
            seen_sizes.push(stun_req.len());
            let tx_id: [u8; 12] = stun_req[8..20].try_into().expect("tx_id");
            let stun_resp = build_stun_xor_mapped_response(&tx_id, mapped_endpoint);

            let mut dgram = Vec::with_capacity(10 + stun_resp.len());
            dgram.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x0D, 0x96]);
            dgram.extend_from_slice(&stun_resp);
            relay.send_to(&dgram, from).await.expect("relay send");
        }
        seen_sizes
    });

    let report = run_udp_diagnostics(socks_port, None)
        .await
        .expect("diagnostics should succeed");
    let _ = tcp_task.await;
    let seen_sizes = udp_task.await.expect("udp task");

    assert_eq!(seen_sizes, vec![20, 20, 1200, 1352, 1400]);
    assert!(report.socks_reachable);
    assert!(report.mtu_1200_ok);
    assert!(report.mtu_1350_ok);
    assert!(report.mtu_1400_ok);
    assert_eq!(report.mapped_address.as_deref(), Some("198.51.100.10:54321"));
    assert_eq!(report.nat_type, "Endpoint-Independent (Full-Cone likely)");
}

#[tokio::test]
async fn run_udp_diagnostics_detects_symmetric_nat_with_rfc1929_auth() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind mock socks");
    let socks_port = listener.local_addr().expect("local addr").port();
    let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind mock relay");
    let relay_port = relay.local_addr().expect("relay addr").port();

    let tcp_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut greeting = [0u8; 4];
        stream.read_exact(&mut greeting).await.expect("read greeting");
        assert_eq!(greeting, [0x05, 0x02, 0x00, 0x02]);
        stream.write_all(&[0x05, 0x02]).await.expect("select userpass");

        // RFC 1929: ver=1, ulen=4, "user", plen=4, "pass"
        let mut auth = [0u8; 11];
        stream.read_exact(&mut auth).await.expect("read auth");
        assert_eq!(&auth, b"\x01\x04user\x04pass");
        stream.write_all(&[0x01, 0x00]).await.expect("auth ok");

        let mut assoc = [0u8; 10];
        stream.read_exact(&mut assoc).await.expect("read assoc");
        let port_bytes = relay_port.to_be_bytes();
        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, port_bytes[0], port_bytes[1]])
            .await
            .expect("reply assoc ok");

        let mut eof = [0u8; 1];
        let _ = stream.read(&mut eof).await;
    });

    let udp_task = tokio::spawn(async move {
        let mut recv_buf = [0u8; 2048];
        for i in 0..5 {
            let (len, from) = relay.recv_from(&mut recv_buf).await.expect("relay recv");
            let (_host, stun_req) = parse_socks5_udp_domain_request(&recv_buf[..len]).expect("valid socks5 udp");
            let tx_id: [u8; 12] = stun_req[8..20].try_into().expect("tx_id");
            let port = if i == 1 { 54322 } else { 54321 };
            let mapped = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), port);
            let stun_resp = build_stun_xor_mapped_response(&tx_id, mapped);

            let mut dgram = Vec::with_capacity(10 + stun_resp.len());
            dgram.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x0D, 0x96]);
            dgram.extend_from_slice(&stun_resp);
            relay.send_to(&dgram, from).await.expect("relay send");
        }
    });

    let report = run_udp_diagnostics(
        socks_port,
        Some(Socks5Auth {
            username: "user".to_string(),
            password: "pass".to_string(),
        }),
    )
    .await
    .expect("diagnostics should succeed");
    let _ = tcp_task.await;
    udp_task.await.expect("udp task");

    assert!(report.socks_reachable);
    assert!(report.mtu_1200_ok && report.mtu_1350_ok && report.mtu_1400_ok);
    assert_eq!(report.mapped_address.as_deref(), Some("198.51.100.10:54321"));
    assert_eq!(report.nat_type, "Endpoint-Dependent (Symmetric)");
}
