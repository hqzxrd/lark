//! Active UDP reachability and MTU/padding diagnostics against SOCKS5/STUN endpoints.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use rand::RngCore;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use lark_core::error::{AppError, AppResult};
use lark_core::models::UdpDiagnosticsReport;

use super::stun::{build_stun_binding_request, parse_stun_binding_response};

const STUN_ENDPOINTS: &[(&str, u16)] = &[("stun.cloudflare.com", 3478), ("stun.l.google.com", 19302)];

const UDP_DIAG_IO_TIMEOUT: Duration = Duration::from_secs(3);
const STUN_RECV_TIMEOUT: Duration = Duration::from_millis(1600);

const SOCKS5_VERSION: u8 = 0x05;
const SOCKS5_CMD_UDP_ASSOCIATE: u8 = 0x03;
const SOCKS5_RSV: u8 = 0x00;
const SOCKS5_AUTH_NONE: u8 = 0x00;
const SOCKS5_AUTH_USERPASS: u8 = 0x02;
const SOCKS5_AUTH_NO_ACCEPTABLE: u8 = 0xFF;
const SOCKS5_USERPASS_VERSION: u8 = 0x01;
const SOCKS5_REPLY_OK: u8 = 0x00;
const SOCKS5_ATYP_IPV4: u8 = 0x01;
const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
const SOCKS5_ATYP_IPV6: u8 = 0x04;

#[derive(Debug, Error)]
enum Socks5Error {
    #[error("{0}")]
    Timeout(&'static str),
    #[error("{context}: {source}")]
    Io {
        context: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("{0}")]
    Protocol(String),
}

/// RFC 1929 username/password credentials for authenticated SOCKS5 proxies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socks5Auth {
    pub username: String,
    pub password: String,
}

/// Tests local SOCKS5 `UDP ASSOCIATE` on `127.0.0.1:<socks_port>` using RFC 5389 STUN
/// Binding Requests at baseline and padded `1200`, `1350`, and `1400` byte UDP payload sizes.
pub async fn run_udp_diagnostics(socks_port: u16, auth: Option<Socks5Auth>) -> AppResult<UdpDiagnosticsReport> {
    let mut notes = Vec::new();
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));

    // Step 1: Establish SOCKS5 TCP control connection (must stay open for the UDP session).
    let mut tcp = match timeout(UDP_DIAG_IO_TIMEOUT, TcpStream::connect(socks_addr)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            notes.push(format!(
                "Could not connect to local SOCKS5 port 127.0.0.1:{socks_port}: {err}"
            ));
            return Ok(unreachable_report("Unreachable", false, notes));
        }
        Err(_) => {
            notes.push(format!(
                "Timed out connecting to local SOCKS5 port 127.0.0.1:{socks_port}"
            ));
            return Ok(unreachable_report("Unreachable", false, notes));
        }
    };

    // Step 2: SOCKS5 greeting & optional RFC 1929 username/password authentication.
    let relay_addr = match perform_socks5_udp_associate(&mut tcp, auth.as_ref()).await {
        Ok(addr) => addr,
        Err(reason) => {
            notes.push(reason.to_string());
            return Ok(unreachable_report("UDP Associate Failed", true, notes));
        }
    };

    // Step 3: Bind local loopback UDP socket matching the SOCKS5 relay address family.
    let bind_addr: SocketAddr = if relay_addr.is_ipv6() {
        SocketAddr::from((Ipv6Addr::LOCALHOST, 0))
    } else {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
    };
    let udp = UdpSocket::bind(bind_addr)
        .await
        .map_err(|err| AppError::Network(format!("Failed to bind local UDP test socket: {err}")))?;

    // Step 4: Baseline STUN probes to up to two distinct STUN endpoints to check NAT mapping.
    let mut mapped_endpoints: Vec<(String, SocketAddr)> = Vec::new();
    let mut active_stun_target: Option<(&str, u16)> = None;

    for &(host, port) in STUN_ENDPOINTS {
        if let Some(mapped) = probe_stun_via_socks(&udp, relay_addr, host, port, 20).await {
            if active_stun_target.is_none() {
                active_stun_target = Some((host, port));
            }
            mapped_endpoints.push((format!("{host}:{port}"), mapped));
        }
    }

    let mapped_address = mapped_endpoints.first().map(|(_, addr)| addr.to_string());
    let nat_type = classify_nat_type(&mapped_endpoints);

    // Step 5: MTU / large UDP payload probes at 1200, 1350, 1400 bytes.
    let (stun_host, stun_port) = active_stun_target.unwrap_or(STUN_ENDPOINTS[0]);
    let mtu_1200_ok = probe_stun_via_socks(&udp, relay_addr, stun_host, stun_port, 1200)
        .await
        .is_some();
    let mtu_1350_ok = probe_stun_via_socks(&udp, relay_addr, stun_host, stun_port, 1350)
        .await
        .is_some();
    let mtu_1400_ok = probe_stun_via_socks(&udp, relay_addr, stun_host, stun_port, 1400)
        .await
        .is_some();

    // Keep control stream alive explicitly until all UDP probes finish.
    drop(tcp);

    // Step 6: Build actionable diagnostic notes.
    append_diagnostic_notes(
        &mut notes,
        mapped_address.as_deref(),
        &nat_type,
        mtu_1200_ok,
        mtu_1350_ok,
        mtu_1400_ok,
    );

    Ok(UdpDiagnosticsReport {
        socks_reachable: true,
        mtu_1200_ok,
        mtu_1350_ok,
        mtu_1400_ok,
        nat_type,
        mapped_address,
        notes,
    })
}

fn unreachable_report(nat_type: &str, socks_reachable: bool, notes: Vec<String>) -> UdpDiagnosticsReport {
    UdpDiagnosticsReport {
        socks_reachable,
        mtu_1200_ok: false,
        mtu_1350_ok: false,
        mtu_1400_ok: false,
        nat_type: nat_type.to_string(),
        mapped_address: None,
        notes,
    }
}

fn classify_nat_type(mapped_endpoints: &[(String, SocketAddr)]) -> String {
    match mapped_endpoints {
        [] => "UDP Blocked or Timeout".to_string(),
        [_single] => "Reachable (Single STUN endpoint)".to_string(),
        [(_, a), (_, b), ..] => {
            if a.ip() == b.ip() && a.port() == b.port() {
                "Endpoint-Independent (Full-Cone likely)".to_string()
            } else if a.ip() == b.ip() {
                "Endpoint-Dependent (Symmetric)".to_string()
            } else {
                "Multi-Homed / Varying Egress IP".to_string()
            }
        }
    }
}

fn append_diagnostic_notes(
    notes: &mut Vec<String>,
    mapped_address: Option<&str>,
    nat_type: &str,
    mtu_1200_ok: bool,
    mtu_1350_ok: bool,
    mtu_1400_ok: bool,
) {
    if let Some(mapped) = mapped_address {
        notes.push(format!("STUN mapped external UDP endpoint: {mapped}"));
    }

    if !mtu_1200_ok {
        notes.push(
            "UDP packets (1200 B) failed over SOCKS5 UDP ASSOCIATE. Verify the active profile enables UDP and that upstream firewall allows UDP."
                .to_string(),
        );
        notes.push(
            "On Windows 11 24H2+, if packet capture drops UDP bursts, try disabling URO (UDP Receive Offload) and RSC (Receive Segment Coalescing) on your physical network adapter."
                .to_string(),
        );
    } else if !mtu_1350_ok || !mtu_1400_ok {
        notes.push(
            "Large UDP datagrams (1350/1400 B) were lost while 1200 B succeeded — typical of tunnel MTU 1280 mismatch on a 1500 MTU physical adapter without TUN."
                .to_string(),
        );
        notes.push(
            "Recommendations: raise tunnel MTU to 1380-1420 (if server matches), enable TCP-only mode for browsers (disables HTTP/3 QUIC stalls), or disable NIC URO / RSC offloading if loss persists."
                .to_string(),
        );
    } else {
        notes.push(
            "UDP path passed 1200 / 1350 / 1400 byte payload checks cleanly (suitable for QUIC, WebRTC voice, and gaming)."
                .to_string(),
        );
    }

    if nat_type.contains("Symmetric") {
        notes.push(
            "Detected Symmetric NAT behavior: P2P gaming matchmaking or direct WebRTC may prefer relay/TURN paths."
                .to_string(),
        );
    }
}

async fn perform_socks5_udp_associate(
    tcp: &mut TcpStream,
    auth: Option<&Socks5Auth>,
) -> Result<SocketAddr, Socks5Error> {
    let greeting: &[u8] = if auth.is_some() {
        &[SOCKS5_VERSION, 0x02, SOCKS5_AUTH_NONE, SOCKS5_AUTH_USERPASS]
    } else {
        &[SOCKS5_VERSION, 0x01, SOCKS5_AUTH_NONE]
    };

    timeout(UDP_DIAG_IO_TIMEOUT, tcp.write_all(greeting))
        .await
        .map_err(|_| Socks5Error::Timeout("Timed out sending SOCKS5 greeting"))?
        .map_err(|source| Socks5Error::Io {
            context: "Failed writing SOCKS5 greeting",
            source,
        })?;

    let mut method_reply = [0u8; 2];
    timeout(UDP_DIAG_IO_TIMEOUT, tcp.read_exact(&mut method_reply))
        .await
        .map_err(|_| Socks5Error::Timeout("Timed out reading SOCKS5 greeting reply"))?
        .map_err(|source| Socks5Error::Io {
            context: "Failed reading SOCKS5 greeting reply",
            source,
        })?;

    if method_reply[0] != SOCKS5_VERSION {
        return Err(Socks5Error::Protocol(format!(
            "Invalid SOCKS version {} in greeting reply",
            method_reply[0]
        )));
    }

    match method_reply[1] {
        SOCKS5_AUTH_NONE => {}
        SOCKS5_AUTH_USERPASS => perform_socks5_userpass_auth(tcp, auth).await?,
        SOCKS5_AUTH_NO_ACCEPTABLE => {
            return Err(Socks5Error::Protocol(
                "SOCKS5 server rejected all offered auth methods".into(),
            ))
        }
        other => {
            return Err(Socks5Error::Protocol(format!(
                "Unsupported SOCKS5 auth method selected: 0x{other:02x}"
            )))
        }
    }

    // Request UDP ASSOCIATE with 0.0.0.0:0 client bind hint.
    let assoc_req = [
        SOCKS5_VERSION,
        SOCKS5_CMD_UDP_ASSOCIATE,
        SOCKS5_RSV,
        SOCKS5_ATYP_IPV4,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    timeout(UDP_DIAG_IO_TIMEOUT, tcp.write_all(&assoc_req))
        .await
        .map_err(|_| Socks5Error::Timeout("Timed out sending SOCKS5 UDP ASSOCIATE"))?
        .map_err(|source| Socks5Error::Io {
            context: "Failed writing SOCKS5 UDP ASSOCIATE",
            source,
        })?;

    let mut hdr = [0u8; 4];
    timeout(UDP_DIAG_IO_TIMEOUT, tcp.read_exact(&mut hdr))
        .await
        .map_err(|_| Socks5Error::Timeout("Timed out reading SOCKS5 UDP ASSOCIATE reply"))?
        .map_err(|source| Socks5Error::Io {
            context: "Failed reading SOCKS5 UDP ASSOCIATE reply",
            source,
        })?;

    if hdr[0] != SOCKS5_VERSION {
        return Err(Socks5Error::Protocol(format!(
            "Invalid SOCKS5 reply version: {}",
            hdr[0]
        )));
    }
    if hdr[1] != SOCKS5_REPLY_OK {
        return Err(Socks5Error::Protocol(format!(
            "SOCKS5 UDP ASSOCIATE failed with reply code 0x{:02x}",
            hdr[1]
        )));
    }

    let relay_ip = read_socks5_relay_ip(tcp, hdr[3]).await?;
    let mut port_bytes = [0u8; 2];
    timeout(UDP_DIAG_IO_TIMEOUT, tcp.read_exact(&mut port_bytes))
        .await
        .map_err(|_| Socks5Error::Timeout("Timed out reading SOCKS5 relay port"))?
        .map_err(|source| Socks5Error::Io {
            context: "Failed reading SOCKS5 relay port",
            source,
        })?;
    let relay_port = u16::from_be_bytes(port_bytes);

    Ok(SocketAddr::new(relay_ip, relay_port))
}

async fn perform_socks5_userpass_auth(tcp: &mut TcpStream, auth: Option<&Socks5Auth>) -> Result<(), Socks5Error> {
    let Some(auth) = auth else {
        return Err(Socks5Error::Protocol(
            "SOCKS5 server requires authentication, but none was provided".into(),
        ));
    };
    let user_bytes = auth.username.as_bytes();
    let pass_bytes = auth.password.as_bytes();
    if user_bytes.len() > 255 || pass_bytes.len() > 255 {
        return Err(Socks5Error::Protocol(
            "SOCKS5 credentials exceed 255-byte RFC 1929 limit".into(),
        ));
    }
    let mut auth_req = Vec::with_capacity(3 + user_bytes.len() + pass_bytes.len());
    auth_req.push(SOCKS5_USERPASS_VERSION);
    auth_req.push(user_bytes.len() as u8);
    auth_req.extend_from_slice(user_bytes);
    auth_req.push(pass_bytes.len() as u8);
    auth_req.extend_from_slice(pass_bytes);

    timeout(UDP_DIAG_IO_TIMEOUT, tcp.write_all(&auth_req))
        .await
        .map_err(|_| Socks5Error::Timeout("Timed out sending SOCKS5 auth"))?
        .map_err(|source| Socks5Error::Io {
            context: "Failed writing SOCKS5 auth",
            source,
        })?;

    let mut auth_reply = [0u8; 2];
    timeout(UDP_DIAG_IO_TIMEOUT, tcp.read_exact(&mut auth_reply))
        .await
        .map_err(|_| Socks5Error::Timeout("Timed out reading SOCKS5 auth reply"))?
        .map_err(|source| Socks5Error::Io {
            context: "Failed reading SOCKS5 auth reply",
            source,
        })?;

    if auth_reply[0] != SOCKS5_USERPASS_VERSION || auth_reply[1] != SOCKS5_REPLY_OK {
        return Err(Socks5Error::Protocol(format!(
            "SOCKS5 username/password authentication rejected (version {}, status {})",
            auth_reply[0], auth_reply[1]
        )));
    }
    Ok(())
}

async fn read_socks5_relay_ip(tcp: &mut TcpStream, atyp: u8) -> Result<IpAddr, Socks5Error> {
    match atyp {
        SOCKS5_ATYP_IPV4 => {
            let mut b = [0u8; 4];
            timeout(UDP_DIAG_IO_TIMEOUT, tcp.read_exact(&mut b))
                .await
                .map_err(|_| Socks5Error::Timeout("Timed out reading SOCKS5 IPv4 relay address"))?
                .map_err(|source| Socks5Error::Io {
                    context: "Failed reading SOCKS5 IPv4 relay address",
                    source,
                })?;
            let ip = Ipv4Addr::from(b);
            if ip.is_unspecified() {
                Ok(IpAddr::V4(Ipv4Addr::LOCALHOST))
            } else {
                Ok(IpAddr::V4(ip))
            }
        }
        SOCKS5_ATYP_IPV6 => {
            let mut b = [0u8; 16];
            timeout(UDP_DIAG_IO_TIMEOUT, tcp.read_exact(&mut b))
                .await
                .map_err(|_| Socks5Error::Timeout("Timed out reading SOCKS5 IPv6 relay address"))?
                .map_err(|source| Socks5Error::Io {
                    context: "Failed reading SOCKS5 IPv6 relay address",
                    source,
                })?;
            let ip = Ipv6Addr::from(b);
            if ip.is_unspecified() {
                Ok(IpAddr::V4(Ipv4Addr::LOCALHOST))
            } else {
                Ok(IpAddr::V6(ip))
            }
        }
        SOCKS5_ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            timeout(UDP_DIAG_IO_TIMEOUT, tcp.read_exact(&mut len))
                .await
                .map_err(|_| Socks5Error::Timeout("Timed out reading SOCKS5 domain length"))?
                .map_err(|source| Socks5Error::Io {
                    context: "Failed reading SOCKS5 domain length",
                    source,
                })?;
            let mut domain = vec![0u8; len[0] as usize];
            timeout(UDP_DIAG_IO_TIMEOUT, tcp.read_exact(&mut domain))
                .await
                .map_err(|_| Socks5Error::Timeout("Timed out reading SOCKS5 domain relay"))?
                .map_err(|source| Socks5Error::Io {
                    context: "Failed reading SOCKS5 domain relay",
                    source,
                })?;
            Ok(IpAddr::V4(Ipv4Addr::LOCALHOST))
        }
        other => Err(Socks5Error::Protocol(format!(
            "Unsupported SOCKS5 relay address type 0x{other:02x}"
        ))),
    }
}

async fn probe_stun_via_socks(
    udp: &UdpSocket,
    relay_addr: SocketAddr,
    stun_host: &str,
    stun_port: u16,
    target_payload_len: usize,
) -> Option<SocketAddr> {
    for _attempt in 0..2 {
        let mut tx_id = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut tx_id);

        let stun_packet = build_stun_binding_request(&tx_id, target_payload_len);
        let socks_dgram = wrap_socks5_udp_domain(stun_host, stun_port, &stun_packet)?;

        if udp.send_to(&socks_dgram, relay_addr).await.is_err() {
            continue;
        }

        let mut recv_buf = vec![0u8; 2048];
        let deadline = tokio::time::Instant::now() + STUN_RECV_TIMEOUT;

        while tokio::time::Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let Ok(Ok((len, _from))) = timeout(remaining, udp.recv_from(&mut recv_buf)).await else {
                break;
            };
            if let Some(payload) = unwrap_socks5_udp(&recv_buf[..len]) {
                if let Some(mapped) = parse_stun_binding_response(payload, &tx_id) {
                    return Some(mapped);
                }
            }
        }
    }
    None
}

fn wrap_socks5_udp_domain(host: &str, port: u16, payload: &[u8]) -> Option<Vec<u8>> {
    let host_bytes = host.as_bytes();
    if host_bytes.is_empty() || host_bytes.len() > 255 {
        return None;
    }
    let mut out = Vec::with_capacity(4 + 1 + host_bytes.len() + 2 + payload.len());
    out.extend_from_slice(&[SOCKS5_RSV, SOCKS5_RSV, SOCKS5_RSV, SOCKS5_ATYP_DOMAIN]);
    out.push(host_bytes.len() as u8);
    out.extend_from_slice(host_bytes);
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

fn unwrap_socks5_udp(packet: &[u8]) -> Option<&[u8]> {
    if packet.len() < 4 || packet[0] != SOCKS5_RSV || packet[1] != SOCKS5_RSV || packet[2] != SOCKS5_RSV {
        return None;
    }
    let header_len = match packet[3] {
        SOCKS5_ATYP_IPV4 => 4 + 4 + 2,
        SOCKS5_ATYP_IPV6 => 4 + 16 + 2,
        SOCKS5_ATYP_DOMAIN => {
            if packet.len() < 5 {
                return None;
            }
            4 + 1 + packet[4] as usize + 2
        }
        _ => return None,
    };
    if packet.len() < header_len {
        return None;
    }
    Some(&packet[header_len..])
}
