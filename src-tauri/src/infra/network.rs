use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use rand::RngCore;
use reqwest::header::ACCEPT;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::core::error::{AppError, AppResult};
use crate::core::models::UdpDiagnosticsReport;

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

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS: u16 = 0x0101;
const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const STUN_ATTR_SOFTWARE: u16 = 0x8022;
const STUN_ATTR_PADDING_OPT: u16 = 0x80FF;

const STUN_ENDPOINTS: &[(&str, u16)] = &[
    ("stun.cloudflare.com", 3478),
    ("stun.l.google.com", 19302),
];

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

/// Lists active (`OperStatus == Up`) network adapters using Win32 `GetAdaptersAddresses`
/// and `GetIpForwardTable2`.
pub fn list_adapters(extra_virtual_keywords: &[String]) -> AppResult<Vec<AdapterInfo>> {
    #[cfg(windows)]
    {
        windows_impl::list_adapters(extra_virtual_keywords)
    }
    #[cfg(not(windows))]
    {
        let _ = extra_virtual_keywords;
        Ok(Vec::new())
    }
}

/// Returns `true` if `ip` is a usable unicast IPv4 address (not unspecified, loopback,
/// multicast, broadcast, or APIPA link-local `169.254.0.0/16`).
pub fn is_usable_unicast_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !ip.is_link_local()
}

#[derive(Debug, Deserialize)]
struct SharedDohAnswer {
    #[serde(rename = "type")]
    record_type: u16,
    data: String,
}

#[derive(Debug, Deserialize)]
struct SharedDohResponse {
    #[serde(rename = "Status", default)]
    status: u32,
    #[serde(rename = "Answer", default)]
    answer: Vec<SharedDohAnswer>,
}

/// Resolves a hostname strictly via IP-addressed DoH (`1.1.1.1` / `8.8.8.8`), optionally binding
/// the outbound TCP socket to `local_addr` so queries never leak through OS `Dnscache` or a VPN.
pub async fn resolve_hostname_via_doh_async(
    host: &str,
    local_addr: Option<IpAddr>,
    endpoints: Option<&[&str]>,
) -> Result<Vec<IpAddr>, String> {
    const DEFAULT_DOH_ENDPOINTS: &[&str] = &[
        "https://1.1.1.1/dns-query",
        "https://8.8.8.8/resolve",
    ];
    let target_endpoints = endpoints.unwrap_or(DEFAULT_DOH_ENDPOINTS);
    if target_endpoints.is_empty() {
        return Err("No safe DoH endpoints available for resolution".to_string());
    }

    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_millis(1_500))
        .timeout(Duration::from_millis(1_800));
    if let Some(ip) = local_addr {
        builder = builder.local_address(ip);
    }
    let client = builder
        .build()
        .map_err(|e| format!("Failed to build DoH HTTP client: {e}"))?;

    let mut last_err: Option<String> = None;
    for &endpoint in target_endpoints {
        let query_rr = |rr_type: &'static str| {
            let client = client.clone();
            let host = host.to_string();
            async move {
                let mut url = url::Url::parse(endpoint)
                    .map_err(|e| format!("Invalid DoH endpoint '{endpoint}': {e}"))?;
                url.query_pairs_mut()
                    .append_pair("name", &host)
                    .append_pair("type", rr_type);
                let resp = client
                    .get(url)
                    .header(ACCEPT, "application/dns-json")
                    .send()
                    .await
                    .map_err(|e| format!("DoH request to {endpoint} ({rr_type}) failed: {e}"))?;
                if !resp.status().is_success() {
                    return Err(format!(
                        "DoH endpoint {endpoint} ({rr_type}) returned HTTP {}",
                        resp.status()
                    ));
                }
                let body = resp
                    .text()
                    .await
                    .map_err(|e| format!("DoH body read from {endpoint} failed: {e}"))?;
                let parsed: SharedDohResponse = serde_json::from_str(&body)
                    .map_err(|e| format!("Invalid DoH JSON payload: {e}"))?;
                if parsed.status != 0 {
                    return Ok(Vec::new());
                }
                let mut ips = Vec::new();
                for ans in parsed.answer {
                    if ans.record_type == 1 {
                        if let Ok(v4) = ans.data.trim().parse::<Ipv4Addr>() {
                            ips.push(IpAddr::V4(v4));
                        }
                    } else if ans.record_type == 28 {
                        if let Ok(v6) = ans.data.trim().parse::<Ipv6Addr>() {
                            ips.push(IpAddr::V6(v6));
                        }
                    }
                }
                Ok(ips)
            }
        };

        let (a_res, aaaa_res) = tokio::join!(query_rr("A"), query_rr("AAAA"));
        let mut ips = Vec::new();
        let mut any_ok = false;
        match a_res {
            Ok(v) => {
                any_ok = true;
                ips.extend(v);
            }
            Err(e) => last_err = Some(e),
        }
        match aaaa_res {
            Ok(v) => {
                any_ok = true;
                ips.extend(v);
            }
            Err(e) => {
                if last_err.is_none() {
                    last_err = Some(e);
                }
            }
        }
        if any_ok {
            return Ok(ips);
        }
    }

    Err(format!(
        "Encrypted DoH resolution failed for '{host}': {}",
        last_err.unwrap_or_else(|| "all DoH upstreams unreachable".to_string())
    ))
}

fn adapter_has_usable_ipv4(adapter: &AdapterInfo) -> bool {
    adapter
        .ipv4_addresses
        .iter()
        .filter_map(|s| s.parse::<Ipv4Addr>().ok())
        .any(is_usable_unicast_ipv4)
}

/// Detects the primary active physical network adapter (non-virtual, with a usable non-APIPA
/// unicast IPv4 address and preferably an IPv4 default route `0.0.0.0/0`).
pub fn detect_physical_adapter(
    extra_virtual_keywords: &[String],
) -> AppResult<Option<AdapterInfo>> {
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

/// Returns the configured Windows System Proxy (`ProxyServer`) when `ProxyEnable == 1`
/// in `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`.
pub fn read_windows_system_proxy() -> Option<String> {
    #[cfg(windows)]
    {
        windows_impl::read_windows_system_proxy()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Disables the global Windows System Proxy (`ProxyEnable = 0`) and notifies WinINET so
/// browsers and Electron apps immediately stop routing to a stale global proxy.
pub fn disable_windows_system_proxy() -> AppResult<()> {
    #[cfg(windows)]
    {
        windows_impl::disable_windows_system_proxy()
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

#[cfg(windows)]
pub(crate) use windows_impl::system32_dir;

/// Finds the owning `(pid, process_name)` bound on local TCP (IPv4/IPv6 listener) or UDP (IPv4/IPv6) `<port>`.
pub fn find_tcp_port_owner(port: u16) -> Option<(u32, String)> {
    #[cfg(windows)]
    {
        windows_impl::find_tcp_port_owner(port)
    }
    #[cfg(not(windows))]
    {
        let _ = port;
        None
    }
}

/// Returns `true` when Windows global UDP Receive Offload (URO) or UDP Send Offload (USO) is enabled.
/// On Windows 11 24H2+/26H2, URO/USO interferes with WinpkFilter (`ndisrd.sys`) user-mode interception
/// and can stall WireGuard/AmneziaWG UDP streams.
pub fn is_windows_udp_offload_enabled() -> bool {
    #[cfg(windows)]
    {
        windows_impl::is_windows_udp_offload_enabled()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Fallback elevated invocation of `netsh int udp set global uro=disabled uso=disabled`
/// when `lark-service` is not yet updated or installed.
pub fn disable_windows_udp_offload_elevated() -> AppResult<()> {
    #[cfg(windows)]
    {
        windows_impl::disable_windows_udp_offload_elevated()
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

struct NetWatcherSignal {
    dirty: std::sync::Mutex<bool>,
    stopped: std::sync::atomic::AtomicBool,
    cv: std::sync::Condvar,
}

impl NetWatcherSignal {
    fn new() -> Self {
        Self {
            dirty: std::sync::Mutex::new(false),
            stopped: std::sync::atomic::AtomicBool::new(false),
            cv: std::sync::Condvar::new(),
        }
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn request_stop(&self) {
        self.stopped.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Ok(mut dirty) = self.dirty.lock() {
            *dirty = true;
            self.cv.notify_all();
        }
    }

    fn trigger(&self) {
        if self.is_stopped() {
            return;
        }
        if let Ok(mut dirty) = self.dirty.lock() {
            *dirty = true;
            self.cv.notify_one();
        }
    }

    fn wait_debounced(&self) -> bool {
        const FALLBACK_POLL: Duration = Duration::from_secs(30);
        const DEBOUNCE: Duration = Duration::from_millis(300);
        const MAX_DEBOUNCE: Duration = Duration::from_millis(1_500);

        if self.is_stopped() {
            return false;
        }

        let Ok(mut dirty) = self.dirty.lock() else {
            std::thread::sleep(FALLBACK_POLL);
            return !self.is_stopped();
        };

        if !*dirty && !self.is_stopped() {
            dirty = match self.cv.wait_timeout(dirty, FALLBACK_POLL) {
                Ok((guard, _)) => guard,
                Err(poisoned) => poisoned.into_inner().0,
            };
        }

        if self.is_stopped() {
            return false;
        }
        if !*dirty {
            return true;
        }

        let burst_start = std::time::Instant::now();
        loop {
            *dirty = false;
            if self.is_stopped() {
                return false;
            }
            let remaining_cap = MAX_DEBOUNCE.saturating_sub(burst_start.elapsed());
            if remaining_cap.is_zero() {
                break;
            }
            let wait_for = DEBOUNCE.min(remaining_cap);
            dirty = match self.cv.wait_timeout(dirty, wait_for) {
                Ok((guard, _)) => guard,
                Err(poisoned) => poisoned.into_inner().0,
            };
            if self.is_stopped() {
                return false;
            }
            if !*dirty {
                break;
            }
        }
        true
    }
}

/// Reactive Win32 `NotifyRouteChange2` + `NotifyIpInterfaceChange` background watcher
/// that coalesces adapter/route bursts (Wi-Fi <-> Ethernet roaming, corporate VPN connect/disconnect)
/// and invokes `on_change`. Automatically unregisters and joins on drop.
pub struct NetworkChangeWatcher {
    signal: std::sync::Arc<NetWatcherSignal>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl NetworkChangeWatcher {
    pub fn start<F>(on_change: F) -> AppResult<Self>
    where
        F: Fn() + Send + Sync + 'static,
    {
        let signal = std::sync::Arc::new(NetWatcherSignal::new());
        let signal_thread = std::sync::Arc::clone(&signal);
        let cb: std::sync::Arc<dyn Fn() + Send + Sync> = std::sync::Arc::new(on_change);

        let handle = std::thread::Builder::new()
            .name("lark-net-watcher".to_string())
            .spawn(move || {
                run_network_watcher_loop(signal_thread, cb);
            })
            .map_err(|e| AppError::Network(format!("Failed to spawn network watcher thread: {e}")))?;

        Ok(Self {
            signal,
            join: Some(handle),
        })
    }

    pub fn stop(&mut self) {
        self.signal.request_stop();
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for NetworkChangeWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(windows)]
fn run_network_watcher_loop(
    signal: std::sync::Arc<NetWatcherSignal>,
    on_change: std::sync::Arc<dyn Fn() + Send + Sync>,
) {
    use std::ffi::c_void;
    use tracing::{info, warn};
    use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
    use windows::Win32::NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, NotifyIpInterfaceChange, NotifyRouteChange2, MIB_IPFORWARD_ROW2,
        MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    };
    use windows::Win32::Networking::WinSock::AF_UNSPEC;

    struct MibNotifyGuard(HANDLE);
    impl Drop for MibNotifyGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() && !self.0 .0.is_null() {
                // SAFETY: `CancelMibChangeNotify2` synchronously unregisters and waits for any
                // in-flight OS callbacks to complete before returning.
                let _ = unsafe { CancelMibChangeNotify2(self.0) };
                self.0 = HANDLE::default();
            }
        }
    }

    unsafe extern "system" fn on_route_change(
        caller_context: *const c_void,
        _row: *const MIB_IPFORWARD_ROW2,
        _notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if !caller_context.is_null() {
            // SAFETY: `caller_context` points to `signal`, which strictly outlives `_route_guard`.
            let sig = &*(caller_context.cast::<NetWatcherSignal>());
            sig.trigger();
        }
    }

    unsafe extern "system" fn on_interface_change(
        caller_context: *const c_void,
        _row: *const MIB_IPINTERFACE_ROW,
        _notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if !caller_context.is_null() {
            // SAFETY: `caller_context` points to `signal`, which strictly outlives `_iface_guard`.
            let sig = &*(caller_context.cast::<NetWatcherSignal>());
            sig.trigger();
        }
    }

    let ctx_ptr = std::sync::Arc::as_ptr(&signal).cast::<c_void>();

    let mut route_handle = HANDLE::default();
    let route_status = unsafe {
        NotifyRouteChange2(
            AF_UNSPEC,
            Some(on_route_change),
            ctx_ptr,
            false,
            &mut route_handle,
        )
    };
    let _route_guard = if route_status == ERROR_SUCCESS {
        info!("Registered Win32 NotifyRouteChange2 watcher for physical adapter binding");
        Some(MibNotifyGuard(route_handle))
    } else {
        warn!("NotifyRouteChange2 registration failed: {:?}", route_status);
        None
    };

    let mut iface_handle = HANDLE::default();
    let iface_status = unsafe {
        NotifyIpInterfaceChange(
            AF_UNSPEC,
            Some(on_interface_change),
            Some(ctx_ptr),
            false,
            &mut iface_handle,
        )
    };
    let _iface_guard = if iface_status == ERROR_SUCCESS {
        info!("Registered Win32 NotifyIpInterfaceChange watcher for physical adapter binding");
        Some(MibNotifyGuard(iface_handle))
    } else {
        warn!(
            "NotifyIpInterfaceChange registration failed: {:?}",
            iface_status
        );
        None
    };

    while signal.wait_debounced() {
        on_change();
    }
}

#[cfg(not(windows))]
fn run_network_watcher_loop(
    signal: std::sync::Arc<NetWatcherSignal>,
    on_change: std::sync::Arc<dyn Fn() + Send + Sync>,
) {
    while signal.wait_debounced() {
        on_change();
    }
}

fn is_virtual_adapter_name(
    alias: &str,
    description: &str,
    extra_virtual_keywords: &[String],
) -> bool {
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

/// Tests local SOCKS5 `UDP ASSOCIATE` on `127.0.0.1:<socks_port>` using RFC 5389 STUN
/// Binding Requests at baseline and padded `1200`, `1350`, and `1400` byte UDP payload sizes.
pub async fn run_udp_diagnostics(
    socks_port: u16,
    auth: Option<(String, String)>,
) -> AppResult<UdpDiagnosticsReport> {
    let mut notes = Vec::new();
    let socks_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));

    // Step 1: Establish SOCKS5 TCP control connection (must stay open for the UDP session).
    let mut tcp = match timeout(Duration::from_secs(3), TcpStream::connect(socks_addr)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            notes.push(format!(
                "Could not connect to local SOCKS5 port 127.0.0.1:{socks_port}: {err}"
            ));
            return Ok(UdpDiagnosticsReport {
                socks_reachable: false,
                mtu_1200_ok: false,
                mtu_1350_ok: false,
                mtu_1400_ok: false,
                nat_type: "Unreachable".to_string(),
                mapped_address: None,
                notes,
            });
        }
        Err(_) => {
            notes.push(format!(
                "Timed out connecting to local SOCKS5 port 127.0.0.1:{socks_port}"
            ));
            return Ok(UdpDiagnosticsReport {
                socks_reachable: false,
                mtu_1200_ok: false,
                mtu_1350_ok: false,
                mtu_1400_ok: false,
                nat_type: "Unreachable".to_string(),
                mapped_address: None,
                notes,
            });
        }
    };

    // Step 2: SOCKS5 greeting & optional RFC 1929 username/password authentication.
    let relay_addr = match perform_socks5_udp_associate(&mut tcp, auth.as_ref()).await {
        Ok(addr) => addr,
        Err(reason) => {
            notes.push(reason);
            return Ok(UdpDiagnosticsReport {
                socks_reachable: true,
                mtu_1200_ok: false,
                mtu_1350_ok: false,
                mtu_1400_ok: false,
                nat_type: "UDP Associate Failed".to_string(),
                mapped_address: None,
                notes,
            });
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
    let nat_type = match mapped_endpoints.as_slice() {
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
    };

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
    if let Some(ref mapped) = mapped_address {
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

async fn perform_socks5_udp_associate(
    tcp: &mut TcpStream,
    auth: Option<&(String, String)>,
) -> Result<SocketAddr, String> {
    let greeting: &[u8] = if auth.is_some() {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };

    timeout(Duration::from_secs(3), tcp.write_all(greeting))
        .await
        .map_err(|_| "Timed out sending SOCKS5 greeting".to_string())?
        .map_err(|err| format!("Failed writing SOCKS5 greeting: {err}"))?;

    let mut method_reply = [0u8; 2];
    timeout(Duration::from_secs(3), tcp.read_exact(&mut method_reply))
        .await
        .map_err(|_| "Timed out reading SOCKS5 greeting reply".to_string())?
        .map_err(|err| format!("Failed reading SOCKS5 greeting reply: {err}"))?;

    if method_reply[0] != 0x05 {
        return Err(format!(
            "Invalid SOCKS version {} in greeting reply",
            method_reply[0]
        ));
    }

    match method_reply[1] {
        0x00 => {}
        0x02 => {
            let Some((user, pass)) = auth else {
                return Err("SOCKS5 server requires authentication, but none was provided".into());
            };
            let user_bytes = user.as_bytes();
            let pass_bytes = pass.as_bytes();
            if user_bytes.len() > 255 || pass_bytes.len() > 255 {
                return Err("SOCKS5 credentials exceed 255-byte RFC 1929 limit".into());
            }
            let mut auth_req = Vec::with_capacity(3 + user_bytes.len() + pass_bytes.len());
            auth_req.push(0x01);
            auth_req.push(user_bytes.len() as u8);
            auth_req.extend_from_slice(user_bytes);
            auth_req.push(pass_bytes.len() as u8);
            auth_req.extend_from_slice(pass_bytes);

            timeout(Duration::from_secs(3), tcp.write_all(&auth_req))
                .await
                .map_err(|_| "Timed out sending SOCKS5 auth".to_string())?
                .map_err(|err| format!("Failed writing SOCKS5 auth: {err}"))?;

            let mut auth_reply = [0u8; 2];
            timeout(Duration::from_secs(3), tcp.read_exact(&mut auth_reply))
                .await
                .map_err(|_| "Timed out reading SOCKS5 auth reply".to_string())?
                .map_err(|err| format!("Failed reading SOCKS5 auth reply: {err}"))?;

            if auth_reply[0] != 0x01 || auth_reply[1] != 0x00 {
                return Err(format!(
                    "SOCKS5 username/password authentication rejected (version {}, status {})",
                    auth_reply[0], auth_reply[1]
                ));
            }
        }
        0xFF => return Err("SOCKS5 server rejected all offered auth methods".into()),
        other => return Err(format!("Unsupported SOCKS5 auth method selected: 0x{other:02x}")),
    }

    // Request UDP ASSOCIATE with 0.0.0.0:0 client bind hint.
    let assoc_req = [0x05u8, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    timeout(Duration::from_secs(3), tcp.write_all(&assoc_req))
        .await
        .map_err(|_| "Timed out sending SOCKS5 UDP ASSOCIATE".to_string())?
        .map_err(|err| format!("Failed writing SOCKS5 UDP ASSOCIATE: {err}"))?;

    let mut hdr = [0u8; 4];
    timeout(Duration::from_secs(3), tcp.read_exact(&mut hdr))
        .await
        .map_err(|_| "Timed out reading SOCKS5 UDP ASSOCIATE reply".to_string())?
        .map_err(|err| format!("Failed reading SOCKS5 UDP ASSOCIATE reply: {err}"))?;

    if hdr[0] != 0x05 {
        return Err(format!("Invalid SOCKS5 reply version: {}", hdr[0]));
    }
    if hdr[1] != 0x00 {
        return Err(format!(
            "SOCKS5 UDP ASSOCIATE failed with reply code 0x{:02x}",
            hdr[1]
        ));
    }

    let relay_ip: IpAddr = match hdr[3] {
        0x01 => {
            let mut b = [0u8; 4];
            timeout(Duration::from_secs(3), tcp.read_exact(&mut b))
                .await
                .map_err(|_| "Timed out reading SOCKS5 IPv4 relay address".to_string())?
                .map_err(|err| format!("Failed reading SOCKS5 IPv4 relay address: {err}"))?;
            let ip = Ipv4Addr::from(b);
            if ip.is_unspecified() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V4(ip)
            }
        }
        0x04 => {
            let mut b = [0u8; 16];
            timeout(Duration::from_secs(3), tcp.read_exact(&mut b))
                .await
                .map_err(|_| "Timed out reading SOCKS5 IPv6 relay address".to_string())?
                .map_err(|err| format!("Failed reading SOCKS5 IPv6 relay address: {err}"))?;
            let ip = Ipv6Addr::from(b);
            if ip.is_unspecified() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V6(ip)
            }
        }
        0x03 => {
            let mut len = [0u8; 1];
            timeout(Duration::from_secs(3), tcp.read_exact(&mut len))
                .await
                .map_err(|_| "Timed out reading SOCKS5 domain length".to_string())?
                .map_err(|err| format!("Failed reading SOCKS5 domain length: {err}"))?;
            let mut domain = vec![0u8; len[0] as usize];
            timeout(Duration::from_secs(3), tcp.read_exact(&mut domain))
                .await
                .map_err(|_| "Timed out reading SOCKS5 domain relay".to_string())?
                .map_err(|err| format!("Failed reading SOCKS5 domain relay: {err}"))?;
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        }
        other => {
            return Err(format!(
                "Unsupported SOCKS5 relay address type 0x{other:02x}"
            ))
        }
    };

    let mut port_bytes = [0u8; 2];
    timeout(Duration::from_secs(3), tcp.read_exact(&mut port_bytes))
        .await
        .map_err(|_| "Timed out reading SOCKS5 relay port".to_string())?
        .map_err(|err| format!("Failed reading SOCKS5 relay port: {err}"))?;
    let relay_port = u16::from_be_bytes(port_bytes);

    Ok(SocketAddr::new(relay_ip, relay_port))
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
        let deadline = tokio::time::Instant::now() + Duration::from_millis(1600);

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

/// Constructs an RFC 5389 STUN Binding Request padded to at least `target_payload_len` bytes
/// (minimum 20, rounded up to 4-byte STUN boundary). Keeps `SOFTWARE` (`0x8022`) <= 64 bytes
/// per RFC 5389 §15.10 and pads remaining space with comprehension-optional unknown attributes
/// (`0x80FF`) in chunks <= 512 bytes each.
fn build_stun_binding_request(tx_id: &[u8; 12], target_payload_len: usize) -> Vec<u8> {
    const MAX_PAD_CHUNK_TLV_BYTES: usize = 512;
    let aligned_len = (target_payload_len.max(20) + 3) & !3;
    let attr_total = aligned_len.saturating_sub(20);
    let mut pkt = Vec::with_capacity(aligned_len);

    pkt.extend_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt.extend_from_slice(&(attr_total as u16).to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(tx_id);

    let mut remaining = attr_total;
    if remaining >= 4 {
        let label = b"Lark-UDP-Probe";
        if remaining >= 20 {
            pkt.extend_from_slice(&STUN_ATTR_SOFTWARE.to_be_bytes());
            pkt.extend_from_slice(&(label.len() as u16).to_be_bytes());
            pkt.extend_from_slice(label);
            pkt.extend_from_slice(&[0, 0]);
            remaining -= 20;
        } else {
            let val_len = remaining - 4;
            pkt.extend_from_slice(&STUN_ATTR_SOFTWARE.to_be_bytes());
            pkt.extend_from_slice(&(val_len as u16).to_be_bytes());
            let prefix_len = label.len().min(val_len);
            pkt.extend_from_slice(&label[..prefix_len]);
            pkt.resize(pkt.len() + (val_len - prefix_len), b' ');
            remaining = 0;
        }
    }

    while remaining >= 4 {
        let chunk_total = remaining.min(MAX_PAD_CHUNK_TLV_BYTES);
        let val_len = chunk_total - 4;
        pkt.extend_from_slice(&STUN_ATTR_PADDING_OPT.to_be_bytes());
        pkt.extend_from_slice(&(val_len as u16).to_be_bytes());
        pkt.resize(pkt.len() + val_len, 0);
        remaining -= chunk_total;
    }

    pkt
}

fn wrap_socks5_udp_domain(host: &str, port: u16, payload: &[u8]) -> Option<Vec<u8>> {
    let host_bytes = host.as_bytes();
    if host_bytes.is_empty() || host_bytes.len() > 255 {
        return None;
    }
    let mut out = Vec::with_capacity(4 + 1 + host_bytes.len() + 2 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x03]);
    out.push(host_bytes.len() as u8);
    out.extend_from_slice(host_bytes);
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

fn unwrap_socks5_udp(packet: &[u8]) -> Option<&[u8]> {
    if packet.len() < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
        return None;
    }
    let header_len = match packet[3] {
        0x01 => 4 + 4 + 2,
        0x04 => 4 + 16 + 2,
        0x03 => {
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

fn parse_stun_binding_response(packet: &[u8], expected_tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if packet.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([packet[0], packet[1]]);
    if msg_type != STUN_BINDING_SUCCESS {
        return None;
    }
    let msg_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    let cookie = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
    if cookie != STUN_MAGIC_COOKIE || &packet[8..20] != expected_tx_id {
        return None;
    }

    let body_end = (20 + msg_len).min(packet.len());
    let mut offset = 20usize;
    let mut fallback_mapped = None;

    while offset.checked_add(4).is_some_and(|hdr_end| hdr_end <= body_end) {
        let attr_type = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let attr_len = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) as usize;
        offset += 4;
        let Some(val_end) = offset.checked_add(attr_len) else {
            break;
        };
        if val_end > body_end {
            break;
        }
        let val = &packet[offset..val_end];

        if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS {
            if let Some(addr) = decode_stun_xor_mapped(val, expected_tx_id) {
                return Some(addr);
            }
        } else if attr_type == STUN_ATTR_MAPPED_ADDRESS && fallback_mapped.is_none() {
            fallback_mapped = decode_stun_mapped(val);
        }

        // STUN attributes are padded to 4-byte boundaries.
        let padded = (attr_len + 3) & !3;
        offset = offset.saturating_add(padded);
    }

    fallback_mapped
}

fn decode_stun_xor_mapped(val: &[u8], tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let family = val[1];
    let xport = u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();

    match family {
        0x01 if val.len() >= 8 => {
            let ip = Ipv4Addr::new(
                val[4] ^ cookie_bytes[0],
                val[5] ^ cookie_bytes[1],
                val[6] ^ cookie_bytes[2],
                val[7] ^ cookie_bytes[3],
            );
            Some(SocketAddr::new(IpAddr::V4(ip), xport))
        }
        0x02 if val.len() >= 20 => {
            let mut octets = [0u8; 16];
            for i in 0..4 {
                octets[i] = val[4 + i] ^ cookie_bytes[i];
            }
            for i in 0..12 {
                octets[4 + i] = val[8 + i] ^ tx_id[i];
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), xport))
        }
        _ => None,
    }
}

fn decode_stun_mapped(val: &[u8]) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let family = val[1];
    let port = u16::from_be_bytes([val[2], val[3]]);

    match family {
        0x01 if val.len() >= 8 => Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(val[4], val[5], val[6], val[7])),
            port,
        )),
        0x02 if val.len() >= 20 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&val[4..20]);
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::collections::HashMap;
    use std::ffi::{c_void, OsString};
    use std::io::Read;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::sync::{Condvar, Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_BUFFER_OVERFLOW, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_DATA,
        ERROR_SUCCESS, HANDLE, NO_ERROR, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetAdaptersAddresses, GetExtendedTcpTable, GetExtendedUdpTable, GetIfEntry2,
        GetIpForwardTable2, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX,
        IF_TYPE_PROP_VIRTUAL, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH,
        MIB_IF_ROW2, MIB_IPFORWARD_TABLE2, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
    };
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
    };
    use windows::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
        WaitForSingleObject, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(
            h_internet: *mut c_void,
            dw_option: u32,
            lp_buffer: *mut c_void,
            dw_buffer_length: u32,
        ) -> i32;
    }

    const INTERNET_OPTION_REFRESH: u32 = 37;
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    const INTERNET_SETTINGS_SUBKEY: &str =
        r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    use super::{is_usable_unicast_ipv4, is_virtual_adapter_name, AdapterInfo};
    use crate::core::error::{AppError, AppResult};

    struct MibTableGuard(*mut MIB_IPFORWARD_TABLE2);

    impl Drop for MibTableGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `GetIpForwardTable2` and must be freed via `FreeMibTable`.
                unsafe { FreeMibTable(self.0 as *const c_void) };
                self.0 = std::ptr::null_mut();
            }
        }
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
                buf_size = current_size
                    .saturating_add(4096)
                    .min(MAX_ADAPTERS_BUFFER_BYTES);
                buffer.resize(
                    (buf_size as usize).div_ceil(std::mem::size_of::<u64>()),
                    0,
                );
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

        let mut entries: Vec<(bool, bool, u32, AdapterInfo)> = Vec::new();
        let mut cur = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        let mut walked = 0usize;

        while !cur.is_null() && walked < MAX_ADAPTERS_WALK {
            walked += 1;
            // SAFETY: `cur` walks the valid 8-byte aligned linked list inside `buffer`
            // populated by `GetAdaptersAddresses`.
            let adapter = unsafe { &*cur };

            if adapter.OperStatus == IfOperStatusUp {
                // SAFETY: `Anonymous1.Anonymous` is the standard `(Length, IfIndex)` view for IPv4.
                let if_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
                let alias = pwstr_to_string(adapter.FriendlyName);
                let description = pwstr_to_string(adapter.Description);

                let mut ipv4_addresses = Vec::new();
                let mut has_usable_v4 = false;
                let mut u_ptr = adapter.FirstUnicastAddress;
                while !u_ptr.is_null() {
                    // SAFETY: Walking unicast address linked list owned by `buffer`.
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
                    // SAFETY: Walking DNS server linked list owned by `buffer`.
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
                    if unsafe { GetIfEntry2(&mut row) } == ERROR_SUCCESS {
                        (row.InterfaceAndOperStatusFlags._bitfield & 0x01) != 0
                    } else {
                        false
                    }
                };

                let sort_metric = route_metric
                    .unwrap_or(u32::MAX)
                    .saturating_add(adapter.Ipv4Metric);

                entries.push((
                    has_usable_v4,
                    is_hardware,
                    sort_metric,
                    AdapterInfo {
                        alias,
                        description,
                        if_index,
                        ipv4_addresses,
                        dns_servers,
                        has_default_route,
                        is_virtual,
                    },
                ));
            }

            cur = adapter.Next;
        }

        entries.sort_by(|(uv_a, hw_a, m_a, a), (uv_b, hw_b, m_b, b)| {
            a.is_virtual
                .cmp(&b.is_virtual)
                .then_with(|| b.has_default_route.cmp(&a.has_default_route))
                .then_with(|| uv_b.cmp(uv_a))
                .then_with(|| hw_b.cmp(hw_a))
                .then_with(|| m_a.cmp(m_b))
                .then_with(|| a.if_index.cmp(&b.if_index))
        });

        Ok(entries.into_iter().map(|(_, _, _, info)| info).collect())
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
        let rows = unsafe {
            let rows_ptr = std::ptr::addr_of!((*table_ptr).Table)
                as *const windows::Win32::NetworkManagement::IpHelper::MIB_IPFORWARD_ROW2;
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

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: Key was opened by `RegOpenKeyExW`.
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
            }
        }
    }

    struct ProcHandleGuard(HANDLE);

    impl Drop for ProcHandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: Handle was returned by `OpenProcess`.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn read_windows_system_proxy() -> Option<String> {
        let subkey = to_wide_null(INTERNET_SETTINGS_SUBKEY);
        let mut hkey = HKEY::default();
        // SAFETY: Read-only HKCU registry open with NUL-terminated UTF-16 path.
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey.as_ptr()),
                0,
                KEY_READ,
                &mut hkey,
            )
        };
        if status != ERROR_SUCCESS {
            return None;
        }
        let _guard = RegKeyGuard(hkey);

        let enable_name = to_wide_null("ProxyEnable");
        let mut val_type = REG_VALUE_TYPE::default();
        let mut enable_val: u32 = 0;
        let mut enable_len = std::mem::size_of::<u32>() as u32;
        // SAFETY: Output buffer holds a single DWORD.
        let rc = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(enable_name.as_ptr()),
                None,
                Some(&mut val_type),
                Some(&mut enable_val as *mut u32 as *mut u8),
                Some(&mut enable_len),
            )
        };
        if rc != ERROR_SUCCESS || val_type != REG_DWORD || enable_val == 0 {
            return None;
        }

        let server_name = to_wide_null("ProxyServer");
        let mut srv_type = REG_VALUE_TYPE::default();
        let mut srv_len: u32 = 0;
        // SAFETY: Query required byte length for `ProxyServer`.
        let rc_len = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(server_name.as_ptr()),
                None,
                Some(&mut srv_type),
                None,
                Some(&mut srv_len),
            )
        };
        if rc_len != ERROR_SUCCESS
            || (srv_type != REG_SZ && srv_type != REG_EXPAND_SZ)
            || srv_len == 0
            || srv_len > 4096
        {
            return Some("enabled".to_string());
        }

        let mut buf = vec![0u8; srv_len as usize];
        // SAFETY: `buf` has exact size returned by `RegQueryValueExW`.
        let rc_val = unsafe {
            RegQueryValueExW(
                hkey,
                PCWSTR(server_name.as_ptr()),
                None,
                Some(&mut srv_type),
                Some(buf.as_mut_ptr()),
                Some(&mut srv_len),
            )
        };
        if rc_val != ERROR_SUCCESS {
            return Some("enabled".to_string());
        }

        let words: Vec<u16> = buf[..(srv_len as usize).min(buf.len())]
            .chunks_exact(2)
            .map(|c| u16::from_ne_bytes([c[0], c[1]]))
            .take_while(|&w| w != 0)
            .collect();
        let text = String::from_utf16_lossy(&words).trim().to_string();
        if text.is_empty() {
            Some("enabled".to_string())
        } else {
            Some(text)
        }
    }

    pub fn disable_windows_system_proxy() -> AppResult<()> {
        let subkey = to_wide_null(INTERNET_SETTINGS_SUBKEY);
        let mut hkey = HKEY::default();
        // SAFETY: Open HKCU Internet Settings for write.
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey.as_ptr()),
                0,
                KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(AppError::Network(format!(
                "Не удалось открыть реестр Internet Settings (код {})",
                status.0
            )));
        }
        let _guard = RegKeyGuard(hkey);

        let enable_name = to_wide_null("ProxyEnable");
        let disabled: u32 = 0;
        let bytes = disabled.to_ne_bytes();
        // SAFETY: Writing 4-byte REG_DWORD `0` to `ProxyEnable`.
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                PCWSTR(enable_name.as_ptr()),
                0,
                REG_DWORD,
                Some(&bytes),
            )
        };
        if rc != ERROR_SUCCESS {
            return Err(AppError::Network(format!(
                "Не удалось отключить системный прокси Windows (код {})",
                rc.0
            )));
        }

        // Notify WinINET listeners so browsers/Electron apps refresh immediately.
        // SAFETY: Standard WinINET broadcast calls with NULL handle and NULL buffer.
        unsafe {
            let _ = InternetSetOptionW(
                std::ptr::null_mut(),
                INTERNET_OPTION_SETTINGS_CHANGED,
                std::ptr::null_mut(),
                0,
            );
            let _ = InternetSetOptionW(
                std::ptr::null_mut(),
                INTERNET_OPTION_REFRESH,
                std::ptr::null_mut(),
                0,
            );
        }
        Ok(())
    }

    pub fn find_tcp_port_owner(port: u16) -> Option<(u32, String)> {
        let pid = find_tcp4_listener_pid(port)
            .or_else(|| find_tcp6_listener_pid(port))
            .or_else(|| find_udp4_owner_pid(port))
            .or_else(|| find_udp6_owner_pid(port))?;
        let name = query_process_name_by_pid(pid).unwrap_or_else(|| format!("PID {pid}"));
        Some((pid, name))
    }

    fn is_local_bind_v6(addr: Ipv6Addr) -> bool {
        addr.is_loopback()
            || addr.is_unspecified()
            || addr
                .to_ipv4_mapped()
                .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
    }

    fn query_iphelper_aligned<F>(mut call: F) -> Option<(Vec<u64>, usize)>
    where
        F: FnMut(Option<*mut c_void>, *mut u32) -> u32,
    {
        const MAX_BYTES: u32 = 16 * 1024 * 1024;
        let mut size: u32 = 0;
        let probe = call(None, &mut size);
        if probe != ERROR_INSUFFICIENT_BUFFER.0 && probe != NO_ERROR.0 {
            return None;
        }
        if size == 0 || size > MAX_BYTES {
            return None;
        }

        for _ in 0..3 {
            let words = (size as usize).div_ceil(std::mem::size_of::<u64>());
            let mut aligned = vec![0u64; words];
            let mut cap = (words * std::mem::size_of::<u64>()) as u32;
            let rc = call(Some(aligned.as_mut_ptr() as *mut c_void), &mut cap);
            if rc == NO_ERROR.0 {
                let valid = (cap as usize).min(words * std::mem::size_of::<u64>());
                return Some((aligned, valid));
            }
            if rc == ERROR_INSUFFICIENT_BUFFER.0 && cap <= MAX_BYTES {
                size = cap.max(size.saturating_add(4096));
                continue;
            }
            return None;
        }
        None
    }

    fn find_tcp4_listener_pid(port: u16) -> Option<u32> {
        let (aligned, byte_len) = query_iphelper_aligned(|ptr, size| unsafe {
            GetExtendedTcpTable(
                ptr,
                size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        })?;
        if byte_len < std::mem::size_of::<MIB_TCPTABLE_OWNER_PID>() {
            return None;
        }
        // SAFETY: `aligned` is 8-byte aligned and bounds-checked against `byte_len`.
        unsafe {
            let table_ptr = aligned.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
            let count = std::ptr::addr_of!((*table_ptr).dwNumEntries).read() as usize;
            if count == 0 {
                return None;
            }
            let base_offset =
                std::ptr::addr_of!((*table_ptr).table) as usize - table_ptr as usize;
            let needed = base_offset
                .checked_add(count.checked_mul(std::mem::size_of::<MIB_TCPROW_OWNER_PID>())?)?;
            if needed > byte_len {
                return None;
            }
            let rows_ptr =
                std::ptr::addr_of!((*table_ptr).table) as *const MIB_TCPROW_OWNER_PID;
            let rows = std::slice::from_raw_parts(rows_ptr, count);
            for row in rows {
                if u16::from_be((row.dwLocalPort & 0xFFFF) as u16) != port {
                    continue;
                }
                let addr = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                if addr.is_loopback() || addr.is_unspecified() {
                    return Some(row.dwOwningPid);
                }
            }
        }
        None
    }

    fn find_tcp6_listener_pid(port: u16) -> Option<u32> {
        let (aligned, byte_len) = query_iphelper_aligned(|ptr, size| unsafe {
            GetExtendedTcpTable(
                ptr,
                size,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        })?;
        if byte_len < std::mem::size_of::<MIB_TCP6TABLE_OWNER_PID>() {
            return None;
        }
        // SAFETY: `aligned` is 8-byte aligned and bounds-checked against `byte_len`.
        unsafe {
            let table_ptr = aligned.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
            let count = std::ptr::addr_of!((*table_ptr).dwNumEntries).read() as usize;
            if count == 0 {
                return None;
            }
            let base_offset =
                std::ptr::addr_of!((*table_ptr).table) as usize - table_ptr as usize;
            let needed = base_offset
                .checked_add(count.checked_mul(std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>())?)?;
            if needed > byte_len {
                return None;
            }
            let rows_ptr =
                std::ptr::addr_of!((*table_ptr).table) as *const MIB_TCP6ROW_OWNER_PID;
            let rows = std::slice::from_raw_parts(rows_ptr, count);
            for row in rows {
                if u16::from_be((row.dwLocalPort & 0xFFFF) as u16) != port {
                    continue;
                }
                let addr = Ipv6Addr::from(row.ucLocalAddr);
                if is_local_bind_v6(addr) {
                    return Some(row.dwOwningPid);
                }
            }
        }
        None
    }

    fn find_udp4_owner_pid(port: u16) -> Option<u32> {
        let (aligned, byte_len) = query_iphelper_aligned(|ptr, size| unsafe {
            GetExtendedUdpTable(ptr, size, false, AF_INET.0 as u32, UDP_TABLE_OWNER_PID, 0)
        })?;
        if byte_len < std::mem::size_of::<MIB_UDPTABLE_OWNER_PID>() {
            return None;
        }
        // SAFETY: `aligned` is 8-byte aligned and bounds-checked against `byte_len`.
        unsafe {
            let table_ptr = aligned.as_ptr() as *const MIB_UDPTABLE_OWNER_PID;
            let count = std::ptr::addr_of!((*table_ptr).dwNumEntries).read() as usize;
            if count == 0 {
                return None;
            }
            let base_offset =
                std::ptr::addr_of!((*table_ptr).table) as usize - table_ptr as usize;
            let needed = base_offset
                .checked_add(count.checked_mul(std::mem::size_of::<MIB_UDPROW_OWNER_PID>())?)?;
            if needed > byte_len {
                return None;
            }
            let rows_ptr =
                std::ptr::addr_of!((*table_ptr).table) as *const MIB_UDPROW_OWNER_PID;
            let rows = std::slice::from_raw_parts(rows_ptr, count);
            for row in rows {
                if u16::from_be((row.dwLocalPort & 0xFFFF) as u16) != port {
                    continue;
                }
                let addr = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes());
                if addr.is_loopback() || addr.is_unspecified() {
                    return Some(row.dwOwningPid);
                }
            }
        }
        None
    }

    fn find_udp6_owner_pid(port: u16) -> Option<u32> {
        let (aligned, byte_len) = query_iphelper_aligned(|ptr, size| unsafe {
            GetExtendedUdpTable(ptr, size, false, AF_INET6.0 as u32, UDP_TABLE_OWNER_PID, 0)
        })?;
        if byte_len < std::mem::size_of::<MIB_UDP6TABLE_OWNER_PID>() {
            return None;
        }
        // SAFETY: `aligned` is 8-byte aligned and bounds-checked against `byte_len`.
        unsafe {
            let table_ptr = aligned.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID;
            let count = std::ptr::addr_of!((*table_ptr).dwNumEntries).read() as usize;
            if count == 0 {
                return None;
            }
            let base_offset =
                std::ptr::addr_of!((*table_ptr).table) as usize - table_ptr as usize;
            let needed = base_offset
                .checked_add(count.checked_mul(std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>())?)?;
            if needed > byte_len {
                return None;
            }
            let rows_ptr =
                std::ptr::addr_of!((*table_ptr).table) as *const MIB_UDP6ROW_OWNER_PID;
            let rows = std::slice::from_raw_parts(rows_ptr, count);
            for row in rows {
                if u16::from_be((row.dwLocalPort & 0xFFFF) as u16) != port {
                    continue;
                }
                let addr = Ipv6Addr::from(row.ucLocalAddr);
                if is_local_bind_v6(addr) {
                    return Some(row.dwOwningPid);
                }
            }
        }
        None
    }

    fn query_process_name_by_pid(pid: u32) -> Option<String> {
        // SAFETY: Read-only limited query open for PID.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
        let _guard = ProcHandleGuard(handle);
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        // SAFETY: Valid process handle and UTF-16 output buffer.
        unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_FORMAT(0),
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            )
            .ok()?;
        }
        let path_str = String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]);
        Path::new(&path_str)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .filter(|n| !n.is_empty())
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
        fn MultiByteToWideChar(
            code_page: u32,
            flags: u32,
            multi_byte_str: *const u8,
            multi_byte_len: i32,
            wide_char_str: *mut u16,
            wide_char_len: i32,
        ) -> i32;
    }

    /// Resolves the canonical Windows `System32` directory via Win32 `GetSystemDirectoryW`
    /// so system utilities (`netsh.exe`, `cmd.exe`, `msiexec.exe`) are never resolved from CWD or `PATH`.
    pub(crate) fn system32_dir() -> AppResult<PathBuf> {
        let mut buf = vec![0u16; 260];
        // SAFETY: `buf` is a writable UTF-16 buffer of `buf.len()` WCHARs.
        let mut len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        if (len as usize) >= buf.len() {
            buf.resize((len as usize) + 1, 0);
            // SAFETY: Resized to the exact required length reported by `GetSystemDirectoryW`.
            len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        }
        if len == 0 || (len as usize) >= buf.len() {
            return Err(AppError::Network(
                "Не удалось определить системный каталог Windows System32".to_string(),
            ));
        }
        let path = PathBuf::from(OsString::from_wide(&buf[..len as usize]));
        if path.as_os_str().is_empty() || !path.is_absolute() {
            return Err(AppError::Network(
                "GetSystemDirectoryW вернул некорректный путь System32".to_string(),
            ));
        }
        Ok(path)
    }

    fn path_to_wide_null(p: &Path) -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn decode_oem_console_bytes(bytes: &[u8]) -> String {
        const CP_OEMCP: u32 = 1;
        if bytes.is_empty() {
            return String::new();
        }
        let Ok(in_len) = i32::try_from(bytes.len()) else {
            return String::from_utf8_lossy(bytes).into_owned();
        };
        let wide_len = unsafe {
            MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), in_len, std::ptr::null_mut(), 0)
        };
        if wide_len <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut wide = vec![0u16; wide_len as usize];
        let written = unsafe {
            MultiByteToWideChar(
                CP_OEMCP,
                0,
                bytes.as_ptr(),
                in_len,
                wide.as_mut_ptr(),
                wide_len,
            )
        };
        if written <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        String::from_utf16_lossy(&wide[..(written as usize).min(wide.len())])
    }

    #[derive(Default)]
    struct UdpOffloadFlight {
        in_flight: bool,
        generation: u64,
        last_result: bool,
    }

    fn udp_offload_flight() -> &'static (Mutex<UdpOffloadFlight>, Condvar) {
        static FLIGHT: OnceLock<(Mutex<UdpOffloadFlight>, Condvar)> = OnceLock::new();
        FLIGHT.get_or_init(|| (Mutex::new(UdpOffloadFlight::default()), Condvar::new()))
    }

    struct FlightResetGuard<'a> {
        lock: &'a Mutex<UdpOffloadFlight>,
        cvar: &'a Condvar,
        result: bool,
    }

    impl Drop for FlightResetGuard<'_> {
        fn drop(&mut self) {
            let mut st = self.lock.lock().unwrap_or_else(|p| p.into_inner());
            st.last_result = self.result;
            st.generation = st.generation.wrapping_add(1);
            st.in_flight = false;
            self.cvar.notify_all();
        }
    }

    pub fn is_windows_udp_offload_enabled() -> bool {
        let (lock, cvar) = udp_offload_flight();
        {
            let mut st = lock.lock().unwrap_or_else(|p| p.into_inner());
            if st.in_flight {
                let observed_gen = st.generation;
                while st.in_flight && st.generation == observed_gen {
                    st = cvar.wait(st).unwrap_or_else(|p| p.into_inner());
                }
                return st.last_result;
            }
            st.in_flight = true;
        }

        let mut guard = FlightResetGuard {
            lock,
            cvar,
            result: false,
        };
        guard.result = probe_windows_udp_offload_once();
        guard.result
    }

    fn probe_windows_udp_offload_once() -> bool {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const NETSH_TIMEOUT: Duration = Duration::from_secs(3);

        let Ok(sys32) = system32_dir() else {
            return false;
        };
        let netsh_path = sys32.join("netsh.exe");

        let Ok(mut child) = std::process::Command::new(&netsh_path)
            .current_dir(&sys32)
            .args(["int", "udp", "show", "global"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
        else {
            return false;
        };

        let stdout_handle = child.stdout.take().map(|pipe| {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = pipe.take(64 * 1024).read_to_end(&mut buf);
                buf
            })
        });

        let deadline = Instant::now() + NETSH_TIMEOUT;
        let status = loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return false;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
            }
        };

        let stdout_bytes = stdout_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        if !status.success() {
            return false;
        }

        // Decode console OEM codepage (handles Russian CP866, English, German, etc.).
        let text = decode_oem_console_bytes(&stdout_bytes).to_lowercase();
        text.lines().any(|line| {
            let trimmed = line.trim();
            let is_offload_key = trimmed.contains("receive offload")
                || trimmed.contains("send offload")
                || trimmed.contains("разгрузк");
            let is_enabled_val = trimmed.contains("enabled")
                || trimmed.contains("включено")
                || trimmed.contains("вкл.");
            is_offload_key && is_enabled_val
        })
    }

    pub fn disable_windows_udp_offload_elevated() -> AppResult<()> {
        let sys32 = system32_dir()?;
        let cmd_path = sys32.join("cmd.exe");
        let netsh_path = sys32.join("netsh.exe");
        let netsh_raw = netsh_path
            .to_str()
            .ok_or_else(|| AppError::Network("Некорректный путь к netsh.exe".to_string()))?;
        let netsh_clean = netsh_raw.strip_prefix(r"\\?\").unwrap_or(netsh_raw);
        if netsh_clean.contains('"') {
            return Err(AppError::Network(
                "Путь к netsh.exe содержит недопустимые символы".to_string(),
            ));
        }

        let verb = to_wide_null("runas");
        let file = path_to_wide_null(&cmd_path);
        let dir = path_to_wide_null(&sys32);
        let params = to_wide_null(&format!(
            "/d /s /c \"\"{netsh_clean}\" int udp set global uro=disabled & \"{netsh_clean}\" int udp set global uso=disabled\""
        ));
        let mut info = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS,
            lpVerb: PCWSTR(verb.as_ptr()),
            lpFile: PCWSTR(file.as_ptr()),
            lpParameters: PCWSTR(params.as_ptr()),
            lpDirectory: PCWSTR(dir.as_ptr()),
            nShow: SW_HIDE.0,
            ..Default::default()
        };
        // SAFETY: All wide string pointers remain alive across `ShellExecuteExW`.
        unsafe { ShellExecuteExW(&mut info) }.map_err(|e| {
            AppError::Network(format!("Не удалось запустить netsh от администратора: {e}"))
        })?;

        if info.hProcess.is_invalid() || info.hProcess.0.is_null() {
            return Err(AppError::Network(
                "Windows не вернула дескриптор процесса netsh".to_string(),
            ));
        }

        let _guard = ProcHandleGuard(info.hProcess);
        // SAFETY: Valid process handle from `ShellExecuteExW`.
        let wait = unsafe { WaitForSingleObject(info.hProcess, 15_000) };
        if wait != WAIT_OBJECT_0 {
            if wait == WAIT_TIMEOUT {
                let _ = unsafe { TerminateProcess(info.hProcess, 1) };
            }
            return Err(AppError::Network(
                "Превышено время ожидания отключения UDP Offload (URO/USO)".to_string(),
            ));
        }
        let mut exit_code: u32 = 1;
        unsafe { GetExitCodeProcess(info.hProcess, &mut exit_code) }.map_err(|e| {
            AppError::Network(format!("Не удалось получить код завершения netsh: {e}"))
        })?;
        if exit_code != 0 {
            return Err(AppError::Network(format!(
                "netsh завершился с кодом {exit_code}"
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_generic_and_extra_virtual_adapters() {
        assert!(is_virtual_adapter_name(
            "vEthernet (WSL)",
            "Hyper-V Virtual Ethernet Adapter",
            &[]
        ));
        assert!(is_virtual_adapter_name(
            "wg0",
            "WireGuard Tunnel",
            &[]
        ));
        assert!(is_virtual_adapter_name(
            "Ethernet 3",
            "Wintun Userspace Tunnel",
            &[]
        ));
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
            ("Беспроводная сеть", "Qualcomm Atheros QCA61x4A Wireless Network Adapter"),
            ("Broadband", "WAN Miniport (PPPOE)"),
        ] {
            assert!(
                !is_virtual_adapter_name(alias, desc, &[]),
                "physical NIC / PPPoE must NOT be classified as virtual: {alias} / {desc}"
            );
        }

        // APIPA link-local IPv4 must NOT count as a usable physical IPv4 address.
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

        // Verify RFC 5389 TLV framing: SOFTWARE (0x8022) <= 64 bytes and padding chunks <= 512 bytes.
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

        // Construct a synthetic STUN Binding Success response with XOR-MAPPED-ADDRESS 203.0.113.5:54321
        let cookie = STUN_MAGIC_COOKIE.to_be_bytes();
        let port: u16 = 54321;
        let xport = port ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
        let ip = [203u8, 0, 113, 5];

        let mut resp = Vec::new();
        resp.extend_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
        resp.extend_from_slice(&12u16.to_be_bytes());
        resp.extend_from_slice(&cookie);
        resp.extend_from_slice(&tx_id);
        // Attribute header: XOR-MAPPED-ADDRESS (0x0020), len 8
        resp.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        resp.extend_from_slice(&8u16.to_be_bytes());
        resp.extend_from_slice(&[0x00, 0x01]); // IPv4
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
            physical.as_ref().map(|a| (&a.alias, &a.ipv4_addresses, a.has_default_route))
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
        let (owner_pid, _) = find_tcp_port_owner(udp_port).expect("find udp4 owner");
        assert_eq!(owner_pid, std::process::id());
        drop(udp);

        if let Ok(tcp6) = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
            let tcp6_port = tcp6.local_addr().unwrap().port();
            let (owner6_pid, _) = find_tcp_port_owner(tcp6_port).expect("find tcp6 owner");
            assert_eq!(owner6_pid, std::process::id());
        }
    }
}
