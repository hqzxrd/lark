//! Standalone Protected DNS pre-flight checks and NRPT lifecycle operations.
//!
//! Emits locale-independent `lark_core::diagnostics::Warning` values and keeps
//! Protected DNS failures non-fatal so regular VPN connectivity degrades gracefully.

use std::net::{Ipv4Addr, TcpListener, UdpSocket};

use crate::infra::network::find_tcp_port_owner;
use crate::infra::service_client::ServiceClient;
use crate::services::blocking::{run_blocking, run_blocking_logged};
use lark_core::config_generator::LOOPBACK_IPV4;
use lark_core::diagnostics::{PortOwner, Warning};
use lark_core::error::AppError;
use lark_core::session::ProtectedDnsState;
use lark_ipc::{NrptPolicyRequest, NrptScope, NrptZoneRule, ServiceRequest};
use tracing::{info, warn};

pub(crate) const PROTECTED_DNS_PORT: u16 = 53;
pub(crate) const PROTECTED_DNS_FAILURE_THRESHOLD: u32 = 3;

/// Log marker emitted by `mihomo` when the local `dns.listen` socket fails to bind.
const MIHOMO_DNS_START_ERR_MARKER: &str = "Start DNS server error";

/// Verifies `lark-service` pipe connectivity and local port `127.0.0.1:53` availability.
///
/// Falls back gracefully with a structured warning instead of blocking VPN startup.
pub(crate) async fn preflight(service_client: &ServiceClient, enabled: bool) -> (bool, Option<Warning>) {
    if !enabled {
        return (false, None);
    }

    let service_client_clone = service_client.clone();
    run_blocking_logged("Protected DNS pre-flight", move || {
        let status = service_client_clone.query_status(None);
        if !status.pipe_connected {
            return (false, Some(Warning::ProtectedDnsServiceUnavailable));
        }

        let tcp_busy = TcpListener::bind((Ipv4Addr::LOCALHOST, PROTECTED_DNS_PORT)).is_err();
        let udp_busy = UdpSocket::bind((Ipv4Addr::LOCALHOST, PROTECTED_DNS_PORT)).is_err();
        if tcp_busy || udp_busy {
            let protocol = if tcp_busy { "TCP" } else { "UDP" }.to_string();
            let owner =
                find_tcp_port_owner(PROTECTED_DNS_PORT).map(|(pid, process_name)| PortOwner { process_name, pid });
            return (false, Some(Warning::ProtectedDnsPortBusy { protocol, owner }));
        }

        (true, None)
    })
    .await
    .unwrap_or((false, None))
}

/// Applies the catch-all NRPT policy for Protected DNS after `mihomo` starts.
/// A DNS listener startup error stays distinct from pre-flight port conflicts.
pub(crate) async fn activate(
    service_client: &ServiceClient,
    dirty_state_path: String,
    startup_logs: &[String],
    enabled: bool,
    initial_warning: Option<Warning>,
) -> ProtectedDnsState {
    if !enabled {
        return ProtectedDnsState::FailedToStart {
            warning: initial_warning,
        };
    }

    if let Some(dns_err_line) = startup_logs
        .iter()
        .find(|line| line.contains(MIHOMO_DNS_START_ERR_MARKER))
        .cloned()
    {
        warn!("mihomo Protected DNS listener failed to bind: {dns_err_line}");
        return ProtectedDnsState::FailedToStart {
            warning: Some(Warning::ProtectedDnsStartFailed { detail: dns_err_line }),
        };
    }

    let service_client_clone = service_client.clone();
    let nrpt_result = run_blocking(
        |err| AppError::Service(format!("Protected DNS NRPT worker failed: {err}")),
        move || {
            service_client_clone.send_ok(ServiceRequest::SetNrptPolicy(NrptPolicyRequest {
                enabled: true,
                rules: vec![NrptZoneRule {
                    namespace: ".".to_string(),
                    dns_servers: vec![LOOPBACK_IPV4.to_string()],
                }],
                dirty_state_path,
                scope: NrptScope::ProtectedDns,
            }))
        },
    )
    .await;

    match nrpt_result {
        Ok(message) => {
            info!("Protected DNS NRPT catch-all active (127.0.0.1:53 DoH): {message}");
            ProtectedDnsState::Active { upstream_down: false }
        }
        Err(err) => {
            warn!("Failed to apply Protected DNS NRPT rule: {err}");
            ProtectedDnsState::FailedToStart {
                warning: Some(Warning::ProtectedDnsNrptFailed {
                    detail: err.to_string(),
                }),
            }
        }
    }
}

/// Clears the Protected DNS NRPT scope, logging failures without aborting teardown.
pub(crate) async fn clear_nrpt(service_client: &ServiceClient, dirty_state_path: String) {
    let service_client_clone = service_client.clone();
    let _ = run_blocking_logged("Protected DNS NRPT clear", move || {
        match service_client_clone.send_ok(ServiceRequest::SetNrptPolicy(NrptPolicyRequest {
            enabled: false,
            rules: Vec::new(),
            dirty_state_path,
            scope: NrptScope::ProtectedDns,
        })) {
            Ok(message) => info!("Cleared Protected DNS NRPT scope: {message}"),
            Err(err) => warn!("Could not clear Protected DNS NRPT scope: {err}"),
        }
    })
    .await;
}
