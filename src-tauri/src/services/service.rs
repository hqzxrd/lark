//! Privileged helper service supervisor and TTL cache for UDP offload probes.
//!
//! Owns `ServiceClient` and `UdpOffloadCache`, exposing narrow status, lifecycle,
//! and system-cleanup operations without coupling to `AppState` or event sinks.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::infra::interceptor::proxifyre::resolve_proxifyre_exe_path;
use crate::infra::network::{
    disable_windows_system_proxy, disable_windows_udp_offload_elevated, is_windows_udp_offload_enabled,
};
use crate::infra::service_client::ServiceClient;
use crate::services::blocking::{is_isolated_test_mode, run_blocking};
use crate::sync::MutexExt;
use lark_core::error::{AppError, AppResult};
use lark_core::models::{AppSettings, ServiceStatus, UdpDiagnosticsReport};
use lark_ipc::ServiceRequest;
use tracing::warn;

const UDP_OFFLOAD_CACHE_TTL: Duration = Duration::from_secs(15);

const SERVICE_INSTALL_POLL_ATTEMPTS: usize = 16;
const SERVICE_INSTALL_POLL_INTERVAL: Duration = Duration::from_millis(250);
const SERVICE_UNINSTALL_POLL_ATTEMPTS: usize = 20;
const SERVICE_UNINSTALL_POLL_INTERVAL: Duration = Duration::from_millis(200);

/// TTL cache around the blocking Windows UDP offload probe (`netsh`).
#[derive(Debug, Default)]
pub(crate) struct UdpOffloadCache {
    cache: Mutex<Option<(Instant, bool)>>,
}

impl UdpOffloadCache {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn get_or_probe(&self, isolated_test_mode: bool) -> bool {
        if isolated_test_mode {
            return false;
        }
        let cached = (*self.cache.lock_unpoisoned())
            .filter(|(timestamp, _)| timestamp.elapsed() < UDP_OFFLOAD_CACHE_TTL)
            .map(|(_, enabled)| enabled);
        if let Some(enabled) = cached {
            return enabled;
        }
        // Release the mutex before running the blocking `netsh` probe.
        let enabled = is_windows_udp_offload_enabled();
        *self.cache.lock_unpoisoned() = Some((Instant::now(), enabled));
        enabled
    }

    pub(crate) fn invalidate(&self) {
        *self.cache.lock_unpoisoned() = None;
    }
}

/// Manages queries, installation/removal, UDP diagnostics, and network cleanups
/// backed by the privileged helper service.
#[derive(Debug, Clone)]
pub struct ServiceSupervisor {
    service_client: ServiceClient,
    udp_offload_cache: Arc<UdpOffloadCache>,
}

impl ServiceSupervisor {
    pub(crate) fn new(service_client: ServiceClient) -> Self {
        Self {
            service_client,
            udp_offload_cache: Arc::new(UdpOffloadCache::new()),
        }
    }

    pub(crate) fn client(&self) -> &ServiceClient {
        &self.service_client
    }

    pub(crate) fn is_udp_offload_enabled_cached(&self) -> bool {
        self.udp_offload_cache.get_or_probe(is_isolated_test_mode())
    }

    pub(crate) fn invalidate_udp_offload_cache(&self) {
        self.udp_offload_cache.invalidate();
    }

    pub(crate) async fn query_status(&self, settings: &AppSettings) -> ServiceStatus {
        let proxifyre_exe = resolve_proxifyre_exe_path(settings);
        let client = self.service_client.clone();
        tokio::task::spawn_blocking(move || client.query_status(proxifyre_exe.to_str()))
            .await
            .unwrap_or_else(|err| {
                warn!(error = %err, "Service status probe worker failed");
                ServiceStatus::default()
            })
    }

    pub(crate) async fn install_service(&self, settings: &AppSettings) -> AppResult<ServiceStatus> {
        let client = self.service_client.clone();
        run_blocking(
            |error| AppError::Service(format!("Install worker error: {error}")),
            move || client.install_service_elevated(),
        )
        .await?;

        let mut status = self.query_status(settings).await;
        for _ in 0..SERVICE_INSTALL_POLL_ATTEMPTS {
            if status.installed && status.running && status.pipe_connected {
                break;
            }
            tokio::time::sleep(SERVICE_INSTALL_POLL_INTERVAL).await;
            status = self.query_status(settings).await;
        }
        Ok(status)
    }

    pub(crate) async fn uninstall_service(&self, settings: &AppSettings) -> AppResult<ServiceStatus> {
        let client = self.service_client.clone();
        run_blocking(
            |error| AppError::Service(format!("Uninstall worker error: {error}")),
            move || client.uninstall_service_elevated(),
        )
        .await?;

        let mut status = self.query_status(settings).await;
        for _ in 0..SERVICE_UNINSTALL_POLL_ATTEMPTS {
            if !status.installed && !status.running && !status.pipe_connected {
                break;
            }
            tokio::time::sleep(SERVICE_UNINSTALL_POLL_INTERVAL).await;
            status = self.query_status(settings).await;
        }
        Ok(status)
    }

    pub(crate) async fn run_udp_diagnostics(&self, standard_port: u16) -> AppResult<UdpDiagnosticsReport> {
        crate::infra::network::run_udp_diagnostics(standard_port, None).await
    }

    pub(crate) async fn disable_system_proxy(&self) -> AppResult<()> {
        if !is_isolated_test_mode() {
            run_blocking(
                |error| AppError::Network(format!("System proxy worker failed: {error}")),
                disable_windows_system_proxy,
            )
            .await?;
        }
        Ok(())
    }

    pub(crate) async fn disable_udp_offload(&self) -> AppResult<()> {
        let client = self.service_client.clone();
        let isolated = is_isolated_test_mode();
        run_blocking(
            |error| AppError::Network(format!("UDP offload worker failed: {error}")),
            move || {
                let pipe_result = client.send_ok(ServiceRequest::SetUdpOffload { enabled: false });
                if pipe_result.is_ok() || isolated {
                    return Ok(());
                }
                disable_windows_udp_offload_elevated()
            },
        )
        .await?;

        self.invalidate_udp_offload_cache();
        Ok(())
    }
}
