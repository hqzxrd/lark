//! Background and on-demand profile latency probing with Protected DNS upstream health tracking.
//!
//! Probes loaded profiles via `MihomoClient` when connected and falls back to safe DoH +
//! physical-adapter-bound TCP connect probes when disconnected.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::stream::{self, StreamExt};
use lark_core::config_generator::is_loopback_server;
use lark_core::diagnostics::AppErrorPayload;
use lark_core::error::{AppError, AppResult};
use lark_core::models::{Profile, ProfileId};
use tokio::task::JoinHandle;
use tracing::warn;

use crate::infra::network::{
    detect_physical_adapter, is_usable_unicast_ipv4, list_adapters, resolve_hostname_via_doh_async,
};
use crate::services::tunnel::protected_dns::PROTECTED_DNS_FAILURE_THRESHOLD;
use crate::services::tunnel::shared::TunnelShared;

const DELAY_TEST_URL: &str = "https://www.gstatic.com/generate_204";
const DELAY_TEST_TIMEOUT_MS: u32 = 5_000;
const AUTO_PING_INITIAL_DELAY: Duration = Duration::from_millis(350);
const AUTO_PING_INTERVAL: Duration = Duration::from_secs(30);
const AUTO_PING_MAX_SIBLINGS_ON_CONNECT: usize = 10;
const AUTO_PING_CONCURRENCY: usize = 4;
const MANUAL_PING_CONCURRENCY: usize = 6;

/// Spawns periodic latency polling for the active profile and one-shot probing of sibling profiles.
pub(super) fn spawn_latency_poller(
    shared: TunnelShared,
    active_profile_id: ProfileId,
    sibling_profile_ids: Vec<ProfileId>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        tokio::time::sleep(AUTO_PING_INITIAL_DELAY).await;
        let mut consecutive_active_failures: u32 = 0;

        let Some(initial_latency) = probe_loaded_profile_delay(&shared, &active_profile_id).await else {
            return;
        };
        update_protected_dns_upstream_health(&shared, initial_latency, &mut consecutive_active_failures).await;

        if !sibling_profile_ids.is_empty() && sibling_profile_ids.len() <= AUTO_PING_MAX_SIBLINGS_ON_CONNECT {
            let shared_ref = &shared;
            stream::iter(sibling_profile_ids)
                .map(|id| async move {
                    let _ = probe_loaded_profile_delay(shared_ref, &id).await;
                })
                .buffer_unordered(AUTO_PING_CONCURRENCY)
                .collect::<Vec<()>>()
                .await;
        }

        let mut interval = tokio::time::interval(AUTO_PING_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;

        loop {
            interval.tick().await;
            let Some(latency) = probe_loaded_profile_delay(&shared, &active_profile_id).await else {
                break;
            };
            update_protected_dns_upstream_health(&shared, latency, &mut consecutive_active_failures).await;
        }
    })
}

/// Measures latency for a single profile via `MihomoClient` when loaded or safe direct TCP otherwise.
pub(super) async fn test_profile_delay(shared: &TunnelShared, profile_id: &ProfileId) -> AppResult<Option<u32>> {
    let profile = {
        let data = shared.config.read().await;
        data.profiles
            .iter()
            .find(|item| &item.id == profile_id)
            .cloned()
            .ok_or_else(|| {
                AppError::Coded(AppErrorPayload::ProfileNotFound {
                    profile_id: profile_id.to_string(),
                })
            })?
    };

    let latency = if let Some(target) = shared.live.live_proxy_target(&profile.id).await {
        if let Some(proxy_name) = target.proxy_name {
            let delay_url = effective_delay_test_url();
            // Never mask a failed proxy handshake/timeout (`Ok(None)`) with a raw TCP ping.
            match target
                .client
                .test_proxy_delay(&proxy_name, &delay_url, DELAY_TEST_TIMEOUT_MS)
                .await
            {
                Ok(ms) => ms,
                Err(AppError::NotFound(_)) => probe_server_tcp_safely(shared, &profile).await,
                Err(_) => None,
            }
        } else {
            probe_server_tcp_safely(shared, &profile).await
        }
    } else {
        probe_server_tcp_safely(shared, &profile).await
    };

    record_profile_latency(shared, profile_id, latency).await;
    Ok(latency)
}

/// Measures latencies for all configured profiles concurrently.
pub(super) async fn test_all_delays(shared: &TunnelShared) -> AppResult<HashMap<ProfileId, Option<u32>>> {
    let ids: Vec<ProfileId> = shared
        .config
        .read()
        .await
        .profiles
        .iter()
        .map(|profile| profile.id.clone())
        .collect();

    let results: Vec<(ProfileId, Option<u32>)> = stream::iter(ids)
        .map(|id| async move {
            let ms = test_profile_delay(shared, &id).await.unwrap_or(None);
            (id, ms)
        })
        .buffer_unordered(MANUAL_PING_CONCURRENCY)
        .collect()
        .await;

    Ok(results.into_iter().collect())
}

async fn probe_loaded_profile_delay(shared: &TunnelShared, profile_id: &ProfileId) -> Option<Option<u32>> {
    let target = shared.live.live_proxy_target(profile_id).await?;
    let Some(proxy_name) = target.proxy_name else {
        return Some(None);
    };

    let delay_url = effective_delay_test_url();
    let latency = target
        .client
        .test_proxy_delay(&proxy_name, &delay_url, DELAY_TEST_TIMEOUT_MS)
        .await
        .unwrap_or_default();

    // Confirm the session was not disconnected while the HTTP probe was in flight.
    shared.live.live_proxy_target(profile_id).await?;

    record_profile_latency(shared, profile_id, latency).await;
    Some(latency)
}

async fn update_protected_dns_upstream_health(
    shared: &TunnelShared,
    probe_latency: Option<u32>,
    consecutive_failures: &mut u32,
) {
    if probe_latency.is_some() {
        *consecutive_failures = 0;
        if shared.live.set_protected_dns_upstream_down(false).await {
            shared.status.emit_status().await;
        }
        return;
    }

    *consecutive_failures = consecutive_failures.saturating_add(1);
    if *consecutive_failures < PROTECTED_DNS_FAILURE_THRESHOLD {
        return;
    }

    if shared.live.set_protected_dns_upstream_down(true).await {
        shared.status.emit_status().await;
    }
}

async fn probe_server_tcp_safely(shared: &TunnelShared, profile: &Profile) -> Option<u32> {
    if is_loopback_server(&profile.server) {
        return tcp_ping_server(&profile.server, profile.port, None).await;
    }

    let (bind_physical_setting, all_profiles) = {
        let data = shared.config.read().await;
        (data.settings.bind_physical_interface, data.profiles.clone())
    };
    let modules_ref = Arc::clone(&shared.modules);
    let profile_clone = profile.clone();

    let precheck = match tokio::task::spawn_blocking(move || {
        if let Err(err) = modules_ref.validate_before_connect_with_profiles(&profile_clone, &all_profiles) {
            warn!(
                "Skipping raw TCP delay probe for '{}' ({}): blocked by module guard ({err})",
                profile_clone.name, profile_clone.server
            );
            return None;
        }
        let hooks = modules_ref.collect_hooks();
        let wants_physical = bind_physical_setting
            || hooks
                .outbound_interface_override
                .as_deref()
                .is_some_and(|value| !value.trim().is_empty());
        if !wants_physical {
            return Some((false, None, false));
        }
        let adapters = list_adapters(&hooks.virtual_adapter_keywords).unwrap_or_default();
        let has_virtual = adapters.iter().any(|adapter| adapter.is_virtual);
        let physical_adapter = hooks
            .outbound_interface_override
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .and_then(|alias| {
                adapters
                    .iter()
                    .find(|adapter| adapter.alias.eq_ignore_ascii_case(alias))
                    .cloned()
            })
            .or_else(|| detect_physical_adapter(&hooks.virtual_adapter_keywords).ok().flatten());
        let physical_ipv4 = physical_adapter.and_then(|adapter| {
            adapter
                .ipv4_addresses
                .iter()
                .filter_map(|value| value.parse::<Ipv4Addr>().ok())
                .find(|ip| is_usable_unicast_ipv4(*ip))
        });
        Some((true, physical_ipv4, has_virtual))
    })
    .await
    {
        Ok(result) => result,
        Err(err) => {
            warn!("TCP delay probe precheck worker failed: {err}");
            None
        }
    };

    let (wants_physical, physical_ipv4, has_virtual) = precheck?;
    if wants_physical && physical_ipv4.is_none() && has_virtual {
        warn!(
            "Skipping raw TCP delay probe for '{}': physical binding active, virtual adapter present, and no physical IPv4 found",
            profile.server
        );
        return None;
    }

    tcp_ping_server(&profile.server, profile.port, physical_ipv4).await
}

async fn record_profile_latency(shared: &TunnelShared, profile_id: &ProfileId, latency: Option<u32>) {
    if shared.config.record_profile_latency(profile_id, latency).await {
        let mut updates = HashMap::with_capacity(1);
        updates.insert(profile_id.clone(), latency);
        shared.event_sink.emit_latencies(&updates).await;
    }
}

fn effective_delay_test_url() -> String {
    #[cfg(any(test, feature = "test-hooks"))]
    if let Ok(custom) = std::env::var("LARK_TEST_DELAY_URL") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    DELAY_TEST_URL.to_string()
}

async fn tcp_ping_server(server: &str, port: u16, bind_ipv4: Option<Ipv4Addr>) -> Option<u32> {
    let trimmed = server.trim().trim_matches(['[', ']']);
    if trimmed.is_empty() {
        return None;
    }

    let target_ips: Vec<IpAddr> = if let Ok(ip) = trimmed.parse::<IpAddr>() {
        vec![ip]
    } else if trimmed.eq_ignore_ascii_case("localhost") || is_loopback_server(trimmed) {
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
    } else {
        // Resolve via IP-addressed DoH rather than OS `Dnscache` to prevent DNS leaks.
        match resolve_hostname_via_doh_async(trimmed, bind_ipv4.map(IpAddr::V4), None).await {
            Ok(ips) if !ips.is_empty() => ips,
            _ => return None,
        }
    };

    let deadline = Duration::from_millis(u64::from(DELAY_TEST_TIMEOUT_MS));

    if let Some(local_ipv4) = bind_ipv4 {
        let target_ipv4 = target_ips.iter().find_map(|ip| match ip {
            IpAddr::V4(ipv4) => Some(*ipv4),
            IpAddr::V6(_) => None,
        })?;
        let socket = tokio::net::TcpSocket::new_v4().ok()?;
        socket.bind(SocketAddr::new(IpAddr::V4(local_ipv4), 0)).ok()?;
        return measure_tcp_rtt(deadline, socket.connect(SocketAddr::new(IpAddr::V4(target_ipv4), port))).await;
    }

    let target_ip = target_ips
        .iter()
        .copied()
        .find(IpAddr::is_ipv4)
        .or_else(|| target_ips.first().copied())?;
    measure_tcp_rtt(
        deadline,
        tokio::net::TcpStream::connect(SocketAddr::new(target_ip, port)),
    )
    .await
}

async fn measure_tcp_rtt<F>(deadline: Duration, connect: F) -> Option<u32>
where
    F: std::future::Future<Output = std::io::Result<tokio::net::TcpStream>>,
{
    let start = Instant::now();
    match tokio::time::timeout(deadline, connect).await {
        Ok(Ok(_)) => Some(start.elapsed().as_millis().min(u128::from(u32::MAX)) as u32),
        _ => None,
    }
}
