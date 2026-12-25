//! Debounced background listener for Windows network interface and address change notifications.
//!
//! Stops its worker thread cleanly on `stop()` or drop.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::sync::MutexExt;
use lark_core::error::{AppError, AppResult};

struct NetWatcherSignal {
    dirty: Mutex<bool>,
    stopped: AtomicBool,
    cv: Condvar,
}

impl NetWatcherSignal {
    fn new() -> Self {
        Self {
            dirty: Mutex::new(false),
            stopped: AtomicBool::new(false),
            cv: Condvar::new(),
        }
    }

    fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    fn request_stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        let mut dirty = self.dirty.lock_unpoisoned();
        *dirty = true;
        self.cv.notify_all();
    }

    #[cfg(windows)]
    fn trigger(&self) {
        if self.is_stopped() {
            return;
        }
        let mut dirty = self.dirty.lock_unpoisoned();
        *dirty = true;
        self.cv.notify_one();
    }

    fn wait_debounced(&self) -> bool {
        const FALLBACK_POLL: Duration = Duration::from_secs(30);
        const DEBOUNCE: Duration = Duration::from_millis(300);
        const MAX_DEBOUNCE: Duration = Duration::from_millis(1_500);

        if self.is_stopped() {
            return false;
        }

        let mut dirty = self.dirty.lock_unpoisoned();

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

        let burst_start = Instant::now();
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
/// that coalesces adapter/route bursts (Wi-Fi <-> Ethernet roaming, third-party VPN connect/disconnect)
/// and invokes `on_change`. Automatically unregisters and joins on drop.
pub struct NetworkChangeWatcher {
    signal: Arc<NetWatcherSignal>,
    join: Option<JoinHandle<()>>,
}

impl NetworkChangeWatcher {
    pub fn start<F>(on_change: F) -> AppResult<Self>
    where
        F: Fn() + Send + Sync + 'static,
    {
        let signal = Arc::new(NetWatcherSignal::new());
        let signal_thread = Arc::clone(&signal);
        let cb: Arc<dyn Fn() + Send + Sync> = Arc::new(on_change);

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
fn run_network_watcher_loop(signal: Arc<NetWatcherSignal>, on_change: Arc<dyn Fn() + Send + Sync>) {
    use std::ffi::c_void;
    use tracing::{info, warn};
    use windows::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
    use windows::Win32::NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, NotifyIpInterfaceChange, NotifyRouteChange2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW,
        MIB_NOTIFICATION_TYPE,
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

    // SAFETY: Win32 IP Helper callback invoked with `caller_context` pointing to `NetWatcherSignal`.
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

    // SAFETY: Win32 IP Helper callback invoked with `caller_context` pointing to `NetWatcherSignal`.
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

    let ctx_ptr = Arc::as_ptr(&signal).cast::<c_void>();

    let mut route_handle = HANDLE::default();
    // SAFETY: `ctx_ptr` points to `signal` (owned by this stack frame via `Arc`), which strictly
    // outlives `_route_guard`; `MibNotifyGuard::drop` synchronously cancels before `signal` drops.
    let route_status =
        unsafe { NotifyRouteChange2(AF_UNSPEC, Some(on_route_change), ctx_ptr, false, &mut route_handle) };
    let _route_guard = if route_status == ERROR_SUCCESS {
        info!("Registered Win32 NotifyRouteChange2 watcher for physical adapter binding");
        Some(MibNotifyGuard(route_handle))
    } else {
        warn!("NotifyRouteChange2 registration failed: {:?}", route_status);
        None
    };

    let mut iface_handle = HANDLE::default();
    // SAFETY: `ctx_ptr` points to `signal` (owned by this stack frame via `Arc`), which strictly
    // outlives `_iface_guard`; `MibNotifyGuard::drop` synchronously cancels before `signal` drops.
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
        warn!("NotifyIpInterfaceChange registration failed: {:?}", iface_status);
        None
    };

    while signal.wait_debounced() {
        on_change();
    }
}

#[cfg(not(windows))]
fn run_network_watcher_loop(signal: Arc<NetWatcherSignal>, on_change: Arc<dyn Fn() + Send + Sync>) {
    while signal.wait_debounced() {
        on_change();
    }
}
