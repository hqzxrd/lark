//! Process and service crash watchdogs for `lark-service`.
//! `ClientCrashWatcher` observes the owner `lark.exe` PID and `ProxiFyreCrashWatcher` monitors
//! `ProxiFyreService` / `ProxiFyre.exe`, triggering fail-closed cleanup on unexpected exit.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tracing::warn;
use windows::core::PCWSTR;
use windows::Win32::Foundation::WAIT_OBJECT_0;
use windows::Win32::System::Threading::{
    CreateEventW, OpenProcess, SetEvent, WaitForMultipleObjects, WaitForSingleObject, INFINITE, PROCESS_SYNCHRONIZE,
};

use crate::proxifyre_manager;
use crate::runtime::ServiceRuntime;
use crate::sync::MutexExt;
use crate::win32_guards::SendHandleGuard;

const PROXIFYRE_WATCH_POLL_INTERVAL_MS: u32 = 500;
const PROXIFYRE_WATCH_THREAD_NAME: &str = "lark-proxifyre-watch";
const PROXIFYRE_WATCH_EVENT_LABEL: &str = "ProxiFyre watchdog";
const CLIENT_WATCH_EVENT_LABEL: &str = "crash watchdog";

struct WatcherControl {
    cancelled: Option<Arc<AtomicBool>>,
    cancel_event: Option<Arc<SendHandleGuard>>,
}

impl WatcherControl {
    fn new() -> Self {
        Self {
            cancelled: None,
            cancel_event: None,
        }
    }

    fn is_active(&self) -> bool {
        self.cancel_event.is_some()
    }

    fn cancel(&mut self) {
        // Set `cancelled` BEFORE signaling `cancel_event` so simultaneous process exit + cancel
        // (`WaitForMultipleObjects` returning index 0) never fires a false crash teardown.
        if let Some(flag) = self.cancelled.take() {
            flag.store(true, Ordering::SeqCst);
        }
        if let Some(ev) = self.cancel_event.take() {
            // SAFETY: `ev.0` is a live manual-reset Win32 event handle kept alive by `Arc`.
            let _ = unsafe { SetEvent(ev.0) };
        }
    }

    fn start(&mut self, label: &str) -> Option<(Arc<SendHandleGuard>, Arc<AtomicBool>)> {
        self.cancel();
        // SAFETY: Creating an unnamed manual-reset Win32 event with default security attributes.
        let cancel_ev = match unsafe { CreateEventW(None, true, false, PCWSTR::null()) } {
            Ok(h) if !h.is_invalid() && !h.0.is_null() => h,
            Err(e) => {
                warn!("CreateEventW({label}) failed: {e}");
                return None;
            }
            _ => return None,
        };
        let cancel_arc = Arc::new(SendHandleGuard(cancel_ev));
        let cancelled_arc = Arc::new(AtomicBool::new(false));
        self.cancel_event = Some(Arc::clone(&cancel_arc));
        self.cancelled = Some(Arc::clone(&cancelled_arc));
        Some((cancel_arc, cancelled_arc))
    }
}

pub(crate) struct ProxiFyreCrashWatcher {
    watched_pid: Option<u32>,
    watched_generation: u64,
    control: WatcherControl,
}

impl ProxiFyreCrashWatcher {
    pub(crate) fn new() -> Self {
        Self {
            watched_pid: None,
            watched_generation: 0,
            control: WatcherControl::new(),
        }
    }

    pub(crate) fn cancel(&mut self) {
        self.control.cancel();
        self.watched_pid = None;
    }

    pub(crate) fn ensure_watching(&mut self, watch_generation: u64, runtime: Arc<Mutex<ServiceRuntime>>) {
        let pid_opt = proxifyre_manager::query_running_pid();
        if self.control.is_active()
            && self.watched_generation == watch_generation
            && (pid_opt.is_none() || self.watched_pid == pid_opt)
        {
            return;
        }
        let Some((cancel_ev, cancelled)) = self.control.start(PROXIFYRE_WATCH_EVENT_LABEL) else {
            return;
        };
        let proc_guard = pid_opt.and_then(open_process_for_wait);

        self.watched_pid = pid_opt;
        self.watched_generation = watch_generation;

        let spawn_res = std::thread::Builder::new()
            .name(PROXIFYRE_WATCH_THREAD_NAME.to_string())
            .spawn(move || {
                wait_for_proxifyre_exit(proc_guard, cancel_ev, &cancelled, watch_generation, &runtime);
            });

        if let Err(e) = spawn_res {
            warn!("Failed to spawn ProxiFyre crash watchdog thread: {e}");
            self.cancel();
        }
    }
}

impl Drop for ProxiFyreCrashWatcher {
    fn drop(&mut self) {
        self.cancel();
    }
}

pub(crate) struct ClientCrashWatcher {
    watched_pid: Option<u32>,
    watched_generation: u64,
    control: WatcherControl,
}

impl ClientCrashWatcher {
    pub(crate) fn new() -> Self {
        Self {
            watched_pid: None,
            watched_generation: 0,
            control: WatcherControl::new(),
        }
    }

    pub(crate) fn cancel(&mut self) {
        self.control.cancel();
        self.watched_pid = None;
    }

    pub(crate) fn ensure_watching(&mut self, pid: u32, watch_generation: u64, runtime: Arc<Mutex<ServiceRuntime>>) {
        if pid == 0 {
            return;
        }
        if self.watched_pid == Some(pid) && self.watched_generation == watch_generation && self.control.is_active() {
            return;
        }
        let Some(proc_guard) = open_process_for_wait(pid) else {
            warn!("Could not open client PID {pid} for crash watchdog");
            return;
        };
        let Some((cancel_ev, cancelled)) = self.control.start(CLIENT_WATCH_EVENT_LABEL) else {
            return;
        };

        self.watched_pid = Some(pid);
        self.watched_generation = watch_generation;

        let spawn_res = std::thread::Builder::new()
            .name(format!("lark-client-watch-{pid}"))
            .spawn(move || {
                if wait_process_or_cancel(&proc_guard, &cancel_ev, &cancelled) {
                    let mut rt = runtime.lock_unpoisoned();
                    if !cancelled.load(Ordering::SeqCst) {
                        rt.handle_client_crash(pid, watch_generation);
                    }
                }
            });

        if let Err(e) = spawn_res {
            warn!("Failed to spawn client crash watchdog thread: {e}");
            self.cancel();
        }
    }
}

impl Drop for ClientCrashWatcher {
    fn drop(&mut self) {
        self.cancel();
    }
}

fn open_process_for_wait(pid: u32) -> Option<SendHandleGuard> {
    // SAFETY: Opening PID solely for `PROCESS_SYNCHRONIZE` wait; immediately wrapped in RAII guard.
    unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) }
        .ok()
        .filter(|h| !h.is_invalid() && !h.0.is_null())
        .map(SendHandleGuard)
}

fn wait_process_or_cancel(proc_guard: &SendHandleGuard, cancel_ev: &SendHandleGuard, cancelled: &AtomicBool) -> bool {
    let handles = [proc_guard.0, cancel_ev.0];
    // SAFETY: Both handles remain owned and open for the entire `WaitForMultipleObjects` call.
    let res = unsafe { WaitForMultipleObjects(&handles, false, INFINITE) };
    !cancelled.load(Ordering::SeqCst) && res == WAIT_OBJECT_0
}

fn notify_proxifyre_crash(runtime: &Arc<Mutex<ServiceRuntime>>, cancelled: &AtomicBool, watch_generation: u64) {
    let mut rt = runtime.lock_unpoisoned();
    if !cancelled.load(Ordering::SeqCst) {
        rt.handle_proxifyre_crash(watch_generation);
    }
}

fn wait_for_proxifyre_exit(
    proc_guard: Option<SendHandleGuard>,
    cancel_ev: Arc<SendHandleGuard>,
    cancelled: &AtomicBool,
    watch_generation: u64,
    runtime: &Arc<Mutex<ServiceRuntime>>,
) {
    if let Some(guard) = proc_guard {
        if wait_process_or_cancel(&guard, &cancel_ev, cancelled) {
            notify_proxifyre_crash(runtime, cancelled, watch_generation);
        }
        return;
    }

    loop {
        // SAFETY: `cancel_ev.0` is kept alive by `Arc<SendHandleGuard>`.
        let wait = unsafe { WaitForSingleObject(cancel_ev.0, PROXIFYRE_WATCH_POLL_INTERVAL_MS) };
        if cancelled.load(Ordering::SeqCst) || wait == WAIT_OBJECT_0 {
            return;
        }
        if !proxifyre_manager::query_status(None).running {
            notify_proxifyre_crash(runtime, cancelled, watch_generation);
            return;
        }
    }
}
