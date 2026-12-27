use std::sync::{Arc, Mutex};

use crate::runtime::ServiceRuntime;
use crate::sync::MutexExt;

fn make_runtime() -> Arc<Mutex<ServiceRuntime>> {
    Arc::new(Mutex::new(ServiceRuntime::new_for_test()))
}

#[test]
fn active_session_tracks_nrpt_and_interceptor_stop() {
    let runtime = make_runtime();
    let mut rt = runtime.lock().expect("invariant: unpoisoned test mutex");
    assert!(!rt.has_active_session());
    assert!(!rt.is_dynamic_wfp_active());

    rt.set_nrpt_active(true);
    assert!(rt.has_active_session());

    rt.mark_interceptor_stopped();
    assert!(rt.has_active_session());

    rt.set_nrpt_active(false);
    assert!(!rt.has_active_session());
}

#[test]
fn sync_client_session_bumps_generation_on_attach_switch_and_release() {
    let runtime = make_runtime();
    let mut rt = runtime.lock().expect("invariant: unpoisoned test mutex");

    // Idle runtime stays unwatched.
    rt.set_nrpt_active(false);
    assert!(rt.sync_client_session(1001, Arc::clone(&runtime)).is_none());

    // First active attach assigns owner PID and advances generation.
    rt.set_nrpt_active(true);
    let watch_a = rt
        .sync_client_session(1001, Arc::clone(&runtime))
        .expect("active session must return owner watch");
    assert_eq!(watch_a.pid, 1001);

    // Repeating sync for the same owner keeps generation stable.
    let watch_a_again = rt
        .sync_client_session(1001, Arc::clone(&runtime))
        .expect("active session must stay attached");
    assert_eq!(watch_a_again.pid, 1001);
    assert_eq!(watch_a_again.generation, watch_a.generation);

    // Wrong PID must not tear down the active session.
    rt.handle_client_crash(9999, watch_a.generation);
    assert!(rt.has_active_session());

    // Switching owner PID bumps generation.
    let watch_b = rt
        .sync_client_session(2002, Arc::clone(&runtime))
        .expect("switched owner must return watch");
    assert_eq!(watch_b.pid, 2002);
    assert_ne!(watch_b.generation, watch_a.generation);

    // Transitioning back to idle detaches owner and bumps generation again so
    // any stale crash callback for PID 2002 / watch_b.generation is ignored.
    rt.set_nrpt_active(false);
    assert!(rt.sync_client_session(2002, Arc::clone(&runtime)).is_none());

    // Crash notification while idle is a safe no-op even with the last known PID.
    rt.handle_client_crash(2002, watch_b.generation);
    assert!(!rt.has_active_session());

    rt.set_nrpt_active(true);
    let watch_reattach = rt
        .sync_client_session(2002, Arc::clone(&runtime))
        .expect("reattached session must return new generation");
    assert_eq!(watch_reattach.pid, 2002);
    assert_ne!(watch_reattach.generation, watch_b.generation);

    // Stale watch generation must not tear down the reattached session.
    rt.handle_client_crash(2002, watch_b.generation);
    assert!(rt.has_active_session());
}

#[test]
fn prepare_teardown_on_idle_runtime_is_side_effect_free() {
    let runtime = make_runtime();
    let mut rt = runtime.lock_unpoisoned();
    assert!(!rt.has_active_session());
    assert!(!rt.is_dynamic_wfp_active());

    // No persistent Kill-Switch was released, so prepare_teardown only cancels
    // any ProxiFyre watcher and performs a read-only registry fallback lookup.
    let _config_hint = rt.prepare_teardown();
    assert!(!rt.has_active_session());
    assert!(!rt.is_dynamic_wfp_active());
}

#[test]
fn poisoned_runtime_mutex_recovers_via_lock_unpoisoned() {
    let runtime = make_runtime();
    let writer = Arc::clone(&runtime);

    let join = std::thread::spawn(move || {
        let mut rt = writer.lock_unpoisoned();
        rt.set_nrpt_active(true);
        panic!("simulated panic while holding ServiceRuntime mutex");
    });
    assert!(join.join().is_err(), "worker thread must panic to poison mutex");
    assert!(runtime.lock().is_err(), "mutex must be poisoned after panic");

    let mut rt = runtime.lock_unpoisoned();
    assert!(
        rt.has_active_session(),
        "lock_unpoisoned must preserve state written before panic"
    );
    let watch = rt
        .sync_client_session(4242, Arc::clone(&runtime))
        .expect("runtime must keep serving session sync after poison recovery");
    assert_eq!(watch.pid, 4242);

    rt.set_nrpt_active(false);
    assert!(!rt.has_active_session());
    assert!(rt.sync_client_session(4242, Arc::clone(&runtime)).is_none());
    let _ = rt.prepare_teardown();
}
