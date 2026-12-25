use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use crate::app::lifecycle::ShutdownCoordinator;
use crate::app::tray::TrayCoordinator;

#[test]
fn tray_coordinator_sequences_monotonically_and_captures_initial_sync_token() {
    let coordinator = TrayCoordinator::new();
    assert_eq!(coordinator.current_status_seq(), 0);

    let _initial = coordinator.begin_initial_sync();
    assert_eq!(coordinator.current_status_seq(), 0);

    assert_eq!(coordinator.next_status_seq(), 1);
    assert_eq!(coordinator.current_status_seq(), 1);
    assert_eq!(coordinator.next_status_seq(), 2);
    assert_eq!(coordinator.current_status_seq(), 2);

    let _later = coordinator.begin_initial_sync();
    assert_eq!(coordinator.current_status_seq(), 2);

    // Token is Copy + Clone without requiring an AppHandle.
    let copied = _later;
    let _again = copied;
    assert_eq!(coordinator.next_status_seq(), 3);
    assert_eq!(coordinator.current_status_seq(), 3);
}

#[test]
fn tray_coordinator_next_status_seq_is_unique_across_threads() {
    const THREADS: usize = 4;
    const ITERS: usize = 50;

    let coordinator = Arc::new(TrayCoordinator::default());
    let mut handles = Vec::with_capacity(THREADS);
    for _ in 0..THREADS {
        let c = Arc::clone(&coordinator);
        handles.push(thread::spawn(move || {
            (0..ITERS).map(|_| c.next_status_seq()).collect::<Vec<_>>()
        }));
    }

    let mut seen = Vec::with_capacity(THREADS * ITERS);
    for h in handles {
        seen.extend(h.join().expect("thread join"));
    }
    seen.sort_unstable();
    let expected: Vec<u64> = (1..=(THREADS * ITERS) as u64).collect();
    assert_eq!(seen, expected);
    assert_eq!(coordinator.current_status_seq(), (THREADS * ITERS) as u64);
}

#[test]
fn shutdown_coordinator_transitions_are_idempotent() {
    let coordinator = ShutdownCoordinator::new();
    assert!(!coordinator.is_exiting());
    assert!(!coordinator.is_ready_to_exit());

    assert!(coordinator.try_begin_shutdown());
    assert!(coordinator.is_exiting());
    assert!(!coordinator.is_ready_to_exit());

    assert!(!coordinator.try_begin_shutdown());
    assert!(coordinator.is_exiting());
    assert!(!coordinator.is_ready_to_exit());

    coordinator.mark_ready_to_exit();
    assert!(coordinator.is_exiting());
    assert!(coordinator.is_ready_to_exit());
    assert!(!coordinator.try_begin_shutdown());
}

#[test]
fn shutdown_coordinator_allows_only_one_concurrent_winner() {
    const THREADS: usize = 8;

    let coordinator = Arc::new(ShutdownCoordinator::default());
    let barrier = Arc::new(Barrier::new(THREADS));
    let winners = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::with_capacity(THREADS);
    for _ in 0..THREADS {
        let c = Arc::clone(&coordinator);
        let b = Arc::clone(&barrier);
        let w = Arc::clone(&winners);
        handles.push(thread::spawn(move || {
            b.wait();
            if c.try_begin_shutdown() {
                w.fetch_add(1, Ordering::SeqCst);
            }
        }));
    }

    for h in handles {
        h.join().expect("thread join");
    }
    assert_eq!(winners.load(Ordering::SeqCst), 1);
    assert!(coordinator.is_exiting());
    assert!(!coordinator.is_ready_to_exit());
}
