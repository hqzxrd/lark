//! Poison-recovery helper for `std::sync::Mutex` so lock sites stay concise.

use std::sync::{Mutex, MutexGuard};

/// Convenience extension recovering cleanly from poisoned mutexes.
pub trait MutexExt<T> {
    fn lock_unpoisoned(&self) -> MutexGuard<'_, T>;
}

impl<T> MutexExt<T> for Mutex<T> {
    fn lock_unpoisoned(&self) -> MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}
