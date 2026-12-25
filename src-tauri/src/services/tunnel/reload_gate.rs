//! Monotonic generation counter for coalescing asynchronous tunnel reload requests.
//!
//! Each new transition advances the counter so older debounced tasks detect they have been
//! superseded and exit without fighting the latest state.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Coalescing reload token shared across async reload tasks.
#[derive(Clone, Default)]
pub(crate) struct ReloadGate {
    generation: Arc<AtomicU64>,
}

impl ReloadGate {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn advance(&self) -> u64 {
        self.generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub(crate) fn cancel_pending(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    pub(crate) fn is_current(&self, generation: u64) -> bool {
        self.generation.load(Ordering::SeqCst) == generation
    }
}
