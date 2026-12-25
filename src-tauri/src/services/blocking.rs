//! Shared blocking-task bridge and isolated test-mode detection for backend services.

use lark_core::error::{AppError, AppResult};

/// Runs a blocking OS, IPC, or filesystem closure on Tokio's blocking pool.
pub(crate) async fn run_blocking<T, F, E>(map_join_err: E, task: F) -> AppResult<T>
where
    T: Send + 'static,
    F: FnOnce() -> AppResult<T> + Send + 'static,
    E: FnOnce(tokio::task::JoinError) -> AppError,
{
    tokio::task::spawn_blocking(task).await.map_err(map_join_err)?
}

/// Returns `true` when running inside the isolated E2E/test harness (`LARK_ISOLATED_TEST_MODE`).
pub(crate) fn is_isolated_test_mode() -> bool {
    #[cfg(any(test, feature = "test-hooks"))]
    {
        std::env::var("LARK_ISOLATED_TEST_MODE").ok().is_some_and(|v| {
            let t = v.trim();
            !t.is_empty() && t != "0" && !t.eq_ignore_ascii_case("false")
        })
    }
    #[cfg(not(any(test, feature = "test-hooks")))]
    {
        false
    }
}
