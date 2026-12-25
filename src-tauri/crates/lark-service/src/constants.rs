//! Shared IPC wire error codes, CLI flags, Win32 SCM status codes, and retry durations.
//! Wire error code strings are stable contracts with the desktop client.

use std::time::Duration;

// Wire IPC error codes returned in `ServiceResponse::Error { code, .. }`.
// Preserve these exact strings across versions.
pub(crate) const ERR_UNAUTHORIZED_CALLER: &str = "UNAUTHORIZED_CALLER";
pub(crate) const ERR_INVALID_REQUEST: &str = "INVALID_REQUEST";
pub(crate) const ERR_NRPT_POLICY_FAILED: &str = "NRPT_POLICY_FAILED";
pub(crate) const ERR_UDP_OFFLOAD_FAILED: &str = "UDP_OFFLOAD_FAILED";
pub(crate) const ERR_FIREWALL_PROXIFYRE_ALLOW_FAILED: &str = "FIREWALL_PROXIFYRE_ALLOW_FAILED";
pub(crate) const ERR_CLIENT_EXITED: &str = "CLIENT_EXITED";
pub(crate) const ERR_INTERCEPTOR_APPLY_FAILED: &str = "INTERCEPTOR_APPLY_FAILED";
pub(crate) const ERR_INTERCEPTOR_STOP_FAILED: &str = "INTERCEPTOR_STOP_FAILED";
pub(crate) const ERR_KILL_SWITCH_FAILED: &str = "KILL_SWITCH_FAILED";
pub(crate) const ERR_INTERFACE_BLOCK_FAILED: &str = "INTERFACE_BLOCK_FAILED";
pub(crate) const ERR_RESET_PARTIAL_ERROR: &str = "RESET_PARTIAL_ERROR";
#[cfg(feature = "test-hooks")]
pub(crate) const ERR_TEST_SERVICE_STOPPED: &str = "TEST_SERVICE_STOPPED";

// CLI flags accepted by `lark-service.exe`.
pub(crate) const FLAG_INSTALL: &str = "--install";
pub(crate) const FLAG_UNINSTALL: &str = "--uninstall";
pub(crate) const FLAG_CONSOLE: &str = "--console";
#[cfg(feature = "test-hooks")]
pub(crate) const FLAG_TEST_PIPE: &str = "--test-pipe";
pub(crate) const FLAG_CALLER_SID: &str = "--caller-sid";
pub(crate) const FLAG_CALLER_EXE: &str = "--caller-exe";
pub(crate) const FLAG_REPLACE_TARGET: &str = "--replace-target";
#[cfg(feature = "test-hooks")]
pub(crate) const FLAG_TEST_STATE: &str = "--test-state";

// Win32 status codes returned by SCM / ServiceManager APIs.
pub(crate) const WIN32_ERROR_ACCESS_DENIED: i32 = 5;
pub(crate) const WIN32_ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
pub(crate) const WIN32_ERROR_SERVICE_MARKED_FOR_DELETE: i32 = 1072;

// Common retry / polling / service-control durations.
pub(crate) const SERVICE_POLL_INTERVAL: Duration = Duration::from_millis(150);
pub(crate) const SERVICE_RECREATE_RETRY_INTERVAL: Duration = Duration::from_millis(200);
pub(crate) const SERVICE_STOP_RESEND_INTERVAL: Duration = Duration::from_secs(1);
pub(crate) const SERVICE_CONTROL_WAIT_HINT: Duration = Duration::from_secs(15);
pub(crate) const SERVICE_STOP_TIMEOUT_DEFAULT: Duration = Duration::from_secs(15);
pub(crate) const HELPER_STOP_TIMEOUT_INSTALL: Duration = Duration::from_secs(25);
pub(crate) const HELPER_STOP_TIMEOUT_UNINSTALL: Duration = Duration::from_secs(20);
pub(crate) const HELPER_START_TIMEOUT: Duration = Duration::from_secs(20);
pub(crate) const HELPER_RECREATE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const HELPER_REMOVAL_TIMEOUT: Duration = Duration::from_secs(12);
pub(crate) const FILE_RETRY_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const FILE_RETRY_INTERVAL: Duration = Duration::from_millis(150);
