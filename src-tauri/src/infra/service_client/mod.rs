//! Client facade for `lark-service` Named Pipe IPC, SCM status queries, and elevated install/uninstall.

mod elevation;
mod pipe_transport;
mod scm_query;
#[cfg(any(test, feature = "test-hooks"))]
mod test_hooks;

#[cfg(any(test, feature = "test-hooks"))]
pub(crate) use lark_ipc::is_valid_test_pipe_name;
use lark_ipc::{ServiceRequest, ServiceResponse, PIPE_NAME};
use tracing::{info, warn};

use crate::infra::win32::security::current_user_sid_string;
use crate::infra::win32::strings::{quote_win32_arg, strip_extended_prefix};
use lark_core::diagnostics::AppErrorPayload;
use lark_core::error::{AppError, AppResult};
use lark_core::models::ServiceStatus;

use self::elevation::{
    locate_service_binaries, locate_service_binary, run_elevated_service_cli, LocatedServiceBinaries,
};
use self::pipe_transport::send_pipe_request;
use self::scm_query::query_live_scm_status;
#[cfg(any(test, feature = "test-hooks"))]
use self::test_hooks::{read_test_service_state, test_service_state_path, write_test_service_state};

pub use self::scm_query::read_pe_file_version;

/// Maps a `ServiceResponse::Error` into a coded `AppError` for unauthorized callers
/// or wraps the formatted `[code] message` detail using `wrap`.
pub(crate) fn service_response_error(code: &str, message: &str, wrap: impl FnOnce(String) -> AppError) -> AppError {
    if code == "UNAUTHORIZED_CALLER" {
        return AppError::Coded(AppErrorPayload::ServiceUnauthorizedCaller);
    }
    wrap(format!("[{code}] {message}"))
}

/// Client for communicating with `LarkHelperService` over `\\.\pipe\lark-privileged-v1`
/// and performing read-only SCM queries or one-time UAC service installation.
#[derive(Debug, Clone, Default)]
pub struct ServiceClient {
    pipe_override: Option<String>,
}

impl ServiceClient {
    pub fn new() -> Self {
        #[cfg(any(test, feature = "test-hooks"))]
        let pipe_override = std::env::var("LARK_TEST_PIPE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| is_valid_test_pipe_name(s));
        #[cfg(not(any(test, feature = "test-hooks")))]
        let pipe_override = None;
        Self { pipe_override }
    }

    #[cfg(test)]
    pub fn with_pipe_name(pipe_name: String) -> Self {
        Self {
            pipe_override: Some(pipe_name),
        }
    }

    /// Send a single strictly typed `ServiceRequest` over `\\.\pipe\lark-privileged-v1`
    /// and read the newline-delimited JSON `ServiceResponse`.
    pub fn send_request(&self, req: ServiceRequest) -> AppResult<ServiceResponse> {
        send_pipe_request(self.effective_pipe_name(), req)
    }

    /// Convenience helper sending a request and mapping `ServiceResponse::Error` into `AppError::Service`.
    pub fn send_ok(&self, req: ServiceRequest) -> AppResult<String> {
        match self.send_request(req)? {
            ServiceResponse::Ok { message } => Ok(message),
            ServiceResponse::Health(_) => Ok("OK".to_string()),
            ServiceResponse::Error { code, message } => Err(service_response_error(&code, &message, AppError::Service)),
        }
    }

    /// Query Windows SCM (read-only, no elevation required) for `LarkHelperService`,
    /// `ProxiFyreService`, and `ndisrd`, and enrich with live `HealthCheck` RPC data
    /// whenever the Named Pipe is reachable.
    pub fn query_status(&self, proxifyre_exe: Option<&str>) -> ServiceStatus {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(state_path) = test_service_state_path(&self.pipe_override) {
            let st = read_test_service_state(&state_path);
            let mut status = ServiceStatus {
                installed: st.installed,
                running: st.running,
                proxifyre_installed: st.proxifyre_installed,
                proxifyre_running: st.proxifyre_running,
                proxifyre_version: st.proxifyre_version,
                proxifyre_start_type: st.proxifyre_start_type,
                ndisrd_running: st.ndisrd_running,
                wfp_dynamic_active: st.wfp_dynamic_active,
                active_nrpt_count: st.active_nrpt_count,
                ..ServiceStatus::default()
            };
            if status.running {
                self.enrich_status_via_health_rpc(&mut status, proxifyre_exe, true);
            }
            return status;
        }

        let mut status = query_live_scm_status(proxifyre_exe);
        if status.running {
            self.enrich_status_via_health_rpc(&mut status, proxifyre_exe, false);
        }
        status
    }

    /// Perform ONE-TIME UAC elevation to install & start `LarkHelperService`, locking the
    /// Named Pipe DACL to the current interactive user's SID and current `lark.exe` path.
    pub fn install_service_elevated(&self) -> AppResult<()> {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(state_path) = test_service_state_path(&self.pipe_override) {
            let mut st = read_test_service_state(&state_path);
            st.installed = true;
            st.running = true;
            return write_test_service_state(&state_path, &st);
        }
        let LocatedServiceBinaries {
            current_exe,
            target_service_exe,
            staged_new_exe,
        } = locate_service_binaries()?;
        let sid = current_user_sid_string()?;

        let exe_str = current_exe
            .to_str()
            .ok_or_else(|| AppError::Service("Current executable path is not valid UTF-8".to_string()))?;
        let clean_exe_str = strip_extended_prefix(exe_str);

        if let Some(staged_exe) = staged_new_exe {
            let target_str = target_service_exe
                .to_str()
                .ok_or_else(|| AppError::Service("Service target path is not valid UTF-8".to_string()))?;
            let clean_target = strip_extended_prefix(target_str);
            let args = format!(
                "--install --caller-sid {sid} --caller-exe {} --replace-target {}",
                quote_win32_arg(clean_exe_str),
                quote_win32_arg(clean_target)
            );
            info!(
                "Launching elevated 1-click staged service update '{}' -> '{}' (caller SID={sid})",
                staged_exe.display(),
                target_service_exe.display()
            );
            run_elevated_service_cli(&staged_exe, &args)?;
            let _ = std::fs::remove_file(&staged_exe);
            return Ok(());
        }

        let args = format!(
            "--install --caller-sid {sid} --caller-exe {}",
            quote_win32_arg(clean_exe_str)
        );
        info!(
            "Launching elevated install for '{}' (caller SID={sid})",
            target_service_exe.display()
        );
        run_elevated_service_cli(&target_service_exe, &args)
    }

    /// Perform ONE-TIME UAC elevation to cleanly reset all managed rules and uninstall `LarkHelperService`.
    pub fn uninstall_service_elevated(&self) -> AppResult<()> {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some(state_path) = test_service_state_path(&self.pipe_override) {
            let mut st = read_test_service_state(&state_path);
            st.installed = false;
            st.running = false;
            st.proxifyre_running = false;
            st.wfp_dynamic_active = false;
            st.active_nrpt_count = 0;
            return write_test_service_state(&state_path, &st);
        }
        let service_exe = locate_service_binary()?;
        info!("Launching elevated uninstall for '{}'", service_exe.display());
        run_elevated_service_cli(&service_exe, "--uninstall")
    }

    fn effective_pipe_name(&self) -> &str {
        self.pipe_override.as_deref().unwrap_or(PIPE_NAME)
    }

    fn enrich_status_via_health_rpc(
        &self,
        status: &mut ServiceStatus,
        proxifyre_exe: Option<&str>,
        is_test_service: bool,
    ) {
        let rpc_req = ServiceRequest::HealthCheck {
            proxifyre_exe_path: proxifyre_exe.map(str::to_string),
        };
        match self.send_request(rpc_req) {
            Ok(ServiceResponse::Health(health)) => {
                status.pipe_connected = true;
                status.proxifyre_installed = health.proxifyre_installed;
                status.proxifyre_running = health.proxifyre_running;
                if health.proxifyre_version.is_some() {
                    status.proxifyre_version = health.proxifyre_version;
                }
                if health.proxifyre_start_type.is_some() {
                    status.proxifyre_start_type = health.proxifyre_start_type;
                }
                status.ndisrd_running = health.ndisrd_running;
                status.wfp_dynamic_active = health.wfp_dynamic_active;
                status.active_nrpt_count = health.active_nrpt_count;
                status.firewall_profile_disabled = health.firewall_profile_disabled;
            }
            Ok(ServiceResponse::Ok { .. }) => status.pipe_connected = true,
            Ok(ServiceResponse::Error { code, message }) => {
                let kind = if is_test_service { "Test service" } else { "Service" };
                warn!("{kind} HealthCheck rejected: [{code}] {message}");
            }
            Err(e) => {
                let kind = if is_test_service {
                    "Test service running but Named Pipe probe failed"
                } else {
                    "Service is running in SCM but Named Pipe probe failed"
                };
                warn!("{kind}: {e}");
            }
        }
    }
}
