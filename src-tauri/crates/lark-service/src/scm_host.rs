//! Windows Service Control Manager (SCM) dispatcher and `--console` host mode.
//! Bridges SCM stop/shutdown control events onto a manual-reset stop event handle
//! shared with `service_loop::run_service_loop`.

use std::ffi::{c_void, OsString};
use std::time::Duration;

use lark_ipc::SERVICE_NAME;
use tracing::{error, info, warn};
use windows::core::PCWSTR;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Threading::{CreateEventW, SetEvent};
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

use crate::constants::SERVICE_CONTROL_WAIT_HINT;
use crate::error::{ServiceError, ServiceResult};
use crate::service_loop::run_service_loop;
use crate::win32_guards::{install_console_stop_handler, HandleGuard};

define_windows_service!(ffi_service_main, service_main);

pub(crate) fn start_dispatcher() -> ServiceResult<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|e| ServiceError::ServiceControl(format!("Failed to start Windows Service dispatcher: {e}")))
}

pub(crate) fn cmd_console() -> ServiceResult<()> {
    // SAFETY: Creating an unnamed manual-reset Win32 event with default security attributes.
    let stop_event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
        .map_err(|e| ServiceError::ServiceControl(format!("CreateEventW(console stop_event) failed: {e}")))?;
    let stop_guard = HandleGuard(stop_event);
    // Declared AFTER `stop_guard` so it drops BEFORE `CloseHandle(stop_event)`.
    let _ctrl_guard = install_console_stop_handler(stop_guard.0);

    info!("Running {SERVICE_NAME} in foreground console mode (Ctrl+C to stop)");
    run_service_loop(stop_guard.0, || Ok(()), || {})
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run_windows_service() {
        error!("{SERVICE_NAME} fatal error: {e}");
    }
}

fn build_service_status(
    current_state: ServiceState,
    controls_accepted: ServiceControlAccept,
    exit_code: ServiceExitCode,
    checkpoint: u32,
    wait_hint: Duration,
) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state,
        controls_accepted,
        exit_code,
        checkpoint,
        wait_hint,
        process_id: None,
    }
}

fn run_windows_service() -> ServiceResult<()> {
    // SAFETY: Creating an unnamed manual-reset Win32 event with default security attributes.
    let stop_event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
        .map_err(|e| ServiceError::ServiceControl(format!("CreateEventW(stop_event) failed: {e}")))?;
    let stop_guard = HandleGuard(stop_event);
    let stop_event_raw = stop_guard.0 .0 as usize;

    let status_handle = service_control_handler::register(SERVICE_NAME, move |control_event| match control_event {
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let h = HANDLE(stop_event_raw as *mut c_void);
            // SAFETY: `stop_guard` remains alive until `run_windows_service` reports `Stopped`
            // and returns, so `h` is a valid Win32 event handle during SCM control callbacks.
            let _ = unsafe { SetEvent(h) };
            ServiceControlHandlerResult::NoError
        }
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .map_err(|e| ServiceError::ServiceControl(format!("Failed to register SCM control handler: {e}")))?;

    if let Err(e) = status_handle.set_service_status(build_service_status(
        ServiceState::StartPending,
        ServiceControlAccept::empty(),
        ServiceExitCode::Win32(0),
        1,
        SERVICE_CONTROL_WAIT_HINT,
    )) {
        warn!("Failed to report StartPending status to SCM: {e}");
    }

    let loop_result = run_service_loop(
        stop_guard.0,
        || {
            status_handle
                .set_service_status(build_service_status(
                    ServiceState::Running,
                    ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
                    ServiceExitCode::Win32(0),
                    0,
                    Duration::default(),
                ))
                .map_err(|e| ServiceError::ServiceControl(format!("Failed to report Running status to SCM: {e}")))
        },
        || {
            if let Err(e) = status_handle.set_service_status(build_service_status(
                ServiceState::StopPending,
                ServiceControlAccept::empty(),
                ServiceExitCode::Win32(0),
                1,
                SERVICE_CONTROL_WAIT_HINT,
            )) {
                warn!("Failed to report StopPending status to SCM: {e}");
            }
        },
    );

    let exit_code = if loop_result.is_ok() {
        ServiceExitCode::Win32(0)
    } else {
        ServiceExitCode::ServiceSpecific(1)
    };
    if let Err(e) = status_handle.set_service_status(build_service_status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        exit_code,
        0,
        Duration::default(),
    )) {
        warn!("Failed to report Stopped status to SCM: {e}");
    }

    loop_result
}
