//! Thin IPC dispatcher for `lark-service`.
//! Routes Named Pipe requests to [`ServiceRuntime`] while running slow external I/O (ProxiFyre,
//! NRPT, UDP offload, and health probes) outside the runtime mutex so crash watchdogs can react
//! immediately and fail-closed teardown order is preserved.

use std::sync::{Arc, Mutex, MutexGuard};

use lark_ipc::{
    InterceptorApplyRequest, ServiceHealthPayload, ServiceRequest, ServiceResponse, PROXIFYRE_SERVICE_NAME,
};
use tracing::{info, warn};
use windows::Win32::Foundation::HANDLE;

use crate::constants::{ERR_INTERCEPTOR_STOP_FAILED, ERR_NRPT_POLICY_FAILED, ERR_UDP_OFFLOAD_FAILED};
use crate::error::ServiceResult;
use crate::nrpt;
use crate::pipe_server::{create_secured_named_pipe, run_pipe_server_with_handle};
use crate::proxifyre_manager;
use crate::recovery::run_startup_crash_recovery;
use crate::registry::{read_helper_reg_string, REG_VAL_CALLER_EXE, REG_VAL_CALLER_SID};
use crate::runtime::{update_last_dirty_state, ServiceRuntime};
use crate::sync::MutexExt;
use crate::udp_offload::{apply_udp_offload_setting, snapshot_original_udp_offload_if_absent, UdpOffloadTarget};
use crate::watchers::ClientCrashWatcher;
use crate::wfp;
use crate::SERVICE_VERSION;

pub(crate) fn run_service_loop(
    stop_event: HANDLE,
    mut on_pipe_ready: impl FnMut() -> ServiceResult<()>,
    mut on_stopping: impl FnMut(),
) -> ServiceResult<()> {
    run_startup_crash_recovery();

    let allowed_sid = read_helper_reg_string(REG_VAL_CALLER_SID);
    let allowed_exe = read_helper_reg_string(REG_VAL_CALLER_EXE);
    let pipe_guard = create_secured_named_pipe(allowed_sid.as_deref())?;

    // Report SCM `Running` ONLY AFTER crash recovery finished and the Named Pipe exists.
    on_pipe_ready()?;

    let runtime = Arc::new(Mutex::new(ServiceRuntime::new()));
    let mut crash_watcher = ClientCrashWatcher::new();

    let res = run_pipe_server_with_handle(pipe_guard, stop_event, allowed_exe.as_deref(), |client_pid, req| {
        let resp = handle_pipe_request(&runtime, req);
        update_session_watchers(&runtime, &mut crash_watcher, client_pid);
        resp
    });

    crash_watcher.cancel();
    on_stopping();
    teardown_service_runtime(&runtime);

    res
}

fn handle_pipe_request(runtime: &Arc<Mutex<ServiceRuntime>>, req: &ServiceRequest) -> ServiceResponse {
    // Execute slow external/stateless I/O OUTSIDE `lock_runtime` so crash watchers can acquire
    // the lock immediately to engage fail-closed WFP filters.
    match req {
        ServiceRequest::HealthCheck { proxifyre_exe_path } => {
            handle_health_check(runtime, proxifyre_exe_path.as_deref())
        }
        ServiceRequest::SetNrptPolicy(nrpt_req) => handle_set_nrpt_policy(runtime, nrpt_req),
        ServiceRequest::SetUdpOffload { enabled } => handle_set_udp_offload(runtime, *enabled),
        ServiceRequest::ApplyInterceptorConfig(apply_req) => handle_apply_interceptor(runtime, apply_req),
        ServiceRequest::StopInterceptor { proxifyre_config_path } => {
            handle_stop_interceptor(runtime, proxifyre_config_path.as_deref())
        }
        ServiceRequest::SetKillSwitchState(kill_switch_req) => {
            lock_runtime(runtime).set_kill_switch_state(kill_switch_req)
        }
        ServiceRequest::SetInterfaceInboundBlock(interface_req) => {
            lock_runtime(runtime).set_interface_inbound_block(&interface_req.interface_aliases, interface_req.enabled)
        }
        ServiceRequest::ResetAllClean {
            proxifyre_config_path,
            dirty_state_path,
        } => lock_runtime(runtime).reset_all_clean(proxifyre_config_path.as_deref(), dirty_state_path.as_deref()),
    }
}

fn lock_runtime(runtime: &Arc<Mutex<ServiceRuntime>>) -> MutexGuard<'_, ServiceRuntime> {
    runtime.lock_unpoisoned()
}

fn handle_health_check(runtime: &Arc<Mutex<ServiceRuntime>>, proxifyre_exe_path: Option<&str>) -> ServiceResponse {
    let proxifyre = proxifyre_manager::query_status(proxifyre_exe_path);
    let active_nrpt_count = nrpt::count_managed_rules();
    let firewall_profile_disabled = wfp::is_any_active_firewall_profile_disabled();
    let wfp_dynamic_active = lock_runtime(runtime).is_dynamic_wfp_active();
    ServiceResponse::Health(ServiceHealthPayload {
        service_version: SERVICE_VERSION.to_string(),
        proxifyre_installed: proxifyre.installed,
        proxifyre_running: proxifyre.running,
        proxifyre_version: proxifyre.version,
        proxifyre_start_type: proxifyre.start_type,
        ndisrd_running: proxifyre.ndisrd_running,
        wfp_dynamic_active,
        active_nrpt_count,
        firewall_profile_disabled,
    })
}

fn handle_set_nrpt_policy(
    runtime: &Arc<Mutex<ServiceRuntime>>,
    nrpt_req: &lark_ipc::NrptPolicyRequest,
) -> ServiceResponse {
    match nrpt::apply_policy(nrpt_req) {
        Ok(msg) => {
            let active_now = nrpt::count_managed_rules() > 0;
            lock_runtime(runtime).set_nrpt_active(active_now);
            ServiceResponse::Ok { message: msg }
        }
        Err(e) => ServiceResponse::Error {
            code: ERR_NRPT_POLICY_FAILED.to_string(),
            message: e.to_string(),
        },
    }
}

fn handle_set_udp_offload(runtime: &Arc<Mutex<ServiceRuntime>>, enabled: bool) -> ServiceResponse {
    if !enabled {
        snapshot_original_udp_offload_if_absent();
    }
    match apply_udp_offload_setting(UdpOffloadTarget::from_enabled(enabled)) {
        Ok(msg) => {
            lock_runtime(runtime).set_udp_offload_disabled(!enabled);
            ServiceResponse::Ok { message: msg }
        }
        Err(e) => ServiceResponse::Error {
            code: ERR_UDP_OFFLOAD_FAILED.to_string(),
            message: e.to_string(),
        },
    }
}

fn handle_apply_interceptor(
    runtime: &Arc<Mutex<ServiceRuntime>>,
    apply_req: &InterceptorApplyRequest,
) -> ServiceResponse {
    let prep = {
        let mut rt = lock_runtime(runtime);
        match rt.prepare_interceptor_apply(apply_req) {
            Ok(v) => v,
            Err(err_resp) => return err_resp,
        }
    };

    let mut disabled_udp_now = false;
    if prep.need_udp_disable {
        snapshot_original_udp_offload_if_absent();
        match apply_udp_offload_setting(UdpOffloadTarget::Disabled) {
            Ok(msg) => {
                info!("{msg}");
                disabled_udp_now = true;
            }
            Err(e) => warn!("Auto-disable UDP offload warning: {e}"),
        }
    }

    let apply_res = proxifyre_manager::apply_config(apply_req);
    lock_runtime(runtime).complete_interceptor_apply(prep.pre_watch_generation, disabled_udp_now, apply_req, apply_res)
}

fn handle_stop_interceptor(
    runtime: &Arc<Mutex<ServiceRuntime>>,
    proxifyre_config_path: Option<&str>,
) -> ServiceResponse {
    lock_runtime(runtime).begin_stop_interceptor();
    match proxifyre_manager::stop_service(proxifyre_config_path) {
        Ok(msg) => {
            lock_runtime(runtime).mark_interceptor_stopped();
            update_last_dirty_state(|st| {
                st.interceptor_active = false;
            });
            ServiceResponse::Ok { message: msg }
        }
        Err(e) => ServiceResponse::Error {
            code: ERR_INTERCEPTOR_STOP_FAILED.to_string(),
            message: e.to_string(),
        },
    }
}

fn update_session_watchers(
    runtime: &Arc<Mutex<ServiceRuntime>>,
    crash_watcher: &mut ClientCrashWatcher,
    client_pid: u32,
) {
    let active_client = lock_runtime(runtime).sync_client_session(client_pid, Arc::clone(runtime));
    if let Some((pid, watch_generation)) = active_client {
        crash_watcher.ensure_watching(pid, watch_generation, Arc::clone(runtime));
    } else {
        crash_watcher.cancel();
    }
}

/// Graceful teardown: re-engage persistent Kill-Switch rules FIRST, stop ProxiFyre & clear NRPT
/// while dynamic WFP filters are STILL active, then release dynamic WFP filters LAST.
fn teardown_service_runtime(runtime: &Arc<Mutex<ServiceRuntime>>) {
    let last_config = lock_runtime(runtime).prepare_teardown();

    if let Err(e) = proxifyre_manager::stop_service(last_config.as_deref()) {
        warn!("Service teardown {PROXIFYRE_SERVICE_NAME} stop warning: {e}");
    }
    if nrpt::count_managed_rules() > 0 {
        if let Err(e) = nrpt::clear_managed_rules() {
            warn!("Service teardown NRPT clear warning: {e}");
        }
        nrpt::flush_dns_cache();
    }

    lock_runtime(runtime).finish_teardown();
}
