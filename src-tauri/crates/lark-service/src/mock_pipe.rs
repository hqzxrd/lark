//! Isolated dry-run Named Pipe server compiled only with `--features test-hooks`.
//! Exercises the real overlapped pipe loop and `lark-ipc` framing against a JSON state
//! file without touching SCM, ProxiFyre, WFP, NRPT, or `netsh`.

use std::path::{Path, PathBuf};

use lark_ipc::{ServiceHealthPayload, ServiceRequest, ServiceResponse, PROXIFYRE_START_TYPE_MANUAL};
use tracing::info;
use windows::core::PCWSTR;
use windows::Win32::System::Threading::CreateEventW;

use crate::constants::{ERR_TEST_SERVICE_STOPPED, FLAG_CALLER_EXE, FLAG_TEST_PIPE, FLAG_TEST_STATE};
use crate::error::{ServiceError, ServiceResult};
use crate::pipe_server::{create_test_named_pipe, run_pipe_server_with_handle};
use crate::win32_guards::{install_console_stop_handler, HandleGuard};
use crate::SERVICE_VERSION;

const DEFAULT_MOCK_PROXIFYRE_VERSION: &str = "2.9.0";

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct MockKillSwitchEvent {
    block_active: bool,
    targets_count: usize,
    transient_targets_count: usize,
    #[serde(default)]
    transient_paths: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct MockServiceState {
    #[serde(default = "default_true")]
    installed: bool,
    #[serde(default = "default_true")]
    running: bool,
    #[serde(default = "default_true")]
    proxifyre_installed: bool,
    #[serde(default)]
    proxifyre_running: bool,
    #[serde(default = "default_proxifyre_version")]
    proxifyre_version: Option<String>,
    #[serde(default = "default_proxifyre_start_type")]
    proxifyre_start_type: Option<String>,
    #[serde(default = "default_true")]
    ndisrd_running: bool,
    #[serde(default)]
    wfp_dynamic_active: bool,
    #[serde(default)]
    active_nrpt_count: usize,
    #[serde(default)]
    udp_offload_disabled: bool,
    #[serde(default)]
    recorded_requests: Vec<String>,
    #[serde(default, rename = "ksEvents")]
    kill_switch_events: Vec<MockKillSwitchEvent>,
}

impl Default for MockServiceState {
    fn default() -> Self {
        Self {
            installed: true,
            running: true,
            proxifyre_installed: true,
            proxifyre_running: false,
            proxifyre_version: default_proxifyre_version(),
            proxifyre_start_type: default_proxifyre_start_type(),
            ndisrd_running: true,
            wfp_dynamic_active: false,
            active_nrpt_count: 0,
            udp_offload_disabled: false,
            recorded_requests: Vec::new(),
            kill_switch_events: Vec::new(),
        }
    }
}

pub(crate) fn run_from_args(args: &[String]) -> ServiceResult<()> {
    let Some(pipe_name) = args.get(1).cloned() else {
        return Err(ServiceError::Validation(format!(
            "Missing pipe name after {FLAG_TEST_PIPE}"
        )));
    };
    let mut state_path: Option<String> = None;
    let mut caller_exe: Option<String> = None;
    let mut idx = 2usize;

    while idx < args.len() {
        let flag = args[idx].as_str();
        let Some(val) = args.get(idx + 1) else {
            return Err(ServiceError::Validation(match flag {
                FLAG_TEST_STATE | FLAG_CALLER_EXE => format!("Missing value for {flag}"),
                other => format!("Unknown {FLAG_TEST_PIPE} option: '{other}'"),
            }));
        };
        match flag {
            FLAG_TEST_STATE => state_path = Some(val.clone()),
            FLAG_CALLER_EXE => caller_exe = Some(val.clone()),
            other => {
                return Err(ServiceError::Validation(format!(
                    "Unknown {FLAG_TEST_PIPE} option: '{other}'"
                )));
            }
        }
        idx += 2;
    }

    let Some(st) = state_path else {
        return Err(ServiceError::Validation(format!(
            "Missing required {FLAG_TEST_STATE} <path> for {FLAG_TEST_PIPE}"
        )));
    };
    cmd_test_pipe(&pipe_name, &st, caller_exe.as_deref())
}

fn default_true() -> bool {
    true
}

fn default_proxifyre_version() -> Option<String> {
    Some(DEFAULT_MOCK_PROXIFYRE_VERSION.to_string())
}

fn default_proxifyre_start_type() -> Option<String> {
    Some(PROXIFYRE_START_TYPE_MANUAL.to_string())
}

fn read_mock_state(path: &Path) -> MockServiceState {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<MockServiceState>(&raw).ok())
        .unwrap_or_default()
}

fn write_mock_state(path: &Path, state: &MockServiceState) {
    if let Ok(json) = serde_json::to_string_pretty(state) {
        let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
        if std::fs::write(&tmp, json).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }
}

fn handle_mock_request(st: &mut MockServiceState, req: &ServiceRequest) -> ServiceResponse {
    match req {
        ServiceRequest::HealthCheck { .. } => {
            st.recorded_requests.push("HealthCheck".to_string());
            ServiceResponse::Health(ServiceHealthPayload {
                service_version: SERVICE_VERSION.to_string(),
                proxifyre_installed: st.proxifyre_installed,
                proxifyre_running: st.proxifyre_running,
                proxifyre_version: st.proxifyre_version.clone(),
                proxifyre_start_type: st.proxifyre_start_type.clone(),
                ndisrd_running: st.ndisrd_running,
                wfp_dynamic_active: st.wfp_dynamic_active,
                active_nrpt_count: st.active_nrpt_count,
                firewall_profile_disabled: false,
            })
        }
        ServiceRequest::ApplyInterceptorConfig(apply_req) => {
            st.recorded_requests.push("ApplyInterceptorConfig".to_string());
            st.proxifyre_running = apply_req.start_service && apply_req.proxies.iter().any(|p| !p.app_names.is_empty());
            if apply_req.start_service {
                st.udp_offload_disabled = true;
            }
            ServiceResponse::Ok {
                message: "Dry-run interceptor config applied".to_string(),
            }
        }
        ServiceRequest::StopInterceptor { .. } => {
            st.recorded_requests.push("StopInterceptor".to_string());
            st.proxifyre_running = false;
            ServiceResponse::Ok {
                message: "Dry-run interceptor stopped".to_string(),
            }
        }
        ServiceRequest::SetKillSwitchState(kill_switch_req) => {
            st.recorded_requests.push("SetKillSwitchState".to_string());
            st.wfp_dynamic_active = kill_switch_req.block_active;
            let transient_paths = kill_switch_req
                .transient_targets
                .iter()
                .flat_map(|t| t.executable_paths.iter().cloned())
                .collect();
            st.kill_switch_events.push(MockKillSwitchEvent {
                block_active: kill_switch_req.block_active,
                targets_count: kill_switch_req.targets.len(),
                transient_targets_count: kill_switch_req.transient_targets.len(),
                transient_paths,
            });
            ServiceResponse::Ok {
                message: "Dry-run kill-switch updated".to_string(),
            }
        }
        ServiceRequest::SetNrptPolicy(nrpt_req) => {
            st.recorded_requests.push("SetNrptPolicy".to_string());
            st.active_nrpt_count = if nrpt_req.enabled { nrpt_req.rules.len() } else { 0 };
            ServiceResponse::Ok {
                message: "Dry-run NRPT updated".to_string(),
            }
        }
        ServiceRequest::SetInterfaceInboundBlock(_) => {
            st.recorded_requests.push("SetInterfaceInboundBlock".to_string());
            ServiceResponse::Ok {
                message: "Dry-run interface inbound block updated".to_string(),
            }
        }
        ServiceRequest::SetUdpOffload { enabled } => {
            st.recorded_requests.push("SetUdpOffload".to_string());
            st.udp_offload_disabled = !*enabled;
            ServiceResponse::Ok {
                message: "Dry-run UDP offload updated".to_string(),
            }
        }
        ServiceRequest::ResetAllClean { .. } => {
            st.recorded_requests.push("ResetAllClean".to_string());
            st.proxifyre_running = false;
            st.wfp_dynamic_active = false;
            st.active_nrpt_count = 0;
            ServiceResponse::Ok {
                message: "Dry-run clean reset completed".to_string(),
            }
        }
    }
}

/// Dry-run isolated Named Pipe test server exercising the real Win32 overlapped pipe loop
/// and `lark-ipc` framing without touching Windows SCM, ProxiFyre, WFP, NRPT, or `netsh`.
fn cmd_test_pipe(pipe_name: &str, state_path: &str, caller_exe: Option<&str>) -> ServiceResult<()> {
    // SAFETY: Creating an unnamed manual-reset Win32 event with default security attributes.
    let stop_event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
        .map_err(|e| ServiceError::Pipe(format!("CreateEventW(test stop_event) failed: {e}")))?;
    let stop_guard = HandleGuard(stop_event);
    // Declared AFTER `stop_guard` so it drops BEFORE `CloseHandle(stop_event)`.
    let _ctrl_guard = install_console_stop_handler(stop_guard.0);

    let state_file = PathBuf::from(state_path);
    if !state_file.exists() {
        write_mock_state(&state_file, &MockServiceState::default());
    }

    let pipe_guard = create_test_named_pipe(pipe_name)?;
    info!(
        "Running isolated dry-run test pipe '{pipe_name}' (state='{}')",
        state_file.display()
    );

    run_pipe_server_with_handle(pipe_guard, stop_guard.0, caller_exe, |_client_pid, req| {
        let mut st = read_mock_state(&state_file);
        if !st.installed || !st.running {
            return ServiceResponse::Error {
                code: ERR_TEST_SERVICE_STOPPED.to_string(),
                message: "Isolated test service is currently stopped".to_string(),
            };
        }

        let resp = handle_mock_request(&mut st, req);
        write_mock_state(&state_file, &st);
        resp
    })
}
