//! Isolated test-mode state file backing `ServiceClient` when running with `--features test-hooks`.

use std::path::{Path, PathBuf};

use crate::infra::storage::write_bytes_atomic;
use lark_core::error::{AppError, AppResult};

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct TestServiceStateFile {
    #[serde(default)]
    pub(super) installed: bool,
    #[serde(default)]
    pub(super) running: bool,
    #[serde(default = "default_true_val")]
    pub(super) proxifyre_installed: bool,
    #[serde(default)]
    pub(super) proxifyre_running: bool,
    #[serde(default)]
    pub(super) proxifyre_version: Option<String>,
    #[serde(default)]
    pub(super) proxifyre_start_type: Option<String>,
    #[serde(default = "default_true_val")]
    pub(super) ndisrd_running: bool,
    #[serde(default)]
    pub(super) wfp_dynamic_active: bool,
    #[serde(default)]
    pub(super) active_nrpt_count: usize,
    #[serde(default)]
    pub(super) udp_offload_disabled: bool,
    #[serde(default)]
    pub(super) recorded_requests: Vec<String>,
}

fn default_true_val() -> bool {
    true
}

pub(super) fn test_service_state_path(pipe_override: &Option<String>) -> Option<PathBuf> {
    if pipe_override.is_none() {
        return None;
    }
    std::env::var_os("LARK_TEST_SERVICE_STATE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

pub(super) fn read_test_service_state(path: &Path) -> TestServiceStateFile {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<TestServiceStateFile>(&raw).ok())
        .unwrap_or(TestServiceStateFile {
            installed: false,
            running: false,
            proxifyre_installed: true,
            proxifyre_running: false,
            proxifyre_version: Some("2.9.0".to_string()),
            proxifyre_start_type: Some("Manual".to_string()),
            ndisrd_running: true,
            wfp_dynamic_active: false,
            active_nrpt_count: 0,
            udp_offload_disabled: false,
            recorded_requests: Vec::new(),
        })
}

pub(super) fn write_test_service_state(path: &Path, state: &TestServiceStateFile) -> AppResult<()> {
    let json = serde_json::to_string_pretty(state)
        .map_err(|e| AppError::Service(format!("Failed to serialize test service state: {e}")))?;
    write_bytes_atomic(path, json.as_bytes())
        .map_err(|e| AppError::Service(format!("Failed to commit test service state: {e}")))
}
