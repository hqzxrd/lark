//! Privileged lifecycle and configuration manager for `ProxiFyreService`.
//! Ensures `Manual` start type, writes validated `app-config.json` atomically, and
//! coordinates start/restart/stop transitions with SCM.

mod config;
mod lifecycle;
mod scm;

#[cfg(test)]
pub(crate) use self::config::{
    validate_apply_request, validate_proxifyre_config_path_with_scm_dir, MAX_ALIAS_LIST, MAX_APP_NAMES, MAX_EXCLUDES,
    MAX_PROXIES, MAX_TEXT_ENTRY_LEN,
};
pub use self::lifecycle::{apply_config, stop_service};
#[cfg(test)]
pub(crate) use self::scm::extract_exe_path_from_command_line;
pub use self::scm::{ensure_manual_start_type, query_running_pid, query_status, resolve_scm_proxifyre_exe};
