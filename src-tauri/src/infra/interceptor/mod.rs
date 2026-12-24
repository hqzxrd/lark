pub mod proxifyre;

pub use proxifyre::ProxiFyreInterceptor;

use crate::core::error::AppResult;
use crate::core::models::{AppRule, AppSettings, HealthWarning};
use crate::modules::ModuleHooksSnapshot;

#[derive(Debug, Clone, Default)]
pub struct InterceptorState {
    pub active: bool,
    pub version: Option<String>,
    pub driver_running: bool,
    pub warnings: Vec<HealthWarning>,
}

/// Pluggable per-app traffic interception boundary (default: `ProxiFyre` over `ndisrd.sys`).
pub trait AppInterceptor: Send + Sync {
    fn name(&self) -> &'static str;

    fn apply_and_start(
        &self,
        rules: &[AppRule],
        settings: &AppSettings,
        app_standard_port: u16,
        app_strict_port: u16,
        session_password: &str,
        module_hooks: &ModuleHooksSnapshot,
    ) -> AppResult<InterceptorState>;

    fn stop(&self, settings: &AppSettings) -> AppResult<()>;

    fn status(&self, settings: &AppSettings) -> InterceptorState;
}
