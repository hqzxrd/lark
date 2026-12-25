//! Per-app traffic interceptor abstraction (`AppInterceptor`) and `ProxiFyre` adapter.

pub mod proxifyre;

pub use proxifyre::ProxiFyreInterceptor;

use crate::modules::ModuleHooksSnapshot;
use lark_core::diagnostics::Warning;
use lark_core::error::AppResult;
use lark_core::models::{AppRule, AppSettings};

#[derive(Debug, Clone, Default)]
pub struct InterceptorState {
    pub active: bool,
    pub version: Option<String>,
    pub driver_running: bool,
    pub warnings: Vec<Warning>,
}

/// Parameters for applying per-app interception rules and starting the interceptor service.
pub struct InterceptorApplyParams<'a> {
    pub rules: &'a [AppRule],
    pub settings: &'a AppSettings,
    pub app_standard_port: u16,
    pub app_strict_port: u16,
    pub session_password: &'a str,
    pub module_hooks: &'a ModuleHooksSnapshot,
}

/// Pluggable per-app traffic interception boundary (default: `ProxiFyre` over `ndisrd.sys`).
pub trait AppInterceptor: Send + Sync {
    fn name(&self) -> &'static str;

    fn apply_and_start(&self, params: InterceptorApplyParams<'_>) -> AppResult<InterceptorState>;

    fn stop(&self, settings: &AppSettings) -> AppResult<()>;

    fn status(&self, settings: &AppSettings) -> InterceptorState;
}
