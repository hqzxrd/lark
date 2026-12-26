//! Pure, deterministic VPN session state machine, transition planner, and health evaluator.
//!
//! Zero dependencies on `tokio`, `windows`, `tauri`, or network I/O. All complex decisions
//! live here and are verified synchronously by unit tests.

pub mod planner;
pub mod signatures;
pub mod state;
pub mod teardown;
pub mod warnings;

pub use planner::{
    evaluate_adapter_drift, plan_transition, AdapterDrift, AdapterDriftInput, ColdRestartPlan, DesiredSession,
    HotReloadPlan, TransitionPlan, TransitionTrigger,
};
pub use signatures::{
    KillSwitchRuleSignature, KillSwitchSignature, NetworkRuleSignature, ProfileSignature, ProxifyreAppSignature,
    ProxifyreSignature, RoutingSignature, SessionSignatures, SignatureInput,
};
pub use state::{
    ActiveSession, DegradedReason, KillSwitchStatus, ProtectedDnsState, SessionHealth, ShieldState, TunnelPhase,
};
pub use teardown::{
    plan_teardown, resolve_session_end, KillSwitchFailurePolicy, KillSwitchOutcome, KillSwitchTeardownAction,
    ProtectionStep, SessionEndCommit, SessionEndTransition, TeardownContext, TeardownPlan, TeardownTrigger,
};
pub use warnings::{
    evaluate_warnings, parse_semver_triple, physical_binding_warning, proxifyre_supports_recursive_globs,
    SystemProbeSnapshot, WarningEvalInput, MIN_RECURSIVE_GLOB_VERSION, PROXIFYRE_START_TYPE_AUTOMATIC,
};
