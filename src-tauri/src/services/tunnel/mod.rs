//! Tunnel lifecycle modules: controller, state machine runtime, stateless protection, mihomo, DNS, and adapters.

pub mod adapters;
pub mod connect;
pub mod controller;
pub mod latency;
pub mod mihomo_session;
pub mod protected_dns;
pub mod protection;
pub mod reconcile;
pub mod reload_gate;
pub mod shared;
pub mod shield;
pub mod state;
pub mod teardown;
pub mod upgrade;
pub mod watchdog;

pub(crate) use self::controller::TunnelDeps;
pub use self::controller::{IdleKillSwitchPolicy, TunnelController};
pub use self::protection::ProtectionOps;
#[cfg(test)]
pub(crate) use self::reload_gate::ReloadGate;
#[cfg(test)]
pub(crate) use self::teardown::{execute_teardown_plan, TeardownExecutor, TeardownResult};
pub use self::upgrade::{UpgradePauseKind, UpgradeSessionPause};
