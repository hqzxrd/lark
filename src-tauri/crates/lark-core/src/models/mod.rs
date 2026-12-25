pub mod app_rule;
pub mod connection;
pub mod ids;
pub mod network_rule;
pub mod profile;
pub mod settings;
pub mod status;
pub mod updater;
pub mod warning_codes;

pub use app_rule::{AppFolderScopeInfo, AppRule, AppTarget, RunningProcessInfo};
pub use connection::{EnrichedConnection, TrafficSample};
pub use ids::{AppRuleId, NetworkRuleId, ProfileId};
pub use network_rule::{NetworkRule, RuleAction, RuleMatchType};
pub use profile::Profile;
pub use settings::{AppSettings, Ipv6Policy, ThemeMode};
pub use status::{ConnectionState, HealthSeverity, RuntimeStatus, ServiceStatus, UdpDiagnosticsReport};
pub use updater::{
    ComponentProgressEvent, ComponentUpdateResult, ComponentUpdateStage, ComponentVersionInfo, ComponentsCheckReport,
    GeoDbInstallStateDto, ManagedComponentId,
};

pub(super) fn default_true() -> bool {
    true
}
