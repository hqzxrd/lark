mod registry;
mod types;

#[cfg(feature = "local-modules")]
pub mod local;

pub use self::registry::ModuleRegistry;
pub use self::types::{FeatureModule, ModuleHooksSnapshot};
