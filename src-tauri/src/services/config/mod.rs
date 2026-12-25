//! Persisted configuration storage, CRUD service, and `mihomo` binary version probing.

pub mod apps;
pub mod loader;
pub mod mihomo_probe;
pub mod service;
pub mod settings;
pub mod store;

#[cfg(test)]
pub(crate) use self::loader::backup_corrupt_config_file;
pub(crate) use self::mihomo_probe::{
    probe_mihomo_binary_version, probe_mihomo_version_for_settings, resolve_and_probe_mihomo, MihomoVersionCache,
    ResolvedMihomoBinary,
};
pub use self::service::ConfigService;
pub(crate) use self::store::SessionInputs;
pub use self::store::{ConfigStore, ProfileSummary};
