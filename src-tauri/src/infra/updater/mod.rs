//! On-demand GitHub release checker & safe downloader/installer for Lark's runtime components:
//! - `mihomo` (`MetaCubeX/mihomo`)
//! - `ProxiFyre` (`wiresock/proxifyre`)
//! - GeoIP / GeoSite databases (`MetaCubeX/meta-rules-dat`)

mod check;
mod constants;
mod download;
mod github;
mod install;

pub use lark_core::models::updater::{
    ComponentProgressEvent, ComponentUpdateResult, ComponentUpdateStage, ComponentVersionInfo, ComponentsCheckReport,
    GeoDbInstallStateDto, ManagedComponentId,
};

pub use check::check_component_updates;
pub use constants::{GEOIP_FILENAME, GEOSITE_FILENAME};
pub use download::{extract_mihomo_exe_from_zip, replace_file};
#[cfg(test)]
pub(crate) use download::{verify_release_asset_sha256, ChecksumVerifyParams};
#[cfg(test)]
pub(crate) use github::{
    compute_geodb_release_stamp, find_asset_checksum_file, format_geodb_display_version, is_geodb_update_available,
    is_stampless_geodb_older_than, parse_github_asset_sha256, parse_sha256_for_asset, parse_sha256_text,
    select_mihomo_windows_asset, select_proxifyre_windows_asset, validate_github_url, ChecksumFileKind,
    GeoDbInstallState, GithubAsset, GithubRelease, STAMPLESS_GEODB_MAX_AGE,
};
pub use github::{is_newer_version, normalize_version_str, ProxiFyreInstallerFormat, ProxiFyreInstallerPreference};
#[cfg(windows)]
pub use install::run_elevated_proxifyre_installer;
pub use install::{
    download_and_install_geodb, download_and_stage_mihomo, download_and_verify_proxifyre, StagedMihomo,
    VerifiedProxiFyreInstaller,
};
