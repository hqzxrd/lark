//! Shared updater constants for filenames, GitHub API URLs, timeouts, and safety limits.

use std::time::Duration;

pub const GEOIP_FILENAME: &str = "geoip.metadb";
pub const GEOSITE_FILENAME: &str = "geosite.dat";
pub(super) const GEODB_VERSION_STAMP: &str = "geodb-version.txt";

pub(super) const GITHUB_API_MIHOMO: &str = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest";
pub(super) const GITHUB_API_PROXIFYRE: &str = "https://api.github.com/repos/wiresock/proxifyre/releases/latest";
pub(super) const GITHUB_API_GEODB: &str = "https://api.github.com/repos/MetaCubeX/meta-rules-dat/releases/latest";
pub(super) const GITHUB_API_ACCEPT: &str = "application/vnd.github+json";
pub(super) const USER_AGENT: &str = "Lark-VPN-Client/0.1 (+https://github.com/MetaCubeX/mihomo)";

pub(super) const ALLOWED_DOWNLOAD_ORIGINS: &[&str] = &[
    "https://github.com/",
    "https://api.github.com/",
    "https://objects.githubusercontent.com/",
    "https://release-assets.githubusercontent.com/",
];

pub(super) const SHA256_PREFIX: &str = "sha256:";
pub(super) const SHA256_HEX_LEN: usize = 64;
pub(super) const ISO_DATE_LEN: usize = 10;
pub(super) const LATEST_TAG: &str = "latest";

pub(crate) const STAMPLESS_GEODB_MAX_AGE: Duration = Duration::from_secs(14 * 24 * 60 * 60);
pub(super) const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
pub(super) const GITHUB_API_TIMEOUT: Duration = Duration::from_secs(20);
pub(super) const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(240);
pub(super) const MAX_REDIRECTS: usize = 10;

pub(super) const MAX_DOWNLOAD_BYTES: u64 = 160 * 1024 * 1024;
pub(super) const MAX_EXTRACTED_EXE_BYTES: u64 = 128 * 1024 * 1024;
pub(super) const PROGRESS_THROTTLE_BYTES: u64 = 262_144;
pub(super) const MIN_GEODB_FILE_BYTES: u64 = 100 * 1024;

pub(super) const FILE_REPLACE_RETRY_TIMEOUT: Duration = Duration::from_secs(6);
pub(super) const FILE_REPLACE_RETRY_INTERVAL: Duration = Duration::from_millis(150);

#[cfg(windows)]
pub(super) const INSTALLER_TIMEOUT_MS: u32 = 300_000;
#[cfg(windows)]
pub(super) const MSI_EXIT_SUCCESS: u32 = 0;
#[cfg(windows)]
pub(super) const MSI_EXIT_REBOOT_REQUIRED: u32 = 3010;
#[cfg(windows)]
pub(super) const MSI_EXIT_USER_CANCELLED: u32 = 1602;
