//! GitHub Releases API client, asset selection, checksum parsing, and GeoDB version stamp helpers.

use std::fs;
use std::future::Future;
use std::path::Path;
use std::time::Duration;

use lark_core::diagnostics::AppErrorPayload;
use lark_core::models::updater::GeoDbInstallStateDto;
use reqwest::header::ACCEPT;
use reqwest::StatusCode;
use serde::Deserialize;

use crate::infra::interceptor::proxifyre::parse_semver_triple;
use lark_core::error::{AppError, AppResult};

pub(crate) use super::constants::STAMPLESS_GEODB_MAX_AGE;
use super::constants::{
    ALLOWED_DOWNLOAD_ORIGINS, GEODB_VERSION_STAMP, GEOIP_FILENAME, GEOSITE_FILENAME, GITHUB_API_ACCEPT,
    GITHUB_API_TIMEOUT, HTTP_CONNECT_TIMEOUT, ISO_DATE_LEN, LATEST_TAG, MAX_REDIRECTS, SHA256_HEX_LEN, SHA256_PREFIX,
    USER_AGENT,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxiFyreInstallerPreference {
    PreferMsiUpgrade,
    PreferSetupExe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxiFyreInstallerFormat {
    Msi,
    SetupExe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChecksumFileKind {
    DedicatedSidecar,
    MultiEntryManifest,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GeoDbInstallState {
    Missing,
    Partial,
    Installed { total_bytes: u64 },
}

impl GeoDbInstallState {
    pub(crate) fn to_dto(self) -> GeoDbInstallStateDto {
        match self {
            Self::Missing => GeoDbInstallStateDto::Missing,
            Self::Partial => GeoDbInstallStateDto::Partial,
            Self::Installed { total_bytes } => GeoDbInstallStateDto::Installed { total_bytes },
        }
    }
}

pub(crate) struct ProxiFyreReleaseAssets<'a> {
    pub(crate) installer: Option<&'a GithubAsset>,
    pub(crate) checksum: Option<&'a GithubAsset>,
}

pub(crate) struct ChecksumAsset<'a> {
    pub(crate) asset: &'a GithubAsset,
    pub(crate) kind: ChecksumFileKind,
}

pub(super) struct GeoDbReleaseAssets<'a> {
    pub(super) geoip: Option<&'a GithubAsset>,
    pub(super) geosite: Option<&'a GithubAsset>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct GithubAsset {
    pub(crate) name: String,
    pub(crate) size: u64,
    pub(crate) browser_download_url: String,
    #[serde(default)]
    pub(crate) digest: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct GithubRelease {
    pub(crate) tag_name: String,
    #[serde(default)]
    pub(crate) name: Option<String>,
    #[serde(default)]
    pub(crate) published_at: Option<String>,
    pub(crate) html_url: Option<String>,
    #[serde(default)]
    pub(crate) assets: Vec<GithubAsset>,
}

pub(super) enum ProxyAttemptOutcome<T> {
    Done(T),
    RateLimited,
    RetryableError(String),
}

pub(super) fn proxy_attempts(active_proxy_port: Option<u16>) -> Vec<Option<u16>> {
    let mut ports = Vec::with_capacity(2);
    if let Some(port) = active_proxy_port {
        ports.push(Some(port));
    }
    ports.push(None);
    ports
}

pub(super) async fn fetch_with_proxy_fallback<T, F, Fut>(
    active_proxy_port: Option<u16>,
    timeout: Duration,
    mut attempt: F,
) -> AppResult<T>
where
    F: FnMut(reqwest::Client) -> Fut,
    Fut: Future<Output = AppResult<ProxyAttemptOutcome<T>>>,
{
    let mut last_err = String::new();
    let mut rate_limited = false;
    for proxy_opt in proxy_attempts(active_proxy_port) {
        let client = build_http_client(proxy_opt, timeout)?;
        match attempt(client).await? {
            ProxyAttemptOutcome::Done(value) => return Ok(value),
            ProxyAttemptOutcome::RateLimited => {
                rate_limited = true;
            }
            ProxyAttemptOutcome::RetryableError(retryable_err) => {
                last_err = retryable_err;
            }
        }
    }
    if rate_limited {
        return Err(AppError::Coded(AppErrorPayload::GithubRateLimit));
    }
    Err(AppError::Network(last_err))
}

pub(super) fn find_geodb_assets(assets: &[GithubAsset]) -> GeoDbReleaseAssets<'_> {
    GeoDbReleaseAssets {
        geoip: assets.iter().find(|a| a.name.eq_ignore_ascii_case(GEOIP_FILENAME)),
        geosite: assets.iter().find(|a| a.name.eq_ignore_ascii_case(GEOSITE_FILENAME)),
    }
}

pub(crate) fn is_valid_sha256_hex(candidate: &str) -> bool {
    candidate.len() == SHA256_HEX_LEN && candidate.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn parse_iso_date_prefix(published: &str) -> Option<&str> {
    let date = published.split('T').next().unwrap_or(published).trim();
    let bytes = date.as_bytes();
    if bytes.len() != ISO_DATE_LEN || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let valid_digits = bytes
        .iter()
        .enumerate()
        .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit());
    valid_digits.then_some(date)
}

pub(crate) fn parse_github_asset_sha256(asset: &GithubAsset) -> Option<String> {
    let raw = asset.digest.as_deref()?.trim();
    let hex = raw.strip_prefix(SHA256_PREFIX).unwrap_or(raw).trim();
    is_valid_sha256_hex(hex).then(|| hex.to_ascii_lowercase())
}

pub(super) fn read_geodb_version_stamp(bin_dir: &Path) -> Option<String> {
    fs::read_to_string(bin_dir.join(GEODB_VERSION_STAMP))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub(crate) fn compute_geodb_release_stamp(
    rel: &GithubRelease,
    geoip_asset: &GithubAsset,
    geosite_asset: &GithubAsset,
) -> Option<String> {
    if let (Some(geoip_sha), Some(geosite_sha)) = (
        parse_github_asset_sha256(geoip_asset),
        parse_github_asset_sha256(geosite_asset),
    ) {
        return Some(format!("{SHA256_PREFIX}{geoip_sha}+{geosite_sha}"));
    }
    if let Some(published) = rel.published_at.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return Some(published.to_string());
    }
    let tag = rel.tag_name.trim();
    if !tag.is_empty() && !tag.eq_ignore_ascii_case(LATEST_TAG) {
        return Some(tag.to_string());
    }
    None
}

pub(crate) fn format_geodb_display_version(rel: &GithubRelease) -> String {
    let tag = rel.tag_name.trim();
    if !tag.eq_ignore_ascii_case(LATEST_TAG) {
        return tag.to_string();
    }
    if let Some(published) = rel.published_at.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(date) = parse_iso_date_prefix(published) {
            return date.to_string();
        }
    }
    if let Some(name) = rel
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case(LATEST_TAG))
    {
        return name.to_string();
    }
    tag.to_string()
}

pub(crate) fn inspect_geodb_install_state(bin_dir: &Path) -> GeoDbInstallState {
    let geoip = bin_dir.join(GEOIP_FILENAME);
    let geosite = bin_dir.join(GEOSITE_FILENAME);
    match (geoip.is_file(), geosite.is_file()) {
        (true, true) => {
            let total_bytes = fs::metadata(&geoip).map(|m| m.len()).unwrap_or(0)
                + fs::metadata(&geosite).map(|m| m.len()).unwrap_or(0);
            GeoDbInstallState::Installed { total_bytes }
        }
        (true, false) | (false, true) => GeoDbInstallState::Partial,
        (false, false) => GeoDbInstallState::Missing,
    }
}

pub(crate) fn is_geodb_update_available(
    bin_dir: &Path,
    install_state: GeoDbInstallState,
    installed_stamp: Option<&str>,
    latest_stamp: Option<&str>,
) -> bool {
    if !matches!(install_state, GeoDbInstallState::Installed { .. }) {
        return true;
    }
    let effective_installed = installed_stamp
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case(LATEST_TAG));
    match (effective_installed, latest_stamp) {
        (Some(inst), Some(latest)) => !inst.eq_ignore_ascii_case(latest),
        _ => is_stampless_geodb_older_than(bin_dir, STAMPLESS_GEODB_MAX_AGE),
    }
}

pub(super) fn build_http_client(proxy_port: Option<u16>, total_timeout: Duration) -> AppResult<reqwest::Client> {
    let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() > MAX_REDIRECTS {
            return attempt.error("Too many HTTP redirects (max 10)");
        }
        if attempt.url().scheme() != "https" {
            let bad_scheme = attempt.url().scheme().to_string();
            return attempt.error(format!("Blocked insecure redirect to '{bad_scheme}'"));
        }
        attempt.follow()
    });

    let mut builder = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .connect_timeout(HTTP_CONNECT_TIMEOUT)
        .timeout(total_timeout)
        .redirect(redirect_policy);

    if let Some(port) = proxy_port {
        let proxy_url = format!("http://127.0.0.1:{port}");
        let proxy = reqwest::Proxy::all(&proxy_url)
            .map_err(|e| AppError::Network(format!("Invalid local proxy '{proxy_url}': {e}")))?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }

    builder
        .build()
        .map_err(|e| AppError::Network(format!("Failed to build HTTP client: {e}")))
}

pub(crate) fn validate_github_url(url: &str) -> AppResult<()> {
    let trimmed = url.trim();
    if ALLOWED_DOWNLOAD_ORIGINS
        .iter()
        .any(|origin| trimmed.starts_with(origin))
    {
        return Ok(());
    }
    Err(AppError::Validation(format!(
        "Rejected untrusted download URL: '{trimmed}'"
    )))
}

pub(super) async fn fetch_github_release(api_url: &str, active_proxy_port: Option<u16>) -> AppResult<GithubRelease> {
    validate_github_url(api_url)?;
    fetch_with_proxy_fallback(active_proxy_port, GITHUB_API_TIMEOUT, |client| async move {
        let resp = match client.get(api_url).header(ACCEPT, GITHUB_API_ACCEPT).send().await {
            Ok(resp) => resp,
            Err(e) => {
                return Ok(ProxyAttemptOutcome::RetryableError(format!(
                    "Failed to connect to GitHub API: {e}"
                )))
            }
        };
        if resp.status().is_success() {
            let rel = resp
                .json::<GithubRelease>()
                .await
                .map_err(|e| AppError::Network(format!("Failed to parse GitHub API response: {e}")))?;
            return Ok(ProxyAttemptOutcome::Done(rel));
        }
        let status = resp.status();
        if status == StatusCode::FORBIDDEN {
            return Ok(ProxyAttemptOutcome::RateLimited);
        }
        Ok(ProxyAttemptOutcome::RetryableError(format!(
            "GitHub API returned HTTP {status}"
        )))
    })
    .await
}

pub(super) async fn fetch_text_small(url: &str, active_proxy_port: Option<u16>) -> AppResult<String> {
    validate_github_url(url)?;
    fetch_with_proxy_fallback(active_proxy_port, GITHUB_API_TIMEOUT, |client| async move {
        match client.get(url).send().await {
            Ok(r) if r.status().is_success() => {
                let text = r
                    .text()
                    .await
                    .map_err(|e| AppError::Network(format!("Failed to read checksum body: {e}")))?;
                Ok(ProxyAttemptOutcome::Done(text))
            }
            Ok(r) => Ok(ProxyAttemptOutcome::RetryableError(format!(
                "HTTP {} fetching SHA-256 checksum",
                r.status()
            ))),
            Err(e) => Ok(ProxyAttemptOutcome::RetryableError(format!(
                "Network error fetching SHA-256 checksum: {e}"
            ))),
        }
    })
    .await
}

pub fn normalize_version_str(raw: &str) -> String {
    raw.trim().trim_start_matches('v').trim_start_matches('V').to_string()
}

pub fn is_newer_version(installed: Option<&str>, latest: Option<&str>) -> bool {
    let Some(latest_raw) = latest.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let Some(inst_raw) = installed.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let inst_norm = normalize_version_str(inst_raw);
    let latest_norm = normalize_version_str(latest_raw);
    match (parse_semver_triple(&inst_norm), parse_semver_triple(&latest_norm)) {
        (Some(a), Some(b)) => b > a,
        _ => !inst_norm.eq_ignore_ascii_case(&latest_norm),
    }
}

pub(crate) fn select_mihomo_windows_asset<'a>(tag: &str, assets: &'a [GithubAsset]) -> Option<&'a GithubAsset> {
    let preferred = [
        format!("mihomo-windows-amd64-{tag}.zip"),
        format!("mihomo-windows-amd64-v1-{tag}.zip"),
        format!("mihomo-windows-amd64-compatible-{tag}.zip"),
    ];
    for name in &preferred {
        if let Some(a) = assets.iter().find(|a| a.name.eq_ignore_ascii_case(name)) {
            return Some(a);
        }
    }

    assets.iter().find(|a| {
        let lower = a.name.to_ascii_lowercase();
        lower.starts_with("mihomo-windows-amd64-") && lower.ends_with(".zip") && !lower.contains("-go12")
    })
}

pub(crate) fn select_proxifyre_windows_asset<'a>(
    assets: &'a [GithubAsset],
    preference: ProxiFyreInstallerPreference,
) -> ProxiFyreReleaseAssets<'a> {
    let is_msi = |name: &str| {
        let l = name.to_ascii_lowercase();
        l.contains("win-x64") && l.ends_with(".msi")
    };
    let is_setup = |name: &str| {
        let l = name.to_ascii_lowercase();
        l.contains("win-x64") && l.ends_with("-setup.exe")
    };

    let installer = match preference {
        ProxiFyreInstallerPreference::PreferMsiUpgrade => assets
            .iter()
            .find(|a| is_msi(&a.name))
            .or_else(|| assets.iter().find(|a| is_setup(&a.name))),
        ProxiFyreInstallerPreference::PreferSetupExe => assets
            .iter()
            .find(|a| is_setup(&a.name))
            .or_else(|| assets.iter().find(|a| is_msi(&a.name))),
    };

    let checksum = installer.and_then(|asset| {
        let expected_sha_name = format!("{}.sha256", asset.name);
        let expected_shasum_name = format!("{}.sha256sum", asset.name);
        assets.iter().find(|a| {
            a.name.eq_ignore_ascii_case(&expected_sha_name) || a.name.eq_ignore_ascii_case(&expected_shasum_name)
        })
    });

    ProxiFyreReleaseAssets { installer, checksum }
}

pub(crate) fn find_asset_checksum_file<'a>(
    asset: &GithubAsset,
    assets: &'a [GithubAsset],
) -> Option<ChecksumAsset<'a>> {
    let sha256_name = format!("{}.sha256", asset.name);
    let sha256sum_name = format!("{}.sha256sum", asset.name);
    if let Some(sidecar) = assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(&sha256_name) || a.name.eq_ignore_ascii_case(&sha256sum_name))
    {
        return Some(ChecksumAsset {
            asset: sidecar,
            kind: ChecksumFileKind::DedicatedSidecar,
        });
    }

    assets
        .iter()
        .find(|a| {
            matches!(
                a.name.to_ascii_lowercase().as_str(),
                "sha256sums" | "sha256sums.txt" | "sha256sum.txt" | "checksums.txt" | "checksums.sha256"
            )
        })
        .map(|manifest| ChecksumAsset {
            asset: manifest,
            kind: ChecksumFileKind::MultiEntryManifest,
        })
}

pub(crate) fn parse_sha256_text(raw: &str) -> Option<String> {
    raw.split_whitespace()
        .map(|token| token.trim().trim_start_matches('\u{FEFF}'))
        .find(|clean| is_valid_sha256_hex(clean))
        .map(str::to_ascii_lowercase)
}

pub(crate) fn parse_sha256_for_asset(raw: &str, asset_name: &str, kind: ChecksumFileKind) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim().trim_start_matches('\u{FEFF}');
        if trimmed.is_empty() {
            continue;
        }
        let mentions_asset = trimmed.split_whitespace().any(|tok| {
            let cleaned = tok
                .trim_matches(|c| matches!(c, '*' | '(' | ')' | ':' | '"' | '\''))
                .trim_start_matches("./");
            let leaf = Path::new(cleaned)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(cleaned);
            leaf.eq_ignore_ascii_case(asset_name)
        });
        if mentions_asset {
            if let Some(hex) = parse_sha256_text(trimmed) {
                return Some(hex);
            }
        }
    }

    if kind == ChecksumFileKind::DedicatedSidecar {
        let non_empty_lines: Vec<&str> = raw
            .lines()
            .map(|l| l.trim().trim_start_matches('\u{FEFF}'))
            .filter(|l| !l.is_empty())
            .collect();
        if non_empty_lines.len() == 1 && non_empty_lines[0].split_whitespace().count() == 1 {
            return parse_sha256_text(non_empty_lines[0]);
        }
    }

    None
}

pub(crate) fn is_stampless_geodb_older_than(bin_dir: &Path, max_age: Duration) -> bool {
    let geoip = bin_dir.join(GEOIP_FILENAME);
    let geosite = bin_dir.join(GEOSITE_FILENAME);
    if !geoip.is_file() || !geosite.is_file() {
        return false;
    }
    let now = std::time::SystemTime::now();
    [geoip, geosite].iter().any(|path| {
        fs::metadata(path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|mtime| now.duration_since(mtime).ok())
            .is_some_and(|age| age > max_age)
    })
}
