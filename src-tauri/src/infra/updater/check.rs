//! Checks installed `mihomo`, `ProxiFyre`, and GeoDB versions against upstream GitHub Releases.

use std::path::{Path, PathBuf};

use lark_core::diagnostics::AppErrorPayload;
use lark_core::models::updater::{ComponentVersionInfo, ComponentsCheckReport, ManagedComponentId};

use lark_core::error::AppResult;

use super::constants::{GEOIP_FILENAME, GEOSITE_FILENAME, GITHUB_API_GEODB, GITHUB_API_MIHOMO, GITHUB_API_PROXIFYRE};
use super::github::{
    compute_geodb_release_stamp, fetch_github_release, find_asset_checksum_file, find_geodb_assets,
    format_geodb_display_version, inspect_geodb_install_state, is_geodb_update_available, is_newer_version,
    normalize_version_str, read_geodb_version_stamp, select_mihomo_windows_asset, select_proxifyre_windows_asset,
    GithubRelease, ProxiFyreInstallerPreference, ProxiFyreReleaseAssets,
};

/// Checks GitHub Releases for latest `mihomo`, `ProxiFyre`, and `meta-rules-dat` versions
/// without mutating anything on disk.
pub async fn check_component_updates(
    installed_mihomo: Option<String>,
    installed_proxifyre: Option<String>,
    proxifyre_ready_for_msi: bool,
    bin_dir: PathBuf,
    active_proxy_port: Option<u16>,
) -> ComponentsCheckReport {
    let preference = if proxifyre_ready_for_msi {
        ProxiFyreInstallerPreference::PreferMsiUpgrade
    } else {
        ProxiFyreInstallerPreference::PreferSetupExe
    };
    let (mihomo_res, proxifyre_res, geodb_res) = tokio::join!(
        fetch_github_release(GITHUB_API_MIHOMO, active_proxy_port),
        fetch_github_release(GITHUB_API_PROXIFYRE, active_proxy_port),
        fetch_github_release(GITHUB_API_GEODB, active_proxy_port),
    );

    let geodb_info = tokio::task::spawn_blocking(move || build_geodb_version_info(&bin_dir, geodb_res))
        .await
        .unwrap_or_else(|e| {
            build_error_info(
                ManagedComponentId::Geodb,
                None,
                None,
                AppErrorPayload::Technical {
                    category: lark_core::diagnostics::ErrorCategory::Storage,
                    detail: format!("GeoDB check worker failed: {e}"),
                },
            )
        });

    ComponentsCheckReport {
        mihomo: build_mihomo_version_info(installed_mihomo, mihomo_res),
        proxifyre: build_proxifyre_version_info(installed_proxifyre, preference, proxifyre_res),
        geodb: geodb_info,
    }
}

fn build_error_info(
    id: ManagedComponentId,
    installed_version: Option<String>,
    geodb_state: Option<lark_core::models::updater::GeoDbInstallStateDto>,
    error: AppErrorPayload,
) -> ComponentVersionInfo {
    ComponentVersionInfo {
        id,
        installed_version,
        geodb_state,
        latest_version: None,
        update_available: false,
        asset_name: None,
        asset_size_bytes: None,
        download_url: None,
        sha256_url: None,
        release_url: None,
        error: Some(error),
    }
}

fn build_mihomo_version_info(installed_mihomo: Option<String>, res: AppResult<GithubRelease>) -> ComponentVersionInfo {
    let rel = match res {
        Ok(rel) => rel,
        Err(e) => return build_error_info(ManagedComponentId::Mihomo, installed_mihomo, None, e.to_payload()),
    };
    let latest = normalize_version_str(&rel.tag_name);
    let asset = select_mihomo_windows_asset(&rel.tag_name, &rel.assets);
    let sha_url = asset
        .and_then(|a| find_asset_checksum_file(a, &rel.assets))
        .map(|checksum| checksum.asset.browser_download_url.clone());
    let update_available = is_newer_version(installed_mihomo.as_deref(), Some(&latest));
    ComponentVersionInfo {
        id: ManagedComponentId::Mihomo,
        installed_version: installed_mihomo,
        geodb_state: None,
        latest_version: Some(latest),
        update_available,
        asset_name: asset.map(|a| a.name.clone()),
        asset_size_bytes: asset.map(|a| a.size),
        download_url: asset.map(|a| a.browser_download_url.clone()),
        sha256_url: sha_url,
        release_url: rel.html_url,
        error: asset.is_none().then_some(AppErrorPayload::ComponentAssetMissing {
            component: ManagedComponentId::Mihomo,
        }),
    }
}

fn build_proxifyre_version_info(
    installed_proxifyre: Option<String>,
    preference: ProxiFyreInstallerPreference,
    res: AppResult<GithubRelease>,
) -> ComponentVersionInfo {
    let rel = match res {
        Ok(rel) => rel,
        Err(e) => return build_error_info(ManagedComponentId::Proxifyre, installed_proxifyre, None, e.to_payload()),
    };
    let latest = normalize_version_str(&rel.tag_name);
    let ProxiFyreReleaseAssets { installer, checksum } = select_proxifyre_windows_asset(&rel.assets, preference);
    let update_available = is_newer_version(installed_proxifyre.as_deref(), Some(&latest));
    ComponentVersionInfo {
        id: ManagedComponentId::Proxifyre,
        installed_version: installed_proxifyre,
        geodb_state: None,
        latest_version: Some(latest),
        update_available,
        asset_name: installer.map(|a| a.name.clone()),
        asset_size_bytes: installer.map(|a| a.size),
        download_url: installer.map(|a| a.browser_download_url.clone()),
        sha256_url: checksum.map(|a| a.browser_download_url.clone()),
        release_url: rel.html_url,
        error: installer.is_none().then_some(AppErrorPayload::ComponentAssetMissing {
            component: ManagedComponentId::Proxifyre,
        }),
    }
}

fn build_geodb_version_info(bin_dir: &Path, res: AppResult<GithubRelease>) -> ComponentVersionInfo {
    let install_state = inspect_geodb_install_state(bin_dir);
    let geodb_dto = install_state.to_dto();
    let installed_geodb_stamp = read_geodb_version_stamp(bin_dir);
    let rel = match res {
        Ok(rel) => rel,
        Err(e) => return build_error_info(ManagedComponentId::Geodb, None, Some(geodb_dto), e.to_payload()),
    };
    let assets = find_geodb_assets(&rel.assets);
    let total_size = match (assets.geoip, assets.geosite) {
        (Some(a), Some(b)) => Some(a.size + b.size),
        _ => None,
    };
    let latest_stamp = match (assets.geoip, assets.geosite) {
        (Some(a), Some(b)) => compute_geodb_release_stamp(&rel, a, b),
        _ => None,
    };
    let display_version = format_geodb_display_version(&rel);
    let update_available = is_geodb_update_available(
        bin_dir,
        install_state,
        installed_geodb_stamp.as_deref(),
        latest_stamp.as_deref(),
    );
    ComponentVersionInfo {
        id: ManagedComponentId::Geodb,
        installed_version: None,
        geodb_state: Some(geodb_dto),
        latest_version: Some(display_version),
        update_available,
        asset_name: Some(format!("{GEOIP_FILENAME} + {GEOSITE_FILENAME}")),
        asset_size_bytes: total_size,
        download_url: assets.geoip.map(|a| a.browser_download_url.clone()),
        sha256_url: assets.geosite.map(|a| a.browser_download_url.clone()),
        release_url: rel.html_url,
        error: (assets.geoip.is_none() || assets.geosite.is_none()).then_some(AppErrorPayload::ComponentAssetMissing {
            component: ManagedComponentId::Geodb,
        }),
    }
}
