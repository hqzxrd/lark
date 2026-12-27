//! End-to-end staging, verification, and installation pipelines for `mihomo`, `ProxiFyre`, and GeoDB.

use std::path::{Path, PathBuf};

use lark_core::diagnostics::AppErrorPayload;
use lark_core::models::updater::{ComponentProgressEvent, ComponentUpdateStage, ManagedComponentId};
use tracing::info;

use lark_core::error::{AppError, AppResult};

use super::constants::{
    GEODB_VERSION_STAMP, GEOIP_FILENAME, GEOSITE_FILENAME, GITHUB_API_GEODB, GITHUB_API_MIHOMO, GITHUB_API_PROXIFYRE,
    MIN_GEODB_FILE_BYTES, SHA256_PREFIX,
};
#[cfg(windows)]
use super::constants::{INSTALLER_TIMEOUT_MS, MSI_EXIT_REBOOT_REQUIRED, MSI_EXIT_SUCCESS, MSI_EXIT_USER_CANCELLED};
use super::download::{
    download_file, extract_mihomo_exe_from_zip, replace_file, verify_release_asset_sha256, ChecksumVerifyParams,
    DownloadRequest, DownloadedFile,
};
use super::github::{
    compute_geodb_release_stamp, fetch_github_release, fetch_text_small, find_geodb_assets,
    format_geodb_display_version, normalize_version_str, parse_github_asset_sha256, parse_sha256_text,
    select_mihomo_windows_asset, select_proxifyre_windows_asset, GithubAsset, ProxiFyreInstallerFormat,
    ProxiFyreInstallerPreference, ProxiFyreReleaseAssets,
};

pub struct StagedMihomo {
    pub path: PathBuf,
    pub version: String,
}

pub struct VerifiedProxiFyreInstaller {
    pub path: PathBuf,
    pub format: ProxiFyreInstallerFormat,
    pub version: String,
}

/// Downloads latest `MetaCubeX/mihomo` release and verifies `mihomo -v`.
/// Caller stops running mihomo and atomically swaps [`StagedMihomo::path`] into place.
pub async fn download_and_stage_mihomo<F>(
    downloads_dir: &Path,
    bin_dir: &Path,
    active_proxy_port: Option<u16>,
    mut on_progress: F,
) -> AppResult<StagedMihomo>
where
    F: FnMut(ComponentProgressEvent),
{
    emit_stage(
        &mut on_progress,
        ManagedComponentId::Mihomo,
        ComponentUpdateStage::Checking,
    );

    let rel = fetch_github_release(GITHUB_API_MIHOMO, active_proxy_port).await?;
    let asset = select_mihomo_windows_asset(&rel.tag_name, &rel.assets).ok_or(AppError::Coded(
        AppErrorPayload::ComponentAssetMissing {
            component: ManagedComponentId::Mihomo,
        },
    ))?;

    let zip_path = downloads_dir.join(format!("mihomo-{}.zip", normalize_version_str(&rel.tag_name)));
    let _ = tokio::fs::remove_file(&zip_path).await;
    let downloaded = download_file(
        DownloadRequest {
            url: &asset.browser_download_url,
            dest_path: &zip_path,
            active_proxy_port,
            component: ManagedComponentId::Mihomo,
        },
        &mut on_progress,
    )
    .await?;

    if let Err(err) = verify_release_asset_sha256(ChecksumVerifyParams {
        component: ManagedComponentId::Mihomo,
        asset,
        release_assets: &rel.assets,
        actual_sha: &downloaded.sha256_hex,
        active_proxy_port,
        label: "mihomo archive",
        require_checksum: true,
    })
    .await
    {
        let _ = tokio::fs::remove_file(&zip_path).await;
        return Err(err);
    }

    on_progress(ComponentProgressEvent {
        component: ManagedComponentId::Mihomo,
        stage: ComponentUpdateStage::Verifying,
        downloaded_bytes: asset.size,
        total_bytes: Some(asset.size),
    });

    let staged_exe = bin_dir.join("mihomo.exe.new");
    let _ = tokio::fs::remove_file(&staged_exe).await;

    let zip_for_extract = zip_path.clone();
    let staged_for_extract = staged_exe.clone();
    let extract_res =
        tokio::task::spawn_blocking(move || extract_mihomo_exe_from_zip(&zip_for_extract, &staged_for_extract))
            .await
            .map_err(|e| AppError::Storage(format!("Archive extraction worker failed: {e}")))?;
    let _ = tokio::fs::remove_file(&zip_path).await;
    extract_res?;

    let version = probe_staged_mihomo_version(&staged_exe).await?;
    info!("Staged verified mihomo {version} at '{}'", staged_exe.display());
    Ok(StagedMihomo {
        path: staged_exe,
        version,
    })
}

/// Downloads latest `wiresock/proxifyre` Windows x64 installer (`.msi` when upgrading,
/// `-setup.exe` for fresh install) and verifies its `.sha256` from GitHub.
pub async fn download_and_verify_proxifyre<F>(
    downloads_dir: &Path,
    preference: ProxiFyreInstallerPreference,
    active_proxy_port: Option<u16>,
    mut on_progress: F,
) -> AppResult<VerifiedProxiFyreInstaller>
where
    F: FnMut(ComponentProgressEvent),
{
    emit_stage(
        &mut on_progress,
        ManagedComponentId::Proxifyre,
        ComponentUpdateStage::Checking,
    );

    let rel = fetch_github_release(GITHUB_API_PROXIFYRE, active_proxy_port).await?;
    let ProxiFyreReleaseAssets {
        installer: asset_opt,
        checksum: sha_opt,
    } = select_proxifyre_windows_asset(&rel.assets, preference);
    let asset = asset_opt.ok_or(AppError::Coded(AppErrorPayload::ComponentAssetMissing {
        component: ManagedComponentId::Proxifyre,
    }))?;

    let format = if asset.name.to_ascii_lowercase().ends_with(".msi") {
        ProxiFyreInstallerFormat::Msi
    } else {
        ProxiFyreInstallerFormat::SetupExe
    };
    let safe_name = Path::new(&asset.name)
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| AppError::Validation("Invalid ProxiFyre asset filename".to_string()))?;
    let installer_path = downloads_dir.join(safe_name);
    let _ = tokio::fs::remove_file(&installer_path).await;

    let downloaded = download_file(
        DownloadRequest {
            url: &asset.browser_download_url,
            dest_path: &installer_path,
            active_proxy_port,
            component: ManagedComponentId::Proxifyre,
        },
        &mut on_progress,
    )
    .await?;

    on_progress(ComponentProgressEvent {
        component: ManagedComponentId::Proxifyre,
        stage: ComponentUpdateStage::Verifying,
        downloaded_bytes: asset.size,
        total_bytes: Some(asset.size),
    });

    verify_proxifyre_checksum(
        asset,
        sha_opt,
        &downloaded.sha256_hex,
        &installer_path,
        active_proxy_port,
    )
    .await?;
    info!("Verified ProxiFyre installer SHA-256 ({})", downloaded.sha256_hex);

    Ok(VerifiedProxiFyreInstaller {
        path: installer_path,
        format,
        version: normalize_version_str(&rel.tag_name),
    })
}

/// Runs a downloaded ProxiFyre `.msi` (via `<System32>\msiexec.exe /i ... /passive /norestart`) or
/// `-setup.exe` with Windows UAC elevation and waits cleanly for completion.
#[cfg(windows)]
pub fn run_elevated_proxifyre_installer(installer_path: &Path, format: ProxiFyreInstallerFormat) -> AppResult<()> {
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    use crate::infra::win32::process_exec::{
        run_elevated_shell_execute, system32_dir, ElevatedExecOutcome, ElevatedExecSpec,
    };
    use crate::infra::win32::strings::strip_extended_prefix;

    if !installer_path.is_absolute() {
        return Err(AppError::Validation(
            "ProxiFyre installer path must be absolute".to_string(),
        ));
    }

    let sys32 = system32_dir()?;
    let (file, params) = match format {
        ProxiFyreInstallerFormat::Msi => {
            let raw_str = installer_path
                .to_str()
                .ok_or_else(|| AppError::Storage("Invalid ProxiFyre installer path".to_string()))?;
            let clean_path = strip_extended_prefix(raw_str);
            if clean_path.contains('"') {
                return Err(AppError::Validation(
                    "ProxiFyre installer path contains forbidden characters".to_string(),
                ));
            }
            (
                sys32.join("msiexec.exe"),
                Some(format!("/i \"{clean_path}\" /passive /norestart")),
            )
        }
        ProxiFyreInstallerFormat::SetupExe => (installer_path.to_path_buf(), None),
    };

    let outcome = run_elevated_shell_execute(ElevatedExecSpec {
        file: &file,
        params: params.as_deref(),
        directory: Some(&sys32),
        show_cmd: SW_SHOWNORMAL.0,
        timeout_ms: INSTALLER_TIMEOUT_MS,
        terminate_on_timeout: true,
    })
    .map_err(|e| AppError::Interceptor(format!("Failed to launch ProxiFyre installer: {e}")))?;

    match outcome {
        ElevatedExecOutcome::Exited(code) if code == MSI_EXIT_SUCCESS || code == MSI_EXIT_REBOOT_REQUIRED => Ok(()),
        ElevatedExecOutcome::Exited(code) if code == MSI_EXIT_USER_CANCELLED => {
            Err(AppError::Coded(AppErrorPayload::InstallerCancelled {
                uac_rejected: false,
            }))
        }
        ElevatedExecOutcome::Exited(exit_code) => {
            Err(AppError::Coded(AppErrorPayload::InstallerExitCode { exit_code }))
        }
        ElevatedExecOutcome::Cancelled => Err(AppError::Coded(AppErrorPayload::InstallerCancelled {
            uac_rejected: true,
        })),
        ElevatedExecOutcome::TimedOut { still_running } => {
            Err(AppError::Coded(AppErrorPayload::InstallerTimedOut { still_running }))
        }
    }
}

/// Downloads latest `geoip.metadb` and `geosite.dat` from `MetaCubeX/meta-rules-dat`
/// and atomically installs them into `bin_dir`.
pub async fn download_and_install_geodb<F>(
    downloads_dir: &Path,
    bin_dir: &Path,
    active_proxy_port: Option<u16>,
    mut on_progress: F,
) -> AppResult<String>
where
    F: FnMut(ComponentProgressEvent),
{
    emit_stage(
        &mut on_progress,
        ManagedComponentId::Geodb,
        ComponentUpdateStage::Checking,
    );

    let rel = fetch_github_release(GITHUB_API_GEODB, active_proxy_port).await?;
    let assets = find_geodb_assets(&rel.assets);
    let geoip_asset = assets
        .geoip
        .ok_or(AppError::Coded(AppErrorPayload::ComponentAssetMissing {
            component: ManagedComponentId::Geodb,
        }))?;
    let geosite_asset = assets
        .geosite
        .ok_or(AppError::Coded(AppErrorPayload::ComponentAssetMissing {
            component: ManagedComponentId::Geodb,
        }))?;

    let tmp_geoip = downloads_dir.join(format!("{GEOIP_FILENAME}.tmp"));
    let tmp_geosite = downloads_dir.join(format!("{GEOSITE_FILENAME}.tmp"));
    let _ = tokio::fs::remove_file(&tmp_geoip).await;
    let _ = tokio::fs::remove_file(&tmp_geosite).await;

    let geoip_file = download_and_verify_geodb_asset(
        geoip_asset,
        &rel.assets,
        &tmp_geoip,
        GEOIP_FILENAME,
        active_proxy_port,
        &mut on_progress,
    )
    .await?;

    let geosite_file = match download_and_verify_geodb_asset(
        geosite_asset,
        &rel.assets,
        &tmp_geosite,
        GEOSITE_FILENAME,
        active_proxy_port,
        &mut on_progress,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            let _ = tokio::fs::remove_file(&tmp_geoip).await;
            return Err(err);
        }
    };

    let total_bytes = geoip_file.bytes + geosite_file.bytes;
    on_progress(ComponentProgressEvent {
        component: ManagedComponentId::Geodb,
        stage: ComponentUpdateStage::Installing,
        downloaded_bytes: total_bytes,
        total_bytes: Some(total_bytes),
    });

    tokio::fs::create_dir_all(bin_dir)
        .await
        .map_err(|e| AppError::Storage(format!("Failed to create bin directory: {e}")))?;

    commit_geodb_files(&tmp_geoip, &tmp_geosite, bin_dir).await?;

    let stamp = compute_geodb_release_stamp(&rel, geoip_asset, geosite_asset)
        .unwrap_or_else(|| format!("{SHA256_PREFIX}{}+{}", geoip_file.sha256_hex, geosite_file.sha256_hex));
    let _ = tokio::fs::write(bin_dir.join(GEODB_VERSION_STAMP), stamp.as_bytes()).await;
    let display_version = format_geodb_display_version(&rel);
    info!("Updated GeoDB databases to release {display_version} (stamp: {stamp})");
    Ok(display_version)
}

async fn probe_staged_mihomo_version(staged_exe: &Path) -> AppResult<String> {
    let staged_for_probe = staged_exe.to_path_buf();
    let probed = tokio::task::spawn_blocking(move || crate::infra::mihomo::probe_version(&staged_for_probe))
        .await
        .map_err(|e| AppError::Mihomo(format!("mihomo -v probe worker failed: {e}")))?;

    match probed {
        Ok(probed) if probed.meets_min_version => Ok(probed.version),
        Ok(probed) => {
            let _ = tokio::fs::remove_file(staged_exe).await;
            Err(AppError::Coded(AppErrorPayload::MihomoVersionTooOld {
                version: probed.version,
            }))
        }
        Err(e) => {
            let _ = tokio::fs::remove_file(staged_exe).await;
            Err(AppError::Mihomo(format!(
                "Downloaded mihomo.exe failed startup probe: {e}"
            )))
        }
    }
}

async fn verify_proxifyre_checksum(
    asset: &GithubAsset,
    sha_opt: Option<&GithubAsset>,
    actual_sha: &str,
    installer_path: &Path,
    active_proxy_port: Option<u16>,
) -> AppResult<()> {
    let expected_sha = if let Some(digest_sha) = parse_github_asset_sha256(asset) {
        digest_sha
    } else if let Some(sha_asset) = sha_opt {
        let sha_txt = match fetch_text_small(&sha_asset.browser_download_url, active_proxy_port).await {
            Ok(txt) => txt,
            Err(err) => {
                let _ = tokio::fs::remove_file(installer_path).await;
                return Err(err);
            }
        };
        match parse_sha256_text(&sha_txt) {
            Some(hex) => hex,
            None => {
                let _ = tokio::fs::remove_file(installer_path).await;
                return Err(AppError::Validation(
                    "Failed to parse ProxiFyre SHA-256 checksum".to_string(),
                ));
            }
        }
    } else {
        let _ = tokio::fs::remove_file(installer_path).await;
        return Err(AppError::Coded(AppErrorPayload::UpdaterChecksumMissing {
            component: ManagedComponentId::Proxifyre,
        }));
    };

    if !actual_sha.eq_ignore_ascii_case(&expected_sha) {
        let _ = tokio::fs::remove_file(installer_path).await;
        return Err(AppError::Coded(AppErrorPayload::UpdaterChecksumMismatch {
            component: ManagedComponentId::Proxifyre,
        }));
    }
    Ok(())
}

async fn download_and_verify_geodb_asset<F>(
    asset: &GithubAsset,
    release_assets: &[GithubAsset],
    tmp_path: &Path,
    label: &str,
    active_proxy_port: Option<u16>,
    on_progress: &mut F,
) -> AppResult<DownloadedFile>
where
    F: FnMut(ComponentProgressEvent),
{
    let downloaded = download_file(
        DownloadRequest {
            url: &asset.browser_download_url,
            dest_path: tmp_path,
            active_proxy_port,
            component: ManagedComponentId::Geodb,
        },
        on_progress,
    )
    .await?;
    if downloaded.bytes < MIN_GEODB_FILE_BYTES {
        let _ = tokio::fs::remove_file(tmp_path).await;
        return Err(AppError::Validation(format!(
            "Downloaded {label} is too small or corrupt"
        )));
    }
    if let Err(err) = verify_release_asset_sha256(ChecksumVerifyParams {
        component: ManagedComponentId::Geodb,
        asset,
        release_assets,
        actual_sha: &downloaded.sha256_hex,
        active_proxy_port,
        label,
        require_checksum: false,
    })
    .await
    {
        let _ = tokio::fs::remove_file(tmp_path).await;
        return Err(err);
    }
    Ok(downloaded)
}

async fn commit_geodb_files(tmp_geoip: &Path, tmp_geosite: &Path, bin_dir: &Path) -> AppResult<()> {
    let src_ip = tmp_geoip.to_path_buf();
    let dst_ip = bin_dir.join(GEOIP_FILENAME);
    let src_site = tmp_geosite.to_path_buf();
    let dst_site = bin_dir.join(GEOSITE_FILENAME);

    tokio::task::spawn_blocking(move || -> AppResult<()> {
        if let Err(e) = replace_file(&src_ip, &dst_ip) {
            let _ = std::fs::remove_file(&src_ip);
            let _ = std::fs::remove_file(&src_site);
            return Err(e);
        }
        if let Err(e) = replace_file(&src_site, &dst_site) {
            let _ = std::fs::remove_file(&src_site);
            return Err(e);
        }
        Ok(())
    })
    .await
    .map_err(|e| AppError::Storage(format!("GeoDB install worker failed: {e}")))?
}

fn emit_stage<F>(on_progress: &mut F, component: ManagedComponentId, stage: ComponentUpdateStage)
where
    F: FnMut(ComponentProgressEvent),
{
    on_progress(ComponentProgressEvent {
        component,
        stage,
        downloaded_bytes: 0,
        total_bytes: None,
    });
}
