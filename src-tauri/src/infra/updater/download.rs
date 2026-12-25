//! Streaming release asset downloads with progress callbacks, SHA-256 verification, zip extraction,
//! and retry-safe binary replacement.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use lark_core::diagnostics::AppErrorPayload;
use lark_core::models::updater::{ComponentProgressEvent, ComponentUpdateStage, ManagedComponentId};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tracing::info;

use lark_core::error::{AppError, AppResult};

use super::constants::{
    DOWNLOAD_TIMEOUT, FILE_REPLACE_RETRY_INTERVAL, FILE_REPLACE_RETRY_TIMEOUT, MAX_DOWNLOAD_BYTES,
    MAX_EXTRACTED_EXE_BYTES, PROGRESS_THROTTLE_BYTES,
};
use super::github::{
    build_http_client, fetch_text_small, find_asset_checksum_file, parse_github_asset_sha256, parse_sha256_for_asset,
    proxy_attempts, validate_github_url, GithubAsset, ProxyAttemptOutcome,
};

struct DownloadedFile {
    bytes: u64,
    sha256_hex: String,
}

/// Parameters for `verify_release_asset_sha256`.
pub(crate) struct ChecksumVerifyParams<'a> {
    pub(crate) component: ManagedComponentId,
    pub(crate) asset: &'a GithubAsset,
    pub(crate) release_assets: &'a [GithubAsset],
    pub(crate) actual_sha: &'a str,
    pub(crate) active_proxy_port: Option<u16>,
    pub(crate) label: &'a str,
    pub(crate) require_checksum: bool,
}

/// Parameters for `download_file_with_progress`.
pub(crate) struct DownloadRequest<'a> {
    pub(crate) url: &'a str,
    pub(crate) dest_path: &'a Path,
    pub(crate) active_proxy_port: Option<u16>,
    pub(crate) component: ManagedComponentId,
}

/// Downloads a URL to `dest_path` streaming chunks asynchronously, computing SHA-256 on the fly
/// and emitting throttled progress updates.
pub(super) async fn download_file_with_progress<F>(
    req: DownloadRequest<'_>,
    mut on_progress: F,
) -> AppResult<(u64, String)>
where
    F: FnMut(ComponentProgressEvent),
{
    validate_github_url(req.url)?;

    if let Some(parent) = req.dest_path.parent() {
        tokio::fs::create_dir_all(parent).await.map_err(|e| {
            AppError::Storage(format!(
                "Failed to create download directory '{}': {e}",
                parent.display()
            ))
        })?;
    }

    let mut last_err = String::new();
    for proxy_opt in proxy_attempts(req.active_proxy_port) {
        let client = build_http_client(proxy_opt, DOWNLOAD_TIMEOUT)?;
        let resp = match client.get(req.url).send().await {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                last_err = format!("Download failed (HTTP {})", r.status());
                continue;
            }
            Err(e) => {
                last_err = format!("Network error during download: {e}");
                continue;
            }
        };

        match stream_response_to_file(resp, &req, &mut on_progress).await? {
            ProxyAttemptOutcome::Done(done) => return Ok((done.bytes, done.sha256_hex)),
            ProxyAttemptOutcome::RateLimited => return Err(AppError::Coded(AppErrorPayload::GithubRateLimit)),
            ProxyAttemptOutcome::RetryableError(retryable_err) => last_err = retryable_err,
        }
    }

    Err(AppError::Network(last_err))
}

/// Safely extracts the single `mihomo*.exe` executable from a GitHub release `.zip` archive
/// into `output_exe_path`, enforcing size limits and rejecting path traversal entries.
pub fn extract_mihomo_exe_from_zip(zip_path: &Path, output_exe_path: &Path) -> AppResult<()> {
    let file = File::open(zip_path)
        .map_err(|e| AppError::Storage(format!("Failed to open archive '{}': {e}", zip_path.display())))?;
    let mut archive =
        zip::ZipArchive::new(file).map_err(|e| AppError::Storage(format!("Corrupt mihomo ZIP archive: {e}")))?;

    let idx = find_mihomo_zip_entry(&mut archive)?;
    let mut entry = archive
        .by_index(idx)
        .map_err(|e| AppError::Storage(format!("Failed to extract mihomo.exe: {e}")))?;

    if let Some(parent) = output_exe_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| AppError::Storage(format!("Failed to create directory '{}': {e}", parent.display())))?;
    }

    let mut out = File::create(output_exe_path)
        .map_err(|e| AppError::Storage(format!("Failed to create '{}': {e}", output_exe_path.display())))?;

    let mut limited = (&mut entry).take(MAX_EXTRACTED_EXE_BYTES + 1);
    let copied = std::io::copy(&mut limited, &mut out)
        .map_err(|e| AppError::Storage(format!("Failed to decompress mihomo.exe: {e}")))?;
    if copied == 0 || copied > MAX_EXTRACTED_EXE_BYTES {
        drop(out);
        let _ = fs::remove_file(output_exe_path);
        return Err(AppError::Validation(
            "Extracted mihomo.exe size is out of allowed bounds".to_string(),
        ));
    }

    out.sync_all()
        .map_err(|e| AppError::Storage(format!("Failed to flush mihomo.exe: {e}")))?;
    Ok(())
}

/// Replaces `dst` with `src` safely without ever leaving `dst` deleted if replacement fails.
pub fn replace_file_with_retry(src: &Path, dst: &Path) -> AppResult<()> {
    let deadline = std::time::Instant::now() + FILE_REPLACE_RETRY_TIMEOUT;
    let mut last_err: Option<String> = None;

    while std::time::Instant::now() < deadline {
        if try_move_file_replace(src, dst) {
            return Ok(());
        }
        match try_backup_swap(src, dst) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e.to_string());
                std::thread::sleep(FILE_REPLACE_RETRY_INTERVAL);
            }
        }
    }

    Err(AppError::Storage(format!(
        "Failed to replace '{}': {}",
        dst.display(),
        last_err.as_deref().unwrap_or("file is locked")
    )))
}

pub(crate) async fn verify_release_asset_sha256(params: ChecksumVerifyParams<'_>) -> AppResult<()> {
    if let Some(expected_sha) = parse_github_asset_sha256(params.asset) {
        ensure_sha_eq(params.component, params.actual_sha, &expected_sha)?;
        info!(
            "Verified {} SHA-256 via release digest ({})",
            params.label, params.actual_sha
        );
        return Ok(());
    }

    if let Some(checksum) = find_asset_checksum_file(params.asset, params.release_assets) {
        let sha_txt = fetch_text_small(&checksum.asset.browser_download_url, params.active_proxy_port).await?;
        let expected_sha = parse_sha256_for_asset(&sha_txt, &params.asset.name, checksum.kind).ok_or_else(|| {
            AppError::Validation(format!(
                "Failed to parse SHA-256 for {} from '{}'",
                params.label, checksum.asset.name
            ))
        })?;
        ensure_sha_eq(params.component, params.actual_sha, &expected_sha)?;
        info!(
            "Verified {} SHA-256 via '{}' ({})",
            params.label, checksum.asset.name, params.actual_sha
        );
        return Ok(());
    }

    if params.asset.digest.as_deref().is_some_and(|d| !d.trim().is_empty()) {
        return Err(AppError::Validation(format!(
            "Unsupported or malformed GitHub digest format for {}",
            params.label
        )));
    }

    if params.require_checksum {
        return Err(AppError::Coded(AppErrorPayload::UpdaterChecksumMissing {
            component: params.component,
        }));
    }

    tracing::warn!(
        "Release for {} did not publish a SHA-256 digest or checksum asset",
        params.label
    );
    Ok(())
}

async fn stream_response_to_file<F>(
    mut resp: reqwest::Response,
    req: &DownloadRequest<'_>,
    on_progress: &mut F,
) -> AppResult<ProxyAttemptOutcome<DownloadedFile>>
where
    F: FnMut(ComponentProgressEvent),
{
    let total_bytes = resp.content_length();
    if let Some(total) = total_bytes {
        if total > MAX_DOWNLOAD_BYTES {
            return Err(AppError::Validation(format!(
                "Download too large ({} MB, max {} MB)",
                total / (1024 * 1024),
                MAX_DOWNLOAD_BYTES / (1024 * 1024)
            )));
        }
    }

    let mut file = tokio::fs::File::create(req.dest_path)
        .await
        .map_err(|e| AppError::Storage(format!("Failed to create '{}': {e}", req.dest_path.display())))?;
    let mut hasher = Sha256::new();
    let mut downloaded: u64 = 0;
    let mut last_reported: u64 = 0;

    on_progress(ComponentProgressEvent {
        component: req.component,
        stage: ComponentUpdateStage::Downloading,
        downloaded_bytes: 0,
        total_bytes,
    });

    let mut chunk_err: Option<String> = None;
    loop {
        let next = match resp.chunk().await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => break,
            Err(e) => {
                chunk_err = Some(format!("Download connection interrupted: {e}"));
                break;
            }
        };
        downloaded = downloaded.saturating_add(next.len() as u64);
        if downloaded > MAX_DOWNLOAD_BYTES {
            chunk_err = Some("Download exceeded maximum allowed file size".to_string());
            break;
        }
        if let Err(e) = file.write_all(&next).await {
            chunk_err = Some(format!("Disk write error: {e}"));
            break;
        }
        hasher.update(&next);

        if downloaded.saturating_sub(last_reported) >= PROGRESS_THROTTLE_BYTES
            || total_bytes.is_some_and(|t| downloaded >= t)
        {
            last_reported = downloaded;
            on_progress(ComponentProgressEvent {
                component: req.component,
                stage: ComponentUpdateStage::Downloading,
                downloaded_bytes: downloaded,
                total_bytes,
            });
        }
    }

    if let Some(err_msg) = chunk_err {
        drop(file);
        let _ = tokio::fs::remove_file(req.dest_path).await;
        return Ok(ProxyAttemptOutcome::RetryableError(err_msg));
    }

    file.sync_all()
        .await
        .map_err(|e| AppError::Storage(format!("Failed to sync downloaded file: {e}")))?;
    let digest = format!("{:x}", hasher.finalize());
    Ok(ProxyAttemptOutcome::Done(DownloadedFile {
        bytes: downloaded,
        sha256_hex: digest,
    }))
}

fn find_mihomo_zip_entry(archive: &mut zip::ZipArchive<File>) -> AppResult<usize> {
    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| AppError::Storage(format!("Failed to read ZIP entry #{i}: {e}")))?;
        let name = entry.name();
        if entry.is_dir() || name.contains("..") {
            continue;
        }
        let leaf = Path::new(name).file_name().and_then(|n| n.to_str()).unwrap_or("");
        let lower = leaf.to_ascii_lowercase();
        if lower.starts_with("mihomo") && lower.ends_with(".exe") {
            if entry.size() > MAX_EXTRACTED_EXE_BYTES {
                return Err(AppError::Validation(
                    "Executable inside archive exceeds maximum allowed size".to_string(),
                ));
            }
            return Ok(i);
        }
    }
    Err(AppError::Storage(
        "mihomo*.exe not found inside downloaded archive".to_string(),
    ))
}

fn try_move_file_replace(src: &Path, dst: &Path) -> bool {
    #[cfg(windows)]
    {
        use crate::infra::win32::strings::path_to_wide_null;
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH};

        let src_w = path_to_wide_null(src);
        let dst_w = path_to_wide_null(dst);
        // SAFETY: `src_w` and `dst_w` are valid NUL-terminated UTF-16 buffers that outlive `MoveFileExW`.
        unsafe {
            MoveFileExW(
                PCWSTR(src_w.as_ptr()),
                PCWSTR(dst_w.as_ptr()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
            .is_ok()
        }
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst).is_ok()
    }
}

fn try_backup_swap(src: &Path, dst: &Path) -> std::io::Result<()> {
    let backup = dst.with_extension(format!("bak.{}", std::process::id()));
    let had_existing = dst.exists();
    if had_existing {
        let _ = fs::remove_file(&backup);
        fs::rename(dst, &backup)?;
    }

    let replaced = fs::rename(src, dst).or_else(|_| -> std::io::Result<()> {
        fs::copy(src, dst)?;
        let _ = fs::remove_file(src);
        Ok(())
    });
    match replaced {
        Ok(()) => {
            if had_existing {
                let _ = fs::remove_file(&backup);
            }
            Ok(())
        }
        Err(e) => {
            if had_existing && backup.exists() {
                let _ = fs::rename(&backup, dst);
            }
            Err(e)
        }
    }
}

fn ensure_sha_eq(component: ManagedComponentId, actual: &str, expected: &str) -> AppResult<()> {
    if actual.eq_ignore_ascii_case(expected) {
        return Ok(());
    }
    Err(AppError::Coded(AppErrorPayload::UpdaterChecksumMismatch { component }))
}
