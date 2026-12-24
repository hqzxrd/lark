//! On-demand GitHub release checker & safe downloader/installer for Lark's runtime components:
//! - `mihomo` (`MetaCubeX/mihomo`)
//! - `ProxiFyre` (`wiresock/proxifyre`)
//! - GeoIP / GeoSite databases (`MetaCubeX/meta-rules-dat`)

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::info;

use crate::core::error::{AppError, AppResult};
use crate::infra::interceptor::proxifyre::parse_semver_triple;

const GITHUB_API_MIHOMO: &str = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest";
const GITHUB_API_PROXIFYRE: &str =
    "https://api.github.com/repos/wiresock/proxifyre/releases/latest";
const GITHUB_API_GEODB: &str =
    "https://api.github.com/repos/MetaCubeX/meta-rules-dat/releases/latest";
const USER_AGENT: &str = "Lark-VPN-Client/0.1 (+https://github.com/MetaCubeX/mihomo)";
const MAX_DOWNLOAD_BYTES: u64 = 160 * 1024 * 1024; // 160 MB safety cap
const MAX_EXTRACTED_EXE_BYTES: u64 = 128 * 1024 * 1024; // 128 MB zip-bomb guard

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentVersionInfo {
    pub id: String,
    pub installed_version: Option<String>,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub asset_name: Option<String>,
    pub asset_size_bytes: Option<u64>,
    pub download_url: Option<String>,
    pub sha256_url: Option<String>,
    pub release_url: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentsCheckReport {
    pub mihomo: ComponentVersionInfo,
    pub proxifyre: ComponentVersionInfo,
    pub geodb: ComponentVersionInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentProgressEvent {
    pub component: String,
    pub stage: String,
    pub message: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentUpdateResult {
    pub component: String,
    pub version: String,
    pub message: String,
}

#[derive(Debug, Clone, Deserialize)]
struct GithubAsset {
    name: String,
    size: u64,
    browser_download_url: String,
    #[serde(default)]
    digest: Option<String>,
}

const GEODB_VERSION_STAMP: &str = "geodb-version.txt";

fn parse_github_asset_sha256(asset: &GithubAsset) -> Option<String> {
    let raw = asset.digest.as_deref()?.trim();
    let hex = raw.strip_prefix("sha256:").unwrap_or(raw).trim();
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
}

fn read_geodb_version_stamp(bin_dir: &Path) -> Option<String> {
    fs::read_to_string(bin_dir.join(GEODB_VERSION_STAMP))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[derive(Debug, Clone, Deserialize)]
struct GithubRelease {
    tag_name: String,
    html_url: Option<String>,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

fn build_http_client(proxy_port: Option<u16>, total_timeout: Duration) -> AppResult<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .connect_timeout(Duration::from_secs(15))
        .timeout(total_timeout)
        .redirect(reqwest::redirect::Policy::limited(10));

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
        .map_err(|e| AppError::Network(format!("Не удалось создать HTTP-клиент: {e}")))
}

fn validate_github_url(url: &str) -> AppResult<()> {
    let trimmed = url.trim();
    if trimmed.starts_with("https://github.com/")
        || trimmed.starts_with("https://api.github.com/")
        || trimmed.starts_with("https://objects.githubusercontent.com/")
        || trimmed.starts_with("https://release-assets.githubusercontent.com/")
    {
        Ok(())
    } else {
        Err(AppError::Validation(format!(
            "Отклонён недоверенный URL загрузки: '{trimmed}'"
        )))
    }
}

async fn fetch_github_release(api_url: &str, active_proxy_port: Option<u16>) -> AppResult<GithubRelease> {
    validate_github_url(api_url)?;

    let mut ports_to_try: Vec<Option<u16>> = Vec::new();
    if let Some(port) = active_proxy_port {
        ports_to_try.push(Some(port));
    }
    ports_to_try.push(None);

    let mut last_err = String::new();
    for proxy_opt in ports_to_try {
        let client = build_http_client(proxy_opt, Duration::from_secs(20))?;
        match client
            .get(api_url)
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
        {
            Ok(resp) => {
                if resp.status().is_success() {
                    return resp.json::<GithubRelease>().await.map_err(|e| {
                        AppError::Network(format!("Ошибка разбора ответа GitHub API: {e}"))
                    });
                }
                let status = resp.status();
                last_err = if status.as_u16() == 403 {
                    "Превышен лимит запросов GitHub API (403). Повторите попытку через пару минут."
                        .to_string()
                } else {
                    format!("GitHub API вернул HTTP {status}")
                };
            }
            Err(e) => {
                last_err = format!("Не удалось подключиться к GitHub: {e}");
            }
        }
    }

    Err(AppError::Network(last_err))
}

pub fn normalize_version_str(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('v')
        .trim_start_matches('V')
        .to_string()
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
    match (
        parse_semver_triple(&inst_norm),
        parse_semver_triple(&latest_norm),
    ) {
        (Some(a), Some(b)) => b > a,
        _ => !inst_norm.eq_ignore_ascii_case(&latest_norm),
    }
}

fn select_mihomo_windows_asset<'a>(
    tag: &str,
    assets: &'a [GithubAsset],
) -> Option<&'a GithubAsset> {
    let exact_primary = format!("mihomo-windows-amd64-{tag}.zip");
    if let Some(a) = assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(&exact_primary))
    {
        return Some(a);
    }

    let exact_v1 = format!("mihomo-windows-amd64-v1-{tag}.zip");
    if let Some(a) = assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(&exact_v1))
    {
        return Some(a);
    }

    let exact_compat = format!("mihomo-windows-amd64-compatible-{tag}.zip");
    if let Some(a) = assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(&exact_compat))
    {
        return Some(a);
    }

    assets.iter().find(|a| {
        let lower = a.name.to_ascii_lowercase();
        lower.starts_with("mihomo-windows-amd64-")
            && lower.ends_with(".zip")
            && !lower.contains("-go12")
    })
}

fn select_proxifyre_windows_asset<'a>(
    assets: &'a [GithubAsset],
    prefer_msi_upgrade: bool,
) -> (Option<&'a GithubAsset>, Option<&'a GithubAsset>) {
    let is_msi = |name: &str| {
        let l = name.to_ascii_lowercase();
        l.contains("win-x64") && l.ends_with(".msi")
    };
    let is_setup = |name: &str| {
        let l = name.to_ascii_lowercase();
        l.contains("win-x64") && l.ends_with("-setup.exe")
    };

    let chosen = if prefer_msi_upgrade {
        assets
            .iter()
            .find(|a| is_msi(&a.name))
            .or_else(|| assets.iter().find(|a| is_setup(&a.name)))
    } else {
        assets
            .iter()
            .find(|a| is_setup(&a.name))
            .or_else(|| assets.iter().find(|a| is_msi(&a.name)))
    };

    let sha = chosen.and_then(|asset| {
        let expected_sha_name = format!("{}.sha256", asset.name);
        assets
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(&expected_sha_name))
    });

    (chosen, sha)
}

fn parse_sha256_text(raw: &str) -> Option<String> {
    for token in raw.split_whitespace() {
        let clean = token.trim().trim_start_matches('\u{FEFF}');
        if clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(clean.to_ascii_lowercase());
        }
    }
    None
}

pub fn check_geodb_installed_label(bin_dir: &Path) -> Option<String> {
    let geoip = bin_dir.join("geoip.metadb");
    let geosite = bin_dir.join("geosite.dat");
    if geoip.is_file() && geosite.is_file() {
        let bytes = fs::metadata(&geoip).map(|m| m.len()).unwrap_or(0)
            + fs::metadata(&geosite).map(|m| m.len()).unwrap_or(0);
        let mb = (bytes as f64) / (1024.0 * 1024.0);
        Some(format!("Установлены ({mb:.1} МБ)"))
    } else if geoip.is_file() || geosite.is_file() {
        Some("Частично".to_string())
    } else {
        None
    }
}

/// Checks GitHub Releases for latest `mihomo`, `ProxiFyre`, and `meta-rules-dat` versions
/// without mutating anything on disk.
pub async fn check_component_updates(
    installed_mihomo: Option<String>,
    installed_proxifyre: Option<String>,
    proxifyre_ready_for_msi: bool,
    bin_dir: PathBuf,
    active_proxy_port: Option<u16>,
) -> ComponentsCheckReport {
    let (mihomo_res, proxifyre_res, geodb_res) = tokio::join!(
        fetch_github_release(GITHUB_API_MIHOMO, active_proxy_port),
        fetch_github_release(GITHUB_API_PROXIFYRE, active_proxy_port),
        fetch_github_release(GITHUB_API_GEODB, active_proxy_port),
    );

    let mihomo = match mihomo_res {
        Ok(rel) => {
            let latest = normalize_version_str(&rel.tag_name);
            let asset = select_mihomo_windows_asset(&rel.tag_name, &rel.assets);
            ComponentVersionInfo {
                id: "mihomo".to_string(),
                installed_version: installed_mihomo.clone(),
                latest_version: Some(latest.clone()),
                update_available: is_newer_version(installed_mihomo.as_deref(), Some(&latest)),
                asset_name: asset.map(|a| a.name.clone()),
                asset_size_bytes: asset.map(|a| a.size),
                download_url: asset.map(|a| a.browser_download_url.clone()),
                sha256_url: None,
                release_url: rel.html_url,
                error: if asset.is_none() {
                    Some("Не найден Windows x64 архив в последнем релизе mihomo".to_string())
                } else {
                    None
                },
            }
        }
        Err(e) => ComponentVersionInfo {
            id: "mihomo".to_string(),
            installed_version: installed_mihomo,
            latest_version: None,
            update_available: false,
            asset_name: None,
            asset_size_bytes: None,
            download_url: None,
            sha256_url: None,
            release_url: None,
            error: Some(e.to_string()),
        },
    };

    let proxifyre = match proxifyre_res {
        Ok(rel) => {
            let latest = normalize_version_str(&rel.tag_name);
            let (asset, sha) =
                select_proxifyre_windows_asset(&rel.assets, proxifyre_ready_for_msi);
            ComponentVersionInfo {
                id: "proxifyre".to_string(),
                installed_version: installed_proxifyre.clone(),
                latest_version: Some(latest.clone()),
                update_available: is_newer_version(installed_proxifyre.as_deref(), Some(&latest)),
                asset_name: asset.map(|a| a.name.clone()),
                asset_size_bytes: asset.map(|a| a.size),
                download_url: asset.map(|a| a.browser_download_url.clone()),
                sha256_url: sha.map(|a| a.browser_download_url.clone()),
                release_url: rel.html_url,
                error: if asset.is_none() {
                    Some("Не найден Windows x64 установщик в последнем релизе ProxiFyre".to_string())
                } else {
                    None
                },
            }
        }
        Err(e) => ComponentVersionInfo {
            id: "proxifyre".to_string(),
            installed_version: installed_proxifyre,
            latest_version: None,
            update_available: false,
            asset_name: None,
            asset_size_bytes: None,
            download_url: None,
            sha256_url: None,
            release_url: None,
            error: Some(e.to_string()),
        },
    };

    let installed_geodb = check_geodb_installed_label(&bin_dir);
    let installed_geodb_tag = read_geodb_version_stamp(&bin_dir);
    let geodb = match geodb_res {
        Ok(rel) => {
            let geoip = rel
                .assets
                .iter()
                .find(|a| a.name.eq_ignore_ascii_case("geoip.metadb"));
            let geosite = rel
                .assets
                .iter()
                .find(|a| a.name.eq_ignore_ascii_case("geosite.dat"));
            let total_size = match (geoip, geosite) {
                (Some(a), Some(b)) => Some(a.size + b.size),
                _ => None,
            };
            let geodb_missing_or_partial =
                installed_geodb.is_none() || installed_geodb.as_deref() == Some("Частично");
            let geodb_outdated = match installed_geodb_tag.as_deref() {
                Some(stamp) => !stamp.eq_ignore_ascii_case(rel.tag_name.trim()),
                // Already installed locally without a stamp file (e.g. bundled release):
                // only report an update if missing/partial or stamp differs.
                None => false,
            };
            ComponentVersionInfo {
                id: "geodb".to_string(),
                installed_version: installed_geodb.clone(),
                latest_version: Some(rel.tag_name.clone()),
                update_available: geodb_missing_or_partial || geodb_outdated,
                asset_name: Some("geoip.metadb + geosite.dat".to_string()),
                asset_size_bytes: total_size,
                download_url: geoip.map(|a| a.browser_download_url.clone()),
                sha256_url: geosite.map(|a| a.browser_download_url.clone()),
                release_url: rel.html_url,
                error: if geoip.is_none() || geosite.is_none() {
                    Some("Не найдены файлы geoip.metadb / geosite.dat в релизе".to_string())
                } else {
                    None
                },
            }
        }
        Err(e) => ComponentVersionInfo {
            id: "geodb".to_string(),
            installed_version: installed_geodb,
            latest_version: None,
            update_available: false,
            asset_name: None,
            asset_size_bytes: None,
            download_url: None,
            sha256_url: None,
            release_url: None,
            error: Some(e.to_string()),
        },
    };

    ComponentsCheckReport {
        mihomo,
        proxifyre,
        geodb,
    }
}

/// Downloads a URL to `dest_path` streaming chunks (never buffering large binaries in RAM),
/// computing its SHA-256 hash on the fly and emitting throttled progress updates.
pub async fn download_file_with_progress<F>(
    url: &str,
    dest_path: &Path,
    active_proxy_port: Option<u16>,
    component_id: &str,
    label: &str,
    mut on_progress: F,
) -> AppResult<(u64, String)>
where
    F: FnMut(ComponentProgressEvent),
{
    validate_github_url(url)?;

    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            AppError::Storage(format!(
                "Не удалось создать папку загрузки '{}': {e}",
                parent.display()
            ))
        })?;
    }

    let mut ports_to_try: Vec<Option<u16>> = Vec::new();
    if let Some(port) = active_proxy_port {
        ports_to_try.push(Some(port));
    }
    ports_to_try.push(None);

    let mut last_err = String::new();
    for proxy_opt in ports_to_try {
        let client = build_http_client(proxy_opt, Duration::from_secs(240))?;
        let resp_res = client.get(url).send().await;
        let mut resp = match resp_res {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                last_err = format!("Ошибка загрузки (HTTP {})", r.status());
                continue;
            }
            Err(e) => {
                last_err = format!("Ошибка сети при загрузке: {e}");
                continue;
            }
        };

        let total_bytes = resp.content_length();
        if let Some(total) = total_bytes {
            if total > MAX_DOWNLOAD_BYTES {
                return Err(AppError::Validation(format!(
                    "Файл слишком большой ({} МБ, максимум {} МБ)",
                    total / (1024 * 1024),
                    MAX_DOWNLOAD_BYTES / (1024 * 1024)
                )));
            }
        }

        let mut file = File::create(dest_path).map_err(|e| {
            AppError::Storage(format!(
                "Не удалось создать файл '{}': {e}",
                dest_path.display()
            ))
        })?;
        let mut hasher = Sha256::new();
        let mut downloaded: u64 = 0;
        let mut last_reported: u64 = 0;

        on_progress(ComponentProgressEvent {
            component: component_id.to_string(),
            stage: "downloading".to_string(),
            message: format!("Скачивание {label}…"),
            downloaded_bytes: 0,
            total_bytes,
        });

        let mut chunk_err: Option<String> = None;
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    downloaded = downloaded.saturating_add(chunk.len() as u64);
                    if downloaded > MAX_DOWNLOAD_BYTES {
                        chunk_err = Some("Превышен допустимый размер загружаемого файла".to_string());
                        break;
                    }
                    if let Err(e) = file.write_all(&chunk) {
                        chunk_err = Some(format!("Ошибка записи файла на диск: {e}"));
                        break;
                    }
                    hasher.update(&chunk);

                    // Emit progress roughly every 256 KB so UI stays crisp without event spam.
                    if downloaded.saturating_sub(last_reported) >= 262_144
                        || total_bytes.is_some_and(|t| downloaded >= t)
                    {
                        last_reported = downloaded;
                        on_progress(ComponentProgressEvent {
                            component: component_id.to_string(),
                            stage: "downloading".to_string(),
                            message: format!("Скачивание {label}…"),
                            downloaded_bytes: downloaded,
                            total_bytes,
                        });
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    chunk_err = Some(format!("Соединение прервано при скачивании: {e}"));
                    break;
                }
            }
        }

        if let Some(err_msg) = chunk_err {
            drop(file);
            let _ = fs::remove_file(dest_path);
            last_err = err_msg;
            continue;
        }

        file.sync_all()
            .map_err(|e| AppError::Storage(format!("Не удалось завершить запись файла: {e}")))?;
        let digest = format!("{:x}", hasher.finalize());
        return Ok((downloaded, digest));
    }

    Err(AppError::Network(last_err))
}

async fn fetch_text_small(url: &str, active_proxy_port: Option<u16>) -> AppResult<String> {
    validate_github_url(url)?;
    let mut ports_to_try: Vec<Option<u16>> = Vec::new();
    if let Some(port) = active_proxy_port {
        ports_to_try.push(Some(port));
    }
    ports_to_try.push(None);

    let mut last_err = String::new();
    for proxy_opt in ports_to_try {
        let client = build_http_client(proxy_opt, Duration::from_secs(20))?;
        match client.get(url).send().await {
            Ok(r) if r.status().is_success() => {
                return r
                    .text()
                    .await
                    .map_err(|e| AppError::Network(format!("Ошибка чтения контрольной суммы: {e}")));
            }
            Ok(r) => last_err = format!("HTTP {} при получении SHA-256", r.status()),
            Err(e) => last_err = format!("Ошибка сети при получении SHA-256: {e}"),
        }
    }
    Err(AppError::Network(last_err))
}

/// Safely extracts the single `mihomo*.exe` executable from a GitHub release `.zip` archive
/// into `output_exe_path`, enforcing size limits and rejecting path traversal entries.
pub fn extract_mihomo_exe_from_zip(zip_path: &Path, output_exe_path: &Path) -> AppResult<()> {
    let file = File::open(zip_path).map_err(|e| {
        AppError::Storage(format!(
            "Не удалось открыть архив '{}': {e}",
            zip_path.display()
        ))
    })?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| AppError::Storage(format!("Повреждённый ZIP-архив mihomo: {e}")))?;

    let mut target_index: Option<usize> = None;
    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| AppError::Storage(format!("Ошибка чтения записи ZIP #{i}: {e}")))?;
        let name = entry.name();
        if entry.is_dir() || name.contains("..") {
            continue;
        }
        let leaf = Path::new(name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        let lower = leaf.to_ascii_lowercase();
        if lower.starts_with("mihomo") && lower.ends_with(".exe") {
            if entry.size() > MAX_EXTRACTED_EXE_BYTES {
                return Err(AppError::Validation(
                    "Исполняемый файл в архиве превышает допустимый размер".to_string(),
                ));
            }
            target_index = Some(i);
            break;
        }
    }

    let idx = target_index.ok_or_else(|| {
        AppError::Storage("В скачанном архиве не найден файл mihomo*.exe".to_string())
    })?;

    let mut entry = archive
        .by_index(idx)
        .map_err(|e| AppError::Storage(format!("Не удалось извлечь mihomo.exe из архива: {e}")))?;

    if let Some(parent) = output_exe_path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            AppError::Storage(format!(
                "Не удалось создать папку '{}': {e}",
                parent.display()
            ))
        })?;
    }

    let mut out = File::create(output_exe_path).map_err(|e| {
        AppError::Storage(format!(
            "Не удалось создать '{}': {e}",
            output_exe_path.display()
        ))
    })?;

    let mut limited = (&mut entry).take(MAX_EXTRACTED_EXE_BYTES + 1);
    let copied = std::io::copy(&mut limited, &mut out)
        .map_err(|e| AppError::Storage(format!("Ошибка распаковки mihomo.exe: {e}")))?;
    if copied == 0 || copied > MAX_EXTRACTED_EXE_BYTES {
        drop(out);
        let _ = fs::remove_file(output_exe_path);
        return Err(AppError::Validation(
            "Некорректный размер распакованного файла mihomo.exe".to_string(),
        ));
    }

    out.sync_all()
        .map_err(|e| AppError::Storage(format!("Ошибка сохранения mihomo.exe: {e}")))?;
    Ok(())
}

/// Replaces `dst` with `src` safely without ever leaving `dst` deleted if replacement fails:
/// tries atomic `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` first,
/// then falls back to moving `dst -> dst.bak` with automatic rollback on error.
pub fn replace_file_with_retry(src: &Path, dst: &Path) -> AppResult<()> {
    let deadline = std::time::Instant::now() + Duration::from_secs(6);
    let mut last_err: Option<String> = None;

    while std::time::Instant::now() < deadline {
        #[cfg(windows)]
        {
            use windows::core::PCWSTR;
            use windows::Win32::Storage::FileSystem::{
                MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
            };
            let src_w: Vec<u16> = src
                .as_os_str()
                .to_string_lossy()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let dst_w: Vec<u16> = dst
                .as_os_str()
                .to_string_lossy()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            if unsafe {
                MoveFileExW(
                    PCWSTR(src_w.as_ptr()),
                    PCWSTR(dst_w.as_ptr()),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )
            }
            .is_ok()
            {
                return Ok(());
            }
        }

        // Fallback (cross-volume or transient lock): move existing dst to a backup first so we
        // can roll back intact if copy/rename of `src` fails.
        let backup = dst.with_extension(format!("bak.{}", std::process::id()));
        let had_existing = dst.exists();
        if had_existing {
            let _ = fs::remove_file(&backup);
            if let Err(e) = fs::rename(dst, &backup) {
                last_err = Some(e.to_string());
                std::thread::sleep(Duration::from_millis(150));
                continue;
            }
        }

        match fs::rename(src, dst).or_else(|_| -> std::io::Result<()> {
            fs::copy(src, dst)?;
            let _ = fs::remove_file(src);
            Ok(())
        }) {
            Ok(()) => {
                if had_existing {
                    let _ = fs::remove_file(&backup);
                }
                return Ok(());
            }
            Err(e) => {
                if had_existing && backup.exists() {
                    let _ = fs::rename(&backup, dst);
                }
                last_err = Some(e.to_string());
                std::thread::sleep(Duration::from_millis(150));
            }
        }
    }

    Err(AppError::Storage(format!(
        "Не удалось заменить файл '{}': {}",
        dst.display(),
        last_err.unwrap_or_else(|| "файл заблокирован".to_string())
    )))
}

/// Downloads latest `MetaCubeX/mihomo` release, verifies `mihomo -v`, and returns
/// `(staged_exe_path, detected_version)`. Caller stops running mihomo and atomically swaps it in.
pub async fn download_and_stage_mihomo<F>(
    downloads_dir: &Path,
    bin_dir: &Path,
    active_proxy_port: Option<u16>,
    mut on_progress: F,
) -> AppResult<(PathBuf, String)>
where
    F: FnMut(ComponentProgressEvent),
{
    on_progress(ComponentProgressEvent {
        component: "mihomo".to_string(),
        stage: "checking".to_string(),
        message: "Поиск последнего релиза mihomo…".to_string(),
        downloaded_bytes: 0,
        total_bytes: None,
    });

    let rel = fetch_github_release(GITHUB_API_MIHOMO, active_proxy_port).await?;
    let asset = select_mihomo_windows_asset(&rel.tag_name, &rel.assets).ok_or_else(|| {
        AppError::NotFound("Не найден Windows x64 архив в последнем релизе mihomo".to_string())
    })?;

    let zip_path = downloads_dir.join(format!("mihomo-{}.zip", normalize_version_str(&rel.tag_name)));
    let _ = fs::remove_file(&zip_path);
    let (_, actual_sha) = download_file_with_progress(
        &asset.browser_download_url,
        &zip_path,
        active_proxy_port,
        "mihomo",
        &format!("mihomo {}", rel.tag_name),
        &mut on_progress,
    )
    .await?;

    if let Some(expected_sha) = parse_github_asset_sha256(asset) {
        if !actual_sha.eq_ignore_ascii_case(&expected_sha) {
            let _ = fs::remove_file(&zip_path);
            return Err(AppError::Validation(
                "Контрольная сумма SHA-256 архива mihomo не совпала. Обновление отменено."
                    .to_string(),
            ));
        }
        info!("Verified mihomo release archive SHA-256 ({actual_sha})");
    }

    on_progress(ComponentProgressEvent {
        component: "mihomo".to_string(),
        stage: "verifying".to_string(),
        message: "Распаковка и проверка mihomo.exe…".to_string(),
        downloaded_bytes: asset.size,
        total_bytes: Some(asset.size),
    });

    let staged_exe = bin_dir.join("mihomo.exe.new");
    let _ = fs::remove_file(&staged_exe);

    let zip_for_extract = zip_path.clone();
    let staged_for_extract = staged_exe.clone();
    let extract_res = tokio::task::spawn_blocking(move || {
        extract_mihomo_exe_from_zip(&zip_for_extract, &staged_for_extract)
    })
    .await
    .map_err(|e| AppError::Storage(format!("Ошибка потока распаковки: {e}")))?;
    let _ = fs::remove_file(&zip_path);
    extract_res?;

    let staged_for_probe = staged_exe.clone();
    let probed = tokio::task::spawn_blocking(move || {
        crate::infra::mihomo::probe_version(&staged_for_probe)
    })
    .await
    .map_err(|e| AppError::Mihomo(format!("Ошибка проверки mihomo -v: {e}")))?;

    match probed {
        Ok((version, _)) => {
            info!("Staged verified mihomo {version} at '{}'", staged_exe.display());
            Ok((staged_exe, version))
        }
        Err(e) => {
            let _ = fs::remove_file(&staged_exe);
            Err(AppError::Mihomo(format!(
                "Скачанный mihomo.exe не прошёл проверку запуска: {e}"
            )))
        }
    }
}

/// Downloads latest `wiresock/proxifyre` Windows x64 installer (`.msi` when upgrading,
/// `-setup.exe` for fresh install), verifies its `.sha256` from GitHub, and returns
/// `(installer_path, is_msi, version)`.
pub async fn download_and_verify_proxifyre<F>(
    downloads_dir: &Path,
    prefer_msi_upgrade: bool,
    active_proxy_port: Option<u16>,
    mut on_progress: F,
) -> AppResult<(PathBuf, bool, String)>
where
    F: FnMut(ComponentProgressEvent),
{
    on_progress(ComponentProgressEvent {
        component: "proxifyre".to_string(),
        stage: "checking".to_string(),
        message: "Поиск последнего релиза ProxiFyre…".to_string(),
        downloaded_bytes: 0,
        total_bytes: None,
    });

    let rel = fetch_github_release(GITHUB_API_PROXIFYRE, active_proxy_port).await?;
    let (asset_opt, sha_opt) = select_proxifyre_windows_asset(&rel.assets, prefer_msi_upgrade);
    let asset = asset_opt.ok_or_else(|| {
        AppError::NotFound("Не найден Windows x64 установщик в последнем релизе ProxiFyre".to_string())
    })?;

    let is_msi = asset.name.to_ascii_lowercase().ends_with(".msi");
    let safe_name = Path::new(&asset.name)
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| AppError::Validation("Некорректное имя файла ProxiFyre".to_string()))?;
    let installer_path = downloads_dir.join(safe_name);
    let _ = fs::remove_file(&installer_path);

    let (_, actual_sha) = download_file_with_progress(
        &asset.browser_download_url,
        &installer_path,
        active_proxy_port,
        "proxifyre",
        &format!("ProxiFyre {}", rel.tag_name),
        &mut on_progress,
    )
    .await?;

    on_progress(ComponentProgressEvent {
        component: "proxifyre".to_string(),
        stage: "verifying".to_string(),
        message: "Проверка контрольной суммы SHA-256…".to_string(),
        downloaded_bytes: asset.size,
        total_bytes: Some(asset.size),
    });

    let expected_sha = if let Some(sha_asset) = sha_opt {
        let sha_txt = fetch_text_small(&sha_asset.browser_download_url, active_proxy_port).await?;
        parse_sha256_text(&sha_txt).ok_or_else(|| {
            let _ = fs::remove_file(&installer_path);
            AppError::Validation(
                "Не удалось прочитать SHA-256 контрольную сумму с GitHub".to_string(),
            )
        })?
    } else if let Some(digest_sha) = parse_github_asset_sha256(asset) {
        digest_sha
    } else {
        let _ = fs::remove_file(&installer_path);
        return Err(AppError::Validation(
            "В релизе ProxiFyre отсутствует контрольная сумма SHA-256. Автоустановка с правами администратора отменена."
                .to_string(),
        ));
    };

    if !actual_sha.eq_ignore_ascii_case(&expected_sha) {
        let _ = fs::remove_file(&installer_path);
        return Err(AppError::Validation(
            "Контрольная сумма SHA-256 установщика ProxiFyre не совпала. Установка отменена."
                .to_string(),
        ));
    }
    info!("Verified ProxiFyre installer SHA-256 ({actual_sha})");

    Ok((installer_path, is_msi, normalize_version_str(&rel.tag_name)))
}

/// Runs a downloaded ProxiFyre `.msi` (via `msiexec /i ... /passive /norestart`) or
/// `-setup.exe` with Windows UAC elevation and waits cleanly for completion.
#[cfg(windows)]
pub fn run_elevated_proxifyre_installer(installer_path: &Path, is_msi: bool) -> AppResult<()> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    let raw_str = installer_path
        .to_str()
        .ok_or_else(|| AppError::Storage("Некорректный путь к установщику ProxiFyre".to_string()))?;
    let clean_path = raw_str.strip_prefix(r"\\?\").unwrap_or(raw_str);

    let (file_str, params_str) = if is_msi {
        (
            "msiexec.exe".to_string(),
            format!("/i \"{clean_path}\" /passive /norestart"),
        )
    } else {
        (clean_path.to_string(), String::new())
    };

    let verb_w = to_wide_null("runas");
    let file_w = to_wide_null(&file_str);
    let params_w = to_wide_null(&params_str);

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb_w.as_ptr()),
        lpFile: PCWSTR(file_w.as_ptr()),
        lpParameters: if params_str.is_empty() {
            PCWSTR::null()
        } else {
            PCWSTR(params_w.as_ptr())
        },
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };

    if let Err(e) = unsafe { ShellExecuteExW(&mut sei) } {
        let last = unsafe { GetLastError() };
        if last == ERROR_CANCELLED {
            return Err(AppError::Interceptor(
                "Установка ProxiFyre отменена (запрос прав администратора UAC отклонён).".to_string(),
            ));
        }
        return Err(AppError::Interceptor(format!(
            "Не удалось запустить установщик ProxiFyre: {e}"
        )));
    }

    if sei.hProcess.is_invalid() || sei.hProcess.0.is_null() {
        return Err(AppError::Interceptor(
            "Windows не вернула дескриптор процесса установщика ProxiFyre".to_string(),
        ));
    }

    // Wait up to 5 minutes for MSI / online prerequisite installer to finish.
    let wait_res = unsafe { WaitForSingleObject(sei.hProcess, 300_000) };
    let mut exit_code: u32 = 1;
    let got_code = unsafe { GetExitCodeProcess(sei.hProcess, &mut exit_code) }.is_ok();
    let _ = unsafe { CloseHandle(sei.hProcess) };

    if wait_res != WAIT_OBJECT_0 {
        return Err(AppError::Interceptor(
            "Превышено время ожидания завершения установщика ProxiFyre".to_string(),
        ));
    }
    if !got_code {
        return Err(AppError::Interceptor(
            "Не удалось получить код завершения установщика ProxiFyre".to_string(),
        ));
    }

    // 0 = SUCCESS, 3010 = ERROR_SUCCESS_REBOOT_REQUIRED (upgrade succeeded), 1602 = user cancelled MSI
    match exit_code {
        0 | 3010 => Ok(()),
        1602 => Err(AppError::Interceptor(
            "Установка ProxiFyre отменена пользователем.".to_string(),
        )),
        code => Err(AppError::Interceptor(format!(
            "Установщик ProxiFyre завершился с кодом {code}."
        ))),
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
    on_progress(ComponentProgressEvent {
        component: "geodb".to_string(),
        stage: "checking".to_string(),
        message: "Поиск актуальных Geo-баз…".to_string(),
        downloaded_bytes: 0,
        total_bytes: None,
    });

    let rel = fetch_github_release(GITHUB_API_GEODB, active_proxy_port).await?;
    let geoip_asset = rel
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("geoip.metadb"))
        .ok_or_else(|| AppError::NotFound("Не найден geoip.metadb в релизе Geo-баз".to_string()))?;
    let geosite_asset = rel
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("geosite.dat"))
        .ok_or_else(|| AppError::NotFound("Не найден geosite.dat в релизе Geo-баз".to_string()))?;

    let tmp_geoip = downloads_dir.join("geoip.metadb.tmp");
    let tmp_geosite = downloads_dir.join("geosite.dat.tmp");
    let _ = fs::remove_file(&tmp_geoip);
    let _ = fs::remove_file(&tmp_geosite);

    let (sz1, _) = download_file_with_progress(
        &geoip_asset.browser_download_url,
        &tmp_geoip,
        active_proxy_port,
        "geodb",
        "geoip.metadb",
        &mut on_progress,
    )
    .await?;
    if sz1 < 100 * 1024 {
        let _ = fs::remove_file(&tmp_geoip);
        return Err(AppError::Validation("Скачанный geoip.metadb слишком мал или повреждён".to_string()));
    }

    let (sz2, _) = download_file_with_progress(
        &geosite_asset.browser_download_url,
        &tmp_geosite,
        active_proxy_port,
        "geodb",
        "geosite.dat",
        &mut on_progress,
    )
    .await?;
    if sz2 < 100 * 1024 {
        let _ = fs::remove_file(&tmp_geoip);
        let _ = fs::remove_file(&tmp_geosite);
        return Err(AppError::Validation("Скачанный geosite.dat слишком мал или повреждён".to_string()));
    }

    on_progress(ComponentProgressEvent {
        component: "geodb".to_string(),
        stage: "installing".to_string(),
        message: "Установка geoip.metadb и geosite.dat…".to_string(),
        downloaded_bytes: sz1 + sz2,
        total_bytes: Some(sz1 + sz2),
    });

    fs::create_dir_all(bin_dir)
        .map_err(|e| AppError::Storage(format!("Не удалось создать папку bin/: {e}")))?;

    if let Err(e) = replace_file_with_retry(&tmp_geoip, &bin_dir.join("geoip.metadb")) {
        let _ = fs::remove_file(&tmp_geoip);
        let _ = fs::remove_file(&tmp_geosite);
        return Err(e);
    }
    if let Err(e) = replace_file_with_retry(&tmp_geosite, &bin_dir.join("geosite.dat")) {
        let _ = fs::remove_file(&tmp_geosite);
        return Err(e);
    }

    let _ = fs::write(bin_dir.join(GEODB_VERSION_STAMP), rel.tag_name.as_bytes());
    info!("Updated GeoDB databases to release {}", rel.tag_name);
    Ok(rel.tag_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zip::write::SimpleFileOptions;

    fn mk_asset(name: &str) -> GithubAsset {
        GithubAsset {
            name: name.to_string(),
            size: 1024,
            browser_download_url: format!("https://github.com/org/repo/releases/download/v1/{name}"),
            digest: None,
        }
    }

    #[test]
    fn selects_exact_mihomo_windows_amd64_zip() {
        let assets = vec![
            mk_asset("mihomo-windows-amd64-v1-go120-v1.19.36.zip"),
            mk_asset("mihomo-windows-amd64-compatible-v1.19.36.zip"),
            mk_asset("mihomo-windows-amd64-v1.19.36.zip"),
            mk_asset("mihomo-windows-arm64-v1.19.36.zip"),
        ];
        let picked = select_mihomo_windows_asset("v1.19.36", &assets).expect("picked");
        assert_eq!(picked.name, "mihomo-windows-amd64-v1.19.36.zip");
    }

    #[test]
    fn selects_proxifyre_msi_for_upgrade_and_setup_for_fresh_install_with_sha256() {
        let assets = vec![
            mk_asset("ProxiFyre-2.11.0-win-x64-setup.exe"),
            mk_asset("ProxiFyre-2.11.0-win-x64-setup.exe.sha256"),
            mk_asset("ProxiFyre-2.11.0-win-x64.msi"),
            mk_asset("ProxiFyre-2.11.0-win-x64.msi.sha256"),
            mk_asset("ProxiFyre-v2.11.0-x64.zip"),
        ];
        let (upg, upg_sha) = select_proxifyre_windows_asset(&assets, true);
        assert_eq!(upg.unwrap().name, "ProxiFyre-2.11.0-win-x64.msi");
        assert_eq!(upg_sha.unwrap().name, "ProxiFyre-2.11.0-win-x64.msi.sha256");

        let (fresh, fresh_sha) = select_proxifyre_windows_asset(&assets, false);
        assert_eq!(fresh.unwrap().name, "ProxiFyre-2.11.0-win-x64-setup.exe");
        assert_eq!(
            fresh_sha.unwrap().name,
            "ProxiFyre-2.11.0-win-x64-setup.exe.sha256"
        );
    }

    #[test]
    fn parses_sha256_and_compares_versions() {
        let digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(
            parse_sha256_text(&format!("\u{FEFF}{digest}  ProxiFyre-2.11.0-win-x64.msi\n")),
            Some(digest.to_string())
        );
        assert!(is_newer_version(Some("2.7.0"), Some("v2.11.0")));
        assert!(is_newer_version(Some("1.19.34"), Some("v1.19.36")));
        assert!(!is_newer_version(Some("1.19.36"), Some("v1.19.36")));
        assert!(is_newer_version(None, Some("v2.11.0")));
    }

    #[test]
    fn extracts_mihomo_exe_from_zip_safely() {
        let dir = std::env::temp_dir().join(format!("lark-upd-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let zip_path = dir.join("mihomo.zip");
        let out_exe = dir.join("mihomo.exe.new");

        {
            let file = File::create(&zip_path).unwrap();
            let mut writer = zip::ZipWriter::new(file);
            writer
                .start_file("mihomo-windows-amd64-v1.19.36.exe", SimpleFileOptions::default())
                .unwrap();
            writer.write_all(b"MZ-MOCK-MIHOMO-BINARY").unwrap();
            writer.finish().unwrap();
        }

        extract_mihomo_exe_from_zip(&zip_path, &out_exe).expect("extract");
        assert_eq!(fs::read(&out_exe).unwrap(), b"MZ-MOCK-MIHOMO-BINARY");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_untrusted_download_urls() {
        assert!(validate_github_url("https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/x.zip").is_ok());
        assert!(validate_github_url("http://evil.example.com/mihomo.zip").is_err());
        assert!(validate_github_url("https://evil.example.com/mihomo.zip").is_err());
    }

    #[test]
    fn parses_github_asset_sha256_digest_and_replaces_file_atomically() {
        let mut asset = mk_asset("mihomo.zip");
        asset.digest = Some(
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
        );
        assert_eq!(
            parse_github_asset_sha256(&asset).as_deref(),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );

        let dir = std::env::temp_dir().join(format!("lark-replace-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("new.bin");
        let dst = dir.join("cur.bin");
        fs::write(&dst, b"OLD").unwrap();
        fs::write(&src, b"NEW").unwrap();

        replace_file_with_retry(&src, &dst).expect("atomic replace");
        assert_eq!(fs::read(&dst).unwrap(), b"NEW");
        assert!(!src.exists());

        // Missing src must preserve existing dst intact (never delete dst before move succeeds).
        let missing = dir.join("does-not-exist.bin");
        assert!(replace_file_with_retry(&missing, &dst).is_err());
        assert_eq!(fs::read(&dst).unwrap(), b"NEW");

        let _ = fs::remove_dir_all(&dir);
    }
}
