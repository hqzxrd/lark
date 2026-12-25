use std::fs::{self, File};
use std::io::Write;
use std::time::Duration;

use zip::write::SimpleFileOptions;

use lark_core::diagnostics::AppErrorPayload;
use lark_core::error::AppError;

use crate::infra::updater::{
    compute_geodb_release_stamp, extract_mihomo_exe_from_zip, find_asset_checksum_file, format_geodb_display_version,
    is_geodb_update_available, is_newer_version, is_stampless_geodb_older_than, normalize_version_str,
    parse_github_asset_sha256, parse_sha256_for_asset, parse_sha256_text, replace_file_with_retry,
    select_mihomo_windows_asset, select_proxifyre_windows_asset, validate_github_url, verify_release_asset_sha256,
    ChecksumFileKind, ChecksumVerifyParams, GeoDbInstallState, GithubAsset, GithubRelease, ManagedComponentId,
    ProxiFyreInstallerPreference, STAMPLESS_GEODB_MAX_AGE,
};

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
    let upg = select_proxifyre_windows_asset(&assets, ProxiFyreInstallerPreference::PreferMsiUpgrade);
    assert_eq!(upg.installer.unwrap().name, "ProxiFyre-2.11.0-win-x64.msi");
    assert_eq!(upg.checksum.unwrap().name, "ProxiFyre-2.11.0-win-x64.msi.sha256");

    let fresh = select_proxifyre_windows_asset(&assets, ProxiFyreInstallerPreference::PreferSetupExe);
    assert_eq!(fresh.installer.unwrap().name, "ProxiFyre-2.11.0-win-x64-setup.exe");
    assert_eq!(
        fresh.checksum.unwrap().name,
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
    asset.digest = Some("sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string());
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

    let missing = dir.join("does-not-exist.bin");
    assert!(replace_file_with_retry(&missing, &dst).is_err());
    assert_eq!(fs::read(&dst).unwrap(), b"NEW");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn matches_sidecar_and_manifest_sha256_and_stampless_geodb_age() {
    let assets = vec![
        mk_asset("geoip.metadb"),
        mk_asset("geoip.metadb.sha256sum"),
        mk_asset("geosite.dat"),
        mk_asset("checksums.txt"),
    ];
    let sidecar = find_asset_checksum_file(&assets[0], &assets).unwrap();
    assert_eq!(sidecar.kind, ChecksumFileKind::DedicatedSidecar);
    assert_eq!(sidecar.asset.name, "geoip.metadb.sha256sum");

    let manifest = find_asset_checksum_file(&assets[2], &assets).unwrap();
    assert_eq!(manifest.kind, ChecksumFileKind::MultiEntryManifest);
    assert_eq!(manifest.asset.name, "checksums.txt");

    let h1 = "1111111111111111111111111111111111111111111111111111111111111111";
    let h2 = "2222222222222222222222222222222222222222222222222222222222222222";
    let manifest_txt = format!("{h1}  geoip.metadb\n{h2} *geosite.dat\n");
    assert_eq!(
        parse_sha256_for_asset(&manifest_txt, "geosite.dat", ChecksumFileKind::MultiEntryManifest).as_deref(),
        Some(h2)
    );
    assert_eq!(
        parse_sha256_for_asset(&format!("{h1}\n"), "geoip.metadb", ChecksumFileKind::DedicatedSidecar).as_deref(),
        Some(h1)
    );

    let dir = std::env::temp_dir().join(format!("lark-geodb-age-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("geoip.metadb"), b"geoip").unwrap();
    fs::write(dir.join("geosite.dat"), b"geosite").unwrap();
    assert!(!is_stampless_geodb_older_than(&dir, STAMPLESS_GEODB_MAX_AGE));
    std::thread::sleep(Duration::from_millis(20));
    assert!(is_stampless_geodb_older_than(&dir, Duration::from_millis(1)));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn geodb_rolling_latest_stamp_display_and_update_detection() {
    let h1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let h2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let h3 = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    let mut geoip = mk_asset("geoip.metadb");
    geoip.digest = Some(format!("sha256:{h1}"));
    let mut geosite = mk_asset("geosite.dat");
    geosite.digest = Some(format!("sha256:{h2}"));

    let rel = GithubRelease {
        tag_name: "latest".to_string(),
        name: Some("Release 2026-04-12".to_string()),
        published_at: Some("2026-04-12T03:14:15Z".to_string()),
        html_url: None,
        assets: vec![geoip.clone(), geosite.clone()],
    };
    let expected_stamp = format!("sha256:{h1}+{h2}");
    assert_eq!(
        compute_geodb_release_stamp(&rel, &geoip, &geosite).as_deref(),
        Some(expected_stamp.as_str())
    );
    assert_eq!(format_geodb_display_version(&rel), "2026-04-12");

    let geoip_no_digest = mk_asset("geoip.metadb");
    let geosite_no_digest = mk_asset("geosite.dat");
    assert_eq!(
        compute_geodb_release_stamp(&rel, &geoip_no_digest, &geosite_no_digest).as_deref(),
        Some("2026-04-12T03:14:15Z")
    );

    let rel_no_pub = GithubRelease {
        tag_name: "latest".to_string(),
        name: Some("Rolling 20260412".to_string()),
        published_at: None,
        html_url: None,
        assets: vec![],
    };
    assert_eq!(format_geodb_display_version(&rel_no_pub), "Rolling 20260412");
    assert_eq!(
        compute_geodb_release_stamp(&rel_no_pub, &geoip_no_digest, &geosite_no_digest),
        None
    );

    let dir = std::env::temp_dir().join(format!("lark-geodb-stamp-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("geoip.metadb"), b"geoip").unwrap();
    fs::write(dir.join("geosite.dat"), b"geosite").unwrap();

    let stamp_old = format!("sha256:{h1}+{h2}");
    let stamp_new = format!("sha256:{h1}+{h3}");
    let installed = GeoDbInstallState::Installed { total_bytes: 1024 };
    assert!(!is_geodb_update_available(
        &dir,
        installed,
        Some(&stamp_old),
        Some(&stamp_old),
    ));
    assert!(is_geodb_update_available(
        &dir,
        installed,
        Some(&stamp_old),
        Some(&stamp_new),
    ));
    assert!(!is_geodb_update_available(
        &dir,
        installed,
        Some("latest"),
        Some(&stamp_new),
    ));
    assert!(is_geodb_update_available(
        &dir,
        GeoDbInstallState::Partial,
        Some(&stamp_old),
        Some(&stamp_old),
    ));
    assert!(is_geodb_update_available(
        &dir,
        GeoDbInstallState::Missing,
        Some(&stamp_old),
        Some(&stamp_old),
    ));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_release_asset_enforces_required_checksum_flag() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("tokio runtime");
    let sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let asset_no_sha = mk_asset("mihomo-windows-amd64-v1.19.36.zip");

    let required_res = rt.block_on(verify_release_asset_sha256(ChecksumVerifyParams {
        component: ManagedComponentId::Mihomo,
        asset: &asset_no_sha,
        release_assets: std::slice::from_ref(&asset_no_sha),
        actual_sha: sha,
        active_proxy_port: None,
        label: "mihomo archive",
        require_checksum: true,
    }));
    assert!(required_res.is_err());

    let optional_res = rt.block_on(verify_release_asset_sha256(ChecksumVerifyParams {
        component: ManagedComponentId::Geodb,
        asset: &asset_no_sha,
        release_assets: std::slice::from_ref(&asset_no_sha),
        actual_sha: sha,
        active_proxy_port: None,
        label: "geoip.metadb",
        require_checksum: false,
    }));
    assert!(optional_res.is_ok());

    let mut asset_with_digest = mk_asset("mihomo-windows-amd64-v1.19.36.zip");
    asset_with_digest.digest = Some(format!("sha256:{sha}"));
    let ok_res = rt.block_on(verify_release_asset_sha256(ChecksumVerifyParams {
        component: ManagedComponentId::Mihomo,
        asset: &asset_with_digest,
        release_assets: &[asset_with_digest.clone()],
        actual_sha: sha,
        active_proxy_port: None,
        label: "mihomo archive",
        require_checksum: true,
    }));
    assert!(ok_res.is_ok());

    let mismatch_res = rt.block_on(verify_release_asset_sha256(ChecksumVerifyParams {
        component: ManagedComponentId::Mihomo,
        asset: &asset_with_digest,
        release_assets: &[asset_with_digest.clone()],
        actual_sha: "0000000000000000000000000000000000000000000000000000000000000000",
        active_proxy_port: None,
        label: "mihomo archive",
        require_checksum: true,
    }));
    assert!(mismatch_res.is_err());
}

#[test]
fn validate_github_url_accepts_allowed_origins_and_rejects_others() {
    assert!(validate_github_url("https://api.github.com/repos/example/repo/releases/latest").is_ok());
    assert!(validate_github_url("https://objects.githubusercontent.com/example/asset.zip").is_ok());
    assert!(validate_github_url("https://release-assets.githubusercontent.com/example/asset.zip").is_ok());
    assert!(validate_github_url("  https://github.com/example/repo/releases/download/v1/asset.zip  ").is_ok());

    for bad in [
        "",
        "http://api.github.com/repos/example/repo/releases/latest",
        "https://github.com.example.com/asset.zip",
        "https://api.example.com/repos/example/repo/releases/latest",
        "ftp://github.com/example/asset.zip",
    ] {
        assert!(
            matches!(validate_github_url(bad), Err(AppError::Validation(_))),
            "expected Validation error for '{bad}'"
        );
    }
}

#[test]
fn verify_release_asset_reports_coded_errors_and_rejects_malformed_digest() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("tokio runtime");
    let sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    let asset_no_sha = mk_asset("mihomo-windows-amd64-v1.19.36.zip");
    let missing_err = rt
        .block_on(verify_release_asset_sha256(ChecksumVerifyParams {
            component: ManagedComponentId::Mihomo,
            asset: &asset_no_sha,
            release_assets: std::slice::from_ref(&asset_no_sha),
            actual_sha: sha,
            active_proxy_port: None,
            label: "mihomo archive",
            require_checksum: true,
        }))
        .expect_err("expected missing checksum error");
    assert!(matches!(
        missing_err,
        AppError::Coded(AppErrorPayload::UpdaterChecksumMissing {
            component: ManagedComponentId::Mihomo
        })
    ));

    let mut asset_with_sha = mk_asset("mihomo-windows-amd64-v1.19.36.zip");
    asset_with_sha.digest = Some(format!("sha256:{}", sha.to_ascii_uppercase()));
    let mismatch_err = rt
        .block_on(verify_release_asset_sha256(ChecksumVerifyParams {
            component: ManagedComponentId::Proxifyre,
            asset: &asset_with_sha,
            release_assets: std::slice::from_ref(&asset_with_sha),
            actual_sha: "0000000000000000000000000000000000000000000000000000000000000000",
            active_proxy_port: None,
            label: "proxifyre installer",
            require_checksum: true,
        }))
        .expect_err("expected checksum mismatch error");
    assert!(matches!(
        mismatch_err,
        AppError::Coded(AppErrorPayload::UpdaterChecksumMismatch {
            component: ManagedComponentId::Proxifyre
        })
    ));

    let mut asset_malformed_digest = mk_asset("geoip.metadb");
    asset_malformed_digest.digest = Some("sha512:not-a-valid-sha256".to_string());
    let malformed_err = rt
        .block_on(verify_release_asset_sha256(ChecksumVerifyParams {
            component: ManagedComponentId::Geodb,
            asset: &asset_malformed_digest,
            release_assets: std::slice::from_ref(&asset_malformed_digest),
            actual_sha: sha,
            active_proxy_port: None,
            label: "geoip.metadb",
            require_checksum: false,
        }))
        .expect_err("expected validation error for malformed digest");
    assert!(matches!(malformed_err, AppError::Validation(_)));

    // Untrusted sidecar URL fails validation before making any network call.
    let geoip_asset = GithubAsset {
        name: "geoip.metadb".to_string(),
        size: 1024,
        browser_download_url: "https://github.com/example/repo/releases/download/v1/geoip.metadb".to_string(),
        digest: None,
    };
    let bad_sidecar = GithubAsset {
        name: "geoip.metadb.sha256".to_string(),
        size: 64,
        browser_download_url: "http://example.com/geoip.metadb.sha256".to_string(),
        digest: None,
    };
    let rejected_sidecar = rt
        .block_on(verify_release_asset_sha256(ChecksumVerifyParams {
            component: ManagedComponentId::Geodb,
            asset: &geoip_asset,
            release_assets: &[geoip_asset.clone(), bad_sidecar],
            actual_sha: sha,
            active_proxy_port: None,
            label: "geoip.metadb",
            require_checksum: true,
        }))
        .expect_err("expected validation error for untrusted sidecar URL");
    assert!(matches!(rejected_sidecar, AppError::Validation(_)));
}

#[test]
fn parse_sha256_helpers_handle_manifests_sidecars_and_invalid_digests() {
    let h1 = "AABBCCDD00112233445566778899AABBCCDDEEFF00112233445566778899AABB";
    let h1_lower = h1.to_ascii_lowercase();

    assert_eq!(
        parse_sha256_for_asset(
            &format!("{h1}  ./dir/asset.zip\n"),
            "asset.zip",
            ChecksumFileKind::MultiEntryManifest
        )
        .as_deref(),
        Some(h1_lower.as_str())
    );
    assert_eq!(
        parse_sha256_for_asset(&format!("{h1}\n"), "asset.zip", ChecksumFileKind::MultiEntryManifest),
        None
    );
    assert_eq!(
        parse_sha256_for_asset(
            &format!("\u{FEFF}  {h1}  \n"),
            "asset.zip",
            ChecksumFileKind::DedicatedSidecar
        )
        .as_deref(),
        Some(h1_lower.as_str())
    );
    assert_eq!(parse_sha256_text("not-a-sha256 short"), None);

    let mut asset = mk_asset("a.zip");
    asset.digest = Some("sha256:tooshort".to_string());
    assert_eq!(parse_github_asset_sha256(&asset), None);
    asset.digest = Some(format!("  {h1}  "));
    assert_eq!(parse_github_asset_sha256(&asset).as_deref(), Some(h1_lower.as_str()));
}

#[test]
fn asset_selection_fallbacks_and_version_edge_cases() {
    let only_generic = vec![
        mk_asset("mihomo-windows-amd64-go120-v1.19.36.zip"),
        mk_asset("mihomo-windows-amd64-v3-v1.19.36.zip"),
    ];
    let picked = select_mihomo_windows_asset("v1.19.36", &only_generic).expect("fallback generic");
    assert_eq!(picked.name, "mihomo-windows-amd64-v3-v1.19.36.zip");
    assert!(select_mihomo_windows_asset("v1.19.36", &[mk_asset("mihomo-linux-amd64-v1.19.36.zip")]).is_none());

    let only_setup = vec![
        mk_asset("ProxiFyre-2.11.0-win-x64-setup.exe"),
        mk_asset("ProxiFyre-2.11.0-win-x64-setup.exe.sha256sum"),
    ];
    let fallback = select_proxifyre_windows_asset(&only_setup, ProxiFyreInstallerPreference::PreferMsiUpgrade);
    assert_eq!(
        fallback.installer.expect("setup fallback").name,
        "ProxiFyre-2.11.0-win-x64-setup.exe"
    );
    assert_eq!(
        fallback.checksum.expect("sha256sum").name,
        "ProxiFyre-2.11.0-win-x64-setup.exe.sha256sum"
    );

    assert_eq!(normalize_version_str("  v1.2.3 "), "1.2.3");
    assert_eq!(normalize_version_str("  V1.2.3 "), "1.2.3");
    assert_eq!(normalize_version_str("  Vv1.2.3 "), "v1.2.3");
    assert!(is_newer_version(Some("1.9.0"), Some("1.10.0")));
    assert!(!is_newer_version(Some("1.10.0"), Some("1.9.0")));
    assert!(!is_newer_version(Some("1.0.0"), None));
    assert!(!is_newer_version(Some("1.0.0"), Some("   ")));
    assert!(is_newer_version(Some("alpha-1"), Some("alpha-2")));
    assert!(!is_newer_version(Some("alpha-1"), Some("ALPHA-1")));
}

#[test]
fn extract_mihomo_exe_rejects_traversal_and_missing_binary() {
    let dir = std::env::temp_dir().join(format!("lark-zip-edge-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).expect("create temp dir");
    let zip_path = dir.join("bad.zip");
    let out_exe = dir.join("mihomo.exe.new");

    {
        let file = File::create(&zip_path).expect("create zip");
        let mut writer = zip::ZipWriter::new(file);
        writer
            .start_file("../mihomo.exe", SimpleFileOptions::default())
            .expect("start traversal entry");
        writer.write_all(b"EVIL").expect("write traversal entry");
        writer
            .start_file("README.txt", SimpleFileOptions::default())
            .expect("start readme entry");
        writer.write_all(b"hello").expect("write readme entry");
        writer.finish().expect("finish zip");
    }

    let err = extract_mihomo_exe_from_zip(&zip_path, &out_exe).expect_err("must reject traversal-only zip");
    assert!(matches!(err, AppError::Storage(_)));
    assert!(!out_exe.exists());

    let _ = fs::remove_dir_all(&dir);
}
