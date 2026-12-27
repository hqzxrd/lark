use std::path::Path;

use crate::infra::interceptor::proxifyre::{
    build_excludes_core, enumerate_executables_under, resolve_target_executables, translate_target_to_app_names,
    wildcard_matches_path, GlobCapability, MAX_ENUM_EXES_PER_TARGET, MAX_KILLSWITCH_ENUM_DEPTH,
};
use lark_core::models::AppTarget;

#[test]
fn bfs_enumeration_captures_depth0_main_exe_and_depth5_ide_helper() {
    let root = std::env::temp_dir().join(format!("lark_bfs_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let noisy_sub = root.join("aaa_noisy");
    let deep_helper_dir = root
        .join("resources")
        .join("app")
        .join("extensions")
        .join("lang")
        .join("bin");
    std::fs::create_dir_all(&noisy_sub).unwrap();
    std::fs::create_dir_all(&deep_helper_dir).unwrap();

    for i in 0..20 {
        std::fs::write(noisy_sub.join(format!("tool_{i:02}.exe")), b"").unwrap();
    }
    let main_exe = root.join("Zed.exe");
    let helper_exe = deep_helper_dir.join("language_server.exe");
    std::fs::write(&main_exe, b"").unwrap();
    std::fs::write(&helper_exe, b"").unwrap();

    let capped = enumerate_executables_under(&root, MAX_KILLSWITCH_ENUM_DEPTH, 5).paths;
    assert!(
        capped.iter().any(|p| p.ends_with("Zed.exe")),
        "BFS failed to prioritize depth-0 main exe: {capped:?}"
    );

    let full = enumerate_executables_under(&root, MAX_KILLSWITCH_ENUM_DEPTH, MAX_ENUM_EXES_PER_TARGET).paths;
    assert!(
        full.iter().any(|p| p.ends_with("language_server.exe")),
        "Depth-5 IDE helper missed: {full:?}"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn wildcard_target_matches_app_version_dirs_without_overmatching_siblings() {
    let root = std::env::temp_dir().join(format!("lark_wild_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let discord_ver = root.join("Discord").join("app-1.0.9165");
    let unrelated = root.join("OtherApp");
    std::fs::create_dir_all(&discord_ver).unwrap();
    std::fs::create_dir_all(&unrelated).unwrap();

    let discord_exe = discord_ver.join("Discord.exe");
    let other_exe = unrelated.join("Notepad.exe");
    std::fs::write(&discord_exe, b"").unwrap();
    std::fs::write(&other_exe, b"").unwrap();

    let target = AppTarget::WildcardPattern {
        pattern: format!(r"{}\Discord\app-*\Discord.exe", root.display()),
    };
    let resolved = resolve_target_executables(&target).paths;
    assert_eq!(resolved.len(), 1, "expected exact match only: {resolved:?}");
    assert!(resolved[0].ends_with("Discord.exe"));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn rejects_oversized_wildcard_patterns() {
    let huge = "*".repeat(600);
    assert!(!wildcard_matches_path(&huge, r"C:\Program Files\App\app.exe"));
}

#[test]
fn strips_quotes_and_extended_prefixes_and_avoids_bare_lark_substring_exclude() {
    let quoted_exact = AppTarget::ExactPath {
        path: r#" "\\?\C:\Program Files\Skylark\skylark.exe" "#.to_string(),
    };
    assert_eq!(
        translate_target_to_app_names(&quoted_exact, GlobCapability::RecursiveGlobs),
        vec![r"C:\Program Files\Skylark\skylark.exe".to_string()]
    );
    assert_eq!(
        resolve_target_executables(&quoted_exact).paths,
        vec![r"C:\Program Files\Skylark\skylark.exe".to_string()]
    );

    let pf_exe = Path::new(r"C:\Program Files\ProxiFyre\ProxiFyre.exe");
    let with_full = build_excludes_core(
        None,
        pf_exe,
        &[],
        true,
        Some(Path::new(r"\\?\C:\Portable\Lark\lark.exe")),
    );
    assert!(with_full.iter().any(|e| e == r"C:\Portable\Lark\lark.exe"));
    assert!(!with_full.iter().any(|e| e.eq_ignore_ascii_case("lark.exe")));
    assert!(!with_full.iter().any(|e| e.eq_ignore_ascii_case(r"\lark.exe")));

    let fallback = build_excludes_core(None, pf_exe, &[], true, None);
    assert!(fallback.iter().any(|e| e.eq_ignore_ascii_case(r"\lark.exe")));
    assert!(!fallback.iter().any(|e| e.eq_ignore_ascii_case("lark.exe")));
}
