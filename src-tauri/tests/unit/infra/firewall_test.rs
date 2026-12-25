use std::path::Path;

use crate::infra::firewall::{
    is_excluded_kill_switch_executable, resolve_single_kill_switch_target, KillSwitchFilterContext,
    KillSwitchPersistence,
};
use lark_core::models::AppTarget;

#[test]
fn excludes_own_binaries_and_module_excludes_without_overmatching_skylark() {
    let module_excludes = vec![
        r"C:\Modules\Amnezia\**".to_string(),
        r"\sing-box.exe".to_string(),
        "custom-tunnel.exe".to_string(),
    ];
    let pf_exe = Path::new(r"D:\Tools\ProxiFyre\ProxiFyre.exe");

    assert!(is_excluded_kill_switch_executable(
        r"C:\Portable\Lark\lark.exe",
        None,
        Some(pf_exe),
        &module_excludes
    ));
    assert!(is_excluded_kill_switch_executable(
        r"C:\Portable\Lark\bin\mihomo.exe",
        None,
        Some(pf_exe),
        &module_excludes
    ));
    assert!(is_excluded_kill_switch_executable(
        r"C:\ProgramData\Lark\Helper\lark-service.exe",
        None,
        Some(pf_exe),
        &module_excludes
    ));
    assert!(is_excluded_kill_switch_executable(
        r"D:\Tools\ProxiFyre\ProxiFyre.exe",
        None,
        Some(pf_exe),
        &module_excludes
    ));
    assert!(is_excluded_kill_switch_executable(
        r"C:\Modules\Amnezia\bin\awg.exe",
        None,
        Some(pf_exe),
        &module_excludes
    ));
    assert!(is_excluded_kill_switch_executable(
        r"C:\Anywhere\sing-box.exe",
        None,
        Some(pf_exe),
        &module_excludes
    ));
    assert!(is_excluded_kill_switch_executable(
        r"C:\Anywhere\custom-tunnel.exe",
        None,
        Some(pf_exe),
        &module_excludes
    ));

    // Unrelated binaries containing "lark.exe" as a substring must not be excluded.
    assert!(!is_excluded_kill_switch_executable(
        r"C:\Games\Skylark\skylark.exe",
        None,
        Some(pf_exe),
        &module_excludes
    ));

    // A target pointing solely at mihomo.exe resolves to `None` after self-exclusion.
    let bad_target = AppTarget::ExactPath {
        path: r"C:\Portable\Lark\bin\mihomo.exe".to_string(),
    };
    let filter = KillSwitchFilterContext {
        mihomo_path: None,
        proxifyre_exe: Some(pf_exe),
        interceptor_excludes: &module_excludes,
    };
    assert!(
        resolve_single_kill_switch_target("bad-self", &bad_target, KillSwitchPersistence::SessionOnly, &filter)
            .target
            .is_none()
    );
}

#[test]
fn excludes_unicode_filenames_and_relative_multi_segment_patterns() {
    let module_excludes = vec![
        "Тест.exe".to_string(),
        r"\Туннель.exe".to_string(),
        r"bin\awg.exe".to_string(),
        r"Amnezia\Sub\".to_string(),
    ];

    assert!(is_excluded_kill_switch_executable(
        r"C:\Apps\ТЕСТ.exe",
        None,
        None,
        &module_excludes
    ));
    assert!(is_excluded_kill_switch_executable(
        r"C:\Apps\туннель.exe",
        None,
        None,
        &module_excludes
    ));
    assert!(is_excluded_kill_switch_executable(
        r"C:\Tools\bin\awg.exe",
        None,
        None,
        &module_excludes
    ));
    assert!(!is_excluded_kill_switch_executable(
        r"C:\Tools\mybin\awg.exe",
        None,
        None,
        &module_excludes
    ));
    assert!(is_excluded_kill_switch_executable(
        r"C:\Modules\amnezia\sub\helper.exe",
        None,
        None,
        &module_excludes
    ));
}
