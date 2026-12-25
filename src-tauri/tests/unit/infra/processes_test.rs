#[cfg(windows)]
use crate::infra::processes::list_running_processes;
use crate::infra::processes::{is_excluded_system_binary, normalize_target_for_path, resolve_safe_app_folder_for_exe};
use lark_core::models::AppTarget;

#[test]
fn normalizes_msix_explicit_and_windowsapps_paths() {
    let target = normalize_target_for_path(
        r"C:\Program Files\WindowsApps\Claude_1.1.3200.0_x64__pzs8sxrjxfjjc\app\Claude.exe",
        None,
    );
    match target {
        AppTarget::MsixPackageFamily {
            package_family_name, ..
        } => {
            assert_eq!(package_family_name, "Claude_pzs8sxrjxfjjc");
        }
        other => panic!("expected MsixPackageFamily, got {other:?}"),
    }

    let explicit = normalize_target_for_path(
        r"C:\Program Files\WindowsApps\SomePkg\app.exe",
        Some("Vendor.App_abc1234567890"),
    );
    match explicit {
        AppTarget::MsixPackageFamily {
            package_family_name, ..
        } => {
            assert_eq!(package_family_name, "Vendor.App_abc1234567890");
        }
        other => panic!("expected MsixPackageFamily, got {other:?}"),
    }
}

#[test]
fn normalizes_squirrel_versioned_paths_to_parent_prefix() {
    let target = normalize_target_for_path(r"C:\Users\Alice\AppData\Local\Discord\app-1.0.9175\Discord.exe", None);
    assert_eq!(
        target,
        AppTarget::PathPrefix {
            prefix: r"C:\Users\Alice\AppData\Local\Discord".to_string()
        }
    );
}

#[test]
fn normalizes_program_files_and_steam_apps_while_protecting_shared_and_generic_paths() {
    assert_eq!(
        normalize_target_for_path(r"C:\Program Files\Mozilla Firefox\firefox.exe", None),
        AppTarget::PathPrefix {
            prefix: r"C:\Program Files\Mozilla Firefox".to_string()
        }
    );
    assert_eq!(
        normalize_target_for_path(r"C:\Program Files\Yandex\YandexBrowser\Application\browser.exe", None),
        AppTarget::PathPrefix {
            prefix: r"C:\Program Files\Yandex\YandexBrowser".to_string()
        }
    );
    assert_eq!(
        normalize_target_for_path(r"C:\Program Files\Google\Chrome\Application\chrome.exe", None),
        AppTarget::PathPrefix {
            prefix: r"C:\Program Files\Google\Chrome".to_string()
        }
    );
    assert_eq!(
        normalize_target_for_path(
            r"D:\SteamLibrary\steamapps\common\Counter-Strike 2\game\bin\win64\cs2.exe",
            None
        ),
        AppTarget::PathPrefix {
            prefix: r"D:\SteamLibrary\steamapps\common\Counter-Strike 2".to_string()
        }
    );

    for exact in [
        r"C:\Program Files\nodejs\node.exe",
        r"C:\Program Files\Git\bin\git.exe",
        r"C:\Program Files\OpenVPN\bin\openvpn.exe",
        r"C:\Program Files\Common Files\Foo\bar.exe",
        r"D:\Portable\Telegram Desktop\Telegram.exe",
        r"C:\Users\Alice\Downloads\tool.exe",
    ] {
        assert_eq!(
            normalize_target_for_path(exact, None),
            AppTarget::ExactPath {
                path: exact.to_string()
            },
            "expected ExactPath for {exact}"
        );
    }

    assert_eq!(
        resolve_safe_app_folder_for_exe(r"D:\Portable\Telegram Desktop\Telegram.exe").as_deref(),
        Some(r"D:\Portable\Telegram Desktop")
    );
    assert_eq!(resolve_safe_app_folder_for_exe(r"D:\Portable\portable-tool.exe"), None);
    assert_eq!(
        resolve_safe_app_folder_for_exe(r"C:\Users\Alice\Downloads\tool.exe"),
        None
    );
    assert_eq!(resolve_safe_app_folder_for_exe(r"C:\Windows\System32\curl.exe"), None);
}

#[test]
fn filters_known_system_and_internal_binaries() {
    assert!(is_excluded_system_binary("svchost.exe"));
    assert!(is_excluded_system_binary("RuntimeBroker.EXE"));
    assert!(is_excluded_system_binary("mihomo.exe"));
    assert!(is_excluded_system_binary("ProxiFyre.exe"));
    assert!(!is_excluded_system_binary("Discord.exe"));
}

#[test]
fn normalizes_local_programs_electron_apps_to_folder_prefix() {
    let target = normalize_target_for_path(r"C:\Users\alice\AppData\Local\Programs\acme-ide\AcmeIDE.exe", None);
    assert_eq!(
        target,
        AppTarget::PathPrefix {
            prefix: r"C:\Users\alice\AppData\Local\Programs\acme-ide".to_string(),
        }
    );

    let helper = normalize_target_for_path(
        r"C:\Users\alice\AppData\Local\Programs\acme-ide\resources\bin\language_server.exe",
        None,
    );
    assert_eq!(helper, target);
}

#[cfg(windows)]
#[test]
fn live_windows_list_running_processes_smoke() {
    let start = std::time::Instant::now();
    let procs = list_running_processes().expect("list_running_processes should succeed");
    let elapsed = start.elapsed();

    let json = serde_json::to_string(&procs).expect("serialize RunningProcessInfo list");
    let with_icons = procs.iter().filter(|p| p.icon_data_url.is_some()).count();
    let with_sockets = procs.iter().filter(|p| p.has_active_sockets).count();
    let msix_entries: Vec<_> = procs
        .iter()
        .filter(|p| matches!(p.suggested_target, AppTarget::MsixPackageFamily { .. }))
        .collect();

    println!(
        "[LIVE PROCESSES] count={}, with_icons={}, with_sockets={}, msix_count={}, elapsed={:?}, json_bytes={}",
        procs.len(),
        with_icons,
        with_sockets,
        msix_entries.len(),
        elapsed,
        json.len()
    );
    if let Some(first_msix) = msix_entries.first() {
        println!(
            "[LIVE MSIX SAMPLE] {}",
            serde_json::to_string(first_msix).unwrap_or_default()
        );
    }
    assert!(!procs.is_empty(), "expected at least one running process on Windows");
}

#[cfg(windows)]
#[test]
fn live_windows_list_running_processes_from_mta_thread() {
    use windows::Win32::Foundation::{S_FALSE, S_OK};
    use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED};

    let result = std::thread::spawn(|| {
        // SAFETY: Dedicated test thread initialized as COM MTA to simulate a Tokio worker.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        let should_uninit = hr == S_OK || hr == S_FALSE;
        let res = list_running_processes();
        if should_uninit {
            // SAFETY: Paired with successful CoInitializeEx on this thread.
            unsafe { CoUninitialize() };
        }
        res
    })
    .join()
    .expect("MTA worker thread should not panic")
    .expect("list_running_processes from MTA thread should succeed");

    assert!(!result.is_empty());
}
