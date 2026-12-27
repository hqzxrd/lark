use std::path::Path;
use std::sync::{Arc, Mutex};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{BOOL, HLOCAL};
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{
    GetSecurityDescriptorDacl, GetSecurityDescriptorGroup, GetSecurityDescriptorOwner, ACL, PSECURITY_DESCRIPTOR, PSID,
};

use crate::hardening::{validate_replace_target, PROTECTED_HELPER_SDDL};
use crate::installer::validate_install_caller_args;
use crate::registry::to_wide_null;
use crate::runtime::ServiceRuntime;
use crate::secure_fs::generate_random_hex_128;
use crate::udp_offload::parse_udp_offload_dump_and_show;
use crate::win32_guards::LocalMemGuard;

#[test]
fn validates_replace_target_strictly_within_same_directory() {
    let cur = Path::new(r"C:\Tools\Lark\lark-service.new.exe");
    assert!(validate_replace_target(cur, r"C:\Tools\Lark\lark-service.exe").is_ok());
    assert!(validate_replace_target(cur, r"\\?\C:\Tools\Lark\lark-service.exe").is_ok());
    assert!(validate_replace_target(cur, r"C:\Windows\System32\lark-service.exe").is_err());
    assert!(validate_replace_target(cur, r"C:\Tools\Lark\other.exe").is_err());
    assert!(validate_replace_target(cur, r"C:\Tools\Lark\..\Lark\lark-service.exe").is_err());
    assert!(validate_replace_target(cur, r"lark-service.exe").is_err());
}

#[test]
fn install_requires_both_valid_caller_sid_and_non_empty_caller_exe() {
    assert!(validate_install_caller_args(None, Some(r"C:\Lark\lark.exe")).is_err());
    assert!(validate_install_caller_args(Some("S-1-5-21-100-200-300-1001"), None).is_err());
    assert!(validate_install_caller_args(Some("S-1-5-21-100-200-300-1001"), Some("  \"\" ")).is_err());
    assert!(validate_install_caller_args(Some("not-a-sid"), Some(r"C:\Lark\lark.exe")).is_err());
    assert!(validate_install_caller_args(Some("S-1-5-21-100-200-300-1001"), Some(r"C:\Lark\..\lark.exe")).is_err());
    assert!(validate_install_caller_args(Some("S-1-5-21-100-200-300-1001"), Some(r"C:\Lark\lark.dll")).is_err());

    let caller = validate_install_caller_args(Some("S-1-5-21-100-200-300-1001"), Some(r#" "C:\Tools\Lark\lark.exe" "#))
        .expect("valid --caller-sid and --caller-exe must pass");
    assert_eq!(caller.sid, "S-1-5-21-100-200-300-1001");
    assert_eq!(caller.exe_path, r"C:\Tools\Lark\lark.exe");
}

#[test]
fn parses_udp_offload_snapshot_across_default_and_disabled_states() {
    let default_snap = parse_udp_offload_dump_and_show("pushd interface udp\npopd\n", "");
    assert_eq!(default_snap.uro, Some(true));
    assert_eq!(default_snap.uso, Some(true));

    let custom_snap = parse_udp_offload_dump_and_show(
        "pushd interface udp\nset global uro=disabled\npopd\n",
        "Send Offload State : enabled\n",
    );
    assert_eq!(custom_snap.uro, Some(false));
    assert_eq!(custom_snap.uso, Some(true));
}

#[test]
fn stale_watcher_generation_never_tears_down_new_client_session() {
    let runtime = Arc::new(Mutex::new(ServiceRuntime::new_for_test()));
    let mut rt = runtime.lock().expect("invariant: unpoisoned test mutex");
    rt.set_nrpt_active(true);
    let watch = rt
        .sync_client_session(2222, Arc::clone(&runtime))
        .expect("active session must attach owner client");
    assert_eq!(watch.pid, 2222);

    rt.handle_client_crash(1111, watch.generation);
    assert!(rt.has_active_session());
    rt.handle_client_crash(2222, watch.generation.wrapping_sub(1));
    assert!(rt.has_active_session());
}

#[test]
fn protected_helper_sddl_contains_valid_owner_group_and_dacl() {
    let sddl_wide = to_wide_null(PROTECTED_HELPER_SDDL);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: `sddl_wide` is null-terminated UTF-16 and `sd` is immediately owned by `LocalMemGuard`.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(sddl_wide.as_ptr()), SDDL_REVISION_1, &mut sd, None)
    }
    .expect("PROTECTED_HELPER_SDDL must parse cleanly");
    let _sd_guard = LocalMemGuard(HLOCAL(sd.0));

    let mut p_owner = PSID::default();
    let mut owner_defaulted = BOOL(0);
    // SAFETY: `sd` is kept live by `_sd_guard`.
    unsafe { GetSecurityDescriptorOwner(sd, &mut p_owner, &mut owner_defaulted) }
        .expect("GetSecurityDescriptorOwner must succeed");
    assert!(!p_owner.0.is_null());

    let mut p_group = PSID::default();
    let mut group_defaulted = BOOL(0);
    // SAFETY: `sd` is kept live by `_sd_guard`.
    unsafe { GetSecurityDescriptorGroup(sd, &mut p_group, &mut group_defaulted) }
        .expect("GetSecurityDescriptorGroup must succeed");
    assert!(!p_group.0.is_null());

    let mut dacl_present = BOOL(0);
    let mut p_dacl: *mut ACL = std::ptr::null_mut();
    let mut dacl_defaulted = BOOL(0);
    // SAFETY: `sd` is kept live by `_sd_guard`.
    unsafe { GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut p_dacl, &mut dacl_defaulted) }
        .expect("GetSecurityDescriptorDacl must succeed");
    assert!(dacl_present.as_bool() && !p_dacl.is_null());

    let hex = generate_random_hex_128().expect("BCryptGenRandom must produce 128-bit hex");
    assert_eq!(hex.len(), 32);
}
