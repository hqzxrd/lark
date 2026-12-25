#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::process::Command;

use lark_ipc::{NrptPolicyRequest, NrptScope, NRPT_MANAGED_TAG, NRPT_PROTECTED_DNS_TAG};

use crate::nrpt::{compose_scoped_nrpt_plan, NrptRuleSpec};
use crate::registry::CREATE_NO_WINDOW;
use crate::secure_fs::{
    generate_random_hex_128, read_dirty_state, validate_dirty_state_path, write_file_atomic_secure,
};

#[test]
fn random_hex_128_produces_distinct_32_char_tokens() {
    let a = generate_random_hex_128().expect("CSPRNG must succeed");
    let b = generate_random_hex_128().expect("CSPRNG must succeed");
    assert_eq!(a.len(), 32);
    assert_eq!(b.len(), 32);
    assert_ne!(a, b);
    assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn rejects_dirty_state_junction_ancestors_and_commits_clean_paths() {
    let base = std::env::temp_dir().join(format!("lark_nrpt_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let real_dir = base.join("real_target");
    let junction_dir = base.join("junction_runtime");
    std::fs::create_dir_all(&real_dir).unwrap();

    let clean_dirty = real_dir.join("dirty-state.json");
    write_file_atomic_secure(&clean_dirty, br#"{"nrptActive":true,"interceptorActive":false}"#)
        .expect("atomic write on real directory must succeed");
    let loaded = read_dirty_state(clean_dirty.to_str().unwrap()).expect("must read clean dirty-state");
    assert!(loaded.nrpt_active);

    let mklink = Command::new("cmd.exe")
        .args([
            "/C",
            "mklink",
            "/J",
            junction_dir.to_str().unwrap(),
            real_dir.to_str().unwrap(),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    if mklink.is_ok_and(|o| o.status.success()) {
        let poisoned = junction_dir.join("nested").join("dirty-state.json");
        let err = validate_dirty_state_path(poisoned.to_str().unwrap());
        assert!(
            err.is_err(),
            "expected NTFS junction ancestor to be rejected: {poisoned:?}"
        );
        assert!(
            read_dirty_state(junction_dir.join("dirty-state.json").to_str().unwrap()).is_none(),
            "read_dirty_state must refuse reading through junction ancestor"
        );
        let _ = std::fs::remove_dir(&junction_dir);
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn composes_module_and_protected_dns_nrpt_without_duplicate_catch_all() {
    let module_rules = vec![
        NrptRuleSpec {
            namespace: ".".to_string(),
            dns_servers: vec!["192.168.1.1".to_string()],
        },
        NrptRuleSpec {
            namespace: ".corp.internal".to_string(),
            dns_servers: vec!["10.10.0.53".to_string()],
        },
    ];
    let protected_rules = vec![NrptRuleSpec {
        namespace: ".".to_string(),
        dns_servers: vec!["127.0.0.1".to_string()],
    }];

    let both = compose_scoped_nrpt_plan(&module_rules, &protected_rules);
    assert_eq!(both.len(), 2);
    assert_eq!(both[0].comment_tag, NRPT_MANAGED_TAG);
    assert!(both[0].subkey_name.starts_with("Lark-NRPT-"));
    assert!(!both[0].subkey_name.starts_with("Lark-NRPT-ProtectedDns-"));
    assert_eq!(both[0].namespace, ".corp.internal");
    assert_eq!(both[0].dns_servers, vec!["10.10.0.53"]);
    assert_eq!(both[1].comment_tag, NRPT_PROTECTED_DNS_TAG);
    assert!(both[1].subkey_name.starts_with("Lark-NRPT-ProtectedDns-"));
    assert_eq!(both[1].namespace, ".");
    assert_eq!(both[1].dns_servers, vec!["127.0.0.1"]);

    let restored = compose_scoped_nrpt_plan(&module_rules, &[]);
    assert_eq!(restored.len(), 2);
    assert_eq!(restored[0].namespace, ".");
    assert_eq!(restored[0].dns_servers, vec!["192.168.1.1"]);
    assert_eq!(restored[1].namespace, ".corp.internal");
}

#[test]
fn deserializes_nrpt_policy_request_scopes_and_rejects_invalid_values() {
    let default_req: NrptPolicyRequest =
        serde_json::from_str(r#"{"enabled":false,"rules":[],"dirtyStatePath":"C:\\runtime\\dirty-state.json"}"#)
            .expect("default scope");
    assert_eq!(default_req.scope, NrptScope::Module);

    let pdns_req: NrptPolicyRequest = serde_json::from_str(
        r#"{"enabled":false,"rules":[],"dirtyStatePath":"C:\\runtime\\dirty-state.json","scope":"protectedDns"}"#,
    )
    .expect("protectedDns scope");
    assert_eq!(pdns_req.scope, NrptScope::ProtectedDns);

    let invalid = serde_json::from_str::<NrptPolicyRequest>(
        r#"{"enabled":false,"rules":[],"dirtyStatePath":"C:\\runtime\\dirty-state.json","scope":"invalid"}"#,
    );
    assert!(invalid.is_err());
}
