use std::fs;

use crate::app::webview2_fallback::{find_newest_webview2_dir, registered_version_exists_on_disk};

#[test]
fn picks_highest_valid_webview2_version_folder() {
    let root = std::env::temp_dir().join(format!("lark-wv2-test-{}", uuid::Uuid::new_v4()));
    let v_old = root.join("159.0.4402.72");
    let v_new = root.join("159.0.4402.100");
    let v_broken = root.join("160.0.0.1");
    let non_ver = root.join("SetupMetrics");

    fs::create_dir_all(&v_old).unwrap();
    fs::create_dir_all(&v_new).unwrap();
    fs::create_dir_all(&v_broken).unwrap();
    fs::create_dir_all(&non_ver).unwrap();

    fs::write(v_old.join("msedgewebview2.exe"), b"stub").unwrap();
    fs::write(v_new.join("msedgewebview2.exe"), b"stub").unwrap();
    // v_broken has no msedgewebview2.exe, so it must be ignored.

    let found = find_newest_webview2_dir(std::slice::from_ref(&root));
    assert_eq!(found, Some(v_new.clone()));
    assert!(!registered_version_exists_on_disk(
        &["159.0.4402.99".to_string()],
        std::slice::from_ref(&root)
    ));
    assert!(registered_version_exists_on_disk(
        &["159.0.4402.100".to_string()],
        std::slice::from_ref(&root)
    ));

    let _ = fs::remove_dir_all(&root);
}
