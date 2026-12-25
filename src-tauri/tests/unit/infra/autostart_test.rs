use std::path::Path;

use crate::infra::autostart::{autostart_value_matches_exe, extract_command_exe_path};

#[test]
fn extracts_and_normalizes_autostart_command_paths() {
    assert_eq!(
        extract_command_exe_path(r#""C:\Tools\Lark\lark.exe" --minimized"#),
        r"C:\Tools\Lark\lark.exe"
    );
    assert_eq!(
        extract_command_exe_path(r"C:\My Tools\Lark\lark.exe --minimized"),
        r"C:\My Tools\Lark\lark.exe"
    );
    assert!(autostart_value_matches_exe(
        r#""c:\tools\lark\lark.exe" --autostart"#,
        Path::new(r"\\?\C:\Tools\Lark\lark.exe")
    ));
    assert!(!autostart_value_matches_exe(
        r#""C:\OldFolder\Lark\lark.exe""#,
        Path::new(r"C:\NewFolder\Lark\lark.exe")
    ));
}
