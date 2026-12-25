use std::path::{Path, PathBuf};

use crate::proxifyre_manager::{extract_exe_path_from_command_line, validate_proxifyre_config_path_with_scm_dir};

#[test]
fn extracts_proxifyre_exe_from_scm_command_line_with_arguments() {
    let real_scm = r#""C:\Program Files\ProxiFyre\ProxiFyre.exe" -displayname "ProxiFyre Service" -servicename "ProxiFyreService""#;
    assert_eq!(
        extract_exe_path_from_command_line(real_scm),
        Some(PathBuf::from(r"C:\Program Files\ProxiFyre\ProxiFyre.exe"))
    );

    let unquoted = r"C:\Program Files\ProxiFyre\ProxiFyre.exe -servicename ProxiFyreService";
    assert_eq!(
        extract_exe_path_from_command_line(unquoted),
        Some(PathBuf::from(r"C:\Program Files\ProxiFyre\ProxiFyre.exe"))
    );

    let bare = r"C:\Tools\ProxiFyre\ProxiFyre.exe";
    assert_eq!(
        extract_exe_path_from_command_line(bare),
        Some(PathBuf::from(r"C:\Tools\ProxiFyre\ProxiFyre.exe"))
    );
}

#[test]
fn extract_exe_path_handles_edge_cases() {
    assert_eq!(extract_exe_path_from_command_line(""), None);
    assert_eq!(extract_exe_path_from_command_line("   \t  "), None);
    assert_eq!(extract_exe_path_from_command_line(r#""""#), None);
    assert_eq!(extract_exe_path_from_command_line(r#""   ""#), None);

    // Directory segment containing `.exe` without trailing whitespace must not terminate early.
    let nested_dir = r"C:\Tools\my.exe.dir\ProxiFyre.exe -servicename ProxiFyreService";
    assert_eq!(
        extract_exe_path_from_command_line(nested_dir),
        Some(PathBuf::from(r"C:\Tools\my.exe.dir\ProxiFyre.exe"))
    );

    let non_exe = r"C:\Tools\ProxiFyre\runner --flag";
    assert_eq!(
        extract_exe_path_from_command_line(non_exe),
        Some(PathBuf::from(r"C:\Tools\ProxiFyre\runner"))
    );
}

#[test]
fn confines_proxifyre_config_path_to_scm_service_directory() {
    let scm_dir = Path::new(r"C:\Program Files\ProxiFyre");
    assert!(
        validate_proxifyre_config_path_with_scm_dir(r"C:\Program Files\ProxiFyre\app-config.json", Some(scm_dir))
            .is_ok()
    );
    assert!(
        validate_proxifyre_config_path_with_scm_dir(r"c:\program files\proxifyre\app-config.json", Some(scm_dir))
            .is_ok()
    );
    assert!(
        validate_proxifyre_config_path_with_scm_dir("C:/Program Files/ProxiFyre/app-config.json", Some(scm_dir))
            .is_ok()
    );
    assert!(validate_proxifyre_config_path_with_scm_dir(r"C:\Users\Public\app-config.json", Some(scm_dir)).is_err());
    assert!(
        validate_proxifyre_config_path_with_scm_dir(r"D:\Program Files\ProxiFyre\app-config.json", Some(scm_dir))
            .is_err()
    );
    assert!(validate_proxifyre_config_path_with_scm_dir(
        r"C:\Program Files\ProxiFyre\nested\app-config.json",
        Some(scm_dir)
    )
    .is_err());
    assert!(validate_proxifyre_config_path_with_scm_dir(
        r"C:\Program Files\ProxiFyre\..\Public\app-config.json",
        Some(scm_dir)
    )
    .is_err());
}
