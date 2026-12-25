//! Shared IPC, Windows service, registry, and firewall constants for `lark-ipc`.
//!
//! Keeps pipe names, SCM identifiers, NRPT tags, and managed rule prefixes consistent
//! between the desktop application and `lark-service`.

/// Named pipe endpoint served by `lark-service.exe`.
pub const PIPE_NAME: &str = r"\\.\pipe\lark-privileged-v1";

/// Windows service name for Lark's privileged helper.
pub const SERVICE_NAME: &str = "LarkHelperService";

/// Human-readable Windows service display name for Lark's privileged helper.
pub const SERVICE_DISPLAY_NAME: &str = "Lark Privileged Network Helper";

/// Windows service name for the ProxiFyre user-mode proxy daemon.
pub const PROXIFYRE_SERVICE_NAME: &str = "ProxiFyreService";

/// Windows kernel driver service name for WinpkFilter (`ndisrd.sys`).
pub const NDISRD_SERVICE_NAME: &str = "ndisrd";

/// Default installation directory for ProxiFyre.
pub const DEFAULT_PROXIFYRE_DIR: &str = r"C:\Program Files\ProxiFyre";

/// Default executable path for ProxiFyre.
pub const DEFAULT_PROXIFYRE_EXE: &str = r"C:\Program Files\ProxiFyre\ProxiFyre.exe";

/// Registry subkey under `HKLM` containing Windows NRPT DNS policy rules.
pub const NRPT_ROOT_SUBKEY: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

/// Managed comment prefix for NRPT rules created by Lark.
/// Used for safe startup cleanup after crashes or power loss.
pub const NRPT_MANAGED_TAG: &str = "Lark-NRPT-Managed";

/// Comment tag for base Protected DNS NRPT rules (starts with `NRPT_MANAGED_TAG` so crash
/// recovery cleans it automatically, while remaining distinct from optional module NRPT rules).
pub const NRPT_PROTECTED_DNS_TAG: &str = "Lark-NRPT-Managed:ProtectedDns";

/// Prefix for isolated test Named Pipes used under `--features test-hooks`.
pub const TEST_PIPE_PREFIX: &str = r"\\.\pipe\lark-test-";

/// Maximum suffix length allowed after `TEST_PIPE_PREFIX`.
pub const MAX_TEST_PIPE_SUFFIX_LEN: usize = 96;

/// Canonical lowercase Windows executable extension including the leading dot.
pub const EXE_EXTENSION: &str = ".exe";

/// Default configuration filename consumed by ProxiFyre.
pub const PROXIFYRE_CONFIG_FILENAME: &str = "app-config.json";

/// SCM start-type string values reported in `ServiceHealthPayload::proxifyre_start_type`.
pub const PROXIFYRE_START_TYPE_AUTOMATIC: &str = "Automatic";
pub const PROXIFYRE_START_TYPE_MANUAL: &str = "Manual";
pub const PROXIFYRE_START_TYPE_DISABLED: &str = "Disabled";
pub const PROXIFYRE_START_TYPE_BOOT: &str = "Boot";
pub const PROXIFYRE_START_TYPE_SYSTEM: &str = "System";

/// Managed prefix for persistent Windows Firewall rules created by Lark.
pub const FIREWALL_RULE_PREFIX: &str = "Lark-Managed-";
