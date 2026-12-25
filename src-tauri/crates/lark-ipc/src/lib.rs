//! Shared IPC contract between the Lark desktop app and `lark-service`.
//!
//! Re-exports the Named Pipe v2 wire protocol, message framing helpers, error type,
//! and shared Windows service/firewall/NRPT constants.

mod constants;
mod error;
mod framing;
mod protocol;

pub use self::constants::{
    DEFAULT_PROXIFYRE_DIR, DEFAULT_PROXIFYRE_EXE, EXE_EXTENSION, FIREWALL_RULE_PREFIX, MAX_TEST_PIPE_SUFFIX_LEN,
    NDISRD_SERVICE_NAME, NRPT_MANAGED_TAG, NRPT_PROTECTED_DNS_TAG, NRPT_ROOT_SUBKEY, PIPE_NAME,
    PROXIFYRE_CONFIG_FILENAME, PROXIFYRE_SERVICE_NAME, PROXIFYRE_START_TYPE_AUTOMATIC, PROXIFYRE_START_TYPE_BOOT,
    PROXIFYRE_START_TYPE_DISABLED, PROXIFYRE_START_TYPE_MANUAL, PROXIFYRE_START_TYPE_SYSTEM, SERVICE_DISPLAY_NAME,
    SERVICE_NAME, TEST_PIPE_PREFIX,
};
pub use self::error::IpcError;
pub use self::framing::{decode_message, encode_message, extract_exe_from_command_line, is_valid_test_pipe_name};
pub use self::protocol::{
    DirtyState, InterceptorApplyRequest, InterceptorProxyEntry, InterfaceInboundBlockRequest, KillSwitchStateRequest,
    KillSwitchTarget, NrptPolicyRequest, NrptScope, NrptZoneRule, ServiceHealthPayload, ServiceRequest,
    ServiceResponse,
};
