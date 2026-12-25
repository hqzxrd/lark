//! Secured single-instance Named Pipe server for `lark-ipc` communication.
//! Enforces SDDL caller-SID restrictions, peer executable verification, and overlapped I/O.

mod listener;
mod overlapped_io;
mod security;

pub(crate) use self::listener::run_pipe_server_with_handle;
#[cfg(test)]
pub(crate) use self::listener::PIPE_BUF_SIZE;
pub(crate) use self::security::create_secured_named_pipe;
#[cfg(feature = "test-hooks")]
pub(crate) use self::security::create_test_named_pipe;
pub use self::security::is_valid_sid_string;
