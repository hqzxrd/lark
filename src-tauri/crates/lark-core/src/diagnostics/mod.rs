//! Structured, language-neutral diagnostics shared between core, services, and UI.
//!
//! Warnings and errors are serialized as discriminated unions tagged by `code` so
//! the frontend renders localized copy without matching free-form error strings.

pub mod error_payload;
pub mod warning;

pub use error_payload::{AppErrorPayload, ErrorCategory, NetworkRuleInvalidReason, PortRole};
pub use warning::{PortOwner, Warning};
