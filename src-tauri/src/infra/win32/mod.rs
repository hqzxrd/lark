//! Low-level safe RAII wrappers and helpers around Win32 APIs used by `infra/`.

pub(crate) mod handles;
pub(crate) mod iphelper;
pub(crate) mod process_exec;
pub(crate) mod registry;
pub(crate) mod security;
pub(crate) mod strings;
