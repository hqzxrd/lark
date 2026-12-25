pub mod app;
pub mod commands;
pub mod infra;
pub mod modules;
pub mod services;
pub(crate) mod sync;

#[cfg(test)]
#[path = "../tests/unit/mod.rs"]
mod unit_tests;

pub use app::bootstrap::run;
