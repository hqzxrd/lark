//! Independent backend application services replacing the legacy `orchestrator` facade.
//!
//! Each submodule owns a single domain with private state and a narrow async API.

pub mod blocking;
pub mod config;
pub mod events;
pub mod module_coordinator;
pub mod service;
pub mod status;
pub mod tunnel;
pub mod updater;
