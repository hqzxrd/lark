//! OS, network, process, `mihomo`, interceptor, IPC client, storage, and updater adapters.

pub mod autostart;
pub mod firewall;
pub mod interceptor;
pub mod mihomo;
pub mod network;
pub mod processes;
pub mod service_client;
pub mod storage;
pub mod updater;
#[cfg(windows)]
pub(crate) mod win32;
