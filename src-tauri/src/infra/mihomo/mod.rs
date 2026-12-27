//! `mihomo` binary lifecycle (`process`) and Clash REST/WebSocket client (`client`).

pub mod client;
pub mod process;

#[cfg(test)]
pub(crate) use client::MihomoConnectionsPayloadForTest;
pub use client::{
    enrich_connection, ConnectionsSnapshot, MihomoClient, MihomoConnectionMetadata, MihomoRawConnection,
    MihomoStreamHandle,
};
pub use process::{
    generate_random_secret, parse_mihomo_version, pick_free_local_port, probe_version, resolve_mihomo_binary,
    MihomoProcess, MihomoRuntimeInfo, MihomoVersion, CREATE_NO_WINDOW, MAX_LOG_RING_LINES, MIN_MIHOMO_VERSION,
};
#[cfg(test)]
pub(crate) use process::{spawn_log_pump, RotatingLogWriter, MAX_LOG_LINE_BYTES};
