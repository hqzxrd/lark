pub mod client;
pub mod process;

pub use client::{
    enrich_connection, ConnectionsSnapshot, MihomoClient, MihomoConnectionMetadata,
    MihomoRawConnection, MihomoStreamHandle,
};
pub use process::{
    generate_random_secret, parse_mihomo_version, pick_free_local_port, probe_version,
    resolve_mihomo_binary, MihomoProcess, MihomoRuntimeInfo, CREATE_NO_WINDOW,
    MAX_LOG_RING_LINES, MIN_MIHOMO_VERSION,
};
