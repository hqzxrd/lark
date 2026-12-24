use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnrichedConnection {
    pub id: String,
    pub app_id: Option<String>,
    pub app_name: String,
    pub app_icon: Option<String>,
    pub source_process: String,
    pub host: String,
    pub sniff_host: Option<String>,
    pub destination_ip: String,
    pub destination_port: String,
    pub network: String,
    pub inbound_name: String,
    pub rule: String,
    pub chains: Vec<String>,
    pub upload: u64,
    pub download: u64,
    pub start: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficSample {
    pub up_bytes_per_sec: u64,
    pub down_bytes_per_sec: u64,
    pub total_upload: u64,
    pub total_download: u64,
}
