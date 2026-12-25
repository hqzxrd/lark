use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::ids::AppRuleId;

#[derive(Debug, Clone, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct EnrichedConnection {
    pub id: String,
    pub app_id: Option<AppRuleId>,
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
    #[ts(type = "number")]
    pub upload: u64,
    #[ts(type = "number")]
    pub download: u64,
    pub start: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct TrafficSample {
    #[ts(type = "number")]
    pub up_bytes_per_sec: u64,
    #[ts(type = "number")]
    pub down_bytes_per_sec: u64,
    #[ts(type = "number")]
    pub total_upload: u64,
    #[ts(type = "number")]
    pub total_download: u64,
}
