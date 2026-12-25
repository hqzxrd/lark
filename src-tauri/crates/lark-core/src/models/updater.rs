//! Structured DTOs for component version checks, download progress, and updates.
//!
//! Keeps update state language-neutral so the frontend formats localized labels
//! and progress strings from typed codes and byte counts.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::diagnostics::AppErrorPayload;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum ManagedComponentId {
    Mihomo,
    Proxifyre,
    Geodb,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum GeoDbInstallStateDto {
    Missing,
    Partial,
    Installed {
        #[ts(type = "number")]
        total_bytes: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub enum ComponentUpdateStage {
    Checking,
    Downloading,
    Verifying,
    Installing,
    Reconnecting,
    Done,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct ComponentVersionInfo {
    pub id: ManagedComponentId,
    pub installed_version: Option<String>,
    pub geodb_state: Option<GeoDbInstallStateDto>,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub asset_name: Option<String>,
    #[ts(type = "number | null")]
    pub asset_size_bytes: Option<u64>,
    pub download_url: Option<String>,
    pub sha256_url: Option<String>,
    pub release_url: Option<String>,
    pub error: Option<AppErrorPayload>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct ComponentsCheckReport {
    pub mihomo: ComponentVersionInfo,
    pub proxifyre: ComponentVersionInfo,
    pub geodb: ComponentVersionInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct ComponentProgressEvent {
    pub component: ManagedComponentId,
    pub stage: ComponentUpdateStage,
    #[ts(type = "number")]
    pub downloaded_bytes: u64,
    #[ts(type = "number | null")]
    pub total_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase")]
pub struct ComponentUpdateResult {
    pub component: ManagedComponentId,
    pub version: String,
    pub reconnected: bool,
}
