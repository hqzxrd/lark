use thiserror::Error;

/// Error variants for Lark's Named Pipe IPC boundary.
#[derive(Debug, Error)]
pub enum IpcError {
    /// Transport-level failure on the Named Pipe connection.
    #[error("IPC transport error: {0}")]
    Transport(String),
    /// JSON serialization or deserialization failure on the wire payload.
    #[error("IPC serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    /// Application-level rejection returned by `lark-service`.
    #[error("Service rejected request: {0}")]
    Rejected(String),
}
