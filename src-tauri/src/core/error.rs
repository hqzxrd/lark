use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("Storage error: {0}")]
    Storage(String),
    #[error("Portable directory is not writable: {0}")]
    PortableNotWritable(String),
    #[error("Profile parse error: {0}")]
    ProfileParse(String),
    #[error("Config generation error: {0}")]
    ConfigGeneration(String),
    #[error("Mihomo core error: {0}")]
    Mihomo(String),
    #[error("Interceptor error: {0}")]
    Interceptor(String),
    #[error("Privileged service error: {0}")]
    Service(String),
    #[error("Firewall / Kill-Switch error: {0}")]
    Firewall(String),
    #[error("Process inspection error: {0}")]
    Process(String),
    #[error("Network error: {0}")]
    Network(String),
    #[error("Validation error: {0}")]
    Validation(String),
    #[error("Not found: {0}")]
    NotFound(String),
    #[error("Module policy blocked connection: {0}")]
    ModuleBlocked(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

impl AppError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Storage(_) => "STORAGE",
            Self::PortableNotWritable(_) => "PORTABLE_NOT_WRITABLE",
            Self::ProfileParse(_) => "PROFILE_PARSE",
            Self::ConfigGeneration(_) => "CONFIG_GENERATION",
            Self::Mihomo(_) => "MIHOMO",
            Self::Interceptor(_) => "INTERCEPTOR",
            Self::Service(_) => "SERVICE",
            Self::Firewall(_) => "FIREWALL",
            Self::Process(_) => "PROCESS",
            Self::Network(_) => "NETWORK",
            Self::Validation(_) => "VALIDATION",
            Self::NotFound(_) => "NOT_FOUND",
            Self::ModuleBlocked(_) => "MODULE_BLOCKED",
            Self::Io(_) => "IO",
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SerializedError {
    code: &'static str,
    message: String,
}

impl Serialize for AppError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        SerializedError {
            code: self.code(),
            message: self.to_string(),
        }
        .serialize(serializer)
    }
}

pub type AppResult<T> = Result<T, AppError>;
