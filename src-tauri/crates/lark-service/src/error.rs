//! Internal typed error enum and result alias for `lark-service` subsystems.

use thiserror::Error;

/// Typed internal error variants for `lark-service`.
#[derive(Debug, Error)]
pub(crate) enum ServiceError {
    #[error("{0}")]
    Validation(String),
    #[error("{0}")]
    Registry(String),
    #[error("{0}")]
    Nrpt(String),
    #[error("{0}")]
    Wfp(String),
    #[error("{detail}")]
    WfpTransaction { code: u32, detail: String },
    #[error("{0}")]
    Firewall(String),
    #[error("{0}")]
    ProxiFyre(String),
    #[error("{0}")]
    UdpOffload(String),
    #[error("{0}")]
    Filesystem(String),
    #[error("{0}")]
    Pipe(String),
    #[error("{0}")]
    Auth(String),
    #[error("{0}")]
    ServiceControl(String),
    #[error("{0}")]
    Hardening(String),
}

pub(crate) type ServiceResult<T> = Result<T, ServiceError>;
