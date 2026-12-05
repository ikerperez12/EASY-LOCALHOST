use thiserror::Error;

use easy_core::EasyError;

/// Standard result alias for `easy-localhost` operations.
pub type LocalhostResult<T> = Result<T, LocalhostError>;

/// Typed error hierarchy for localhost scanning, project resolution, and health probing.
#[derive(Debug, Error)]
pub enum LocalhostError {
    #[error(transparent)]
    Core(#[from] EasyError),

    #[error("failed to enumerate listening sockets: {0}")]
    SocketScan(#[source] EasyError),

    #[error("failed to enumerate running processes: {0}")]
    ProcessScan(#[source] EasyError),

    #[error("health probing cancelled")]
    Cancelled,

    #[error("failed to construct async health runtime: {0}")]
    RuntimeInit(#[source] std::io::Error),

    #[error("blocking health check worker failed: {0}")]
    BlockingJoin(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
