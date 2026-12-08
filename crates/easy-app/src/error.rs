use std::path::PathBuf;

use thiserror::Error;

/// Standard result alias for `easy-app`.
pub type AppResult<T> = Result<T, AppError>;

/// Strongly typed application wiring, configuration, and action execution errors.
#[derive(Debug, Error)]
pub enum AppError {
    #[error(transparent)]
    Core(#[from] easy_core::EasyError),

    #[error(transparent)]
    Localhost(#[from] easy_localhost::LocalhostError),

    #[error(transparent)]
    Sessions(#[from] easy_sessions::SessionsError),

    #[error(transparent)]
    Monitor(#[from] easy_monitor::MonitorError),

    #[error(transparent)]
    Ui(#[from] easy_ui::UiError),

    #[error("I/O error while {context}: {source}")]
    Io {
        context: String,
        path: Option<PathBuf>,
        #[source]
        source: std::io::Error,
    },

    #[error("JSON serialization error while {context}: {source}")]
    Serialization {
        context: String,
        #[source]
        source: serde_json::Error,
    },

    #[error("rejected invalid UI action input: {reason}")]
    InvalidActionInput { reason: String },

    #[error("Level 2 cache purge is unavailable in this build")]
    Level2Unavailable,

    #[error("failed to initialize rolling file logging: {reason}")]
    LoggingInit { reason: String },

    #[error("failed to initialize Tokio runtime: {source}")]
    RuntimeInit {
        #[source]
        source: std::io::Error,
    },

    #[error("operation timed out: {operation}")]
    Timeout { operation: String },
}
