use easy_core::EasyError;
use easy_localhost::LocalhostError;
use easy_monitor::MonitorError;
use easy_sessions::SessionsError;
use thiserror::Error;

/// Standard result alias for `easy-cli`.
pub type CliResult<T> = Result<T, CliError>;

/// Strongly typed error hierarchy for CLI commands and diagnostics.
#[derive(Debug, Error)]
pub enum CliError {
    #[error(transparent)]
    Core(#[from] EasyError),

    #[error(transparent)]
    Localhost(#[from] LocalhostError),

    #[error(transparent)]
    Sessions(#[from] SessionsError),

    #[error(transparent)]
    Monitor(#[from] MonitorError),

    #[error("JSON serialization failed ({context}): {source}")]
    Json {
        context: String,
        #[source]
        source: serde_json::Error,
    },

    #[error("invalid CLI input: {0}")]
    InvalidInput(String),

    #[error("confirmation required: {0}")]
    ConfirmationRequired(String),

    #[error("wrapped process failed ({command}): {reason}")]
    WrappedLaunch { command: String, reason: String },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
