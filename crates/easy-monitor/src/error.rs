use std::path::PathBuf;

use easy_core::{EasyError, ProcessIdentity};
use thiserror::Error;

/// Standard result type returned by `easy-monitor` orchestration services.
pub type MonitorResult<T> = Result<T, MonitorError>;

/// Typed domain and orchestration errors for `easy-monitor`.
#[derive(Debug, Error)]
pub enum MonitorError {
    #[error(transparent)]
    Core(#[from] EasyError),

    #[error("monitor I/O error while {context} at '{path}': {source}")]
    Io {
        context: String,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("monitor serialization error ({context}): {source}")]
    Serialization {
        context: String,
        #[source]
        source: serde_json::Error,
    },

    #[error("unknown background app rule id '{rule_id}'")]
    UnknownBackgroundAppRule { rule_id: String },

    #[error("refused action on protected process '{name}' (pid={pid}): {reason}")]
    ProtectedProcessBlocked {
        pid: u32,
        name: String,
        reason: String,
    },

    #[error("orphan precedence violation for {identity}: {reason}")]
    PrecedenceViolation {
        identity: ProcessIdentity,
        reason: String,
    },

    #[error("smart trim refused for {identity}: {reason}")]
    SmartTrimBlocked {
        identity: ProcessIdentity,
        reason: String,
    },

    #[error("level 2 experimental UAC system cache flush is disabled by default")]
    SystemCacheFlushDisabled,

    #[error(
        "level 2 system cache flush requires explicit user confirmation and micro-stutter acknowledgement"
    )]
    SystemCacheFlushNotConfirmed,

    #[error("invalid sampling interval {interval_ms}ms: must be greater than zero")]
    InvalidSamplingInterval { interval_ms: u64 },

    #[error("sampling coordinator channel is closed")]
    CoordinatorStopped,
}
