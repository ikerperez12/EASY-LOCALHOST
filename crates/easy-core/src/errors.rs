use std::path::PathBuf;
use thiserror::Error;

use crate::identity::ProcessIdentity;

/// Standard result alias across all EASY-LOCALHOST crates.
pub type EasyResult<T> = Result<T, EasyError>;

/// Strongly typed domain and platform error hierarchy.
#[derive(Debug, Error)]
pub enum EasyError {
    #[error("invalid process identity: {reason}")]
    InvalidIdentity { reason: String },

    #[error("invalid session id '{value}': {reason}")]
    InvalidSessionId { value: String, reason: String },

    #[error("invalid port number: {port}")]
    InvalidPort { port: u16 },

    #[error("failed to parse rules from '{source_name}': {message}")]
    RuleParse {
        source_name: String,
        message: String,
    },

    #[error("rule validation failed for '{source_name}': {message}")]
    RuleValidation {
        source_name: String,
        message: String,
    },

    #[error("rule I/O error at '{path}': {source}")]
    RuleIo {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("audit I/O error at '{path}': {source}")]
    AuditIo {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("serialization error ({context}): {source}")]
    Serialization {
        context: String,
        #[source]
        source: serde_json::Error,
    },

    #[error("process {identity} no longer exists")]
    ProcessNotFound { identity: ProcessIdentity },

    #[error("process identity mismatch for {expected}: live creation_time={actual_creation_time}")]
    ProcessIdentityMismatch {
        expected: ProcessIdentity,
        actual_creation_time: u64,
    },

    #[error("refused operation on protected process '{name}' (pid={pid}): {reason}")]
    ProtectedProcess {
        pid: u32,
        name: String,
        reason: String,
    },

    #[error("access denied for '{target}'")]
    AccessDenied { target: String },

    #[error("platform operation '{operation}' failed: {message}")]
    Platform { operation: String, message: String },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}
