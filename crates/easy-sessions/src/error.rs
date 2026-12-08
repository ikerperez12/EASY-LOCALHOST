use std::path::PathBuf;

use easy_core::{
    EasyError, HookCompatibility, ProcessIdentity, SessionId, SessionLifecycleState, SessionTool,
};
use thiserror::Error;

/// Standard result alias for `easy-sessions`.
pub type SessionsResult<T> = Result<T, SessionsError>;

/// Strongly typed error hierarchy for session tracking, hooks, fingerprinting, and orphan detection.
#[derive(Debug, Error)]
pub enum SessionsError {
    #[error("core domain error: {0}")]
    Core(#[from] EasyError),

    #[error("session '{session_id}' not found in registry")]
    SessionNotFound { session_id: SessionId },

    #[error("invalid lifecycle transition for session '{session_id}': {from:?} -> {to:?}")]
    InvalidLifecycleTransition {
        session_id: SessionId,
        from: SessionLifecycleState,
        to: SessionLifecycleState,
    },

    #[error(
        "tool {tool:?} uses {compatibility:?} integration and does not support native hook file installation; use `wrap` or passive discovery"
    )]
    UnsupportedNativeHook {
        tool: SessionTool,
        compatibility: HookCompatibility,
    },

    #[error(
        "refused to modify repository-local path '{target_path}' (project root '{repo_root}') without explicit authorization"
    )]
    RepositoryProtectionBlocked {
        target_path: PathBuf,
        repo_root: PathBuf,
    },

    #[error("no hook backup manifest entry found for {tool:?} at '{target_path}'")]
    BackupNotFound {
        tool: SessionTool,
        target_path: PathBuf,
    },

    #[error("failed to parse configuration at '{path}': {message}")]
    ConfigParse { path: PathBuf, message: String },

    #[error("invalid hook payload for {tool:?}: {message}")]
    InvalidHookPayload { tool: SessionTool, message: String },

    #[error("hook verification self-test failed for {tool:?}: {reason}")]
    HookVerificationFailed { tool: SessionTool, reason: String },

    #[error("session registry persistence failed at '{path}': {message}")]
    RegistryPersistence { path: PathBuf, message: String },

    #[error("job containment failed for session '{session_id}' ({identity}): {message}")]
    JobContainment {
        session_id: SessionId,
        identity: ProcessIdentity,
        message: String,
    },

    #[error("I/O error at '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}
