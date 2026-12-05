use thiserror::Error;

/// Standard result alias for `easy-ui`.
pub type UiResult<T> = Result<T, UiError>;

/// Strongly typed errors emitted by UI rendering, asset decoding, or tray lifecycle adapters.
#[derive(Debug, Error)]
pub enum UiError {
    #[error("failed to decode embedded UI icon: {reason}")]
    IconDecode { reason: String },

    #[error("failed to construct system tray icon: {reason}")]
    TrayInit { reason: String },

    #[error("failed to construct system tray menu: {reason}")]
    TrayMenu { reason: String },

    #[error("failed to dispatch UI command '{command}': channel closed")]
    CommandDispatch { command: &'static str },

    #[error("failed to launch native desktop window: {reason}")]
    WindowRunner { reason: String },
}
