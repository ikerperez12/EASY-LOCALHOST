use easy_core::{EasyError, ProcessIdentity};
use thiserror::Error;
use windows_sys::Win32::Foundation::{GetLastError, ERROR_ACCESS_DENIED};

/// Strongly typed Windows Win32 / NT adapter error.
#[derive(Debug, Error)]
pub enum WindowsError {
    #[error("Win32 API '{api}' failed with error {code}: {message}")]
    Win32Call {
        api: &'static str,
        code: u32,
        message: String,
    },

    #[error("NT API '{api}' failed with NTSTATUS 0x{status:08X}")]
    NtCall { api: &'static str, status: i32 },

    #[error("access denied for '{target}' (Win32 error {win32_error})")]
    AccessDenied { target: String, win32_error: u32 },

    #[error("process {identity} no longer exists")]
    ProcessNotFound { identity: ProcessIdentity },

    #[error("process identity mismatch for {expected}: live creation_time={actual_creation_time}")]
    IdentityMismatch {
        expected: ProcessIdentity,
        actual_creation_time: u64,
    },

    #[error("refused operation on protected process '{name}' (pid={pid}): {reason}")]
    ProtectedProcess {
        pid: u32,
        name: String,
        reason: String,
    },

    #[error("invalid Win32 {kind} handle")]
    InvalidHandle { kind: &'static str },

    #[error("invalid Windows adapter input: {message}")]
    InvalidInput { message: String },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl WindowsError {
    /// Captures the current thread's `GetLastError()` code for a failed Win32 API.
    pub fn from_last_error(api: &'static str, context: impl Into<String>) -> Self {
        let code = last_win32_error();
        Self::from_win32_code(api, code, context)
    }

    /// Maps an explicit Win32 error code into [`WindowsError`].
    pub fn from_win32_code(api: &'static str, code: u32, context: impl Into<String>) -> Self {
        let context = context.into();
        if code == ERROR_ACCESS_DENIED {
            Self::AccessDenied {
                target: if context.is_empty() {
                    api.to_string()
                } else {
                    context
                },
                win32_error: code,
            }
        } else {
            Self::Win32Call {
                api,
                code,
                message: if context.is_empty() {
                    format!("Win32 error {code}")
                } else {
                    context
                },
            }
        }
    }

    /// Extracts the underlying Win32 error code when present.
    pub fn win32_code(&self) -> Option<u32> {
        match self {
            Self::Win32Call { code, .. } => Some(*code),
            Self::AccessDenied { win32_error, .. } => Some(*win32_error),
            Self::Io(err) => err.raw_os_error().and_then(|c| u32::try_from(c).ok()),
            _ => None,
        }
    }
}

impl From<WindowsError> for EasyError {
    fn from(err: WindowsError) -> Self {
        match err {
            WindowsError::AccessDenied { target, .. } => Self::AccessDenied { target },
            WindowsError::ProcessNotFound { identity } => Self::ProcessNotFound { identity },
            WindowsError::IdentityMismatch {
                expected,
                actual_creation_time,
            } => Self::ProcessIdentityMismatch {
                expected,
                actual_creation_time,
            },
            WindowsError::ProtectedProcess { pid, name, reason } => {
                Self::ProtectedProcess { pid, name, reason }
            }
            WindowsError::InvalidInput { message } => Self::Platform {
                operation: "windows_input".to_string(),
                message,
            },
            WindowsError::Win32Call { api, code, message } => Self::Platform {
                operation: api.to_string(),
                message: format!("error {code}: {message}"),
            },
            WindowsError::NtCall { api, status } => Self::Platform {
                operation: api.to_string(),
                message: format!("NTSTATUS 0x{status:08X}"),
            },
            WindowsError::InvalidHandle { kind } => Self::Platform {
                operation: "handle".to_string(),
                message: format!("invalid Win32 {kind} handle"),
            },
            WindowsError::Io(source) => Self::Io(source),
        }
    }
}

/// Reads `GetLastError()` safely.
pub(crate) fn last_win32_error() -> u32 {
    // SAFETY: `GetLastError` reads thread-local last error state and takes no pointers.
    unsafe { GetLastError() }
}
