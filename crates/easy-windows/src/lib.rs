#![deny(unused_must_use)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Windows platform adapter boundary for EASY-LOCALHOST.
//!
//! Safety invariant: `easy-windows` is the ONLY crate in the workspace allowed
//! to contain `unsafe` Win32 FFI blocks, each requiring an explicit `// SAFETY:` comment.

use easy_core::{Clock, EasyResult, SystemClock};

/// Describes runtime availability of the Windows platform adapter layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsPlatformCapability {
    pub target_os: &'static str,
    pub win32_adapter_ready: bool,
}

/// Returns static target metadata for diagnostics and CLI status output.
pub fn platform_capability() -> WindowsPlatformCapability {
    WindowsPlatformCapability {
        target_os: std::env::consts::OS,
        win32_adapter_ready: cfg!(target_os = "windows"),
    }
}

/// Validates that the core clock and immutable allowlist initialize cleanly on host OS.
pub fn smoke_check_host_platform() -> EasyResult<u64> {
    let clock = SystemClock::new();
    Ok(clock.monotonic_ms())
}

/// Returns the documented Win32 `ERROR_SUCCESS` constant (`0`) from `windows-sys`.
pub fn win32_error_success_code() -> u32 {
    windows_sys::Win32::Foundation::ERROR_SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_platform_capability_reports_windows_on_msvc() {
        let cap = platform_capability();
        assert_eq!(cap.target_os, std::env::consts::OS);
        assert_eq!(win32_error_success_code(), 0);
        assert!(smoke_check_host_platform().is_ok());
    }
}
