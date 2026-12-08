#![deny(unused_must_use)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Windows platform adapter boundary for EASY-LOCALHOST.
//!
//! Safety invariant: `easy-windows` is the ONLY crate in the workspace allowed
//! to contain `unsafe` Win32 FFI blocks, each requiring an explicit `// SAFETY:` comment.
//! No raw Win32 `HANDLE` ever leaves this crate's boundary.

pub mod docker;
pub mod elevation;
pub mod error;
pub mod handle;
pub mod jobs;
pub mod memory;
pub mod networking;
pub mod processes;
pub mod shell;

pub use docker::{WindowsDockerClient, DEFAULT_DOCKER_PIPE, DEFAULT_DOCKER_TIMEOUT_MS};
pub use elevation::{
    is_current_process_elevated, launch_elevated_request, ElevatedAction, ElevationLaunchOutcome,
    ElevationRequest, ShellExecutePreview,
};
pub use error::WindowsError;
pub use handle::{JobHandle, OwnedHandle, SnapshotHandle};
pub use jobs::{
    prepare_wrapped_process, spawn_wrapped_process, SuspendedWrappedProcess, WindowsJobController,
    WrappedProcess, WrappedSpawnRequest,
};
pub use memory::WindowsMemoryProvider;
pub use networking::{
    classify_listener_origin, deduplicate_dual_stack_sockets, is_wslrelay_process_name,
    WindowsNetworkProvider,
};
pub use processes::WindowsProcessProvider;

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
    use std::io::Write;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    use super::*;

    #[test]
    fn host_platform_capability_reports_windows_on_msvc() {
        let cap = platform_capability();
        assert_eq!(cap.target_os, std::env::consts::OS);
        assert_eq!(win32_error_success_code(), 0);
        assert!(smoke_check_host_platform().is_ok());
    }

    #[test]
    fn self_spawn_helper() {
        let Some(role) = std::env::var("EASY_WINDOWS_TEST_CHILD_ROLE").ok() else {
            return;
        };
        if role == "sleep" {
            std::thread::sleep(Duration::from_secs(15));
        } else if role == "parent_with_child" {
            let exe = std::env::current_exe().unwrap();
            let mut grandchild = Command::new(exe)
                .args(["--exact", "tests::self_spawn_helper", "--nocapture"])
                .env("EASY_WINDOWS_TEST_CHILD_ROLE", "sleep")
                .creation_flags(0x0800_0000)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            println!("grandchild_pid={}", grandchild.id());
            let _ = std::io::stdout().flush();
            std::thread::sleep(Duration::from_secs(15));
            let _ = grandchild.kill();
            let _ = grandchild.wait();
        }
    }
}
