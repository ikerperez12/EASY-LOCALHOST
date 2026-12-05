use std::mem::size_of;
use std::path::PathBuf;

use easy_core::{EasyResult, ImmutableSystemAllowlist, ProcessIdentity};
use windows_sys::Win32::Foundation::{ERROR_CANCELLED, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcessToken, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

use crate::error::{last_win32_error, WindowsError};
use crate::handle::{quote_windows_arg, to_wide_null, OwnedHandle, ProcessHandle};
use crate::processes::query_windows_session_id;

const DEFAULT_ELEVATION_TIMEOUT_MS: u64 = 15_000;

/// Returns `true` if the current process token is already running with elevated privileges.
pub fn is_current_process_elevated() -> EasyResult<bool> {
    let mut token_raw: HANDLE = core::ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns the current process pseudo-handle and `token_raw`
    // receives an owned token handle when `OpenProcessToken` succeeds.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_raw) };
    if ok == 0 {
        return Err(WindowsError::from_last_error(
            "OpenProcessToken",
            "query current process token elevation",
        )
        .into());
    }
    // SAFETY: `OpenProcessToken` succeeded and returned an owned token handle.
    let token = unsafe { OwnedHandle::from_raw(token_raw, "token", "OpenProcessToken") }?;

    let mut elevation = TOKEN_ELEVATION::default();
    let mut ret_len: u32 = 0;
    // SAFETY: `token.as_raw()` has `TOKEN_QUERY` access and `elevation` has exact `TOKEN_ELEVATION` size.
    let info_ok = unsafe {
        GetTokenInformation(
            token.as_raw(),
            TokenElevation,
            (&raw mut elevation).cast(),
            u32::try_from(size_of::<TOKEN_ELEVATION>()).unwrap_or(0),
            &mut ret_len,
        )
    };
    if info_ok == 0 {
        return Err(WindowsError::from_last_error(
            "GetTokenInformation",
            "TokenElevation",
        )
        .into());
    }

    Ok(elevation.TokenIsElevated != 0)
}

/// Scoped privileged operation requested on-demand via UAC (`"runas"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElevatedAction {
    /// Level 2 experimental standby/modified list purge (never enabled or run automatically).
    Level2CachePurge {
        flush_modified_list: bool,
        purge_low_priority_standby: bool,
    },
    /// Elevated termination of a single verified process that denied standard-user access.
    TerminateSingleProcess { identity: ProcessIdentity },
    /// Elevated working-set trim of a single verified process that denied standard-user access.
    TrimSingleProcess { identity: ProcessIdentity },
}

/// Dry-run preview of the Win32 `ShellExecuteExW` UAC request without spawning any prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellExecutePreview {
    pub verb: String,
    pub file: PathBuf,
    pub parameters: String,
    pub directory: Option<PathBuf>,
    pub show_cmd: i32,
}

/// Validated on-demand scoped UAC elevation request (`ShellExecuteExW` `"runas"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElevationRequest {
    pub executable: PathBuf,
    pub arguments: Vec<String>,
    pub working_directory: Option<PathBuf>,
    pub action: ElevatedAction,
    pub show_window: bool,
    pub wait_for_completion: bool,
    pub timeout_ms: u64,
}

impl ElevationRequest {
    /// Builds a scoped UAC request for `action` without consulting an allowlist.
    ///
    /// Prefer [`ElevationRequest::for_guarded_action`] in production paths so immutable system
    /// allowlist rules are enforced before prompting for UAC.
    pub fn for_action(executable: impl Into<PathBuf>, action: ElevatedAction) -> EasyResult<Self> {
        let executable = executable.into();
        if executable.as_os_str().is_empty() {
            return Err(WindowsError::InvalidInput {
                message: "elevation helper executable path cannot be empty".to_string(),
            }
            .into());
        }

        let arguments = build_action_arguments(&action)?;
        Ok(Self {
            executable,
            arguments,
            working_directory: None,
            action,
            show_window: false,
            wait_for_completion: true,
            timeout_ms: DEFAULT_ELEVATION_TIMEOUT_MS,
        })
    }

    /// Builds a scoped UAC request after validating target identity against `allowlist`.
    pub fn for_guarded_action(
        executable: impl Into<PathBuf>,
        action: ElevatedAction,
        allowlist: &ImmutableSystemAllowlist,
    ) -> EasyResult<Self> {
        match &action {
            ElevatedAction::Level2CachePurge {
                flush_modified_list,
                purge_low_priority_standby,
            } => {
                if !flush_modified_list && !purge_low_priority_standby {
                    return Err(WindowsError::InvalidInput {
                        message: "Level 2 cache purge must enable at least one purge flag"
                            .to_string(),
                    }
                    .into());
                }
            }
            ElevatedAction::TerminateSingleProcess { identity }
            | ElevatedAction::TrimSingleProcess { identity } => {
                identity.validate_for_mutation()?;
                if let Some(reason) = allowlist.is_protected(identity.pid, None, "", None) {
                    return Err(WindowsError::ProtectedProcess {
                        pid: identity.pid,
                        name: String::new(),
                        reason,
                    }
                    .into());
                }
                if let Ok(handle) =
                    ProcessHandle::open(identity.pid, PROCESS_QUERY_LIMITED_INFORMATION)
                {
                    let live_ct = handle.creation_time()?;
                    if !identity.matches_live(identity.pid, live_ct) {
                        return Err(WindowsError::IdentityMismatch {
                            expected: *identity,
                            actual_creation_time: live_ct,
                        }
                        .into());
                    }
                    let session_id = query_windows_session_id(identity.pid);
                    let exe_path = handle.query_image_path().ok().map(PathBuf::from);
                    let exe_name = exe_path
                        .as_deref()
                        .and_then(|p| p.file_name())
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    if let Some(reason) = allowlist.is_protected(
                        identity.pid,
                        session_id,
                        &exe_name,
                        exe_path.as_deref(),
                    ) {
                        return Err(WindowsError::ProtectedProcess {
                            pid: identity.pid,
                            name: exe_name,
                            reason,
                        }
                        .into());
                    }
                }
            }
        }

        Self::for_action(executable, action)
    }

    /// Renders a deterministic dry-run preview of the `ShellExecuteExW` `"runas"` payload.
    pub fn to_shell_execute_preview(&self) -> ShellExecutePreview {
        let parameters = self
            .arguments
            .iter()
            .map(|arg| quote_windows_arg(arg))
            .collect::<Vec<_>>()
            .join(" ");

        ShellExecutePreview {
            verb: "runas".to_string(),
            file: self.executable.clone(),
            parameters,
            directory: self.working_directory.clone(),
            show_cmd: if self.show_window {
                SW_SHOWNORMAL
            } else {
                SW_HIDE
            },
        }
    }
}

/// Outcome of an explicit on-demand UAC `ShellExecuteExW` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElevationLaunchOutcome {
    pub launched: bool,
    pub user_cancelled: bool,
    pub exit_code: Option<u32>,
}

/// Invokes `ShellExecuteExW` with `"runas"` exclusively on explicit user demand.
///
/// Never invoked on application startup. Handles UAC cancellation (`ERROR_CANCELLED`) cleanly.
pub fn launch_elevated_request(request: &ElevationRequest) -> EasyResult<ElevationLaunchOutcome> {
    if request.executable.as_os_str().is_empty() {
        return Err(WindowsError::InvalidInput {
            message: "elevation helper executable path cannot be empty".to_string(),
        }
        .into());
    }
    match &request.action {
        ElevatedAction::TerminateSingleProcess { identity }
        | ElevatedAction::TrimSingleProcess { identity } => identity.validate_for_mutation()?,
        ElevatedAction::Level2CachePurge { .. } => {}
    }

    let preview = request.to_shell_execute_preview();
    let wide_verb = to_wide_null(&preview.verb);
    let wide_file = to_wide_null(&preview.file.to_string_lossy());
    let wide_params = (!preview.parameters.is_empty()).then(|| to_wide_null(&preview.parameters));
    let wide_dir = preview
        .directory
        .as_ref()
        .map(|d| to_wide_null(&d.to_string_lossy()));

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: u32::try_from(size_of::<SHELLEXECUTEINFOW>()).unwrap_or(0),
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI,
        lpVerb: wide_verb.as_ptr(),
        lpFile: wide_file.as_ptr(),
        lpParameters: wide_params
            .as_ref()
            .map_or(core::ptr::null(), |buf| buf.as_ptr()),
        lpDirectory: wide_dir
            .as_ref()
            .map_or(core::ptr::null(), |buf| buf.as_ptr()),
        nShow: preview.show_cmd,
        ..Default::default()
    };

    // SAFETY: `sei.cbSize` is initialized and every non-null `PCWSTR` field points to a live
    // NUL-terminated UTF-16 buffer for the duration of `ShellExecuteExW`.
    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        let code = last_win32_error();
        if code == ERROR_CANCELLED {
            return Ok(ElevationLaunchOutcome {
                launched: false,
                user_cancelled: true,
                exit_code: None,
            });
        }
        return Err(WindowsError::from_win32_code(
            "ShellExecuteExW",
            code,
            format!("runas '{}'", preview.file.display()),
        )
        .into());
    }

    if sei.hProcess.is_null() {
        return Ok(ElevationLaunchOutcome {
            launched: true,
            user_cancelled: false,
            exit_code: None,
        });
    }

    // SAFETY: `SEE_MASK_NOCLOSEPROCESS` succeeded and returned an owned process handle in `sei.hProcess`.
    let proc_handle =
        unsafe { ProcessHandle::from_owned_raw(sei.hProcess, "ShellExecuteExW") }?;

    let mut exit_code = None;
    if request.wait_for_completion {
        let wait_ms = u32::try_from(request.timeout_ms.clamp(100, 60_000)).unwrap_or(15_000);
        // SAFETY: `proc_handle.as_raw()` is an owned handle returned by `ShellExecuteExW`.
        let wait_res = unsafe { WaitForSingleObject(proc_handle.as_raw(), wait_ms) };
        if wait_res == WAIT_OBJECT_0 {
            exit_code = proc_handle.exit_code().ok();
        }
    }

    Ok(ElevationLaunchOutcome {
        launched: true,
        user_cancelled: false,
        exit_code,
    })
}

fn build_action_arguments(action: &ElevatedAction) -> EasyResult<Vec<String>> {
    match action {
        ElevatedAction::Level2CachePurge {
            flush_modified_list,
            purge_low_priority_standby,
        } => {
            if !flush_modified_list && !purge_low_priority_standby {
                return Err(WindowsError::InvalidInput {
                    message: "Level 2 cache purge requires at least one enabled target list"
                        .to_string(),
                }
                .into());
            }
            let mut args = vec!["--elevated-action".to_string(), "level2-cache-purge".to_string()];
            if *flush_modified_list {
                args.push("--flush-modified".to_string());
            }
            if *purge_low_priority_standby {
                args.push("--purge-low-standby".to_string());
            }
            Ok(args)
        }
        ElevatedAction::TerminateSingleProcess { identity } => {
            identity.validate_for_mutation()?;
            Ok(vec![
                "--elevated-action".to_string(),
                "terminate-process".to_string(),
                "--pid".to_string(),
                identity.pid.to_string(),
                "--creation-time".to_string(),
                identity.creation_time.to_string(),
            ])
        }
        ElevatedAction::TrimSingleProcess { identity } => {
            identity.validate_for_mutation()?;
            Ok(vec![
                "--elevated-action".to_string(),
                "trim-process".to_string(),
                "--pid".to_string(),
                identity.pid.to_string(),
                "--creation-time".to_string(),
                identity.creation_time.to_string(),
            ])
        }
    }
}

#[cfg(test)]
mod tests {
    use easy_core::{immutable_system_allowlist, load_embedded_background_apps, EasyError};

    use super::*;

    #[test]
    fn current_process_elevation_query_succeeds() {
        let elevated = is_current_process_elevated().unwrap();
        let _is_bool: bool = elevated;
    }

    #[test]
    fn elevation_request_builder_formats_scoped_runas_and_enforces_allowlist() {
        let bg = load_embedded_background_apps().unwrap();
        let allowlist = immutable_system_allowlist(&bg);

        let purge_req = ElevationRequest::for_guarded_action(
            r"C:\Program Files\EasyLocalhost\easy-cli.exe",
            ElevatedAction::Level2CachePurge {
                flush_modified_list: true,
                purge_low_priority_standby: true,
            },
            &allowlist,
        )
        .unwrap();
        let preview = purge_req.to_shell_execute_preview();
        assert_eq!(preview.verb, "runas");
        assert_eq!(
            preview.parameters,
            "--elevated-action level2-cache-purge --flush-modified --purge-low-standby"
        );
        assert_eq!(preview.show_cmd, SW_HIDE);

        // Must reject unverified identity.
        let unverified = ProcessIdentity::unverified_pid(4242).unwrap();
        assert!(ElevationRequest::for_guarded_action(
            "easy-cli.exe",
            ElevatedAction::TerminateSingleProcess {
                identity: unverified,
            },
            &allowlist,
        )
        .is_err());

        // Must refuse protected self PID before UAC prompt is ever shown.
        let self_id = ProcessIdentity::new(std::process::id(), 12345).unwrap();
        let blocked = ElevationRequest::for_guarded_action(
            "easy-cli.exe",
            ElevatedAction::TerminateSingleProcess { identity: self_id },
            &allowlist,
        );
        assert!(matches!(blocked, Err(EasyError::ProtectedProcess { .. })));

        // Valid single-process trim request builds expected parameters.
        let external = ProcessIdentity::new(999_999, 888_888).unwrap();
        let trim_req = ElevationRequest::for_guarded_action(
            "easy-cli.exe",
            ElevatedAction::TrimSingleProcess { identity: external },
            &allowlist,
        )
        .unwrap();
        assert_eq!(
            trim_req.to_shell_execute_preview().parameters,
            "--elevated-action trim-process --pid 999999 --creation-time 888888"
        );
    }
}
