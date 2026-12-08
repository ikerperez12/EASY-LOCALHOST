use std::collections::HashSet;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use easy_core::{EasyResult, ProcessIdentity};
use windows_sys::Win32::Foundation::{
    CloseHandle, SetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS,
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA, FILETIME, HANDLE,
    INVALID_HANDLE_VALUE, STILL_ACTIVE,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JobObjectBasicProcessIdList,
    JobObjectExtendedLimitInformation, OpenJobObjectW, QueryInformationJobObject,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_BASIC_PROCESS_ID_LIST,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::SystemServices::{JOB_OBJECT_QUERY, JOB_OBJECT_TERMINATE};
use windows_sys::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::error::{last_win32_error, WindowsError};

static OWN_GROUP_IDENTITIES: OnceLock<Mutex<HashSet<ProcessIdentity>>> = OnceLock::new();

fn own_group_registry() -> &'static Mutex<HashSet<ProcessIdentity>> {
    OWN_GROUP_IDENTITIES.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Records a spawned child created with `CREATE_NEW_PROCESS_GROUP` for `in_own_process_group` tracking.
pub(crate) fn register_own_group_identity(identity: ProcessIdentity) {
    if let Ok(mut guard) = own_group_registry().lock() {
        guard.insert(identity);
    }
}

/// Returns `true` when `identity` was spawned by this process with `CREATE_NEW_PROCESS_GROUP`.
pub(crate) fn is_registered_own_group(identity: ProcessIdentity) -> bool {
    own_group_registry()
        .lock()
        .map(|guard| guard.contains(&identity))
        .unwrap_or(false)
}

/// Removes an exited or terminated child from the tracked `CREATE_NEW_PROCESS_GROUP` set.
pub(crate) fn unregister_own_group_identity(identity: ProcessIdentity) {
    if let Ok(mut guard) = own_group_registry().lock() {
        guard.remove(&identity);
    }
}

/// RAII wrapper around a valid Win32 kernel `HANDLE` that closes it on `Drop`.
///
/// No raw `HANDLE` is ever exposed outside `crates/easy-windows`.
#[derive(Debug)]
pub struct OwnedHandle {
    raw: HANDLE,
}

// SAFETY: Win32 kernel handles (`Process`, `Job`, `Snapshot`, `File`, `Token`, `Event`)
// are process-wide kernel object references and are safe to transfer across threads.
unsafe impl Send for OwnedHandle {}

// SAFETY: Concurrent shared references only pass an immutable handle value to thread-safe
// Win32 kernel APIs, and `CloseHandle` only executes once in `Drop` with exclusive `&mut self`.
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    /// Wraps a freshly returned Win32 handle, rejecting null and `INVALID_HANDLE_VALUE`.
    ///
    /// # Safety
    /// `raw` must either be invalid (`null` or `INVALID_HANDLE_VALUE`) or an owned,
    /// non-pseudo kernel `HANDLE` that has not already been closed.
    pub(crate) unsafe fn from_raw(
        raw: HANDLE,
        kind: &'static str,
        api: &'static str,
    ) -> Result<Self, WindowsError> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            let code = last_win32_error();
            if code != 0 {
                return Err(WindowsError::from_win32_code(api, code, kind));
            }
            return Err(WindowsError::InvalidHandle { kind });
        }
        Ok(Self { raw })
    }

    /// Returns the underlying handle for crate-internal Win32 FFI calls only.
    pub(crate) fn as_raw(&self) -> HANDLE {
        self.raw
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.raw.is_null() && self.raw != INVALID_HANDLE_VALUE {
            // SAFETY: `self.raw` is a valid owned kernel handle checked at construction and
            // is closed exactly once here during `Drop`.
            let closed = unsafe { CloseHandle(self.raw) };
            if closed == 0 {
                tracing::debug!(
                    win32_error = last_win32_error(),
                    "CloseHandle failed during OwnedHandle::drop"
                );
            }
            self.raw = core::ptr::null_mut();
        }
    }
}

/// RAII wrapper around a Toolhelp process snapshot (`CreateToolhelp32Snapshot`).
#[derive(Debug)]
pub struct SnapshotHandle(OwnedHandle);

impl SnapshotHandle {
    /// Captures a point-in-time snapshot of all running Windows processes.
    pub fn capture_processes() -> EasyResult<Self> {
        // SAFETY: `TH32CS_SNAPPROCESS` with process ID `0` takes a system-wide process snapshot.
        let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        // SAFETY: `CreateToolhelp32Snapshot` returns either `INVALID_HANDLE_VALUE` or an owned snapshot handle.
        let owned = unsafe { OwnedHandle::from_raw(raw, "snapshot", "CreateToolhelp32Snapshot") }?;
        Ok(Self(owned))
    }

    pub(crate) fn as_raw(&self) -> HANDLE {
        self.0.as_raw()
    }
}

/// RAII wrapper around a Windows Job Object handle (`CreateJobObjectW` / `OpenJobObjectW`).
#[derive(Debug)]
pub struct JobHandle(OwnedHandle);

impl JobHandle {
    /// Creates a new Job Object (optionally named, e.g. `Local\EasyLocalhost-...`).
    pub(crate) fn create(name: Option<&str>) -> Result<Self, WindowsError> {
        let wide_name = name.map(to_wide_null);
        let name_ptr = wide_name
            .as_ref()
            .map_or(core::ptr::null(), |buf| buf.as_ptr());

        // SAFETY: `lpJobAttributes` is null (default security, non-inheritable) and `name_ptr`
        // is either null or points to a NUL-terminated UTF-16 buffer valid for this call.
        // Reset the thread-local status before checking whether the name already existed.
        let raw = unsafe {
            SetLastError(0);
            CreateJobObjectW(core::ptr::null(), name_ptr)
        };
        let already_exists = name.is_some() && last_win32_error() == ERROR_ALREADY_EXISTS;
        // SAFETY: `CreateJobObjectW` returns null on failure or an owned job handle on success.
        let owned = unsafe { OwnedHandle::from_raw(raw, "job", "CreateJobObjectW") }?;
        if already_exists {
            return Err(WindowsError::from_win32_code(
                "CreateJobObjectW",
                ERROR_ALREADY_EXISTS,
                "a job already exists for this session ID",
            ));
        }
        Ok(Self(owned))
    }

    /// Opens an existing named Job Object with explicit access rights.
    pub(crate) fn open(name: &str, access: u32) -> Result<Option<Self>, WindowsError> {
        let wide = to_wide_null(name);
        // SAFETY: `wide` is a NUL-terminated UTF-16 string and `bInheritHandle` is `0`.
        let raw = unsafe { OpenJobObjectW(access, 0, wide.as_ptr()) };
        if raw.is_null() {
            let code = last_win32_error();
            if code == windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            return Err(WindowsError::from_win32_code("OpenJobObjectW", code, name));
        }
        // SAFETY: `raw` is non-null and owned by this caller.
        let owned = unsafe { OwnedHandle::from_raw(raw, "job", "OpenJobObjectW") }?;
        Ok(Some(Self(owned)))
    }

    /// Configures `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` with zero breakaway flags.
    pub(crate) fn set_kill_on_job_close(&self) -> Result<(), WindowsError> {
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        // SAFETY: `self.0.as_raw()` is a valid job handle and `info` has exact size and alignment
        // required by `JobObjectExtendedLimitInformation`.
        let ok = unsafe {
            SetInformationJobObject(
                self.0.as_raw(),
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                u32::try_from(core::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
                    .unwrap_or(0),
            )
        };
        if ok == 0 {
            return Err(WindowsError::from_last_error(
                "SetInformationJobObject",
                "JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
            ));
        }
        Ok(())
    }

    /// Assigns an open process handle to this Job Object.
    pub(crate) fn assign_process(&self, process: &ProcessHandle) -> Result<(), WindowsError> {
        // SAFETY: Both `self.0.as_raw()` (job) and `process.as_raw()` (process) are valid owned handles.
        let ok = unsafe { AssignProcessToJobObject(self.0.as_raw(), process.as_raw()) };
        if ok == 0 {
            return Err(WindowsError::from_last_error(
                "AssignProcessToJobObject",
                "assign process to session job",
            ));
        }
        Ok(())
    }

    /// Returns all active PIDs currently assigned to this Job Object.
    pub(crate) fn query_process_ids(&self) -> Result<Vec<u32>, WindowsError> {
        let mut capacity: usize = 64;
        for _ in 0..8 {
            let header_bytes = core::mem::size_of::<JOBOBJECT_BASIC_PROCESS_ID_LIST>();
            let extra_entries = capacity.saturating_sub(1);
            let total_bytes = header_bytes + extra_entries * core::mem::size_of::<usize>();
            let word_len = total_bytes.div_ceil(core::mem::size_of::<usize>());
            let mut buffer = vec![0usize; word_len];
            let mut returned_len: u32 = 0;

            // SAFETY: `buffer` is `usize`-aligned (matching `JOBOBJECT_BASIC_PROCESS_ID_LIST` alignment)
            // and has at least `total_bytes` allocated bytes.
            let ok = unsafe {
                QueryInformationJobObject(
                    self.0.as_raw(),
                    JobObjectBasicProcessIdList,
                    buffer.as_mut_ptr().cast(),
                    u32::try_from(total_bytes).unwrap_or(u32::MAX),
                    &mut returned_len,
                )
            };

            if ok == 0 {
                let code = last_win32_error();
                if code == ERROR_MORE_DATA {
                    capacity = capacity.saturating_mul(2);
                    continue;
                }
                return Err(WindowsError::from_win32_code(
                    "QueryInformationJobObject",
                    code,
                    "JobObjectBasicProcessIdList",
                ));
            }

            // SAFETY: `QueryInformationJobObject` succeeded and populated `JOBOBJECT_BASIC_PROCESS_ID_LIST`
            // at the start of `buffer`.
            let list = unsafe { &*(buffer.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>()) };
            let count = list.NumberOfProcessIdsInList as usize;
            let pid_ptr = (&raw const list.ProcessIdList).cast::<usize>();
            // SAFETY: On success `count` entries fit within `buffer` (`NumberOfProcessIdsInList` <= allocated `capacity`).
            let raw_pids = unsafe { core::slice::from_raw_parts(pid_ptr, count.min(capacity)) };
            let pids = raw_pids
                .iter()
                .filter_map(|&raw_pid| u32::try_from(raw_pid).ok())
                .filter(|&pid| pid > 0)
                .collect();
            return Ok(pids);
        }

        Err(WindowsError::Win32Call {
            api: "QueryInformationJobObject",
            code: ERROR_MORE_DATA,
            message: "job process list exceeded retry budget".to_string(),
        })
    }

    /// Terminates every process inside this Job Object with `exit_code`.
    pub(crate) fn terminate_all(&self, exit_code: u32) -> Result<(), WindowsError> {
        // SAFETY: `self.0.as_raw()` is a valid job handle with terminate permission.
        let ok = unsafe { TerminateJobObject(self.0.as_raw(), exit_code) };
        if ok == 0 {
            return Err(WindowsError::from_last_error(
                "TerminateJobObject",
                "terminate session job",
            ));
        }
        Ok(())
    }

    /// Queries how many processes are currently assigned to the named job without leaking any handle.
    pub fn is_valid(&self) -> bool {
        !self.0.as_raw().is_null() && self.0.as_raw() != INVALID_HANDLE_VALUE
    }

    /// Opens an existing named job for query/termination checks.
    pub(crate) fn open_for_query(name: &str) -> Result<Option<Self>, WindowsError> {
        Self::open(name, JOB_OBJECT_QUERY)
    }

    /// Opens an existing named job with query and termination permissions.
    pub(crate) fn open_for_all_access(name: &str) -> Result<Option<Self>, WindowsError> {
        Self::open(name, JOB_OBJECT_QUERY | JOB_OBJECT_TERMINATE)
    }
}

/// RAII wrapper around an open Windows process handle.
#[derive(Debug)]
pub(crate) struct ProcessHandle(OwnedHandle);

impl ProcessHandle {
    /// Opens an existing process by `pid` with the requested `access` mask.
    pub(crate) fn open(pid: u32, access: u32) -> Result<Self, WindowsError> {
        if pid == 0 {
            return Err(WindowsError::InvalidInput {
                message: "cannot open pid 0".to_string(),
            });
        }
        // SAFETY: `OpenProcess` takes plain integer arguments and returns null or an owned handle.
        let raw = unsafe { OpenProcess(access, 0, pid) };
        if raw.is_null() {
            let code = last_win32_error();
            if code == ERROR_INVALID_PARAMETER {
                let fallback_id = ProcessIdentity::unverified_pid(pid).map_err(|_| {
                    WindowsError::InvalidInput {
                        message: "invalid pid".to_string(),
                    }
                })?;
                return Err(WindowsError::ProcessNotFound {
                    identity: fallback_id,
                });
            }
            return Err(WindowsError::from_win32_code(
                "OpenProcess",
                code,
                format!("pid={pid}"),
            ));
        }
        // SAFETY: `raw` is a newly opened non-null kernel handle.
        let owned = unsafe { OwnedHandle::from_raw(raw, "process", "OpenProcess") }?;
        Ok(Self(owned))
    }

    /// Wraps an already-owned process handle returned by e.g. `CreateProcessW`.
    ///
    /// # Safety
    /// `raw` must be an owned process handle not yet wrapped by another RAII owner.
    pub(crate) unsafe fn from_owned_raw(
        raw: HANDLE,
        api: &'static str,
    ) -> Result<Self, WindowsError> {
        // SAFETY: Forwarded from caller invariant.
        let owned = unsafe { OwnedHandle::from_raw(raw, "process", api) }?;
        Ok(Self(owned))
    }

    pub(crate) fn as_raw(&self) -> HANDLE {
        self.0.as_raw()
    }

    /// Reads exact `CreationTime` as a 64-bit FILETIME tick count via `GetProcessTimes`.
    pub(crate) fn creation_time(&self) -> Result<u64, WindowsError> {
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();

        // SAFETY: `self.as_raw()` is a valid process handle and all four `FILETIME` out pointers
        // are valid, properly aligned stack variables.
        let ok = unsafe {
            GetProcessTimes(
                self.as_raw(),
                &mut creation,
                &mut exit,
                &mut kernel,
                &mut user,
            )
        };
        if ok == 0 {
            return Err(WindowsError::from_last_error(
                "GetProcessTimes",
                "query process creation time",
            ));
        }
        Ok(filetime_to_u64(creation))
    }

    /// Reads the process exit code via `GetExitCodeProcess`.
    pub(crate) fn exit_code(&self) -> Result<u32, WindowsError> {
        let mut code: u32 = 0;
        // SAFETY: `self.as_raw()` is a valid process handle and `&mut code` is writable.
        let ok = unsafe { GetExitCodeProcess(self.as_raw(), &mut code) };
        if ok == 0 {
            return Err(WindowsError::from_last_error(
                "GetExitCodeProcess",
                "query process exit code",
            ));
        }
        Ok(code)
    }

    /// Returns `true` when `GetExitCodeProcess` still reports `STILL_ACTIVE`.
    pub(crate) fn is_alive(&self) -> Result<bool, WindowsError> {
        let code = self.exit_code()?;
        Ok(code == STILL_ACTIVE as u32)
    }

    /// Queries the full Win32 executable path via `QueryFullProcessImageNameW`.
    pub(crate) fn query_image_path(&self) -> Result<String, WindowsError> {
        let mut capacity = 512usize;
        for _ in 0..4 {
            let mut buf = vec![0u16; capacity];
            let mut len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
            // SAFETY: `self.as_raw()` is a valid handle and `buf` has writable length `len`.
            let ok = unsafe {
                QueryFullProcessImageNameW(
                    self.as_raw(),
                    PROCESS_NAME_WIN32,
                    buf.as_mut_ptr(),
                    &mut len,
                )
            };
            if ok != 0 {
                let actual = (len as usize).min(buf.len());
                return Ok(String::from_utf16_lossy(&buf[..actual]));
            }
            let code = last_win32_error();
            if code == ERROR_INSUFFICIENT_BUFFER {
                capacity = capacity.saturating_mul(2);
                continue;
            }
            return Err(WindowsError::from_win32_code(
                "QueryFullProcessImageNameW",
                code,
                "query process image path",
            ));
        }
        Err(WindowsError::Win32Call {
            api: "QueryFullProcessImageNameW",
            code: ERROR_INSUFFICIENT_BUFFER,
            message: "executable path exceeded 4096 UTF-16 code units".to_string(),
        })
    }

    /// Returns `true` if Windows reports this process belongs to any Job Object.
    pub(crate) fn is_in_any_job(&self) -> Result<bool, WindowsError> {
        let mut in_job = 0i32;
        // SAFETY: `self.as_raw()` is a valid process handle, null job handle tests membership in any job.
        let ok = unsafe { IsProcessInJob(self.as_raw(), core::ptr::null_mut(), &mut in_job) };
        if ok == 0 {
            return Err(WindowsError::from_last_error(
                "IsProcessInJob",
                "check job membership",
            ));
        }
        Ok(in_job != 0)
    }

    /// Force-terminates only this single process handle (`TerminateProcess` is NOT recursive).
    pub(crate) fn terminate(&self, exit_code: u32) -> Result<(), WindowsError> {
        // SAFETY: `self.as_raw()` is a valid process handle opened with `PROCESS_TERMINATE`.
        let ok = unsafe { TerminateProcess(self.as_raw(), exit_code) };
        if ok == 0 {
            return Err(WindowsError::from_last_error(
                "TerminateProcess",
                "terminate single process",
            ));
        }
        Ok(())
    }

    /// Opens the process with limited query rights and verifies `CreationTime` matches `identity`.
    pub(crate) fn open_verified(
        identity: ProcessIdentity,
        access: u32,
    ) -> Result<Self, WindowsError> {
        identity
            .validate_for_mutation()
            .map_err(|err| WindowsError::InvalidInput {
                message: err.to_string(),
            })?;
        let proc_handle = Self::open(identity.pid, access | PROCESS_QUERY_LIMITED_INFORMATION)?;
        let live_creation = proc_handle.creation_time()?;
        if !identity.matches_live(identity.pid, live_creation) {
            return Err(WindowsError::IdentityMismatch {
                expected: identity,
                actual_creation_time: live_creation,
            });
        }
        Ok(proc_handle)
    }
}

/// Converts a Win32 `FILETIME` struct into a packed 64-bit tick count (`(high << 32) | low`).
pub(crate) fn filetime_to_u64(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

/// Encodes a Rust string slice as a NUL-terminated UTF-16 `Vec<u16>`.
pub(crate) fn to_wide_null(input: &str) -> Vec<u16> {
    OsStr::new(input)
        .encode_wide()
        .chain(core::iter::once(0))
        .collect()
}

/// Decodes a NUL-terminated UTF-16 slice (stopping at the first NUL code unit).
pub(crate) fn from_wide_null(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end])
}

/// Quotes a single argument according to Windows `CreateProcessW` / MSVC CRT parsing rules.
pub(crate) fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|ch| matches!(ch, ' ' | '\t' | '\n' | '\x0b' | '"'))
    {
        return arg.to_string();
    }

    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            out.push(ch);
            backslashes = 0;
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Builds a NUL-terminated UTF-16 command line suitable for `CreateProcessW`.
pub(crate) fn build_windows_command_line(program: &Path, args: &[String]) -> Vec<u16> {
    let mut parts = Vec::with_capacity(1 + args.len());
    parts.push(quote_windows_arg(&program.to_string_lossy()));
    for arg in args {
        parts.push(quote_windows_arg(arg));
    }
    to_wide_null(&parts.join(" "))
}

/// Splits a Windows command-line string into argv tokens following MSVC CRT rules.
pub(crate) fn split_windows_command_line(cmdline: &str) -> Vec<String> {
    let chars: Vec<char> = cmdline.chars().collect();
    let mut idx = 0usize;
    let mut args = Vec::new();

    while idx < chars.len() {
        while idx < chars.len() && (chars[idx] == ' ' || chars[idx] == '\t') {
            idx += 1;
        }
        if idx >= chars.len() {
            break;
        }

        let mut current = String::new();
        let mut in_quotes = false;

        while idx < chars.len() {
            let ch = chars[idx];
            if !in_quotes && (ch == ' ' || ch == '\t') {
                break;
            }

            if ch == '\\' {
                let mut slashes = 0usize;
                while idx < chars.len() && chars[idx] == '\\' {
                    slashes += 1;
                    idx += 1;
                }
                if idx < chars.len() && chars[idx] == '"' {
                    for _ in 0..(slashes / 2) {
                        current.push('\\');
                    }
                    if slashes % 2 == 1 {
                        current.push('"');
                        idx += 1;
                    } else if in_quotes && idx + 1 < chars.len() && chars[idx + 1] == '"' {
                        current.push('"');
                        idx += 2;
                    } else {
                        in_quotes = !in_quotes;
                        idx += 1;
                    }
                } else {
                    for _ in 0..slashes {
                        current.push('\\');
                    }
                }
                continue;
            }

            if ch == '"' {
                if in_quotes && idx + 1 < chars.len() && chars[idx + 1] == '"' {
                    current.push('"');
                    idx += 2;
                } else {
                    in_quotes = !in_quotes;
                    idx += 1;
                }
                continue;
            }

            current.push(ch);
            idx += 1;
        }

        args.push(current);
    }

    args
}

/// Normalizes a Windows error code where `ERROR_ACCESS_DENIED` maps cleanly to `true`.
pub(crate) fn is_access_denied_code(code: u32) -> bool {
    code == ERROR_ACCESS_DENIED
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_handle_rejects_null_and_invalid_handle_value() {
        // SAFETY: Passing null and INVALID_HANDLE_VALUE specifically tests invalid-handle rejection.
        unsafe {
            assert!(OwnedHandle::from_raw(core::ptr::null_mut(), "test", "TestApi").is_err());
            assert!(OwnedHandle::from_raw(INVALID_HANDLE_VALUE, "test", "TestApi").is_err());
        }
    }

    #[test]
    fn snapshot_handle_captures_current_process() {
        let snap = SnapshotHandle::capture_processes().unwrap();
        assert!(!snap.as_raw().is_null());
    }

    #[test]
    fn command_line_quote_and_split_roundtrip() {
        let program = Path::new(r"C:\Program Files\Nodejs\node.exe");
        let args = vec![
            "server.js".to_string(),
            "--name".to_string(),
            r#"hello "world" \"#.to_string(),
            "".to_string(),
        ];
        let wide = build_windows_command_line(program, &args);
        let cmd_str = from_wide_null(&wide);
        let parsed = split_windows_command_line(&cmd_str);
        assert_eq!(
            parsed,
            vec![
                r"C:\Program Files\Nodejs\node.exe".to_string(),
                "server.js".to_string(),
                "--name".to_string(),
                r#"hello "world" \"#.to_string(),
                "".to_string(),
            ]
        );
    }
}
