use std::collections::HashMap;
use std::mem::size_of;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use easy_core::{EasyError, EasyResult, JobController, ProcessIdentity, SessionId};
use windows_sys::Win32::Foundation::{WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, ResumeThread, WaitForSingleObject, CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW,
    CREATE_SUSPENDED, PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA,
    PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, STARTF_USESHOWWINDOW, STARTUPINFOW,
};

use crate::error::WindowsError;
use crate::handle::{
    build_windows_command_line, register_own_group_identity, to_wide_null,
    unregister_own_group_identity, JobHandle, OwnedHandle, ProcessHandle,
};

const SESSION_JOB_PREFIX: &str = r"Local\EasyLocalhost-";
const JOB_EXIT_WAIT: Duration = Duration::from_secs(1);

/// Request parameters for spawning a wrapped child process under a Windows Job Object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedSpawnRequest {
    pub session_id: SessionId,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub current_dir: Option<PathBuf>,
    pub create_new_process_group: bool,
    pub create_no_window: bool,
    pub allow_passive_fallback_on_job_denied: bool,
}

impl WrappedSpawnRequest {
    /// Builds a wrapped-process spawn request with `CREATE_NEW_PROCESS_GROUP` and `CREATE_NO_WINDOW` enabled.
    pub fn new(session_id: SessionId, program: impl Into<PathBuf>, args: Vec<String>) -> Self {
        Self {
            session_id,
            program: program.into(),
            args,
            current_dir: None,
            create_new_process_group: true,
            create_no_window: true,
            allow_passive_fallback_on_job_denied: true,
        }
    }
}

/// Owned handle bundle for a process spawned via the Errata #3 anti-race sequence.
///
/// Drops both the Job Object handle (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) and the root
/// process handle via strict RAII without ever exposing raw `HANDLE` values.
#[derive(Debug)]
pub struct WrappedProcess {
    pub identity: ProcessIdentity,
    pub job_name: Option<String>,
    pub job_assigned: bool,
    pub passive_backup_required: bool,
    pub passive_backup_reason: String,
    pub in_own_process_group: bool,
    job_handle: Option<JobHandle>,
    process_handle: ProcessHandle,
}

impl WrappedProcess {
    /// Waits up to `timeout_ms` for the wrapped root process to exit, returning its exit code if exited.
    pub fn wait(&self, timeout_ms: u32) -> EasyResult<Option<u32>> {
        // SAFETY: `self.process_handle.as_raw()` is an owned `CreateProcessW` handle with wait rights.
        let wait_res = unsafe { WaitForSingleObject(self.process_handle.as_raw(), timeout_ms) };
        match wait_res {
            WAIT_OBJECT_0 => {
                let code = self.process_handle.exit_code()?;
                unregister_own_group_identity(self.identity);
                Ok(Some(code))
            }
            WAIT_TIMEOUT => Ok(None),
            WAIT_FAILED => Err(WindowsError::from_last_error(
                "WaitForSingleObject",
                format!("pid={}", self.identity.pid),
            )
            .into()),
            other => Err(WindowsError::InvalidInput {
                message: format!(
                    "unexpected process wait result {other} for {}",
                    self.identity
                ),
            }
            .into()),
        }
    }

    /// Returns `true` if the wrapped root process is still running.
    pub fn is_alive(&self) -> EasyResult<bool> {
        Ok(self.process_handle.is_alive()?)
    }

    /// Terminates the wrapped Job Object (or the single root process if job fallback occurred).
    pub fn terminate(&self) -> EasyResult<()> {
        if let Some(job) = &self.job_handle {
            job.terminate_all(1)?;
        } else {
            self.process_handle.terminate(1)?;
        }
        unregister_own_group_identity(self.identity);
        Ok(())
    }

    /// Queries all currently active process identities contained in the wrapped Job Object.
    pub fn list_contained_processes(&self) -> EasyResult<Vec<ProcessIdentity>> {
        let Some(job) = &self.job_handle else {
            return Ok(vec![self.identity]);
        };
        resolve_job_pids(job)
    }
}

/// An assigned job and suspended child awaiting session registration.
#[derive(Debug)]
pub struct SuspendedWrappedProcess {
    process: Option<WrappedProcess>,
    primary_thread: OwnedHandle,
}

impl SuspendedWrappedProcess {
    /// Resumes the child only after the caller has successfully registered the session.
    pub fn register_and_resume<E: From<EasyError>>(
        mut self,
        register: impl FnOnce(&WrappedProcess) -> Result<(), E>,
    ) -> Result<WrappedProcess, E> {
        let process = self.process.as_ref().ok_or_else(|| EasyError::Platform {
            operation: "ResumeThread".to_string(),
            message: "missing suspended wrapped process".to_string(),
        })?;
        register(process)?;
        if process.in_own_process_group {
            register_own_group_identity(process.identity);
        }
        // SAFETY: The handle is the owned primary thread from CreateProcessW(CREATE_SUSPENDED).
        let previous_count = unsafe { ResumeThread(self.primary_thread.as_raw()) };
        if previous_count == u32::MAX {
            return Err(EasyError::from(WindowsError::from_last_error(
                "ResumeThread",
                format!("pid={}", process.identity.pid),
            ))
            .into());
        }
        if previous_count != 1 {
            return Err(EasyError::Platform {
                operation: "ResumeThread".to_string(),
                message: format!(
                    "unexpected suspend count {previous_count} for {}",
                    process.identity
                ),
            }
            .into());
        }
        self.process.take().ok_or_else(|| {
            EasyError::Platform {
                operation: "ResumeThread".to_string(),
                message: "missing resumed wrapped process".to_string(),
            }
            .into()
        })
    }
}

impl Drop for SuspendedWrappedProcess {
    fn drop(&mut self) {
        if let Some(process) = &self.process {
            if let Err(error) = process.terminate() {
                tracing::warn!(pid = process.identity.pid, %error, "could not terminate unregistered wrapped process");
            }
        }
    }
}

/// Win32 implementation of [`easy_core::JobController`] using RAII Job Objects.
#[derive(Debug, Default)]
pub struct WindowsJobController {
    active_jobs: Mutex<HashMap<String, JobHandle>>,
}

impl WindowsJobController {
    /// Creates a new Job Object controller.
    pub fn new() -> Self {
        Self {
            active_jobs: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the deterministic Win32 local Job Object name for `session_id`.
    pub fn job_name_for_session(session_id: &SessionId) -> String {
        format!("{SESSION_JOB_PREFIX}{}", session_id.as_str())
    }

    /// Executes [`spawn_wrapped_process`] and registers the resulting `JobHandle` (if assigned)
    /// inside this controller so [`JobController`] queries and termination manage it directly.
    pub fn spawn_and_register(&self, req: &WrappedSpawnRequest) -> EasyResult<WrappedProcess> {
        let mut wrapped = spawn_wrapped_process(req)?;
        if let (Some(job_name), Some(job_handle)) = (&wrapped.job_name, wrapped.job_handle.take()) {
            if let Ok(mut guard) = self.active_jobs.lock() {
                guard.insert(job_name.clone(), job_handle);
            } else {
                wrapped.job_handle = Some(job_handle);
            }
        }
        Ok(wrapped)
    }
}

impl JobController for WindowsJobController {
    fn assign_to_session_job(
        &self,
        session_id: &SessionId,
        identity: ProcessIdentity,
    ) -> EasyResult<String> {
        identity.validate_for_mutation()?;
        let job_name = Self::job_name_for_session(session_id);
        let proc_handle =
            ProcessHandle::open_verified(identity, PROCESS_SET_QUOTA | PROCESS_TERMINATE)?;

        let mut guard = self.active_jobs.lock().map_err(|_| EasyError::Platform {
            operation: "job_controller_lock".to_string(),
            message: "active job registry lock poisoned".to_string(),
        })?;

        if let Some(existing_job) = guard.get(&job_name) {
            existing_job.assign_process(&proc_handle)?;
            return Ok(job_name);
        }

        let job = JobHandle::create(Some(&job_name))?;
        job.set_kill_on_job_close()?;
        job.assign_process(&proc_handle)?;
        guard.insert(job_name.clone(), job);
        Ok(job_name)
    }

    fn list_job_processes(&self, job_name: &str) -> EasyResult<Vec<ProcessIdentity>> {
        if let Ok(guard) = self.active_jobs.lock() {
            if let Some(job) = guard.get(job_name) {
                return resolve_job_pids(job);
            }
        }
        let Some(job) = JobHandle::open_for_query(job_name)? else {
            return Ok(Vec::new());
        };
        resolve_job_pids(&job)
    }

    fn terminate_session_job(&self, job_name: &str) -> EasyResult<usize> {
        let removed_job = self
            .active_jobs
            .lock()
            .ok()
            .and_then(|mut guard| guard.remove(job_name));

        let job = match removed_job {
            Some(job) => job,
            None => match JobHandle::open_for_all_access(job_name)? {
                Some(job) => job,
                None => return Ok(0),
            },
        };

        let members = resolve_job_pids(&job).unwrap_or_default();
        let member_count = members.len();
        let wait_handles: Vec<_> = members
            .iter()
            .filter_map(|&id| ProcessHandle::open_verified(id, PROCESS_SYNCHRONIZE).ok())
            .collect();
        job.terminate_all(1)?;

        // A job can drop its members before their process handles are signaled.
        // Let callers inspect survivors after the verified members have had time to exit.
        let deadline = Instant::now() + JOB_EXIT_WAIT;
        for handle in wait_handles {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let wait_ms = u32::try_from(remaining.as_millis()).unwrap_or(0);
            // SAFETY: Each handle was opened with PROCESS_SYNCHRONIZE.
            unsafe { WaitForSingleObject(handle.as_raw(), wait_ms) };
        }
        for id in members {
            unregister_own_group_identity(id);
        }
        Ok(member_count)
    }
}

/// Spawns a wrapped process strictly obeying the Errata #3 anti-race protocol:
/// 1. `CreateJobObjectW`
/// 2. `SetInformationJobObject` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, zero breakaway flags)
/// 3. `CreateProcessW` with `CREATE_SUSPENDED` (+ `CREATE_NEW_PROCESS_GROUP` when requested)
/// 4. `AssignProcessToJobObject` (checked return value; handles nested jobs / denied fallback cleanly)
/// 5. Record `ProcessIdentity { pid, creation_time }`
/// 6. `ResumeThread` (checked `!= u32::MAX`)
pub fn spawn_wrapped_process(req: &WrappedSpawnRequest) -> EasyResult<WrappedProcess> {
    prepare_wrapped_process(req)?.register_and_resume(|_| Ok(()))
}

/// Creates and assigns the suspended child. The caller registers it before resuming.
pub fn prepare_wrapped_process(req: &WrappedSpawnRequest) -> EasyResult<SuspendedWrappedProcess> {
    if req.program.as_os_str().is_empty() {
        return Err(WindowsError::InvalidInput {
            message: "wrapped spawn program path cannot be empty".to_string(),
        }
        .into());
    }

    // Step 1: Create Job Object and verify handle validity.
    let job_name = WindowsJobController::job_name_for_session(&req.session_id);
    let job_handle = JobHandle::create(Some(&job_name))?;

    // Step 2: Enforce `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` with NO breakaway flags.
    job_handle.set_kill_on_job_close()?;

    // Step 3: Spawn child in suspended state (`CREATE_SUSPENDED`).
    let wide_app = to_wide_null(&req.program.to_string_lossy());
    let mut wide_cmdline = build_windows_command_line(&req.program, &req.args);
    let wide_cwd = req
        .current_dir
        .as_ref()
        .map(|dir| to_wide_null(&dir.to_string_lossy()));

    let mut flags = CREATE_SUSPENDED;
    if req.create_new_process_group {
        flags |= CREATE_NEW_PROCESS_GROUP;
    }
    if req.create_no_window {
        flags |= CREATE_NO_WINDOW;
    }

    let startup = STARTUPINFOW {
        cb: u32::try_from(size_of::<STARTUPINFOW>()).unwrap_or(0),
        dwFlags: STARTF_USESHOWWINDOW,
        wShowWindow: 0,
        ..Default::default()
    };
    let mut proc_info = PROCESS_INFORMATION::default();

    // SAFETY: `wide_app`, `wide_cmdline` (mutable per `CreateProcessW` spec), and `wide_cwd`
    // remain valid NUL-terminated UTF-16 buffers for the synchronous `CreateProcessW` call.
    // `bInheritHandles` is `0` to prevent accidental handle leaks.
    let created = unsafe {
        CreateProcessW(
            wide_app.as_ptr(),
            wide_cmdline.as_mut_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            0,
            flags,
            core::ptr::null(),
            wide_cwd.as_ref().map_or(core::ptr::null(), |b| b.as_ptr()),
            &raw const startup,
            &mut proc_info,
        )
    };
    if created == 0 {
        return Err(WindowsError::from_last_error(
            "CreateProcessW",
            format!("spawn '{}'", req.program.display()),
        )
        .into());
    }

    // Wrap BOTH kernel handles immediately so any subsequent error cleans them up via RAII.
    // SAFETY: `CreateProcessW` returned non-zero and populated owned `hProcess` and `hThread`.
    let process_handle =
        unsafe { ProcessHandle::from_owned_raw(proc_info.hProcess, "CreateProcessW") }?;
    // SAFETY: `CreateProcessW` populated owned `hThread`.
    let thread_handle =
        unsafe { OwnedHandle::from_raw(proc_info.hThread, "thread", "CreateProcessW") }?;

    let creation_time = match process_handle.creation_time() {
        Ok(ct) if ct > 0 => ct,
        Ok(_) => {
            let _ = process_handle.terminate(1);
            return Err(WindowsError::InvalidInput {
                message: "GetProcessTimes returned zero creation_time for wrapped child"
                    .to_string(),
            }
            .into());
        }
        Err(err) => {
            let _ = process_handle.terminate(1);
            return Err(err.into());
        }
    };

    let identity = match ProcessIdentity::new(proc_info.dwProcessId, creation_time) {
        Ok(id) => id,
        Err(err) => {
            let _ = process_handle.terminate(1);
            return Err(err);
        }
    };

    // Step 4: Assign suspended process to Job Object, strictly checking Win32 return status.
    let (assigned_job, job_assigned, backup_reason) = match job_handle
        .assign_process(&process_handle)
    {
        Ok(()) => (
            Some(job_handle),
            true,
            "passive scanner remains active as backup against out-of-proc COM/ShellExecute escapes"
                .to_string(),
        ),
        Err(err) => {
            let is_denied = matches!(err, WindowsError::AccessDenied { .. });
            if !req.allow_passive_fallback_on_job_denied || !is_denied {
                let _ = process_handle.terminate(1);
                return Err(err.into());
            }
            tracing::warn!(
                pid = identity.pid,
                job_name = %job_name,
                error = %err,
                "AssignProcessToJobObject blocked by enclosing job policy; degrading to tracked passive fallback before ResumeThread"
            );
            (
                None,
                false,
                format!(
                    "Job assignment denied by environment ({err}); passive scanner backup required"
                ),
            )
        }
    };

    Ok(SuspendedWrappedProcess {
        process: Some(WrappedProcess {
            identity,
            job_name: job_assigned.then_some(job_name),
            job_assigned,
            passive_backup_required: true,
            passive_backup_reason: backup_reason,
            in_own_process_group: req.create_new_process_group,
            job_handle: assigned_job,
            process_handle,
        }),
        primary_thread: thread_handle,
    })
}

fn resolve_job_pids(job: &JobHandle) -> EasyResult<Vec<ProcessIdentity>> {
    let pids = job.query_process_ids()?;
    let mut identities = Vec::with_capacity(pids.len());
    for pid in pids {
        let id = match ProcessHandle::open(pid, PROCESS_QUERY_LIMITED_INFORMATION) {
            Ok(proc_handle) => match proc_handle.creation_time() {
                Ok(ct) if ct > 0 => ProcessIdentity::new(pid, ct)?,
                _ => ProcessIdentity::unverified_pid(pid)?,
            },
            Err(_) => ProcessIdentity::unverified_pid(pid)?,
        };
        identities.push(id);
    }
    Ok(identities)
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use super::*;

    #[test]
    fn wrapped_child_waits_for_registration_and_rejects_duplicate_job_names() {
        let req = WrappedSpawnRequest::new(
            SessionId::new_v4(),
            Path::new(r"C:\Windows\System32\cmd.exe"),
            vec!["/d".into(), "/c".into(), "exit".into(), "7".into()],
        );
        let suspended = prepare_wrapped_process(&req).unwrap();
        let child = suspended
            .register_and_resume(|process| -> EasyResult<()> {
                assert!(process.identity.is_verified());
                assert_eq!(process.wait(100).unwrap(), None);
                if process.job_assigned {
                    let error = prepare_wrapped_process(&req).unwrap_err();
                    assert!(error.to_string().contains("job already exists"));
                }
                Ok(())
            })
            .unwrap();
        assert_eq!(child.wait(5_000).unwrap(), Some(7));
    }

    #[test]
    fn failed_wrapped_registration_terminates_the_suspended_child() {
        let req = WrappedSpawnRequest::new(
            SessionId::new_v4(),
            Path::new(r"C:\Windows\System32\cmd.exe"),
            vec!["/d".into(), "/c".into(), "exit".into(), "0".into()],
        );
        let suspended = prepare_wrapped_process(&req).unwrap();
        let mut handle = None;
        let result = suspended.register_and_resume(|process| {
            handle =
                Some(ProcessHandle::open_verified(process.identity, PROCESS_SYNCHRONIZE).unwrap());
            Err(EasyError::Platform {
                operation: "register fixture".into(),
                message: "simulated registration failure".into(),
            })
        });
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("registration failure"));
        let handle = handle.unwrap();
        // SAFETY: The process handle was independently opened with PROCESS_SYNCHRONIZE.
        assert_eq!(
            unsafe { WaitForSingleObject(handle.as_raw(), 5_000) },
            WAIT_OBJECT_0
        );
    }

    #[test]
    fn wrapped_spawn_assigns_job_tracks_children_and_terminates_cleanly() {
        let session_id = SessionId::new_v4();
        let req = WrappedSpawnRequest::new(
            session_id.clone(),
            Path::new(r"C:\Windows\System32\cmd.exe"),
            vec!["/c".to_string(), "ping -n 20 127.0.0.1 >nul".to_string()],
        );

        let controller = WindowsJobController::new();
        let wrapped = controller.spawn_and_register(&req).unwrap();

        assert!(wrapped.identity.is_verified());
        assert!(wrapped.in_own_process_group);
        assert!(wrapped.passive_backup_required);
        assert!(wrapped.is_alive().unwrap());

        if wrapped.job_assigned {
            let job_name = wrapped.job_name.clone().unwrap();
            // Wait briefly for `cmd.exe` to spawn child `ping.exe` inside the same Job Object.
            std::thread::sleep(Duration::from_millis(250));
            let members = controller.list_job_processes(&job_name).unwrap();
            assert!(
                members.iter().any(|id| id.pid == wrapped.identity.pid),
                "job {job_name} must list root wrapped pid {}",
                wrapped.identity.pid
            );

            let killed = controller.terminate_session_job(&job_name).unwrap();
            assert!(killed >= 1);

            let exit = wrapped.wait(0).unwrap();
            assert!(exit.is_some());
            assert!(controller.list_job_processes(&job_name).unwrap().is_empty());
        } else {
            wrapped.terminate().unwrap();
            let _ = wrapped.wait(2_000);
        }
    }

    #[test]
    fn dropping_wrapped_process_kills_on_job_close() {
        let session_id = SessionId::new_v4();
        let req = WrappedSpawnRequest::new(
            session_id,
            Path::new(r"C:\Windows\System32\cmd.exe"),
            vec!["/c".to_string(), "ping -n 20 127.0.0.1 >nul".to_string()],
        );

        let wrapped = spawn_wrapped_process(&req).unwrap();
        let id = wrapped.identity;
        assert!(wrapped.is_alive().unwrap());

        if wrapped.job_assigned {
            drop(wrapped);
            std::thread::sleep(Duration::from_millis(150));
            let probe = ProcessHandle::open(id.pid, PROCESS_QUERY_LIMITED_INFORMATION);
            let still_same_live = match probe {
                Ok(h) => {
                    h.creation_time().ok() == Some(id.creation_time)
                        && h.is_alive().unwrap_or(false)
                }
                Err(_) => false,
            };
            assert!(
                !still_same_live,
                "KILL_ON_JOB_CLOSE must terminate wrapped tree on Drop"
            );
        } else {
            let _ = wrapped.terminate();
        }
    }
}
