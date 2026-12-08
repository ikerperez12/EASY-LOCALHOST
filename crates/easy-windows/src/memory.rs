use std::mem::size_of;
use std::path::PathBuf;

use easy_core::{
    Clock, EasyError, EasyResult, ImmutableSystemAllowlist, MemoryProvider, ProcessIdentity,
    ProcessMemoryMetrics, SmartTrimOutcome, SystemClock, SystemMemoryMetrics,
};
use windows_sys::Win32::System::ProcessStatus::{
    EmptyWorkingSet, GetPerformanceInfo, PERFORMANCE_INFORMATION,
};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::System::Threading::{
    PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA,
    PROCESS_VM_READ,
};

use crate::error::WindowsError;
use crate::handle::ProcessHandle;
use crate::processes::{query_process_memory_counters, query_windows_session_id};

/// Win32 implementation of [`easy_core::MemoryProvider`].
///
/// Provides honest, un-collapsed physical/commit system metrics (`GlobalMemoryStatusEx` +
/// `GetPerformanceInfo`), per-process private/working-set counters (`GetProcessMemoryInfo`),
/// and manual selective `EmptyWorkingSet` guarded by `ProcessIdentity` and `ImmutableSystemAllowlist`.
#[derive(Debug, Clone, Default)]
pub struct WindowsMemoryProvider;

impl WindowsMemoryProvider {
    /// Creates a new Windows memory adapter.
    pub fn new() -> Self {
        Self
    }
}

impl MemoryProvider for WindowsMemoryProvider {
    fn system_memory_metrics(&self) -> EasyResult<SystemMemoryMetrics> {
        let mut mem_status = MEMORYSTATUSEX {
            dwLength: u32::try_from(size_of::<MEMORYSTATUSEX>()).unwrap_or(0),
            ..Default::default()
        };
        // SAFETY: `mem_status.dwLength` is initialized to `size_of::<MEMORYSTATUSEX>()` as required.
        let mem_ok = unsafe { GlobalMemoryStatusEx(&mut mem_status) };
        if mem_ok == 0 {
            return Err(WindowsError::from_last_error(
                "GlobalMemoryStatusEx",
                "query system physical memory status",
            )
            .into());
        }

        let mut perf_info = PERFORMANCE_INFORMATION {
            cb: u32::try_from(size_of::<PERFORMANCE_INFORMATION>()).unwrap_or(0),
            ..Default::default()
        };
        // SAFETY: `perf_info.cb` is initialized to `size_of::<PERFORMANCE_INFORMATION>()` as required.
        let perf_ok = unsafe { GetPerformanceInfo(&mut perf_info, perf_info.cb) };
        if perf_ok == 0 {
            return Err(WindowsError::from_last_error(
                "GetPerformanceInfo",
                "query system commit charge and page size",
            )
            .into());
        }

        let page_size = perf_info.PageSize as u64;
        let commit_total_bytes = (perf_info.CommitTotal as u64).saturating_mul(page_size);
        let commit_limit_bytes = (perf_info.CommitLimit as u64).saturating_mul(page_size);
        let total_physical_bytes = mem_status.ullTotalPhys;
        let available_physical_bytes = mem_status.ullAvailPhys;
        let pagefile_total_bytes = mem_status
            .ullTotalPageFile
            .saturating_sub(total_physical_bytes);
        let pagefile_available_bytes = mem_status.ullAvailPageFile.min(pagefile_total_bytes);
        let memory_load_percent = u8::try_from(mem_status.dwMemoryLoad.min(100)).unwrap_or(100);

        Ok(SystemMemoryMetrics {
            total_physical_bytes,
            available_physical_bytes,
            memory_load_percent,
            commit_total_bytes,
            commit_limit_bytes,
            pagefile_total_bytes,
            pagefile_available_bytes,
            captured_at: SystemClock::new().now_utc(),
        })
    }

    fn process_memory_metrics(
        &self,
        identity: ProcessIdentity,
    ) -> EasyResult<Option<ProcessMemoryMetrics>> {
        if identity.pid == 0 {
            return Ok(None);
        }

        let handle = match ProcessHandle::open(identity.pid, PROCESS_QUERY_LIMITED_INFORMATION) {
            Ok(h) => h,
            Err(WindowsError::ProcessNotFound { .. }) => return Ok(None),
            Err(WindowsError::AccessDenied { .. }) => {
                match ProcessHandle::open(identity.pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)
                {
                    Ok(h) => h,
                    Err(_) => return Ok(None),
                }
            }
            Err(_) => return Ok(None),
        };

        if let Ok(false) = handle.is_alive() {
            return Ok(None);
        }

        if identity.is_verified() {
            let Ok(live_creation) = handle.creation_time() else {
                return Ok(None);
            };
            if !identity.matches_live(identity.pid, live_creation) {
                return Ok(None);
            }
        }

        match query_process_memory_counters(&handle) {
            Ok(metrics) => Ok(Some(metrics)),
            Err(WindowsError::AccessDenied { .. }) => Ok(None),
            Err(_) => Ok(None),
        }
    }

    fn trim_working_set(
        &self,
        identity: ProcessIdentity,
        allowlist: &ImmutableSystemAllowlist,
    ) -> EasyResult<SmartTrimOutcome> {
        identity.validate_for_mutation()?;

        if let Some(reason) = allowlist.is_protected(identity.pid, None, "", None) {
            return Ok(SmartTrimOutcome::SkippedProtected { reason });
        }

        let inspect_handle =
            match ProcessHandle::open(identity.pid, PROCESS_QUERY_LIMITED_INFORMATION) {
                Ok(h) => h,
                Err(WindowsError::ProcessNotFound { .. }) => {
                    return Err(EasyError::ProcessNotFound { identity });
                }
                Err(WindowsError::AccessDenied { .. }) => {
                    return Ok(SmartTrimOutcome::SkippedProtected {
                        reason: "access denied while inspecting target process identity"
                            .to_string(),
                    });
                }
                Err(err) => return Err(err.into()),
            };

        if let Ok(false) = inspect_handle.is_alive() {
            return Err(EasyError::ProcessNotFound { identity });
        }

        let live_creation = inspect_handle.creation_time()?;
        if !identity.matches_live(identity.pid, live_creation) {
            return Err(EasyError::ProcessIdentityMismatch {
                expected: identity,
                actual_creation_time: live_creation,
            });
        }

        let session_id = query_windows_session_id(identity.pid);
        let exe_path = inspect_handle.query_image_path().ok().map(PathBuf::from);
        let exe_name = exe_path
            .as_deref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();

        if let Some(reason) =
            allowlist.is_protected(identity.pid, session_id, &exe_name, exe_path.as_deref())
        {
            return Ok(SmartTrimOutcome::SkippedProtected { reason });
        }

        let before = query_process_memory_counters(&inspect_handle)
            .map(|m| m.working_set_bytes)
            .unwrap_or(0);

        let trim_handle = match ProcessHandle::open_verified(
            identity,
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA,
        ) {
            Ok(h) => h,
            Err(WindowsError::AccessDenied { .. }) => {
                return Ok(SmartTrimOutcome::Failed {
                    reason: "access denied requesting PROCESS_SET_QUOTA for EmptyWorkingSet"
                        .to_string(),
                });
            }
            Err(err) => return Err(err.into()),
        };

        // SAFETY: `trim_handle.as_raw()` is a verified process handle with `PROCESS_SET_QUOTA`
        // and `PROCESS_QUERY_LIMITED_INFORMATION` rights.
        let ok = unsafe { EmptyWorkingSet(trim_handle.as_raw()) };
        if ok == 0 {
            let err =
                WindowsError::from_last_error("EmptyWorkingSet", format!("pid={}", identity.pid));
            return Ok(SmartTrimOutcome::Failed {
                reason: err.to_string(),
            });
        }

        let after = query_process_memory_counters(&trim_handle)
            .map(|m| m.working_set_bytes)
            .unwrap_or(before);

        Ok(SmartTrimOutcome::Trimmed {
            working_set_before: before,
            working_set_after: after,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::time::Duration;

    use easy_core::{immutable_system_allowlist, load_embedded_background_apps, ProcessProvider};

    use crate::processes::WindowsProcessProvider;

    use super::*;

    #[test]
    fn system_memory_metrics_reports_real_physical_and_commit_counters() {
        let mem = WindowsMemoryProvider::new();
        let snap = mem.system_memory_metrics().unwrap();

        assert!(snap.total_physical_bytes > 0);
        assert!(snap.available_physical_bytes <= snap.total_physical_bytes);
        assert!(snap.memory_load_percent <= 100);
        assert!(snap.commit_limit_bytes >= snap.total_physical_bytes);
        assert!(snap.commit_total_bytes > 0);
        assert!(snap.pagefile_available_bytes <= snap.pagefile_total_bytes);
    }

    #[test]
    fn trim_working_set_blocks_protected_processes_and_trims_harmless_child() {
        let mem = WindowsMemoryProvider::new();
        let proc_provider = WindowsProcessProvider::new();
        let bg = load_embedded_background_apps().unwrap();
        let allowlist = immutable_system_allowlist(&bg);

        // Self-protection check: MUST refuse trimming EASY-LOCALHOST itself!
        let self_pid = std::process::id();
        let self_info = proc_provider
            .list_processes()
            .unwrap()
            .into_iter()
            .find(|p| p.identity.pid == self_pid)
            .unwrap();
        let self_outcome = mem
            .trim_working_set(self_info.identity, &allowlist)
            .unwrap();
        assert!(matches!(
            self_outcome,
            SmartTrimOutcome::SkippedProtected { .. }
        ));

        // System32 process protection check: MUST refuse trimming `C:\Windows\System32\cmd.exe`.
        let mut sys_child = Command::new("cmd.exe")
            .args(["/c", "ping -n 10 127.0.0.1 >nul"])
            .creation_flags(0x0800_0000)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let sys_pid = sys_child.id();
        std::thread::sleep(Duration::from_millis(120));
        if let Some(sys_info) = proc_provider
            .list_processes()
            .unwrap()
            .into_iter()
            .find(|p| p.identity.pid == sys_pid)
        {
            let sys_outcome = mem.trim_working_set(sys_info.identity, &allowlist).unwrap();
            assert!(matches!(
                sys_outcome,
                SmartTrimOutcome::SkippedProtected { .. }
            ));
        }
        let _ = sys_child.kill();
        let _ = sys_child.wait();

        // Spawn user-space helper child, verify metrics, mismatch protection, and EmptyWorkingSet trim.
        let exe = std::env::current_exe().unwrap();
        let mut child = Command::new(exe)
            .args(["--exact", "tests::self_spawn_helper", "--nocapture"])
            .env("EASY_WINDOWS_TEST_CHILD_ROLE", "sleep")
            .creation_flags(0x0800_0000)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let child_pid = child.id();
        std::thread::sleep(Duration::from_millis(120));

        let child_info = proc_provider
            .list_processes()
            .unwrap()
            .into_iter()
            .find(|p| p.identity.pid == child_pid)
            .unwrap();

        let proc_mem = mem
            .process_memory_metrics(child_info.identity)
            .unwrap()
            .unwrap();
        assert!(proc_mem.working_set_bytes > 0);

        let wrong_id = ProcessIdentity::new(
            child_pid,
            child_info.identity.creation_time.saturating_add(7),
        )
        .unwrap();
        assert!(matches!(
            mem.trim_working_set(wrong_id, &allowlist),
            Err(EasyError::ProcessIdentityMismatch { .. })
        ));

        let trimmed = mem
            .trim_working_set(child_info.identity, &allowlist)
            .unwrap();
        assert!(
            matches!(trimmed, SmartTrimOutcome::Trimmed { working_set_before, .. } if working_set_before > 0),
            "expected Trimmed outcome, got {trimmed:?}"
        );

        let _ = child.kill();
        let _ = child.wait();
    }
}
