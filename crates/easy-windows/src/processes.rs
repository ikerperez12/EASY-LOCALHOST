use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use easy_core::{
    ClosePhase, ClosePlan, ClosePreviewItem, CloseStepOutcome, CloseStepResult, EasyError,
    EasyResult, GracefulCloseMethod, ImmutableSystemAllowlist, ProcessIdentity,
    ProcessMemoryMetrics, ProcessNode, ProcessProvider, RawProcessInfo, TreeCloseResult,
};
use windows_sys::core::BOOL;
use windows_sys::Wdk::System::Threading::{
    NtQueryInformationProcess, ProcessBasicInformation, ProcessCommandLineInformation,
    ProcessWow64Information,
};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_NO_MORE_FILES, HWND, LPARAM, STATUS_SUCCESS, UNICODE_STRING,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Console::{GenerateConsoleCtrlEvent, CTRL_BREAK_EVENT};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    Process32FirstW, Process32NextW, PROCESSENTRY32W,
};
use windows_sys::Win32::System::ProcessStatus::{
    GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{
    IsWow64Process, WaitForSingleObject, PEB, PROCESS_BASIC_INFORMATION, PROCESS_QUERY_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, PROCESS_VM_READ,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindow, GetWindowThreadProcessId, IsWindowVisible, PostMessageW, GW_OWNER,
    WM_CLOSE,
};

use crate::error::{last_win32_error, WindowsError};
use crate::handle::{
    from_wide_null, is_access_denied_code, is_registered_own_group, split_windows_command_line,
    unregister_own_group_identity, ProcessHandle, SnapshotHandle,
};

const MAX_PEB_STRING_BYTES: usize = 65_534;
const PEB32_PROCESS_PARAMETERS_OFFSET: usize = 0x10;
const PARAMS32_READ_LEN: usize = 0x48;
const PARAMS32_CWD_OFFSET: usize = 0x24;
const PARAMS32_CMDLINE_OFFSET: usize = 0x40;
const PARAMS64_READ_LEN: usize = 0x80;
const PARAMS64_CWD_OFFSET: usize = 0x38;
const PARAMS64_CMDLINE_OFFSET: usize = 0x70;
const MIN_VALID_USER_ADDR: usize = 0x10000;
const MAX_VALID_USER_ADDR64: usize = 0x7FFF_FFFF_0000;
const MAX_VALID_USER_ADDR32: usize = 0xFFFF_0000;

/// Win32 implementation of [`easy_core::ProcessProvider`].
#[derive(Debug, Clone, Default)]
pub struct WindowsProcessProvider;

impl WindowsProcessProvider {
    /// Creates a new Windows process adapter.
    pub fn new() -> Self {
        Self
    }
}

#[derive(Debug, Clone)]
struct SnapshotEntry {
    pid: u32,
    parent_pid: Option<u32>,
    name: String,
}

#[derive(Debug, Clone, Default)]
struct PebExtractionResult {
    command_line: Option<String>,
    cwd: Option<PathBuf>,
    degraded: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RemoteUnicodeSlice {
    pub length_bytes: u16,
    pub max_length_bytes: u16,
    pub buffer_addr: usize,
}

impl RemoteUnicodeSlice {
    /// Validates remote `UNICODE_STRING` headers defensively against concurrent PEB mutation.
    pub(crate) fn validate(self, is_wow64: bool) -> Result<usize, ()> {
        let len = self.length_bytes as usize;
        if len == 0 {
            return Ok(0);
        }
        if !len.is_multiple_of(2) || len > MAX_PEB_STRING_BYTES {
            return Err(());
        }
        if self.max_length_bytes > 0 && self.length_bytes > self.max_length_bytes {
            return Err(());
        }
        let max_addr = if is_wow64 {
            MAX_VALID_USER_ADDR32
        } else {
            MAX_VALID_USER_ADDR64
        };
        if self.buffer_addr < MIN_VALID_USER_ADDR
            || self.buffer_addr >= max_addr
            || !self.buffer_addr.is_multiple_of(2)
        {
            return Err(());
        }
        Ok(len)
    }
}

impl ProcessProvider for WindowsProcessProvider {
    fn list_processes(&self) -> EasyResult<Vec<RawProcessInfo>> {
        inspect_process_snapshot(None)
    }

    fn list_processes_by_pid(&self, pids: &HashSet<u32>) -> EasyResult<Vec<RawProcessInfo>> {
        inspect_process_snapshot(Some(pids))
    }

    fn get_process(&self, identity: ProcessIdentity) -> EasyResult<Option<RawProcessInfo>> {
        if identity.pid == 0 {
            return Ok(None);
        }

        let snapshot_entries = enumerate_snapshot_entries()?;
        let Some(entry) = snapshot_entries.into_iter().find(|e| e.pid == identity.pid) else {
            return Ok(None);
        };
        let hwnd_pids = collect_top_level_hwnd_pids();
        let Some(info) = inspect_process_entry(&entry, hwnd_pids.contains(&entry.pid))? else {
            return Ok(None);
        };

        if identity.is_verified() && info.identity != identity {
            return Ok(None);
        }

        Ok(Some(info))
    }

    fn build_process_tree(&self, root: ProcessIdentity) -> EasyResult<Option<ProcessNode>> {
        let all_processes = self.list_processes()?;
        Ok(build_process_tree_from_slice(&all_processes, root))
    }

    fn execute_close_plan(
        &self,
        plan: &ClosePlan,
        allowlist: &ImmutableSystemAllowlist,
    ) -> EasyResult<TreeCloseResult> {
        execute_close_plan_impl(plan, allowlist)
    }
}

fn inspect_process_snapshot(pids: Option<&HashSet<u32>>) -> EasyResult<Vec<RawProcessInfo>> {
    let mut entries = enumerate_snapshot_entries()?;
    entries.retain(|entry| entry.pid != 0 && pids.is_none_or(|pids| pids.contains(&entry.pid)));
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let hwnd_pids = collect_top_level_hwnd_pids();
    let mut results = Vec::with_capacity(entries.len());
    for entry in entries {
        if let Some(info) = inspect_process_entry(&entry, hwnd_pids.contains(&entry.pid))? {
            results.push(info);
        }
    }
    Ok(results)
}

/// Pure tree-building routine extracted so cycle and PID-reuse guards can be unit-tested cleanly.
pub(crate) fn build_process_tree_from_slice(
    all_processes: &[RawProcessInfo],
    root: ProcessIdentity,
) -> Option<ProcessNode> {
    let mut by_pid: HashMap<u32, &RawProcessInfo> = HashMap::with_capacity(all_processes.len());
    for proc_info in all_processes {
        by_pid.insert(proc_info.identity.pid, proc_info);
    }

    let root_proc = by_pid.get(&root.pid).copied()?;
    if root.is_verified() && root_proc.identity != root {
        return None;
    }

    let mut children_by_ppid: HashMap<u32, Vec<&RawProcessInfo>> = HashMap::new();
    for proc_info in all_processes {
        if let Some(ppid) = proc_info.parent_pid {
            if ppid != proc_info.identity.pid {
                children_by_ppid.entry(ppid).or_default().push(proc_info);
            }
        }
    }

    for kids in children_by_ppid.values_mut() {
        kids.sort_by_key(|child| child.identity.pid);
    }

    let mut visited = HashSet::new();
    Some(build_node_recursive(
        root_proc,
        &children_by_ppid,
        &mut visited,
    ))
}

fn build_node_recursive(
    info: &RawProcessInfo,
    children_by_ppid: &HashMap<u32, Vec<&RawProcessInfo>>,
    visited: &mut HashSet<u32>,
) -> ProcessNode {
    visited.insert(info.identity.pid);

    let mut children = Vec::new();
    if let Some(raw_children) = children_by_ppid.get(&info.identity.pid) {
        for &child in raw_children {
            if visited.contains(&child.identity.pid) {
                continue;
            }
            // Anti-PID-reuse guard: a genuine child cannot predate its parent when both
            // creation timestamps are verified.
            if info.identity.is_verified()
                && child.identity.is_verified()
                && child.identity.creation_time < info.identity.creation_time
            {
                continue;
            }
            children.push(build_node_recursive(child, children_by_ppid, visited));
        }
    }

    ProcessNode {
        identity: info.identity,
        parent_pid: info.parent_pid,
        windows_session_id: info.windows_session_id,
        name: info.name.clone(),
        exe_path: info.exe_path.clone(),
        command_line: info.command_line.clone(),
        cwd: info.cwd.clone(),
        peb_read_degraded: info.peb_read_degraded,
        has_top_level_hwnd: info.has_top_level_hwnd,
        in_own_process_group: info.in_own_process_group,
        in_session_job: info.in_session_job,
        memory: info.memory,
        children,
    }
}

fn enumerate_snapshot_entries() -> EasyResult<Vec<SnapshotEntry>> {
    let snapshot = SnapshotHandle::capture_processes()?;
    let mut entry = PROCESSENTRY32W {
        dwSize: u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(0),
        ..Default::default()
    };

    // SAFETY: `snapshot.as_raw()` is a valid Toolhelp snapshot and `entry.dwSize` is initialized.
    let first_ok = unsafe { Process32FirstW(snapshot.as_raw(), &mut entry) };
    if first_ok == 0 {
        let code = last_win32_error();
        if code == ERROR_NO_MORE_FILES {
            return Ok(Vec::new());
        }
        return Err(
            WindowsError::from_win32_code("Process32FirstW", code, "enumerate processes").into(),
        );
    }

    let mut entries = Vec::with_capacity(256);
    loop {
        entries.push(SnapshotEntry {
            pid: entry.th32ProcessID,
            parent_pid: (entry.th32ParentProcessID > 0).then_some(entry.th32ParentProcessID),
            name: from_wide_null(&entry.szExeFile),
        });

        // SAFETY: `snapshot.as_raw()` and `&mut entry` remain valid from `Process32FirstW`.
        let next_ok = unsafe { Process32NextW(snapshot.as_raw(), &mut entry) };
        if next_ok == 0 {
            let code = last_win32_error();
            if code == ERROR_NO_MORE_FILES {
                break;
            }
            return Err(WindowsError::from_win32_code(
                "Process32NextW",
                code,
                "continue process enumeration",
            )
            .into());
        }
    }

    Ok(entries)
}

fn inspect_process_entry(
    entry: &SnapshotEntry,
    has_top_level_hwnd: bool,
) -> EasyResult<Option<RawProcessInfo>> {
    let pid = entry.pid;
    let windows_session_id = query_windows_session_id(pid);

    let (handle, has_vm_read) =
        match ProcessHandle::open(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ) {
            Ok(h) => (Some(h), true),
            Err(WindowsError::ProcessNotFound { .. }) => return Ok(None),
            Err(WindowsError::AccessDenied { .. }) => {
                match ProcessHandle::open(pid, PROCESS_QUERY_LIMITED_INFORMATION) {
                    Ok(h) => (Some(h), false),
                    Err(WindowsError::ProcessNotFound { .. }) => return Ok(None),
                    Err(_) => (None, false),
                }
            }
            Err(_) => (None, false),
        };

    let Some(proc_handle) = handle else {
        let identity = ProcessIdentity::unverified_pid(pid)?;
        return Ok(Some(RawProcessInfo {
            identity,
            parent_pid: entry.parent_pid,
            windows_session_id,
            name: entry.name.clone(),
            exe_path: None,
            cwd: None,
            command_line: None,
            command_args: Vec::new(),
            env_vars: Vec::new(),
            peb_read_degraded: true,
            has_top_level_hwnd,
            in_own_process_group: false,
            in_session_job: false,
            memory: ProcessMemoryMetrics::default(),
            is_accessible: false,
        }));
    };

    let creation_time = proc_handle.creation_time().unwrap_or(0);
    let identity = if creation_time > 0 {
        ProcessIdentity::new(pid, creation_time)?
    } else {
        ProcessIdentity::unverified_pid(pid)?
    };

    let exe_path = proc_handle.query_image_path().ok().map(PathBuf::from);
    let memory = query_process_memory_counters(&proc_handle).unwrap_or_default();
    let in_session_job = proc_handle.is_in_any_job().unwrap_or(false);
    let in_own_process_group = is_registered_own_group(identity);

    let peb = if has_vm_read {
        read_peb_best_effort(&proc_handle)
    } else {
        // Fallback: `ProcessCommandLineInformation` may succeed with limited query rights,
        // while `peb_read_degraded` MUST remain `true` since full PEB/CWD access was denied.
        let cmdline = query_command_line_via_nt(&proc_handle);
        PebExtractionResult {
            command_line: cmdline,
            cwd: None,
            degraded: true,
        }
    };

    let command_args = peb
        .command_line
        .as_deref()
        .map(split_windows_command_line)
        .unwrap_or_default();

    Ok(Some(RawProcessInfo {
        identity,
        parent_pid: entry.parent_pid,
        windows_session_id,
        name: entry.name.clone(),
        exe_path,
        cwd: peb.cwd,
        command_line: peb.command_line,
        command_args,
        env_vars: Vec::new(),
        peb_read_degraded: peb.degraded,
        has_top_level_hwnd,
        in_own_process_group,
        in_session_job,
        memory,
        is_accessible: has_vm_read,
    }))
}

pub(crate) fn query_windows_session_id(pid: u32) -> Option<u32> {
    let mut session_id: u32 = 0;
    // SAFETY: `ProcessIdToSessionId` writes a `u32` into `&mut session_id` when returning non-zero.
    let ok = unsafe { ProcessIdToSessionId(pid, &mut session_id) };
    (ok != 0).then_some(session_id)
}

pub(crate) fn query_process_memory_counters(
    proc_handle: &ProcessHandle,
) -> Result<ProcessMemoryMetrics, WindowsError> {
    let mut counters = PROCESS_MEMORY_COUNTERS_EX {
        cb: u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS_EX>()).unwrap_or(0),
        ..Default::default()
    };

    // SAFETY: `GetProcessMemoryInfo` explicitly documents passing `*mut PROCESS_MEMORY_COUNTERS_EX`
    // cast to `*mut PROCESS_MEMORY_COUNTERS` when `cb == size_of::<PROCESS_MEMORY_COUNTERS_EX>()`.
    let ok = unsafe {
        GetProcessMemoryInfo(
            proc_handle.as_raw(),
            (&raw mut counters).cast::<PROCESS_MEMORY_COUNTERS>(),
            counters.cb,
        )
    };
    if ok == 0 {
        return Err(WindowsError::from_last_error(
            "GetProcessMemoryInfo",
            "query process memory counters",
        ));
    }

    Ok(ProcessMemoryMetrics {
        private_bytes: counters.PrivateUsage as u64,
        working_set_bytes: counters.WorkingSetSize as u64,
        peak_working_set_bytes: counters.PeakWorkingSetSize as u64,
        pagefile_bytes: counters.PagefileUsage as u64,
    })
}

fn read_peb_best_effort(proc_handle: &ProcessHandle) -> PebExtractionResult {
    // Retry once on transient concurrent PEB mutation before degrading cleanly.
    for attempt in 0..2 {
        match read_peb_single_attempt(proc_handle) {
            Ok(result) => return result,
            Err(PebAttemptError::AccessDenied) => break,
            Err(PebAttemptError::TransientMutation) if attempt == 0 => continue,
            Err(PebAttemptError::TransientMutation | PebAttemptError::Unavailable) => break,
        }
    }

    let fallback_cmd = query_command_line_via_nt(proc_handle);
    PebExtractionResult {
        command_line: fallback_cmd,
        cwd: None,
        degraded: true,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PebAttemptError {
    AccessDenied,
    TransientMutation,
    Unavailable,
}

fn read_peb_single_attempt(
    proc_handle: &ProcessHandle,
) -> Result<PebExtractionResult, PebAttemptError> {
    let is_wow64 = is_process_wow64(proc_handle)?;
    if is_wow64 {
        read_peb32_attempt(proc_handle)
    } else {
        read_peb64_attempt(proc_handle)
    }
}

fn is_process_wow64(proc_handle: &ProcessHandle) -> Result<bool, PebAttemptError> {
    let mut wow64_flag: BOOL = 0;
    // SAFETY: `proc_handle.as_raw()` is valid and `&mut wow64_flag` is a writable `BOOL`.
    let ok = unsafe { IsWow64Process(proc_handle.as_raw(), &mut wow64_flag) };
    if ok == 0 {
        return Err(PebAttemptError::Unavailable);
    }
    Ok(wow64_flag != 0)
}

fn read_peb32_attempt(proc_handle: &ProcessHandle) -> Result<PebExtractionResult, PebAttemptError> {
    let mut peb32_addr: usize = 0;
    let mut ret_len: u32 = 0;
    // SAFETY: `ProcessWow64Information` writes a pointer-sized value into `peb32_addr`.
    let status = unsafe {
        NtQueryInformationProcess(
            proc_handle.as_raw(),
            ProcessWow64Information,
            (&raw mut peb32_addr).cast::<c_void>(),
            u32::try_from(size_of::<usize>()).unwrap_or(0),
            &mut ret_len,
        )
    };
    if status != STATUS_SUCCESS {
        return Err(classify_nt_status(status));
    }
    if !(MIN_VALID_USER_ADDR..MAX_VALID_USER_ADDR32).contains(&peb32_addr) {
        return Err(PebAttemptError::Unavailable);
    }

    let params_ptr32 =
        read_remote_u32(proc_handle, peb32_addr + PEB32_PROCESS_PARAMETERS_OFFSET)? as usize;
    if !(MIN_VALID_USER_ADDR..MAX_VALID_USER_ADDR32).contains(&params_ptr32) {
        return Err(PebAttemptError::TransientMutation);
    }

    let params_buf = read_remote_bytes(proc_handle, params_ptr32, PARAMS32_READ_LEN)?;
    let (cwd_slice, cmd_slice) =
        parse_params32_slices(&params_buf).ok_or(PebAttemptError::TransientMutation)?;

    extract_strings_from_slices(proc_handle, cwd_slice, cmd_slice, true)
}

fn read_peb64_attempt(proc_handle: &ProcessHandle) -> Result<PebExtractionResult, PebAttemptError> {
    let mut pbi = PROCESS_BASIC_INFORMATION::default();
    let mut ret_len: u32 = 0;
    // SAFETY: `ProcessBasicInformation` writes `PROCESS_BASIC_INFORMATION` into `pbi`.
    let status = unsafe {
        NtQueryInformationProcess(
            proc_handle.as_raw(),
            ProcessBasicInformation,
            (&raw mut pbi).cast::<c_void>(),
            u32::try_from(size_of::<PROCESS_BASIC_INFORMATION>()).unwrap_or(0),
            &mut ret_len,
        )
    };
    if status != STATUS_SUCCESS {
        return Err(classify_nt_status(status));
    }

    let peb_addr = pbi.PebBaseAddress as usize;
    if !(MIN_VALID_USER_ADDR..MAX_VALID_USER_ADDR64).contains(&peb_addr) {
        return Err(PebAttemptError::Unavailable);
    }

    let params_offset = offset_of!(PEB, ProcessParameters);
    let params_addr = read_remote_u64(proc_handle, peb_addr + params_offset)? as usize;
    if !(MIN_VALID_USER_ADDR..MAX_VALID_USER_ADDR64).contains(&params_addr) {
        return Err(PebAttemptError::TransientMutation);
    }

    let params_buf = read_remote_bytes(proc_handle, params_addr, PARAMS64_READ_LEN)?;
    let (cwd_slice, cmd_slice) =
        parse_params64_slices(&params_buf).ok_or(PebAttemptError::TransientMutation)?;

    extract_strings_from_slices(proc_handle, cwd_slice, cmd_slice, false)
}

fn extract_strings_from_slices(
    proc_handle: &ProcessHandle,
    cwd_slice: RemoteUnicodeSlice,
    cmd_slice: RemoteUnicodeSlice,
    is_wow64: bool,
) -> Result<PebExtractionResult, PebAttemptError> {
    let cwd_raw = read_remote_unicode_string(proc_handle, cwd_slice, is_wow64)?;
    let cmd_raw = read_remote_unicode_string(proc_handle, cmd_slice, is_wow64)?;

    let cwd = cwd_raw.and_then(|s| normalize_peb_cwd(&s));
    let command_line = cmd_raw.filter(|s| !s.is_empty());

    Ok(PebExtractionResult {
        command_line,
        cwd,
        degraded: false,
    })
}

pub(crate) fn parse_params64_slices(
    buf: &[u8],
) -> Option<(RemoteUnicodeSlice, RemoteUnicodeSlice)> {
    if buf.len() < PARAMS64_READ_LEN {
        return None;
    }
    let cwd = RemoteUnicodeSlice {
        length_bytes: read_le_u16(buf, PARAMS64_CWD_OFFSET)?,
        max_length_bytes: read_le_u16(buf, PARAMS64_CWD_OFFSET + 2)?,
        buffer_addr: usize::try_from(read_le_u64(buf, PARAMS64_CWD_OFFSET + 8)?).ok()?,
    };
    let cmd = RemoteUnicodeSlice {
        length_bytes: read_le_u16(buf, PARAMS64_CMDLINE_OFFSET)?,
        max_length_bytes: read_le_u16(buf, PARAMS64_CMDLINE_OFFSET + 2)?,
        buffer_addr: usize::try_from(read_le_u64(buf, PARAMS64_CMDLINE_OFFSET + 8)?).ok()?,
    };
    Some((cwd, cmd))
}

pub(crate) fn parse_params32_slices(
    buf: &[u8],
) -> Option<(RemoteUnicodeSlice, RemoteUnicodeSlice)> {
    if buf.len() < PARAMS32_READ_LEN {
        return None;
    }
    let cwd = RemoteUnicodeSlice {
        length_bytes: read_le_u16(buf, PARAMS32_CWD_OFFSET)?,
        max_length_bytes: read_le_u16(buf, PARAMS32_CWD_OFFSET + 2)?,
        buffer_addr: read_le_u32(buf, PARAMS32_CWD_OFFSET + 4)? as usize,
    };
    let cmd = RemoteUnicodeSlice {
        length_bytes: read_le_u16(buf, PARAMS32_CMDLINE_OFFSET)?,
        max_length_bytes: read_le_u16(buf, PARAMS32_CMDLINE_OFFSET + 2)?,
        buffer_addr: read_le_u32(buf, PARAMS32_CMDLINE_OFFSET + 4)? as usize,
    };
    Some((cwd, cmd))
}

fn read_le_u16(buf: &[u8], offset: usize) -> Option<u16> {
    let slice = buf.get(offset..offset + 2)?;
    let bytes: [u8; 2] = slice.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_le_u32(buf: &[u8], offset: usize) -> Option<u32> {
    let slice = buf.get(offset..offset + 4)?;
    let bytes: [u8; 4] = slice.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_le_u64(buf: &[u8], offset: usize) -> Option<u64> {
    let slice = buf.get(offset..offset + 8)?;
    let bytes: [u8; 8] = slice.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn read_remote_u32(proc_handle: &ProcessHandle, addr: usize) -> Result<u32, PebAttemptError> {
    let bytes = read_remote_bytes(proc_handle, addr, 4)?;
    read_le_u32(&bytes, 0).ok_or(PebAttemptError::TransientMutation)
}

fn read_remote_u64(proc_handle: &ProcessHandle, addr: usize) -> Result<u64, PebAttemptError> {
    let bytes = read_remote_bytes(proc_handle, addr, 8)?;
    read_le_u64(&bytes, 0).ok_or(PebAttemptError::TransientMutation)
}

fn read_remote_bytes(
    proc_handle: &ProcessHandle,
    addr: usize,
    len: usize,
) -> Result<Vec<u8>, PebAttemptError> {
    let mut buf = vec![0u8; len];
    let mut bytes_read: usize = 0;

    // SAFETY: `proc_handle.as_raw()` is a valid process handle and `buf` has exact writable
    // capacity `len`. Remote address `addr` is validated in user-mode range and `ReadProcessMemory`
    // safely fails on unmapped/guarded remote pages without faulting our process.
    let ok = unsafe {
        ReadProcessMemory(
            proc_handle.as_raw(),
            addr as *const c_void,
            buf.as_mut_ptr().cast::<c_void>(),
            len,
            &mut bytes_read,
        )
    };
    if ok == 0 {
        let code = last_win32_error();
        if is_access_denied_code(code) {
            return Err(PebAttemptError::AccessDenied);
        }
        return Err(PebAttemptError::TransientMutation);
    }
    if bytes_read != len {
        return Err(PebAttemptError::TransientMutation);
    }
    Ok(buf)
}

fn read_remote_unicode_string(
    proc_handle: &ProcessHandle,
    slice: RemoteUnicodeSlice,
    is_wow64: bool,
) -> Result<Option<String>, PebAttemptError> {
    let byte_len = slice
        .validate(is_wow64)
        .map_err(|_| PebAttemptError::TransientMutation)?;
    if byte_len == 0 {
        return Ok(None);
    }

    let raw_bytes = read_remote_bytes(proc_handle, slice.buffer_addr, byte_len)?;
    let mut units = Vec::with_capacity(byte_len / 2);
    for chunk in raw_bytes.as_chunks::<2>().0 {
        let unit = u16::from_le_bytes([chunk[0], chunk[1]]);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }

    // Strict UTF-16 validation detects mid-write concurrent PEB corruption so caller can retry/degrade.
    let decoded = String::from_utf16(&units).map_err(|_| PebAttemptError::TransientMutation)?;
    Ok(Some(decoded))
}

fn normalize_peb_cwd(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim_end_matches('\0').trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let normalized = if bytes.len() > 3 && trimmed.ends_with('\\') {
        &trimmed[..trimmed.len() - 1]
    } else {
        trimmed
    };
    Some(PathBuf::from(normalized))
}

fn classify_nt_status(status: i32) -> PebAttemptError {
    const STATUS_ACCESS_DENIED: i32 = -1073741790; // 0xC0000022
    if status == STATUS_ACCESS_DENIED {
        PebAttemptError::AccessDenied
    } else {
        PebAttemptError::Unavailable
    }
}

fn query_command_line_via_nt(proc_handle: &ProcessHandle) -> Option<String> {
    let mut ret_len: u32 = 0;
    // SAFETY: Querying required length with null/zero buffer returns `STATUS_INFO_LENGTH_MISMATCH`
    // and writes required byte count into `ret_len`.
    let _ = unsafe {
        NtQueryInformationProcess(
            proc_handle.as_raw(),
            ProcessCommandLineInformation,
            core::ptr::null_mut(),
            0,
            &mut ret_len,
        )
    };
    let req_bytes = usize::try_from(ret_len).ok()?;
    if req_bytes < size_of::<UNICODE_STRING>() || req_bytes > MAX_PEB_STRING_BYTES + 128 {
        return None;
    }

    let word_len = req_bytes.div_ceil(size_of::<usize>());
    let mut buf = vec![0usize; word_len];
    let mut actual_len: u32 = 0;
    // SAFETY: `buf` is `usize`-aligned (satisfying `UNICODE_STRING` alignment) and holds at least
    // `req_bytes` writable bytes.
    let status = unsafe {
        NtQueryInformationProcess(
            proc_handle.as_raw(),
            ProcessCommandLineInformation,
            buf.as_mut_ptr().cast::<c_void>(),
            u32::try_from(word_len * size_of::<usize>()).unwrap_or(0),
            &mut actual_len,
        )
    };
    if status != STATUS_SUCCESS {
        return None;
    }

    // SAFETY: `NtQueryInformationProcess` succeeded and wrote a `UNICODE_STRING` at the base of `buf`
    // whose `Buffer` pointer points into the trailing bytes of `buf`.
    let us = unsafe { &*(buf.as_ptr().cast::<UNICODE_STRING>()) };
    let byte_len = us.Length as usize;
    if byte_len == 0 || !byte_len.is_multiple_of(2) || byte_len > MAX_PEB_STRING_BYTES {
        return None;
    }
    let buf_start = buf.as_ptr() as usize;
    let buf_end = buf_start + buf.len() * size_of::<usize>();
    let str_ptr = us.Buffer as usize;
    if str_ptr < buf_start + size_of::<UNICODE_STRING>()
        || str_ptr.saturating_add(byte_len) > buf_end
    {
        return None;
    }
    // SAFETY: `str_ptr..str_ptr + byte_len` lies strictly inside `buf`, and `us.Buffer` is UTF-16.
    let slice = unsafe { core::slice::from_raw_parts(us.Buffer, byte_len / 2) };
    let text = from_wide_null(slice);
    (!text.is_empty()).then_some(text)
}

struct EnumWindowsPidSet {
    pids: HashSet<u32>,
}

struct EnumWindowsTarget {
    target_pid: u32,
    hwnds: Vec<HWND>,
}

fn collect_top_level_hwnd_pids() -> HashSet<u32> {
    let mut ctx = EnumWindowsPidSet {
        pids: HashSet::new(),
    };
    // SAFETY: `enum_visible_top_level_pid_cb` never unwinds and writes into `ctx` for the duration
    // of this synchronous `EnumWindows` call.
    unsafe {
        let _ = EnumWindows(
            Some(enum_visible_top_level_pid_cb),
            (&raw mut ctx) as LPARAM,
        );
    }
    ctx.pids
}

fn collect_top_level_hwnds_for_pid(target_pid: u32) -> Vec<HWND> {
    let mut ctx = EnumWindowsTarget {
        target_pid,
        hwnds: Vec::new(),
    };
    // SAFETY: `enum_target_hwnds_cb` never unwinds and pushes into `ctx.hwnds` during this call.
    unsafe {
        let _ = EnumWindows(Some(enum_target_hwnds_cb), (&raw mut ctx) as LPARAM);
    }
    ctx.hwnds
}

fn is_eligible_top_level_hwnd(hwnd: HWND) -> bool {
    // SAFETY: `IsWindowVisible` and `GetWindow(..., GW_OWNER)` safely accept any enumerated `HWND`.
    unsafe { IsWindowVisible(hwnd) != 0 && GetWindow(hwnd, GW_OWNER).is_null() }
}

unsafe extern "system" fn enum_visible_top_level_pid_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    if lparam == 0 {
        return 0;
    }
    if is_eligible_top_level_hwnd(hwnd) {
        let mut pid: u32 = 0;
        // SAFETY: `hwnd` is a live handle passed by `EnumWindows` and `&mut pid` is writable.
        unsafe {
            let _ = GetWindowThreadProcessId(hwnd, &mut pid);
        }
        if pid > 0 {
            // SAFETY: `lparam` points to `EnumWindowsPidSet` alive on the calling stack.
            let ctx = unsafe { &mut *(lparam as *mut EnumWindowsPidSet) };
            ctx.pids.insert(pid);
        }
    }
    1
}

unsafe extern "system" fn enum_target_hwnds_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    if lparam == 0 {
        return 0;
    }
    if is_eligible_top_level_hwnd(hwnd) {
        let mut pid: u32 = 0;
        // SAFETY: `hwnd` is passed by `EnumWindows` and `&mut pid` is valid.
        unsafe {
            let _ = GetWindowThreadProcessId(hwnd, &mut pid);
        }
        // SAFETY: `lparam` points to `EnumWindowsTarget` alive on the calling stack.
        let ctx = unsafe { &mut *(lparam as *mut EnumWindowsTarget) };
        if pid == ctx.target_pid {
            ctx.hwnds.push(hwnd);
        }
    }
    1
}

struct ActiveCloseTarget<'a> {
    item: &'a ClosePreviewItem,
    graceful_sent: GracefulCloseMethod,
    exited_gracefully: bool,
    exit_code: Option<u32>,
}

fn execute_close_plan_impl(
    plan: &ClosePlan,
    allowlist: &ImmutableSystemAllowlist,
) -> EasyResult<TreeCloseResult> {
    // Root-to-child order: preserve plan order stably ordered by depth.
    let mut ordered_items: Vec<&ClosePreviewItem> = plan.items.iter().collect();
    ordered_items.sort_by_key(|item| item.depth);

    let mut steps = Vec::with_capacity(ordered_items.len());
    let mut revalidated_nodes = 0usize;
    let mut terminated_count = 0usize;
    let mut already_exited_count = 0usize;
    let mut skipped_count = 0usize;
    let mut failed_count = 0usize;
    let mut tree_pid_min_creation: HashMap<u32, u64> = HashMap::new();
    let mut handled_identities: HashSet<ProcessIdentity> = HashSet::new();

    // Steps 1 & 2: Pre-validation + Identity revalidation + Allowlist enforcement.
    let mut active_targets: Vec<ActiveCloseTarget<'_>> = Vec::new();

    for item in ordered_items {
        handled_identities.insert(item.identity);

        if item.protected {
            skipped_count += 1;
            steps.push(CloseStepOutcome {
                identity: item.identity,
                phase: ClosePhase::PreValidation,
                graceful_attempted: GracefulCloseMethod::None,
                result: CloseStepResult::SkippedProtected {
                    reason: item
                        .protection_reason
                        .clone()
                        .unwrap_or_else(|| "marked protected in close plan".to_string()),
                },
                win32_error: None,
                exit_code: None,
            });
            continue;
        }

        if let Err(err) = item.identity.validate_for_mutation() {
            skipped_count += 1;
            steps.push(CloseStepOutcome {
                identity: item.identity,
                phase: ClosePhase::PreValidation,
                graceful_attempted: GracefulCloseMethod::None,
                result: CloseStepResult::SkippedProtected {
                    reason: format!("unverified identity cannot be mutated: {err}"),
                },
                win32_error: None,
                exit_code: None,
            });
            continue;
        }

        match revalidate_target_before_action(item.identity, &item.name, allowlist) {
            RevalidationStatus::Valid { min_creation_time } => {
                revalidated_nodes += 1;
                tree_pid_min_creation.insert(item.identity.pid, min_creation_time);
                active_targets.push(ActiveCloseTarget {
                    item,
                    graceful_sent: GracefulCloseMethod::None,
                    exited_gracefully: false,
                    exit_code: None,
                });
            }
            RevalidationStatus::AlreadyExited { exit_code } => {
                already_exited_count += 1;
                steps.push(CloseStepOutcome {
                    identity: item.identity,
                    phase: ClosePhase::PreValidation,
                    graceful_attempted: GracefulCloseMethod::None,
                    result: CloseStepResult::AlreadyExited,
                    win32_error: None,
                    exit_code,
                });
            }
            RevalidationStatus::IdentityMismatch {
                actual_creation_time,
            } => {
                skipped_count += 1;
                steps.push(CloseStepOutcome {
                    identity: item.identity,
                    phase: ClosePhase::PreValidation,
                    graceful_attempted: GracefulCloseMethod::None,
                    result: CloseStepResult::IdentityMismatch {
                        actual_creation_time,
                    },
                    win32_error: None,
                    exit_code: None,
                });
            }
            RevalidationStatus::Protected { reason } => {
                skipped_count += 1;
                steps.push(CloseStepOutcome {
                    identity: item.identity,
                    phase: ClosePhase::PreValidation,
                    graceful_attempted: GracefulCloseMethod::None,
                    result: CloseStepResult::SkippedProtected { reason },
                    win32_error: None,
                    exit_code: None,
                });
            }
            RevalidationStatus::AccessDenied { win32_error } => {
                failed_count += 1;
                steps.push(CloseStepOutcome {
                    identity: item.identity,
                    phase: ClosePhase::PreValidation,
                    graceful_attempted: GracefulCloseMethod::None,
                    result: CloseStepResult::AccessDenied,
                    win32_error: Some(win32_error),
                    exit_code: None,
                });
            }
            RevalidationStatus::Failed {
                reason,
                win32_error,
            } => {
                failed_count += 1;
                steps.push(CloseStepOutcome {
                    identity: item.identity,
                    phase: ClosePhase::PreValidation,
                    graceful_attempted: GracefulCloseMethod::None,
                    result: CloseStepResult::Failed { reason },
                    win32_error,
                    exit_code: None,
                });
            }
        }
    }

    // Step 3: Graceful signals ONLY where strictly applicable (NEVER AttachConsole/FreeConsole).
    let mut any_graceful_sent = false;
    for target in &mut active_targets {
        match target.item.graceful_method {
            GracefulCloseMethod::WmClose => {
                if !matches!(
                    revalidate_target_before_action(
                        target.item.identity,
                        &target.item.name,
                        allowlist
                    ),
                    RevalidationStatus::Valid { .. }
                ) {
                    continue;
                }
                let hwnds = collect_top_level_hwnds_for_pid(target.item.identity.pid);
                if !hwnds.is_empty() {
                    let mut posted_any = false;
                    for hwnd in hwnds {
                        // SAFETY: `hwnd` is a top-level window belonging to the revalidated target PID.
                        let ok = unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) };
                        if ok != 0 {
                            posted_any = true;
                        }
                    }
                    if posted_any {
                        target.graceful_sent = GracefulCloseMethod::WmClose;
                        any_graceful_sent = true;
                    }
                }
            }
            GracefulCloseMethod::CtrlBreakOwnGroup => {
                let pid = target.item.identity.pid;
                if pid != std::process::id()
                    && is_registered_own_group(target.item.identity)
                    && matches!(
                        revalidate_target_before_action(
                            target.item.identity,
                            &target.item.name,
                            allowlist
                        ),
                        RevalidationStatus::Valid { .. }
                    )
                {
                    // SAFETY: We never call `AttachConsole` or `FreeConsole`; `pid` was spawned by
                    // us with `CREATE_NEW_PROCESS_GROUP` and `pid != self_pid`.
                    let ok = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) };
                    if ok != 0 {
                        target.graceful_sent = GracefulCloseMethod::CtrlBreakOwnGroup;
                        any_graceful_sent = true;
                    } else {
                        tracing::debug!(
                            pid,
                            win32_error = last_win32_error(),
                            "GenerateConsoleCtrlEvent degraded cleanly; falling back to forced close"
                        );
                    }
                }
            }
            GracefulCloseMethod::None | GracefulCloseMethod::JobObjectTerminate => {}
        }
    }

    // Step 4: Bounded wait (`plan.graceful_wait_ms`) checking actual process exit.
    if any_graceful_sent && plan.graceful_wait_ms > 0 {
        wait_bounded_for_exits(
            &active_targets,
            Duration::from_millis(plan.graceful_wait_ms),
        );
    }

    // Re-evaluate who exited gracefully vs who remains alive for Step 5.
    let mut survivors_for_force = Vec::new();
    for mut target in active_targets {
        match check_live_exit_status(target.item.identity) {
            LiveCheck::Exited { exit_code } => {
                unregister_own_group_identity(target.item.identity);
                if target.graceful_sent != GracefulCloseMethod::None {
                    target.exited_gracefully = true;
                    target.exit_code = exit_code;
                    terminated_count += 1;
                    steps.push(CloseStepOutcome {
                        identity: target.item.identity,
                        phase: ClosePhase::GracefulSignal,
                        graceful_attempted: target.graceful_sent,
                        result: CloseStepResult::GracefulExited,
                        win32_error: None,
                        exit_code,
                    });
                } else {
                    already_exited_count += 1;
                    steps.push(CloseStepOutcome {
                        identity: target.item.identity,
                        phase: ClosePhase::PreValidation,
                        graceful_attempted: GracefulCloseMethod::None,
                        result: CloseStepResult::AlreadyExited,
                        win32_error: None,
                        exit_code,
                    });
                }
            }
            LiveCheck::IdentityMismatch {
                actual_creation_time,
            } => {
                skipped_count += 1;
                steps.push(CloseStepOutcome {
                    identity: target.item.identity,
                    phase: ClosePhase::ForcedRootToChildPass,
                    graceful_attempted: target.graceful_sent,
                    result: CloseStepResult::IdentityMismatch {
                        actual_creation_time,
                    },
                    win32_error: None,
                    exit_code: None,
                });
            }
            LiveCheck::StillAlive => survivors_for_force.push(target),
        }
    }

    // Step 5: Individual `TerminateProcess` root-to-child pass with immediate pre-action revalidation.
    for target in survivors_for_force {
        let outcome = force_terminate_single_node(
            target.item.identity,
            &target.item.name,
            ClosePhase::ForcedRootToChildPass,
            target.graceful_sent,
            allowlist,
        );
        match &outcome.result {
            CloseStepResult::ForceTerminated | CloseStepResult::GracefulExited => {
                terminated_count += 1;
            }
            CloseStepResult::AlreadyExited => already_exited_count += 1,
            CloseStepResult::SkippedProtected { .. } | CloseStepResult::IdentityMismatch { .. } => {
                skipped_count += 1;
            }
            CloseStepResult::AccessDenied | CloseStepResult::Failed { .. } => failed_count += 1,
        }
        steps.push(outcome);
    }

    // Step 6: Optional second survivor pass for newly spawned descendants during close window.
    let mut survivor_pass_ran = false;
    if plan.second_survivor_pass && !tree_pid_min_creation.is_empty() {
        survivor_pass_ran = true;
        if let Ok(entries) = enumerate_snapshot_entries() {
            let survivor_descendants =
                find_survivor_descendants(&entries, &tree_pid_min_creation, &handled_identities);
            for (desc_identity, desc_name) in survivor_descendants {
                let outcome = force_terminate_single_node(
                    desc_identity,
                    &desc_name,
                    ClosePhase::SecondSurvivorPass,
                    GracefulCloseMethod::None,
                    allowlist,
                );
                match &outcome.result {
                    CloseStepResult::ForceTerminated | CloseStepResult::GracefulExited => {
                        terminated_count += 1;
                    }
                    CloseStepResult::AlreadyExited => already_exited_count += 1,
                    CloseStepResult::SkippedProtected { .. }
                    | CloseStepResult::IdentityMismatch { .. } => skipped_count += 1,
                    CloseStepResult::AccessDenied | CloseStepResult::Failed { .. } => {
                        failed_count += 1;
                    }
                }
                steps.push(outcome);
            }
        }
    }

    Ok(TreeCloseResult {
        root: plan.root,
        steps,
        revalidated_nodes,
        terminated_count,
        already_exited_count,
        skipped_count,
        failed_count,
        survivor_pass_ran,
        attributed_private_bytes_before: plan.attributed_private_bytes_before,
    })
}

enum RevalidationStatus {
    Valid {
        min_creation_time: u64,
    },
    AlreadyExited {
        exit_code: Option<u32>,
    },
    IdentityMismatch {
        actual_creation_time: u64,
    },
    Protected {
        reason: String,
    },
    AccessDenied {
        win32_error: u32,
    },
    Failed {
        reason: String,
        win32_error: Option<u32>,
    },
}

fn revalidate_target_before_action(
    identity: ProcessIdentity,
    fallback_name: &str,
    allowlist: &ImmutableSystemAllowlist,
) -> RevalidationStatus {
    if let Some(reason) = allowlist.is_protected(identity.pid, None, fallback_name, None) {
        return RevalidationStatus::Protected { reason };
    }

    let handle = match ProcessHandle::open(identity.pid, PROCESS_QUERY_LIMITED_INFORMATION) {
        Ok(h) => h,
        Err(WindowsError::ProcessNotFound { .. }) => {
            return RevalidationStatus::AlreadyExited { exit_code: None };
        }
        Err(WindowsError::AccessDenied { win32_error, .. }) => {
            return RevalidationStatus::AccessDenied { win32_error };
        }
        Err(err) => {
            return RevalidationStatus::Failed {
                reason: err.to_string(),
                win32_error: err.win32_code(),
            };
        }
    };

    if let Ok(false) = handle.is_alive() {
        return RevalidationStatus::AlreadyExited {
            exit_code: handle.exit_code().ok(),
        };
    }

    let live_creation = match handle.creation_time() {
        Ok(t) => t,
        Err(WindowsError::AccessDenied { win32_error, .. }) => {
            return RevalidationStatus::AccessDenied { win32_error };
        }
        Err(err) => {
            return RevalidationStatus::Failed {
                reason: err.to_string(),
                win32_error: err.win32_code(),
            };
        }
    };

    if !identity.matches_live(identity.pid, live_creation) {
        return RevalidationStatus::IdentityMismatch {
            actual_creation_time: live_creation,
        };
    }

    let session_id = query_windows_session_id(identity.pid);
    let exe_path = handle.query_image_path().ok().map(PathBuf::from);
    let live_name = exe_path
        .as_deref()
        .and_then(|p| p.file_name())
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| fallback_name.to_string());

    if let Some(reason) =
        allowlist.is_protected(identity.pid, session_id, &live_name, exe_path.as_deref())
    {
        return RevalidationStatus::Protected { reason };
    }

    RevalidationStatus::Valid {
        min_creation_time: live_creation,
    }
}

enum LiveCheck {
    Exited { exit_code: Option<u32> },
    IdentityMismatch { actual_creation_time: u64 },
    StillAlive,
}

fn check_live_exit_status(identity: ProcessIdentity) -> LiveCheck {
    let Ok(handle) = ProcessHandle::open(identity.pid, PROCESS_QUERY_LIMITED_INFORMATION) else {
        return LiveCheck::Exited { exit_code: None };
    };
    let Ok(live_creation) = handle.creation_time() else {
        return LiveCheck::Exited { exit_code: None };
    };
    if !identity.matches_live(identity.pid, live_creation) {
        return LiveCheck::IdentityMismatch {
            actual_creation_time: live_creation,
        };
    }
    match handle.is_alive() {
        Ok(false) => LiveCheck::Exited {
            exit_code: handle.exit_code().ok(),
        },
        _ => LiveCheck::StillAlive,
    }
}

fn wait_bounded_for_exits(targets: &[ActiveCloseTarget<'_>], budget: Duration) {
    let deadline = Instant::now() + budget;
    let signaled_ids: Vec<ProcessIdentity> = targets
        .iter()
        .filter(|t| t.graceful_sent != GracefulCloseMethod::None)
        .map(|t| t.item.identity)
        .collect();
    if signaled_ids.is_empty() {
        return;
    }

    loop {
        let mut any_alive = false;
        for &id in &signaled_ids {
            if matches!(check_live_exit_status(id), LiveCheck::StillAlive) {
                any_alive = true;
                break;
            }
        }
        if !any_alive {
            return;
        }
        let now = Instant::now();
        if now >= deadline {
            return;
        }
        let remaining = deadline.saturating_duration_since(now);
        std::thread::sleep(remaining.min(Duration::from_millis(50)));
    }
}

fn force_terminate_single_node(
    identity: ProcessIdentity,
    fallback_name: &str,
    phase: ClosePhase,
    graceful_attempted: GracefulCloseMethod,
    allowlist: &ImmutableSystemAllowlist,
) -> CloseStepOutcome {
    match revalidate_target_before_action(identity, fallback_name, allowlist) {
        RevalidationStatus::Valid { .. } => {}
        RevalidationStatus::AlreadyExited { exit_code } => {
            unregister_own_group_identity(identity);
            return CloseStepOutcome {
                identity,
                phase,
                graceful_attempted,
                result: CloseStepResult::AlreadyExited,
                win32_error: None,
                exit_code,
            };
        }
        RevalidationStatus::IdentityMismatch {
            actual_creation_time,
        } => {
            return CloseStepOutcome {
                identity,
                phase,
                graceful_attempted,
                result: CloseStepResult::IdentityMismatch {
                    actual_creation_time,
                },
                win32_error: None,
                exit_code: None,
            };
        }
        RevalidationStatus::Protected { reason } => {
            return CloseStepOutcome {
                identity,
                phase,
                graceful_attempted,
                result: CloseStepResult::SkippedProtected { reason },
                win32_error: None,
                exit_code: None,
            };
        }
        RevalidationStatus::AccessDenied { win32_error } => {
            return CloseStepOutcome {
                identity,
                phase,
                graceful_attempted,
                result: CloseStepResult::AccessDenied,
                win32_error: Some(win32_error),
                exit_code: None,
            };
        }
        RevalidationStatus::Failed {
            reason,
            win32_error,
        } => {
            return CloseStepOutcome {
                identity,
                phase,
                graceful_attempted,
                result: CloseStepResult::Failed { reason },
                win32_error,
                exit_code: None,
            };
        }
    }

    let handle = match ProcessHandle::open(
        identity.pid,
        PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
    ) {
        Ok(h) => h,
        Err(WindowsError::ProcessNotFound { .. }) => {
            unregister_own_group_identity(identity);
            return CloseStepOutcome {
                identity,
                phase,
                graceful_attempted,
                result: CloseStepResult::AlreadyExited,
                win32_error: None,
                exit_code: None,
            };
        }
        Err(WindowsError::AccessDenied { win32_error, .. }) => {
            return CloseStepOutcome {
                identity,
                phase,
                graceful_attempted,
                result: CloseStepResult::AccessDenied,
                win32_error: Some(win32_error),
                exit_code: None,
            };
        }
        Err(err) => {
            return CloseStepOutcome {
                identity,
                phase,
                graceful_attempted,
                result: CloseStepResult::Failed {
                    reason: err.to_string(),
                },
                win32_error: err.win32_code(),
                exit_code: None,
            };
        }
    };

    // Final creation-time revalidation on the exact handle we are about to terminate.
    match handle.creation_time() {
        Ok(live_creation) if !identity.matches_live(identity.pid, live_creation) => {
            return CloseStepOutcome {
                identity,
                phase,
                graceful_attempted,
                result: CloseStepResult::IdentityMismatch {
                    actual_creation_time: live_creation,
                },
                win32_error: None,
                exit_code: None,
            };
        }
        Err(_) => {
            unregister_own_group_identity(identity);
            return CloseStepOutcome {
                identity,
                phase,
                graceful_attempted,
                result: CloseStepResult::AlreadyExited,
                win32_error: None,
                exit_code: None,
            };
        }
        Ok(_) => {}
    }

    match handle.terminate(1) {
        Ok(()) => {
            // SAFETY: `handle.as_raw()` has `PROCESS_SYNCHRONIZE` and waits at most 200ms.
            let wait_res = unsafe { WaitForSingleObject(handle.as_raw(), 200) };
            let win32_err = (wait_res != WAIT_OBJECT_0).then_some(last_win32_error());
            let exit_code = handle.exit_code().ok();
            unregister_own_group_identity(identity);
            CloseStepOutcome {
                identity,
                phase,
                graceful_attempted,
                result: CloseStepResult::ForceTerminated,
                win32_error: win32_err.filter(|&c| c != 0),
                exit_code,
            }
        }
        Err(err) => {
            if let Ok(false) = handle.is_alive() {
                unregister_own_group_identity(identity);
                return CloseStepOutcome {
                    identity,
                    phase,
                    graceful_attempted,
                    result: CloseStepResult::AlreadyExited,
                    win32_error: None,
                    exit_code: handle.exit_code().ok(),
                };
            }
            let code = err.win32_code();
            let result = if code == Some(ERROR_ACCESS_DENIED) {
                CloseStepResult::AccessDenied
            } else {
                CloseStepResult::Failed {
                    reason: err.to_string(),
                }
            };
            CloseStepOutcome {
                identity,
                phase,
                graceful_attempted,
                result,
                win32_error: code,
                exit_code: handle.exit_code().ok(),
            }
        }
    }
}

fn find_survivor_descendants(
    entries: &[SnapshotEntry],
    tree_pid_min_creation: &HashMap<u32, u64>,
    handled_identities: &HashSet<ProcessIdentity>,
) -> Vec<(ProcessIdentity, String)> {
    let mut children_by_ppid: HashMap<u32, Vec<&SnapshotEntry>> = HashMap::new();
    for entry in entries {
        if let Some(ppid) = entry.parent_pid {
            if ppid != entry.pid {
                children_by_ppid.entry(ppid).or_default().push(entry);
            }
        }
    }

    let mut queue: VecDeque<(u32, u64)> = tree_pid_min_creation
        .iter()
        .map(|(&pid, &ctime)| (pid, ctime))
        .collect();
    let mut seen_pids: HashSet<u32> = HashSet::new();
    let mut discovered = Vec::new();

    while let Some((parent_pid, min_parent_creation)) = queue.pop_front() {
        let Some(children) = children_by_ppid.get(&parent_pid) else {
            continue;
        };
        for child in children {
            if !seen_pids.insert(child.pid) {
                continue;
            }
            let Ok(handle) = ProcessHandle::open(child.pid, PROCESS_QUERY_LIMITED_INFORMATION)
            else {
                continue;
            };
            let Ok(child_creation) = handle.creation_time() else {
                continue;
            };
            if child_creation < min_parent_creation {
                continue;
            }
            let Ok(child_id) = ProcessIdentity::new(child.pid, child_creation) else {
                continue;
            };
            if !handled_identities.contains(&child_id) {
                discovered.push((child_id, child.name.clone()));
            }
            queue.push_back((child.pid, child_creation));
        }
    }

    discovered
}

#[allow(dead_code)]
fn _easy_error_unreachable_guard(_e: EasyError) {}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::os::windows::process::CommandExt;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};

    use easy_core::{immutable_system_allowlist, load_embedded_background_apps};

    use super::*;

    const CREATE_NO_WINDOW_TEST: u32 = 0x0800_0000;

    struct TestChildGuard {
        child: Child,
        extra_pid: Option<u32>,
    }

    impl Drop for TestChildGuard {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            if let Some(pid) = self.extra_pid {
                if let Ok(h) = ProcessHandle::open(pid, PROCESS_TERMINATE) {
                    let _ = h.terminate(1);
                }
            }
        }
    }

    fn spawn_harmless_ping_tree(program: &Path) -> TestChildGuard {
        let child = Command::new(program)
            .args(["/c", "ping -n 12 127.0.0.1 >nul"])
            .creation_flags(CREATE_NO_WINDOW_TEST)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        TestChildGuard {
            child,
            extra_pid: None,
        }
    }

    fn spawn_self_helper(role: &str) -> TestChildGuard {
        let exe = std::env::current_exe().unwrap();
        let child = Command::new(exe)
            .args(["--exact", "tests::self_spawn_helper", "--nocapture"])
            .env("EASY_WINDOWS_TEST_CHILD_ROLE", role)
            .creation_flags(CREATE_NO_WINDOW_TEST)
            .stdin(Stdio::null())
            .stdout(if role == "parent_with_child" {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        TestChildGuard {
            child,
            extra_pid: None,
        }
    }

    #[test]
    fn lists_current_process_with_verified_identity_peb_cmdline_and_cwd() {
        let provider = WindowsProcessProvider::new();
        let pid = std::process::id();
        let all = provider.list_processes().unwrap();
        let current = all
            .iter()
            .find(|p| p.identity.pid == pid)
            .expect("current test process must appear in snapshot");

        assert!(current.identity.is_verified());
        assert!(current.is_accessible);
        assert!(!current.peb_read_degraded);
        assert!(current.exe_path.is_some());
        assert!(current.command_line.is_some());
        assert!(!current.command_args.is_empty());

        let expected_cwd = std::env::current_dir().unwrap();
        assert_eq!(current.cwd.as_deref(), Some(expected_cwd.as_path()));
        assert!(current.memory.working_set_bytes > 0);
        assert!(current.memory.private_bytes > 0);

        let single = provider.get_process(current.identity).unwrap().unwrap();
        assert_eq!(single.identity, current.identity);

        let listener_processes = provider
            .list_processes_by_pid(&HashSet::from([pid]))
            .unwrap();
        assert_eq!(listener_processes.len(), 1);
        assert_eq!(listener_processes[0].identity, current.identity);

        // Wrong creation_time must return None (anti-PID-reuse protection).
        let wrong =
            ProcessIdentity::new(pid, current.identity.creation_time.wrapping_add(1)).unwrap();
        assert!(provider.get_process(wrong).unwrap().is_none());
    }

    #[test]
    fn peb_parser_rejects_corrupted_or_mutating_remote_slices() {
        // Odd length
        assert!(RemoteUnicodeSlice {
            length_bytes: 11,
            max_length_bytes: 20,
            buffer_addr: 0x0040_0000,
        }
        .validate(false)
        .is_err());

        // Length > MaximumLength (concurrent reallocation)
        assert!(RemoteUnicodeSlice {
            length_bytes: 40,
            max_length_bytes: 20,
            buffer_addr: 0x0040_0000,
        }
        .validate(false)
        .is_err());

        // Null or low/unaligned pointer
        assert!(RemoteUnicodeSlice {
            length_bytes: 10,
            max_length_bytes: 20,
            buffer_addr: 0,
        }
        .validate(false)
        .is_err());
        assert!(RemoteUnicodeSlice {
            length_bytes: 10,
            max_length_bytes: 20,
            buffer_addr: 0x0040_0001,
        }
        .validate(false)
        .is_err());

        // Valid WOW64 slice
        assert_eq!(
            RemoteUnicodeSlice {
                length_bytes: 12,
                max_length_bytes: 24,
                buffer_addr: 0x0100_0000,
            }
            .validate(true)
            .unwrap(),
            12
        );
    }

    #[test]
    fn peb_reads_wow64_child_if_syswow64_cmd_exists() {
        let wow64_cmd = Path::new(r"C:\Windows\SysWOW64\cmd.exe");
        if !wow64_cmd.is_file() {
            return;
        }
        let mut guard = spawn_harmless_ping_tree(wow64_cmd);

        let pid = guard.child.id();
        std::thread::sleep(Duration::from_millis(150));

        let provider = WindowsProcessProvider::new();
        let all = provider.list_processes().unwrap();
        let found = all.iter().find(|p| p.identity.pid == pid);

        let _ = guard.child.kill();
        let _ = guard.child.wait();

        let proc_info = found.expect("WOW64 child should be enumerated");
        assert!(!proc_info.peb_read_degraded);
        let cmdline = proc_info.command_line.as_deref().unwrap_or_default();
        assert!(
            cmdline.to_ascii_lowercase().contains("ping"),
            "unexpected WOW64 cmdline: {cmdline}"
        );
        assert!(proc_info.cwd.is_some());
    }

    #[test]
    fn build_process_tree_ignores_pid_reuse_predating_children_and_cycles() {
        let p_id = ProcessIdentity::new(100, 5_000).unwrap();
        let valid_child = ProcessIdentity::new(101, 5_100).unwrap();
        let predating_stale_child = ProcessIdentity::new(102, 2_000).unwrap();

        let mk = |identity: ProcessIdentity, parent_pid: Option<u32>, name: &str| RawProcessInfo {
            identity,
            parent_pid,
            windows_session_id: Some(1),
            name: name.to_string(),
            exe_path: None,
            cwd: None,
            command_line: None,
            command_args: Vec::new(),
            env_vars: Vec::new(),
            peb_read_degraded: false,
            has_top_level_hwnd: false,
            in_own_process_group: false,
            in_session_job: false,
            memory: ProcessMemoryMetrics::default(),
            is_accessible: true,
        };

        let list = vec![
            mk(p_id, Some(101), "parent.exe"),
            mk(valid_child, Some(100), "child.exe"),
            mk(predating_stale_child, Some(100), "stale.exe"),
        ];

        let tree = build_process_tree_from_slice(&list, p_id).unwrap();
        assert_eq!(tree.children.len(), 1);
        assert_eq!(tree.children[0].identity, valid_child);
    }

    #[test]
    fn execute_close_plan_aborts_on_identity_mismatch_and_blocks_protected() {
        let bg = load_embedded_background_apps().unwrap();
        let allowlist = immutable_system_allowlist(&bg);
        let provider = WindowsProcessProvider::new();

        // 1. Verify system-directory cmd.exe is refused by immutable allowlist even if plan says unprotected.
        let sys_guard = spawn_harmless_ping_tree(Path::new("cmd.exe"));
        let sys_pid = sys_guard.child.id();
        std::thread::sleep(Duration::from_millis(120));
        let sys_info = provider
            .list_processes()
            .unwrap()
            .into_iter()
            .find(|p| p.identity.pid == sys_pid)
            .unwrap();
        let sys_plan = ClosePlan::new(
            sys_info.identity,
            vec![ClosePreviewItem {
                identity: sys_info.identity,
                parent_pid: sys_info.parent_pid,
                depth: 0,
                name: sys_info.name.clone(),
                role: "system-path".to_string(),
                protected: false,
                protection_reason: None,
                graceful_method: GracefulCloseMethod::None,
                private_bytes: sys_info.memory.private_bytes,
                ports: Vec::new(),
            }],
        );
        let sys_res = provider.execute_close_plan(&sys_plan, &allowlist).unwrap();
        assert_eq!(sys_res.terminated_count, 0);
        assert_eq!(sys_res.skipped_count, 1);
        assert!(matches!(
            sys_res.steps[0].result,
            CloseStepResult::SkippedProtected { .. }
        ));
        drop(sys_guard);

        // 2. Spawn user-space helper child, verify IdentityMismatch abort, self-protection, then clean close.
        let mut guard = spawn_self_helper("sleep");
        let pid = guard.child.id();
        std::thread::sleep(Duration::from_millis(150));

        let real_info = provider
            .list_processes()
            .unwrap()
            .into_iter()
            .find(|p| p.identity.pid == pid)
            .unwrap();

        let wrong_id =
            ProcessIdentity::new(pid, real_info.identity.creation_time.saturating_add(99)).unwrap();
        let self_id = ProcessIdentity::new(std::process::id(), 1).unwrap();

        let plan = ClosePlan::new(
            wrong_id,
            vec![
                ClosePreviewItem {
                    identity: wrong_id,
                    parent_pid: None,
                    depth: 0,
                    name: real_info.name.clone(),
                    role: "test".to_string(),
                    protected: false,
                    protection_reason: None,
                    graceful_method: GracefulCloseMethod::None,
                    private_bytes: 0,
                    ports: Vec::new(),
                },
                ClosePreviewItem {
                    identity: self_id,
                    parent_pid: None,
                    depth: 0,
                    name: "easy-windows.exe".to_string(),
                    role: "self".to_string(),
                    protected: false,
                    protection_reason: None,
                    graceful_method: GracefulCloseMethod::None,
                    private_bytes: 0,
                    ports: Vec::new(),
                },
            ],
        );

        let mismatch_res = provider.execute_close_plan(&plan, &allowlist).unwrap();
        assert_eq!(mismatch_res.terminated_count, 0);
        assert_eq!(mismatch_res.skipped_count, 2);
        assert!(matches!(
            mismatch_res.steps[0].result,
            CloseStepResult::IdentityMismatch { .. }
        ));
        assert!(matches!(
            mismatch_res.steps[1].result,
            CloseStepResult::SkippedProtected { .. }
        ));

        // Child must still be alive after mismatch abort!
        assert!(guard.child.try_wait().unwrap().is_none());

        // Now close with the real identity and verify clean termination + survivor pass.
        let valid_plan = ClosePlan::new(
            real_info.identity,
            vec![ClosePreviewItem {
                identity: real_info.identity,
                parent_pid: real_info.parent_pid,
                depth: 0,
                name: real_info.name.clone(),
                role: "test".to_string(),
                protected: false,
                protection_reason: None,
                graceful_method: GracefulCloseMethod::None,
                private_bytes: real_info.memory.private_bytes,
                ports: Vec::new(),
            }],
        );
        let kill_res = provider
            .execute_close_plan(&valid_plan, &allowlist)
            .unwrap();
        assert!(kill_res.survivor_pass_ran);
        assert_eq!(kill_res.terminated_count, 1);
        assert_eq!(kill_res.failed_count, 0);
        let _ = guard.child.wait();
    }

    #[test]
    fn build_process_tree_and_second_survivor_pass_close_two_level_user_tree() {
        let bg = load_embedded_background_apps().unwrap();
        let allowlist = immutable_system_allowlist(&bg);
        let provider = WindowsProcessProvider::new();

        let mut guard = spawn_self_helper("parent_with_child");
        let parent_pid = guard.child.id();
        let stdout = guard.child.stdout.take().unwrap();
        let reader = BufReader::new(stdout);
        let grandchild_pid: u32 = reader
            .lines()
            .take(10)
            .filter_map(Result::ok)
            .find_map(|line| {
                line.trim()
                    .strip_prefix("grandchild_pid=")
                    .and_then(|rest| rest.parse::<u32>().ok())
            })
            .expect("parent helper must emit grandchild_pid=<pid>");
        guard.extra_pid = Some(grandchild_pid);

        std::thread::sleep(Duration::from_millis(150));

        let parent_info = provider
            .list_processes()
            .unwrap()
            .into_iter()
            .find(|p| p.identity.pid == parent_pid)
            .unwrap();

        let tree = provider
            .build_process_tree(parent_info.identity)
            .unwrap()
            .expect("live two-level tree must resolve");
        assert_eq!(tree.identity, parent_info.identity);
        assert!(!tree.has_top_level_hwnd);
        assert!(
            tree.children
                .iter()
                .any(|c| c.identity.pid == grandchild_pid),
            "expected grandchild pid {grandchild_pid} under parent {parent_pid}"
        );

        // Plan targets ONLY the parent; `second_survivor_pass` must discover and kill the grandchild,
        // while `CtrlBreakOwnGroup` cleanly degrades without `AttachConsole`/`FreeConsole`.
        let mut plan = ClosePlan::new(
            parent_info.identity,
            vec![ClosePreviewItem {
                identity: parent_info.identity,
                parent_pid: parent_info.parent_pid,
                depth: 0,
                name: parent_info.name.clone(),
                role: "test-parent".to_string(),
                protected: false,
                protection_reason: None,
                graceful_method: GracefulCloseMethod::CtrlBreakOwnGroup,
                private_bytes: parent_info.memory.private_bytes,
                ports: Vec::new(),
            }],
        );
        plan.graceful_wait_ms = 250;
        plan.second_survivor_pass = true;

        let res = provider.execute_close_plan(&plan, &allowlist).unwrap();
        assert!(res.survivor_pass_ran);
        assert_eq!(res.failed_count, 0);
        assert_eq!(res.terminated_count, 2);
        assert!(res.steps.iter().any(|s| {
            s.identity.pid == parent_pid
                && s.phase == ClosePhase::ForcedRootToChildPass
                && matches!(s.result, CloseStepResult::ForceTerminated)
                && s.graceful_attempted == GracefulCloseMethod::None
        }));
        assert!(res.steps.iter().any(|s| {
            s.identity.pid == grandchild_pid
                && s.phase == ClosePhase::SecondSurvivorPass
                && matches!(s.result, CloseStepResult::ForceTerminated)
        }));
        let _ = guard.child.wait();
    }
}
