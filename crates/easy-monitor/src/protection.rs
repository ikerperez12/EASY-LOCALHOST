use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use easy_core::{
    ClosePlan, ClosePreviewItem, GracefulCloseMethod, ImmutableSystemAllowlist, PortInfo,
    ProcessIdentity, ProcessNode, RawProcessInfo,
};

/// Hardcoded self-protection executable names for EASY-LOCALHOST binaries.
pub const PROTECTED_SELF_EXECUTABLES: &[&str] = &[
    "easylocalhost.exe",
    "easylocalhost",
    "easy-localhost.exe",
    "easy-localhost",
    "easy-app.exe",
    "easy-app",
    "easy-cli.exe",
    "easy-cli",
    "easy_app.exe",
    "easy_app",
    "easy_cli.exe",
    "easy_cli",
];

/// Hardcoded active IDE / editor executables that must never be offered as closable background apps.
pub const PROTECTED_IDE_EXECUTABLES: &[&str] = &[
    "code.exe",
    "code - insiders.exe",
    "cursor.exe",
    "antigravity.exe",
    "windsurf.exe",
    "zed.exe",
    "devenv.exe",
    "idea64.exe",
    "pycharm64.exe",
    "clion64.exe",
    "rustrover64.exe",
    "webstorm64.exe",
    "goland64.exe",
    "rider64.exe",
    "sublime_text.exe",
];

/// Returns normalized lowercase executable candidates extracted from process `name` and optional `exe_path`.
pub(crate) fn normalized_exe_candidates(name: &str, exe_path: Option<&Path>) -> Vec<String> {
    let mut candidates = Vec::new();
    let primary = name.trim().to_ascii_lowercase();
    if !primary.is_empty() {
        candidates.push(primary);
    }
    if let Some(file_name) = exe_path
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
    {
        let from_path = file_name.trim().to_ascii_lowercase();
        if !from_path.is_empty() && !candidates.contains(&from_path) {
            candidates.push(from_path);
        }
    }
    candidates
}

/// Returns `true` when `name` or `exe_path` identifies an EASY-LOCALHOST binary.
pub fn is_protected_self_executable(name: &str, exe_path: Option<&Path>) -> bool {
    normalized_exe_candidates(name, exe_path)
        .iter()
        .any(|cand| PROTECTED_SELF_EXECUTABLES.contains(&cand.as_str()))
}

/// Returns `true` when `name` or `exe_path` identifies an IDE or code editor process.
pub fn is_protected_ide_executable(name: &str, exe_path: Option<&Path>) -> bool {
    normalized_exe_candidates(name, exe_path)
        .iter()
        .any(|cand| PROTECTED_IDE_EXECUTABLES.contains(&cand.as_str()))
}

/// Evaluates whether a process must be protected from termination or working-set trimming.
///
/// Enforces `ImmutableSystemAllowlist` across both reported `name` and `exe_path` file name,
/// verifies `ProcessIdentity`, blocks inaccessible processes, blocks EASY-LOCALHOST self
/// binaries, and optionally blocks active IDE processes (`protect_ides = true`).
pub fn evaluate_process_protection(
    identity: ProcessIdentity,
    windows_session_id: Option<u32>,
    name: &str,
    exe_path: Option<&Path>,
    is_accessible: bool,
    allowlist: &ImmutableSystemAllowlist,
    protect_ides: bool,
) -> Option<String> {
    if !identity.is_verified() {
        return Some(
            "process identity lacks verified creation_time (anti-PID-reuse guard)".to_string(),
        );
    }
    if !is_accessible {
        return Some("process is inaccessible (Access Denied)".to_string());
    }
    if is_protected_self_executable(name, exe_path) {
        return Some(format!(
            "executable '{}' belongs to EASY-LOCALHOST self-protection",
            name
        ));
    }
    if protect_ides && is_protected_ide_executable(name, exe_path) {
        return Some(format!(
            "executable '{}' is a protected IDE/editor process",
            name
        ));
    }

    let candidates = normalized_exe_candidates(name, exe_path);
    if candidates.is_empty() {
        if let Some(reason) = allowlist.is_protected(identity.pid, windows_session_id, "", exe_path)
        {
            return Some(reason);
        }
    } else {
        for cand in &candidates {
            if let Some(reason) =
                allowlist.is_protected(identity.pid, windows_session_id, cand, exe_path)
            {
                return Some(reason);
            }
        }
    }

    None
}

/// Indexes listening localhost ports by owning [`ProcessIdentity`].
pub(crate) fn build_ports_by_identity(ports: &[PortInfo]) -> BTreeMap<ProcessIdentity, Vec<u16>> {
    let mut map: BTreeMap<ProcessIdentity, Vec<u16>> = BTreeMap::new();
    for port in ports {
        let entry = map.entry(port.identity).or_default();
        if !entry.contains(&port.port) {
            entry.push(port.port);
        }
    }
    for port_list in map.values_mut() {
        port_list.sort_unstable();
    }
    map
}

/// Indexes process accessibility flags from a live process slice.
pub(crate) fn build_accessibility_map(
    processes: &[RawProcessInfo],
) -> BTreeMap<ProcessIdentity, bool> {
    processes
        .iter()
        .map(|proc_info| (proc_info.identity, proc_info.is_accessible))
        .collect()
}

/// Converts a single [`RawProcessInfo`] into a leaf [`ProcessNode`] when tree lookup is unavailable.
pub(crate) fn raw_process_to_node(proc_info: &RawProcessInfo) -> ProcessNode {
    ProcessNode {
        identity: proc_info.identity,
        parent_pid: proc_info.parent_pid,
        windows_session_id: proc_info.windows_session_id,
        name: proc_info.name.clone(),
        exe_path: proc_info.exe_path.clone(),
        command_line: proc_info.command_line.clone(),
        cwd: proc_info.cwd.clone(),
        peb_read_degraded: proc_info.peb_read_degraded,
        has_top_level_hwnd: proc_info.has_top_level_hwnd,
        in_own_process_group: proc_info.in_own_process_group,
        in_session_job: proc_info.in_session_job,
        memory: proc_info.memory,
        children: Vec::new(),
    }
}

/// Selects the safest graceful close signal applicable to a non-protected node.
///
/// Prefers `WM_CLOSE` on top-level windows (`HWND`), never using `AttachConsole`/`FreeConsole`.
pub(crate) fn select_graceful_method(
    node: &ProcessNode,
    protected: bool,
    graceful_close_allowed: bool,
) -> GracefulCloseMethod {
    if protected || !graceful_close_allowed {
        return GracefulCloseMethod::None;
    }
    if node.has_top_level_hwnd {
        GracefulCloseMethod::WmClose
    } else if node.in_session_job {
        GracefulCloseMethod::JobObjectTerminate
    } else if node.in_own_process_group {
        GracefulCloseMethod::CtrlBreakOwnGroup
    } else {
        GracefulCloseMethod::None
    }
}

/// Builds a cycle-safe, root-to-child [`ClosePlan`] previewing the root and every child/helper process.
#[expect(
    clippy::too_many_arguments,
    reason = "call sites specify each protection input explicitly"
)]
pub(crate) fn build_close_plan_from_tree(
    tree: &ProcessNode,
    allowlist: &ImmutableSystemAllowlist,
    protect_ides: bool,
    graceful_close_allowed: bool,
    accessibility_by_identity: &BTreeMap<ProcessIdentity, bool>,
    ports_by_identity: &BTreeMap<ProcessIdentity, Vec<u16>>,
    root_role: &str,
    child_role: &str,
) -> ClosePlan {
    let mut items = Vec::new();
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    queue.push_back((tree, 0usize));

    while let Some((node, depth)) = queue.pop_front() {
        if !visited.insert(node.identity) {
            continue;
        }

        let is_accessible = accessibility_by_identity
            .get(&node.identity)
            .copied()
            .unwrap_or(true);
        let protection_reason = evaluate_process_protection(
            node.identity,
            node.windows_session_id,
            &node.name,
            node.exe_path.as_deref(),
            is_accessible,
            allowlist,
            protect_ides,
        );
        let protected = protection_reason.is_some();
        let graceful_method = select_graceful_method(node, protected, graceful_close_allowed);
        let ports = ports_by_identity
            .get(&node.identity)
            .cloned()
            .unwrap_or_default();

        items.push(ClosePreviewItem {
            identity: node.identity,
            parent_pid: node.parent_pid,
            depth,
            name: node.name.clone(),
            role: if depth == 0 {
                root_role.to_string()
            } else {
                child_role.to_string()
            },
            protected,
            protection_reason,
            graceful_method,
            private_bytes: node.memory.private_bytes,
            ports,
        });

        for child in &node.children {
            queue.push_back((child, depth.saturating_add(1)));
        }
    }

    ClosePlan::new(tree.identity, items)
}
