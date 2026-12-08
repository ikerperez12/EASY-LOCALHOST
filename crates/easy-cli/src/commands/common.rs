use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use chrono::{DateTime, Utc};
use easy_core::{
    sanitize_command_line, AuditEntry, ClosePlan, ClosePreviewItem, GracefulCloseMethod,
    ImmutableSystemAllowlist, OrphanCandidate, OrphanState, PortInfo, ProcessIdentity, ProcessNode,
    RawProcessInfo, SessionLifecycleState,
};
use easy_monitor::{evaluate_process_protection, BackgroundAppManager};
use easy_sessions::{
    AiFingerprintEngine, CloseConfirmation, OrphanReaper, ReaperConfig, SessionRegistry,
};

use crate::context::{CliEnvironment, CliPaths};
use crate::error::CliResult;

/// Loads the user-local [`SessionRegistry`] (returning empty if not yet initialized).
pub fn load_registry(paths: &CliPaths) -> CliResult<SessionRegistry> {
    Ok(SessionRegistry::open(&paths.registry_path)?)
}

/// Constructs a [`BackgroundAppManager`] honoring persisted overrides and immutable allowlist.
pub fn load_background_manager(env: &CliEnvironment<'_>) -> CliResult<BackgroundAppManager> {
    let config = env.rules.load_background_apps()?;
    let allowlist = env.rules.immutable_allowlist()?;
    let manager =
        BackgroundAppManager::with_overrides_path(config, &env.paths.background_overrides_path)?
            .with_allowlist(allowlist);
    Ok(manager)
}

/// Reconciles active sessions whose root process disappeared and refreshes live port associations
/// in memory without modifying disk state during read-only inspections.
pub fn reconcile_sessions_in_memory(
    registry: &mut SessionRegistry,
    processes: &[RawProcessInfo],
    ports: &[PortInfo],
    now: DateTime<Utc>,
) {
    let missing_active: Vec<(easy_core::SessionId, Vec<ProcessIdentity>)> = registry
        .active_sessions()
        .into_iter()
        .filter_map(|session| {
            let root = session.root_identity?;
            let root_alive = processes
                .iter()
                .any(|p| root.matches_live(p.identity.pid, p.identity.creation_time));
            if root_alive {
                None
            } else {
                let live_children = session
                    .tracked_children
                    .iter()
                    .copied()
                    .filter(|child| {
                        processes
                            .iter()
                            .any(|p| child.matches_live(p.identity.pid, p.identity.creation_time))
                    })
                    .collect();
                Some((session.id.clone(), live_children))
            }
        })
        .collect();

    for (sid, remnants) in missing_active {
        let _ = registry.reconcile_closure(&sid, CloseConfirmation::Unconfirmed, remnants, now);
    }

    if !ports.is_empty() {
        let session_ids: Vec<_> = registry.sessions().map(|s| s.id.clone()).collect();
        for sid in session_ids {
            let Some(session) = registry.get(&sid) else {
                continue;
            };
            let mut pids = BTreeSet::new();
            if let Some(root) = session.root_identity {
                pids.insert(root.pid);
            }
            for child in &session.tracked_children {
                pids.insert(child.pid);
            }
            let matched_ports: Vec<u16> = ports
                .iter()
                .filter(|port| pids.contains(&port.identity.pid))
                .map(|port| port.port)
                .collect();
            if !matched_ports.is_empty() {
                let _ = registry.update_associated_ports(&sid, matched_ports, now);
            }
        }
    }
}

/// Evaluates conservative orphan candidates using [`OrphanReaper`].
///
/// Runs 1 live snapshot by default, and only performs 2 additional consecutive live snapshots
/// when at least one non-protected candidate belongs to a confirmed ended session whose
/// `event_detected_at` grace period has already elapsed.
pub fn evaluate_orphans(
    env: &CliEnvironment<'_>,
    initial_processes: &[RawProcessInfo],
    registry: &SessionRegistry,
    allowlist: &ImmutableSystemAllowlist,
) -> CliResult<Vec<OrphanCandidate>> {
    let engine = AiFingerprintEngine::from_loader(env.rules)?;
    let mut reaper = OrphanReaper::new(ReaperConfig::default(), engine);
    let mut candidates = reaper.tick(initial_processes, registry, allowlist, env.clock);

    let now = env.clock.now_utc();
    let has_past_grace_ended_candidate = candidates.iter().any(|candidate| {
        if candidate.state == OrphanState::Protected || !candidate.is_grace_elapsed(now) {
            return false;
        }
        registry.sessions().any(|session| {
            matches!(
                session.state,
                SessionLifecycleState::ClosedCleanly | SessionLifecycleState::HasPendingRemnants
            ) && (session.root_identity == Some(candidate.identity)
                || session.tracked_children.contains(&candidate.identity)
                || session.root_identity.is_some_and(|root| {
                    initial_processes
                        .iter()
                        .any(|p| p.identity == candidate.identity && p.parent_pid == Some(root.pid))
                }))
        })
    });

    if has_past_grace_ended_candidate {
        let extra_cycles = reaper
            .config()
            .required_consecutive_cycles
            .saturating_sub(1);
        for _ in 0..extra_cycles {
            if !env.multi_cycle_interval.is_zero() {
                std::thread::sleep(env.multi_cycle_interval);
            }
            let next_snapshot = env.processes.list_processes()?;
            candidates = reaper.tick(&next_snapshot, registry, allowlist, env.clock);
        }
    }

    Ok(candidates)
}

/// Builds a cycle-safe, anti-PID-reuse forest of [`ProcessNode`]s from a flat process snapshot.
pub fn build_process_forest(processes: &[RawProcessInfo]) -> Vec<ProcessNode> {
    let mut by_pid: HashMap<u32, &RawProcessInfo> = HashMap::with_capacity(processes.len());
    for proc_info in processes {
        by_pid.insert(proc_info.identity.pid, proc_info);
    }

    let mut children_by_ppid: HashMap<u32, Vec<&RawProcessInfo>> = HashMap::new();
    let mut root_pids: Vec<u32> = Vec::new();

    for proc_info in processes {
        let valid_parent = proc_info.parent_pid.and_then(|ppid| {
            if ppid == 0 || ppid == proc_info.identity.pid {
                return None;
            }
            let parent = by_pid.get(&ppid)?;
            if parent.identity.is_verified()
                && proc_info.identity.is_verified()
                && proc_info.identity.creation_time < parent.identity.creation_time
            {
                return None;
            }
            Some(ppid)
        });

        match valid_parent {
            Some(ppid) => children_by_ppid.entry(ppid).or_default().push(proc_info),
            None => root_pids.push(proc_info.identity.pid),
        }
    }

    for kids in children_by_ppid.values_mut() {
        kids.sort_by_key(|child| child.identity.pid);
    }
    root_pids.sort_unstable();

    let mut visited: HashSet<u32> = HashSet::with_capacity(processes.len());
    let mut roots = Vec::with_capacity(root_pids.len());

    for root_pid in root_pids {
        if visited.contains(&root_pid) {
            continue;
        }
        if let Some(&root_proc) = by_pid.get(&root_pid) {
            roots.push(build_forest_node(
                root_proc,
                &children_by_ppid,
                &mut visited,
            ));
        }
    }

    // Any node trapped inside a pure cycle (no external root) is promoted cleanly.
    let mut remaining: Vec<u32> = processes
        .iter()
        .map(|p| p.identity.pid)
        .filter(|pid| !visited.contains(pid))
        .collect();
    remaining.sort_unstable();
    for pid in remaining {
        if visited.contains(&pid) {
            continue;
        }
        if let Some(&proc_info) = by_pid.get(&pid) {
            roots.push(build_forest_node(
                proc_info,
                &children_by_ppid,
                &mut visited,
            ));
        }
    }

    roots
}

fn build_forest_node(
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
            if info.identity.is_verified()
                && child.identity.is_verified()
                && child.identity.creation_time < info.identity.creation_time
            {
                continue;
            }
            children.push(build_forest_node(child, children_by_ppid, visited));
        }
    }

    ProcessNode {
        identity: info.identity,
        parent_pid: info.parent_pid,
        windows_session_id: info.windows_session_id,
        name: info.name.clone(),
        exe_path: info.exe_path.clone(),
        command_line: info.command_line.as_deref().map(sanitize_command_line),
        cwd: info.cwd.clone(),
        peb_read_degraded: info.peb_read_degraded,
        has_top_level_hwnd: info.has_top_level_hwnd,
        in_own_process_group: info.in_own_process_group,
        in_session_job: info.in_session_job,
        memory: info.memory,
        children,
    }
}

/// Converts a single [`RawProcessInfo`] into a leaf [`ProcessNode`] with sanitized command line.
pub fn raw_to_sanitized_node(raw: &RawProcessInfo) -> ProcessNode {
    ProcessNode {
        identity: raw.identity,
        parent_pid: raw.parent_pid,
        windows_session_id: raw.windows_session_id,
        name: raw.name.clone(),
        exe_path: raw.exe_path.clone(),
        command_line: raw.command_line.as_deref().map(sanitize_command_line),
        cwd: raw.cwd.clone(),
        peb_read_degraded: raw.peb_read_degraded,
        has_top_level_hwnd: raw.has_top_level_hwnd,
        in_own_process_group: raw.in_own_process_group,
        in_session_job: raw.in_session_job,
        memory: raw.memory,
        children: Vec::new(),
    }
}

/// Builds a cycle-safe, root-to-child [`ClosePlan`] enforcing immutable system, IDE,
/// self, `AccessDenied`, and `ProcessIdentity` guards.
#[allow(clippy::too_many_arguments)]
pub fn build_close_plan_from_node(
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
        let mut protection_reason = evaluate_process_protection(
            node.identity,
            node.windows_session_id,
            &node.name,
            node.exe_path.as_deref(),
            is_accessible,
            allowlist,
            protect_ides,
        );
        if protection_reason.is_none() && node.peb_read_degraded {
            protection_reason = Some(
                "PEB read degraded; automated/suggested close blocked by safety guard".to_string(),
            );
        }

        let protected = protection_reason.is_some();
        let graceful_method = if protected || !graceful_close_allowed {
            GracefulCloseMethod::None
        } else if node.has_top_level_hwnd {
            GracefulCloseMethod::WmClose
        } else if node.in_session_job {
            GracefulCloseMethod::JobObjectTerminate
        } else if node.in_own_process_group {
            GracefulCloseMethod::CtrlBreakOwnGroup
        } else {
            GracefulCloseMethod::None
        };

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

/// Builds lookup maps for accessibility and bound ports indexed by [`ProcessIdentity`].
pub fn build_process_context_maps(
    processes: &[RawProcessInfo],
    ports: &[PortInfo],
) -> (
    BTreeMap<ProcessIdentity, bool>,
    BTreeMap<ProcessIdentity, Vec<u16>>,
) {
    let accessibility = processes
        .iter()
        .map(|p| (p.identity, p.is_accessible))
        .collect();

    let mut ports_by_id: BTreeMap<ProcessIdentity, Vec<u16>> = BTreeMap::new();
    for port in ports {
        let list = ports_by_id.entry(port.identity).or_default();
        if !list.contains(&port.port) {
            list.push(port.port);
        }
    }
    for list in ports_by_id.values_mut() {
        list.sort_unstable();
    }

    (accessibility, ports_by_id)
}

/// Appends a sanitized audit event to the local JSONL audit log.
pub fn record_audit(paths: &CliPaths, entry: &AuditEntry) -> CliResult<()> {
    let logger = paths.audit_logger();
    logger.record(&entry.sanitized())?;
    Ok(())
}
