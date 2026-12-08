use std::collections::{BTreeMap, BTreeSet};

use easy_core::{
    sanitize_command_line, AiAttribution, AiSession, AuditAction, AuditEntry, CleanupOutcome,
    ClosePlan, MinimalSessionRecord, OrphanCandidate, PortInfo, ProcessIdentity, ProcessNode,
    RawProcessInfo, SessionId, SessionLifecycleState, TreeCloseResult,
};
use easy_localhost::LocalhostScanner;
use easy_sessions::{AiFingerprintEngine, CloseConfirmation, OrphanReaper, ReaperConfig};
use serde::Serialize;

use crate::cli::SessionsCommands;
use crate::commands::common::{
    build_close_plan_from_node, build_process_context_maps, build_process_forest, load_registry,
    raw_to_sanitized_node, reconcile_sessions_in_memory, record_audit,
};
use crate::context::{CliEnvironment, CliExit};
use crate::error::{CliError, CliResult};
use crate::format::{
    format_bytes, format_session_source, format_session_state, format_tool, sanitize_port_info,
    to_json_pretty, ThreeMetricMemoryReport,
};

#[derive(Debug, Serialize)]
struct SessionsListReport {
    total: usize,
    sessions: Vec<AiSession>,
}

#[derive(Debug, Serialize)]
struct SessionProcessDetail {
    identity: ProcessIdentity,
    name: String,
    exe_path: Option<String>,
    command_line: Option<String>,
    peb_read_degraded: bool,
    is_accessible: bool,
    private_bytes: u64,
    working_set_bytes: u64,
    attribution: Option<AiAttribution>,
    orphan_evaluation: Option<OrphanCandidate>,
}

#[derive(Debug, Serialize)]
struct SessionInspectReport {
    session: AiSession,
    minimal_records: Vec<MinimalSessionRecord>,
    live_processes: Vec<SessionProcessDetail>,
    associated_ports: Vec<PortInfo>,
    privacy_notice: String,
}

#[derive(Debug, Serialize)]
struct SessionTerminateReport {
    session_id: SessionId,
    dry_run: bool,
    job_object_name: Option<String>,
    job_terminated_count: usize,
    planned_trees: Vec<ClosePlan>,
    executed_trees: Vec<TreeCloseResult>,
    updated_state: SessionLifecycleState,
    memory_metrics: ThreeMetricMemoryReport,
}

/// Dispatches `easy-localhost sessions ...` subcommands.
pub fn run(command: SessionsCommands, env: &CliEnvironment<'_>) -> CliResult<CliExit> {
    match command {
        SessionsCommands::List { json } => run_list(env, json),
        SessionsCommands::Inspect { session_id, json } => run_inspect(env, &session_id, json),
        SessionsCommands::Terminate {
            session_id,
            dry_run,
            yes,
            json,
        } => run_terminate(env, &session_id, dry_run, yes, json),
    }
}

fn run_list(env: &CliEnvironment<'_>, json: bool) -> CliResult<CliExit> {
    let mut registry = load_registry(env.paths)?;
    let live_processes = env.processes.list_processes().unwrap_or_default();
    let ports = LocalhostScanner::new()
        .scan_lenient(env.processes, env.network, env.docker)
        .unwrap_or_default();
    reconcile_sessions_in_memory(&mut registry, &live_processes, &ports, env.clock.now_utc());

    let sessions: Vec<AiSession> = registry.sessions().cloned().collect();
    let report = SessionsListReport {
        total: sessions.len(),
        sessions,
    };

    if json {
        return CliExit::ok(to_json_pretty(&report, "serializing sessions list")?);
    }

    if report.sessions.is_empty() {
        return CliExit::ok("No AI/dev sessions recorded yet.");
    }

    let mut lines = vec![format!("Tracked AI/Dev Sessions ({}):", report.total)];
    for session in &report.sessions {
        let root_str = session
            .root_identity
            .map(|id| id.to_string())
            .unwrap_or_else(|| "none".to_string());
        let ws_str = session
            .workspace_root
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "-".to_string());
        let ports_str = if session.associated_ports.is_empty() {
            "-".to_string()
        } else {
            session
                .associated_ports
                .iter()
                .map(|p| format!(":{p}"))
                .collect::<Vec<_>>()
                .join(",")
        };
        lines.push(format!(
            "  {} | {} | {} | {} | root={} | children={} | ports={} | ws={}",
            session.id,
            format_tool(&session.tool),
            format_session_source(session.source),
            format_session_state(session.state),
            root_str,
            session.tracked_children.len(),
            ports_str,
            ws_str
        ));
    }

    CliExit::ok(lines.join("\n"))
}

fn run_inspect(env: &CliEnvironment<'_>, raw_session_id: &str, json: bool) -> CliResult<CliExit> {
    let session_id = SessionId::parse(raw_session_id)?;
    let mut registry = load_registry(env.paths)?;
    let live_processes = env.processes.list_processes()?;
    let scanner = LocalhostScanner::new();
    let ports = scanner
        .scan_lenient(env.processes, env.network, env.docker)
        .unwrap_or_default();
    reconcile_sessions_in_memory(&mut registry, &live_processes, &ports, env.clock.now_utc());

    let session = registry.get(&session_id).cloned().ok_or_else(|| {
        easy_sessions::SessionsError::SessionNotFound {
            session_id: session_id.clone(),
        }
    })?;

    let minimal_records: Vec<MinimalSessionRecord> = registry
        .minimal_records()
        .iter()
        .filter(|r| r.session_id == session_id)
        .cloned()
        .collect();

    let allowlist = env.rules.immutable_allowlist()?;
    let engine = AiFingerprintEngine::from_loader(env.rules)?;
    let mut reaper = OrphanReaper::new(ReaperConfig::default(), engine.clone());

    let session_procs = collect_session_live_processes(&session, &live_processes);
    let session_pids: BTreeSet<u32> = session_procs.iter().map(|p| p.identity.pid).collect();

    let mut live_details = Vec::with_capacity(session_procs.len());
    for raw in session_procs {
        let attribution = engine.attribute_process(raw, &live_processes, Some(&registry));
        let orphan_eval =
            reaper.evaluate_process(raw, &live_processes, &registry, &allowlist, env.clock, None);
        live_details.push(SessionProcessDetail {
            identity: raw.identity,
            name: raw.name.clone(),
            exe_path: raw
                .exe_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            command_line: raw.command_line.as_deref().map(sanitize_command_line),
            peb_read_degraded: raw.peb_read_degraded,
            is_accessible: raw.is_accessible,
            private_bytes: raw.memory.private_bytes,
            working_set_bytes: raw.memory.working_set_bytes,
            attribution,
            orphan_evaluation: Some(orphan_eval),
        });
    }

    let associated_ports: Vec<PortInfo> = ports
        .into_iter()
        .filter(|p| session_pids.contains(&p.identity.pid))
        .map(sanitize_port_info)
        .collect();

    let report = SessionInspectReport {
        session,
        minimal_records,
        live_processes: live_details,
        associated_ports,
        privacy_notice: "Privacy-minimized metadata only; prompts, chat histories, and transcripts are never read or stored.".to_string(),
    };

    if json {
        return CliExit::ok(to_json_pretty(&report, "serializing session inspect")?);
    }

    CliExit::ok(render_human_inspect(&report))
}

fn run_terminate(
    env: &CliEnvironment<'_>,
    raw_session_id: &str,
    dry_run: bool,
    yes: bool,
    json: bool,
) -> CliResult<CliExit> {
    let session_id = SessionId::parse(raw_session_id)?;
    let mut registry = load_registry(env.paths)?;
    let session = registry.get(&session_id).cloned().ok_or_else(|| {
        easy_sessions::SessionsError::SessionNotFound {
            session_id: session_id.clone(),
        }
    })?;

    let allowlist = env.rules.immutable_allowlist()?;
    let live_processes = env.processes.list_processes()?;
    let ports = LocalhostScanner::new()
        .scan_lenient(env.processes, env.network, env.docker)
        .unwrap_or_default();

    let planned_trees =
        build_session_close_plans(&session, &live_processes, &ports, &allowlist, env)?;

    let estimated_private: u64 = planned_trees
        .iter()
        .map(|plan| plan.attributed_private_bytes_before)
        .fold(0u64, u64::saturating_add);

    if dry_run {
        let outcome = CleanupOutcome {
            attributed_private_bytes_before: estimated_private,
            system_available_delta_bytes: 0,
            system_commit_delta_bytes: 0,
        };
        let report = SessionTerminateReport {
            session_id,
            dry_run: true,
            job_object_name: session.job_object_name.clone(),
            job_terminated_count: 0,
            planned_trees,
            executed_trees: Vec::new(),
            updated_state: session.state,
            memory_metrics: ThreeMetricMemoryReport::from_outcome(&outcome, true),
        };
        if json {
            return CliExit::ok(to_json_pretty(
                &report,
                "serializing session terminate dry-run",
            )?);
        }
        return CliExit::ok(render_human_terminate(&report));
    }

    if !yes {
        return Err(CliError::ConfirmationRequired(format!(
            "terminating session '{}' affects {} process tree(s) ({} non-protected private RAM); pass --dry-run to preview or --yes to confirm",
            session.id,
            planned_trees.len(),
            format_bytes(estimated_private)
        )));
    }

    // Step 1: Capture pre-close system memory & fresh attributed Private Bytes.
    let system_before = env.memory.system_memory_metrics()?;
    let mut attributed_private_bytes_before = 0u64;
    let mut counted = BTreeSet::new();
    for plan in &planned_trees {
        for item in &plan.items {
            if !item.protected && counted.insert(item.identity) {
                let live_priv = env
                    .memory
                    .process_memory_metrics(item.identity)?
                    .map(|m| m.private_bytes)
                    .unwrap_or(item.private_bytes);
                attributed_private_bytes_before =
                    attributed_private_bytes_before.saturating_add(live_priv);
            }
        }
    }

    // Step 2: Terminate Job Object if present, then apply mandatory 6-step tree close on surviving nodes.
    let mut job_terminated_count = 0usize;
    let mut job_failed = false;
    if let Some(job_name) = &session.job_object_name {
        match env.jobs.terminate_session_job(job_name) {
            Ok(count) => job_terminated_count = count,
            Err(_) => job_failed = true,
        }
    }

    let post_job_processes = env.processes.list_processes()?;
    let remaining_plans =
        build_session_close_plans(&session, &post_job_processes, &ports, &allowlist, env)?;

    let cmd_by_id: BTreeMap<ProcessIdentity, String> = live_processes
        .iter()
        .filter_map(|p| {
            p.command_line
                .as_deref()
                .map(|cmd| (p.identity, sanitize_command_line(cmd)))
        })
        .collect();

    let mut executed_trees = Vec::with_capacity(remaining_plans.len());
    for plan in &remaining_plans {
        let result = env.processes.execute_close_plan(plan, &allowlist)?;
        let sanitized_cmd = cmd_by_id.get(&result.root).cloned();
        record_audit(
            env.paths,
            &AuditEntry {
                timestamp: env.clock.now_utc(),
                session_id: Some(session.id.clone()),
                action: AuditAction::ProcessTreeClosed {
                    root: result.root,
                    terminated_count: result.terminated_count,
                    attributed_private_bytes_before: result.attributed_private_bytes_before,
                },
                outcome: format!(
                    "terminated={} already_exited={} skipped={} failed={}",
                    result.terminated_count,
                    result.already_exited_count,
                    result.skipped_count,
                    result.failed_count
                ),
                detail: sanitized_cmd,
            },
        )?;
        executed_trees.push(result);
    }

    // Step 3: Reconcile session state, save registry, capture system_after, and audit.
    let final_processes = env.processes.list_processes()?;
    let survivors: Vec<ProcessIdentity> =
        collect_session_live_processes(&session, &final_processes)
            .into_iter()
            .map(|p| p.identity)
            .collect();

    let confirmation = if job_failed && survivors.is_empty() {
        CloseConfirmation::Unconfirmed
    } else {
        CloseConfirmation::Confirmed
    };
    let updated_state =
        registry.reconcile_closure(&session_id, confirmation, survivors, env.clock.now_utc())?;
    registry.save()?;

    record_audit(
        env.paths,
        &AuditEntry {
            timestamp: env.clock.now_utc(),
            session_id: Some(session_id.clone()),
            action: AuditAction::SessionEnded {
                session_id: session_id.clone(),
                state: updated_state,
            },
            outcome: "session_terminate_completed".to_string(),
            detail: None,
        },
    )?;

    let system_after = env.memory.system_memory_metrics()?;
    let outcome = CleanupOutcome::from_snapshots(
        attributed_private_bytes_before,
        &system_before,
        &system_after,
    );

    let report = SessionTerminateReport {
        session_id,
        dry_run: false,
        job_object_name: session.job_object_name,
        job_terminated_count,
        planned_trees,
        executed_trees,
        updated_state,
        memory_metrics: ThreeMetricMemoryReport::from_outcome(&outcome, false),
    };

    if json {
        return CliExit::ok(to_json_pretty(
            &report,
            "serializing session terminate report",
        )?);
    }

    CliExit::ok(render_human_terminate(&report))
}

fn collect_session_live_processes<'a>(
    session: &AiSession,
    live_processes: &'a [RawProcessInfo],
) -> Vec<&'a RawProcessInfo> {
    let mut matched_ids = BTreeSet::new();

    if let Some(root) = session.root_identity {
        if let Some(live_root) = live_processes
            .iter()
            .find(|p| root.matches_live(p.identity.pid, p.identity.creation_time))
        {
            matched_ids.insert(live_root.identity);
        }
    }

    for child in &session.tracked_children {
        if let Some(live_child) = live_processes
            .iter()
            .find(|p| child.matches_live(p.identity.pid, p.identity.creation_time))
        {
            matched_ids.insert(live_child.identity);
        }
    }

    // Walk descendants of any matched root/child using creation_time anti-PID-reuse guard.
    let mut changed = true;
    while changed {
        changed = false;
        for proc_info in live_processes {
            if matched_ids.contains(&proc_info.identity) {
                continue;
            }
            let has_matched_parent = proc_info.parent_pid.is_some_and(|ppid| {
                matched_ids.iter().any(|parent_id| {
                    parent_id.pid == ppid
                        && (proc_info.identity.creation_time == 0
                            || proc_info.identity.creation_time >= parent_id.creation_time)
                })
            });
            let matches_dead_root_direct_child = session.root_identity.is_some_and(|root| {
                proc_info.parent_pid == Some(root.pid)
                    && (proc_info.identity.creation_time == 0
                        || proc_info.identity.creation_time >= root.creation_time)
                    && !live_processes.iter().any(|p| {
                        p.identity.pid == root.pid
                            && !root.matches_live(p.identity.pid, p.identity.creation_time)
                    })
            });
            if has_matched_parent || matches_dead_root_direct_child {
                matched_ids.insert(proc_info.identity);
                changed = true;
            }
        }
    }

    live_processes
        .iter()
        .filter(|p| matched_ids.contains(&p.identity))
        .collect()
}

fn build_session_close_plans(
    session: &AiSession,
    live_processes: &[RawProcessInfo],
    ports: &[PortInfo],
    allowlist: &easy_core::ImmutableSystemAllowlist,
    env: &CliEnvironment<'_>,
) -> CliResult<Vec<ClosePlan>> {
    let session_procs = collect_session_live_processes(session, live_processes);
    if session_procs.is_empty() {
        return Ok(Vec::new());
    }

    let (accessibility, ports_by_id) = build_process_context_maps(live_processes, ports);
    let session_ids: BTreeSet<ProcessIdentity> = session_procs.iter().map(|p| p.identity).collect();
    let session_pids: BTreeSet<u32> = session_procs.iter().map(|p| p.identity.pid).collect();
    let forest = build_process_forest(live_processes);

    // Pick rootmost nodes belonging to this session so a parent plan covers its subtree cleanly.
    let mut root_candidates: Vec<ProcessIdentity> = session_procs
        .iter()
        .filter(|p| {
            !p.parent_pid.is_some_and(|ppid| {
                session_pids.contains(&ppid)
                    && session_procs.iter().any(|parent| {
                        parent.identity.pid == ppid
                            && (p.identity.creation_time == 0
                                || p.identity.creation_time >= parent.identity.creation_time)
                    })
            })
        })
        .map(|p| p.identity)
        .collect();
    root_candidates.sort();

    let mut plans = Vec::new();
    let mut covered = BTreeSet::new();

    for target in root_candidates {
        if covered.contains(&target) {
            continue;
        }
        let tree = match env.processes.build_process_tree(target)? {
            Some(tree) => tree,
            None => find_node_in_forest(&forest, target)
                .cloned()
                .or_else(|| {
                    session_procs
                        .iter()
                        .find(|p| p.identity == target)
                        .map(|p| raw_to_sanitized_node(p))
                })
                .unwrap_or_else(|| ProcessNode {
                    identity: target,
                    parent_pid: None,
                    windows_session_id: None,
                    name: "unknown".to_string(),
                    exe_path: None,
                    command_line: None,
                    cwd: None,
                    peb_read_degraded: true,
                    has_top_level_hwnd: false,
                    in_own_process_group: false,
                    in_session_job: false,
                    memory: Default::default(),
                    children: Vec::new(),
                }),
        };

        let plan = build_close_plan_from_node(
            &tree,
            allowlist,
            true,
            true,
            &accessibility,
            &ports_by_id,
            "Session root/remnant process",
            "Session descendant process",
        );

        for item in &plan.items {
            if session_ids.contains(&item.identity) || !item.protected {
                covered.insert(item.identity);
            }
        }
        plans.push(plan);
    }

    Ok(plans)
}

fn find_node_in_forest(forest: &[ProcessNode], target: ProcessIdentity) -> Option<&ProcessNode> {
    for node in forest {
        if node.identity == target {
            return Some(node);
        }
        if let Some(found) = find_node_in_forest(&node.children, target) {
            return Some(found);
        }
    }
    None
}

fn render_human_inspect(report: &SessionInspectReport) -> String {
    let s = &report.session;
    let mut lines = Vec::new();
    lines.push(format!("Session: {}", s.id));
    lines.push(format!("  Tool: {}", format_tool(&s.tool)));
    lines.push(format!("  Source: {}", format_session_source(s.source)));
    lines.push(format!("  State: {}", format_session_state(s.state)));
    lines.push(format!(
        "  Root Identity: {}",
        s.root_identity
            .map(|id| id.to_string())
            .unwrap_or_else(|| "none".to_string())
    ));
    if let Some(job) = &s.job_object_name {
        lines.push(format!("  Job Object: {job}"));
    }
    if let Some(ws) = &s.workspace_root {
        lines.push(format!("  Workspace: {}", ws.display()));
    }
    lines.push(format!("  Started: {}", s.started_at.to_rfc3339()));
    if let Some(ended) = s.ended_at {
        lines.push(format!(
            "  Ended (event_detected_at): {}",
            ended.to_rfc3339()
        ));
    }
    lines.push(format!(
        "  Minimal Hook Records: {}",
        report.minimal_records.len()
    ));
    lines.push(format!("  Privacy: {}", report.privacy_notice));

    lines.push(String::new());
    lines.push(format!("Live Processes ({}):", report.live_processes.len()));
    if report.live_processes.is_empty() {
        lines.push("  (none alive)".to_string());
    }
    for proc_detail in &report.live_processes {
        lines.push(format!(
            "  - {} ({}) | priv={} ws={} | peb_degraded={}",
            proc_detail.name,
            proc_detail.identity,
            format_bytes(proc_detail.private_bytes),
            format_bytes(proc_detail.working_set_bytes),
            proc_detail.peb_read_degraded
        ));
        if let Some(cmd) = &proc_detail.command_line {
            if !cmd.is_empty() {
                lines.push(format!("    cmd: {cmd}"));
            }
        }
        if let Some(eval) = &proc_detail.orphan_evaluation {
            lines.push(format!(
                "    orphan_state: {:?} — {}",
                eval.state, eval.reason
            ));
        }
    }

    if !report.associated_ports.is_empty() {
        lines.push(String::new());
        lines.push(format!(
            "Associated Ports ({}):",
            report.associated_ports.len()
        ));
        for port in &report.associated_ports {
            lines.push(format!(
                "  - :{} ({}) | {:?}",
                port.port, port.process_name, port.health
            ));
        }
    }

    lines.join("\n")
}

fn render_human_terminate(report: &SessionTerminateReport) -> String {
    let mut lines = Vec::new();
    let mode = if report.dry_run {
        "DRY-RUN PREVIEW"
    } else {
        "EXECUTED"
    };
    lines.push(format!(
        "Session Terminate [{mode}]: {} -> state={}",
        report.session_id,
        format_session_state(report.updated_state)
    ));
    if let Some(job) = &report.job_object_name {
        lines.push(format!(
            "  Job Object: {} (terminated={})",
            job, report.job_terminated_count
        ));
    }
    lines.push(format!("  Target Trees: {}", report.planned_trees.len()));
    for plan in &report.planned_trees {
        lines.push(format!(
            "  Tree root={} (private_before={}):",
            plan.root,
            format_bytes(plan.attributed_private_bytes_before)
        ));
        for item in &plan.items {
            let prot = if item.protected {
                format!(
                    "PROTECTED ({})",
                    item.protection_reason.as_deref().unwrap_or("policy")
                )
            } else {
                format!("closeable via {:?}", item.graceful_method)
            };
            lines.push(format!(
                "    {} {} ({}) | {} | priv={}",
                " ".repeat(item.depth * 2),
                item.name,
                item.identity,
                prot,
                format_bytes(item.private_bytes)
            ));
        }
    }
    if !report.executed_trees.is_empty() {
        lines.push("  Execution Outcomes:".to_string());
        for res in &report.executed_trees {
            lines.push(format!(
                "    root={} terminated={} already_exited={} skipped={} failed={} survivor_pass={}",
                res.root,
                res.terminated_count,
                res.already_exited_count,
                res.skipped_count,
                res.failed_count,
                res.survivor_pass_ran
            ));
        }
    }
    lines.push(String::new());
    lines.extend(report.memory_metrics.render_lines());
    lines.join("\n")
}
