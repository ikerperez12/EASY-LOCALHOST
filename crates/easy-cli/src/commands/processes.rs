use std::collections::HashMap;

use easy_core::{
    sanitize_command_line, AiAttribution, ImmutableSystemAllowlist, OrphanCandidate, OrphanState,
    ProcessIdentity, ProcessNode, RawProcessInfo,
};
use easy_monitor::evaluate_process_protection;
use easy_sessions::{AiFingerprintEngine, SessionRegistry};
use serde::Serialize;

use crate::cli::ProcessesCommands;
use crate::commands::common::{
    build_process_forest, evaluate_orphans, load_registry, reconcile_sessions_in_memory,
};
use crate::context::{CliEnvironment, CliExit};
use crate::error::CliResult;
use crate::format::{format_bytes, format_orphan_state, to_json_pretty};

#[derive(Debug, Clone, Serialize)]
struct ProcessTreeReport {
    orphans_only: bool,
    total_processes: usize,
    confirmed_orphans: usize,
    suspected_orphans: usize,
    protected_processes: usize,
    roots: Vec<ProcessTreeNodeView>,
}

#[derive(Debug, Clone, Serialize)]
struct ProcessTreeNodeView {
    identity: ProcessIdentity,
    parent_pid: Option<u32>,
    windows_session_id: Option<u32>,
    name: String,
    exe_path: Option<String>,
    command_line: Option<String>,
    peb_read_degraded: bool,
    is_accessible: bool,
    private_bytes: u64,
    working_set_bytes: u64,
    orphan_state: Option<OrphanState>,
    protected_reason: Option<String>,
    confidence: Option<f32>,
    explanation: Option<String>,
    evidence: Vec<String>,
    attribution: Option<AiAttribution>,
    children: Vec<ProcessTreeNodeView>,
}

/// Dispatches `easy-localhost processes ...` subcommands.
pub fn run(command: ProcessesCommands, env: &CliEnvironment<'_>) -> CliResult<CliExit> {
    match command {
        ProcessesCommands::Tree { orphans, json } => run_tree(env, orphans, json),
    }
}

fn run_tree(env: &CliEnvironment<'_>, orphans_only: bool, json: bool) -> CliResult<CliExit> {
    let live_processes = env.processes.list_processes()?;
    let allowlist = env.rules.immutable_allowlist()?;
    let mut registry = load_registry(env.paths)?;
    reconcile_sessions_in_memory(&mut registry, &live_processes, &[], env.clock.now_utc());

    let candidates = evaluate_orphans(env, &live_processes, &registry, &allowlist)?;
    let candidates_by_id: HashMap<ProcessIdentity, OrphanCandidate> = candidates
        .iter()
        .cloned()
        .map(|c| (c.identity, c))
        .collect();
    let raw_by_id: HashMap<ProcessIdentity, &RawProcessInfo> = live_processes
        .iter()
        .map(|p| (p.identity, p))
        .collect();

    let engine = AiFingerprintEngine::from_loader(env.rules)?;
    let forest = build_process_forest(&live_processes);

    let mut roots = Vec::new();
    for root in &forest {
        if orphans_only {
            collect_orphan_subtrees(
                root,
                &candidates_by_id,
                &raw_by_id,
                &live_processes,
                &registry,
                &allowlist,
                &engine,
                &mut roots,
            );
        } else {
            roots.push(build_node_view(
                root,
                &candidates_by_id,
                &raw_by_id,
                &live_processes,
                &registry,
                &allowlist,
                &engine,
                false,
            ));
        }
    }

    let confirmed_orphans = candidates
        .iter()
        .filter(|c| c.state == OrphanState::ConfirmedOrphan)
        .count();
    let suspected_orphans = candidates
        .iter()
        .filter(|c| c.state == OrphanState::SuspectedOrphan)
        .count();
    let protected_processes = count_protected_in_views(&roots);

    let report = ProcessTreeReport {
        orphans_only,
        total_processes: live_processes.len(),
        confirmed_orphans,
        suspected_orphans,
        protected_processes,
        roots,
    };

    if json {
        return CliExit::ok(to_json_pretty(&report, "serializing process tree")?);
    }

    CliExit::ok(render_human_tree(&report))
}

#[allow(clippy::too_many_arguments)]
fn collect_orphan_subtrees(
    node: &ProcessNode,
    candidates: &HashMap<ProcessIdentity, OrphanCandidate>,
    raw_by_id: &HashMap<ProcessIdentity, &RawProcessInfo>,
    all_processes: &[RawProcessInfo],
    registry: &SessionRegistry,
    allowlist: &ImmutableSystemAllowlist,
    engine: &AiFingerprintEngine,
    out: &mut Vec<ProcessTreeNodeView>,
) {
    if candidates.contains_key(&node.identity) {
        out.push(build_node_view(
            node,
            candidates,
            raw_by_id,
            all_processes,
            registry,
            allowlist,
            engine,
            true,
        ));
        return;
    }

    for child in &node.children {
        collect_orphan_subtrees(
            child,
            candidates,
            raw_by_id,
            all_processes,
            registry,
            allowlist,
            engine,
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn build_node_view(
    node: &ProcessNode,
    candidates: &HashMap<ProcessIdentity, OrphanCandidate>,
    raw_by_id: &HashMap<ProcessIdentity, &RawProcessInfo>,
    all_processes: &[RawProcessInfo],
    registry: &SessionRegistry,
    allowlist: &ImmutableSystemAllowlist,
    engine: &AiFingerprintEngine,
    orphans_only: bool,
) -> ProcessTreeNodeView {
    let raw_opt = raw_by_id.get(&node.identity).copied();
    let is_accessible = raw_opt.map(|r| r.is_accessible).unwrap_or(true);
    let candidate = candidates.get(&node.identity);

    let active_session = registry.active_session_for_identity(node.identity);
    let mut protected_reason = evaluate_process_protection(
        node.identity,
        node.windows_session_id,
        &node.name,
        node.exe_path.as_deref(),
        is_accessible,
        allowlist,
        false,
    );
    if protected_reason.is_none() && active_session.is_some() {
        protected_reason = Some("active tracked AI session process".to_string());
    }
    if protected_reason.is_none() && node.peb_read_degraded {
        protected_reason = Some("PEB read degraded; protected against automated close".to_string());
    }

    let attribution = candidate
        .and_then(|c| c.attribution.clone())
        .or_else(|| {
            raw_opt.and_then(|raw| engine.attribute_process(raw, all_processes, Some(registry)))
        });

    let (orphan_state, confidence, explanation, evidence) = if let Some(cand) = candidate {
        (
            Some(cand.state),
            Some(cand.confidence),
            Some(cand.reason.clone()),
            cand.evidence.clone(),
        )
    } else if let Some(attr) = &attribution {
        (
            protected_reason.as_ref().map(|_| OrphanState::Protected),
            Some(attr.confidence_score),
            Some(engine.format_human_explanation(attr)),
            attr.reasons.clone(),
        )
    } else if protected_reason.is_some() {
        (Some(OrphanState::Protected), None, None, Vec::new())
    } else {
        (None, None, None, Vec::new())
    };

    let mut children = Vec::new();
    for child in &node.children {
        if orphans_only {
            collect_orphan_subtrees(
                child,
                candidates,
                raw_by_id,
                all_processes,
                registry,
                allowlist,
                engine,
                &mut children,
            );
        } else {
            children.push(build_node_view(
                child,
                candidates,
                raw_by_id,
                all_processes,
                registry,
                allowlist,
                engine,
                false,
            ));
        }
    }

    ProcessTreeNodeView {
        identity: node.identity,
        parent_pid: node.parent_pid,
        windows_session_id: node.windows_session_id,
        name: node.name.clone(),
        exe_path: node.exe_path.as_ref().map(|p| p.to_string_lossy().into_owned()),
        command_line: node.command_line.as_deref().map(sanitize_command_line),
        peb_read_degraded: node.peb_read_degraded,
        is_accessible,
        private_bytes: node.memory.private_bytes,
        working_set_bytes: node.memory.working_set_bytes,
        orphan_state,
        protected_reason,
        confidence,
        explanation,
        evidence,
        attribution,
        children,
    }
}

fn count_protected_in_views(nodes: &[ProcessTreeNodeView]) -> usize {
    nodes
        .iter()
        .map(|node| {
            let self_protected = usize::from(
                node.orphan_state == Some(OrphanState::Protected)
                    || node.protected_reason.is_some(),
            );
            self_protected + count_protected_in_views(&node.children)
        })
        .sum()
}

fn render_human_tree(report: &ProcessTreeReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "Processes Tree (total={}, mode={}, ConfirmedOrphan={}, SuspectedOrphan={}, Protected={})",
        report.total_processes,
        if report.orphans_only {
            "orphans-only"
        } else {
            "full"
        },
        report.confirmed_orphans,
        report.suspected_orphans,
        report.protected_processes
    ));

    if report.roots.is_empty() {
        lines.push("No matching processes found.".to_string());
        return lines.join("\n");
    }

    for (idx, root) in report.roots.iter().enumerate() {
        let is_last = idx + 1 == report.roots.len();
        render_node_recursive(root, "", is_last, &mut lines);
    }

    lines.join("\n")
}

fn render_node_recursive(
    node: &ProcessTreeNodeView,
    prefix: &str,
    is_last: bool,
    lines: &mut Vec<String>,
) {
    let connector = if prefix.is_empty() {
        ""
    } else if is_last {
        "└─ "
    } else {
        "├─ "
    };

    let state_tag = node
        .orphan_state
        .map(|s| format!(" [{}]", format_orphan_state(s)))
        .unwrap_or_default();
    let conf_tag = node
        .confidence
        .map(|c| format!(" conf={:.0}%", (c.clamp(0.0, 1.0) * 100.0).round()))
        .unwrap_or_default();
    let peb_tag = if node.peb_read_degraded {
        " [PEB_DEGRADED]"
    } else {
        ""
    };

    lines.push(format!(
        "{prefix}{connector}{} ({}) | priv={} ws={}{}{}{}",
        node.name,
        node.identity,
        format_bytes(node.private_bytes),
        format_bytes(node.working_set_bytes),
        state_tag,
        conf_tag,
        peb_tag
    ));

    let child_prefix = if prefix.is_empty() {
        "  ".to_string()
    } else if is_last {
        format!("{prefix}   ")
    } else {
        format!("{prefix}│  ")
    };

    if let Some(expl) = &node.explanation {
        lines.push(format!("{child_prefix}  reason: {expl}"));
    } else if let Some(prot) = &node.protected_reason {
        lines.push(format!("{child_prefix}  protected: {prot}"));
    }
    if let Some(cmd) = &node.command_line {
        if !cmd.is_empty() {
            lines.push(format!("{child_prefix}  cmd: {cmd}"));
        }
    }

    for (idx, child) in node.children.iter().enumerate() {
        let last_child = idx + 1 == node.children.len();
        render_node_recursive(child, &child_prefix, last_child, lines);
    }
}
