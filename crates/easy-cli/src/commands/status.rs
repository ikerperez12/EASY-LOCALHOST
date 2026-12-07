use std::collections::BTreeSet;

use easy_core::{OrphanState, PortStatus, SessionLifecycleState, SystemSnapshot};
use easy_localhost::LocalhostPipeline;
use easy_monitor::{CategoryMemoryAttribution, MetricsCollector, SystemMemorySummary};
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::commands::common::{
    evaluate_orphans, load_background_manager, load_registry, reconcile_sessions_in_memory,
};
use crate::context::{CliEnvironment, CliExit};
use crate::error::CliResult;
use crate::format::{
    format_bytes, format_hook_compat, format_tool, sanitize_port_info, to_json_pretty,
};

#[derive(Debug, Serialize)]
struct StatusReport {
    #[serde(flatten)]
    snapshot: SystemSnapshot,
    memory_summary: SystemMemorySummary,
    category_attribution: CategoryMemoryAttribution,
    three_metric_notice: String,
}

/// Runs `easy-localhost status [--json]`.
pub fn run(env: &CliEnvironment<'_>, json: bool) -> CliResult<CliExit> {
    let started_ms = env.clock.monotonic_ms();
    let cancel = CancellationToken::new();
    let pipeline = LocalhostPipeline::new();

    let scan_output =
        pipeline.run_blocking(env.processes, env.network, env.docker, env.clock, &cancel)?;
    let ports: Vec<_> = scan_output
        .ports
        .into_iter()
        .map(sanitize_port_info)
        .collect();

    let live_processes = env.processes.list_processes()?;
    let allowlist = env.rules.immutable_allowlist()?;

    let mut registry = load_registry(env.paths)?;
    reconcile_sessions_in_memory(&mut registry, &live_processes, &ports, env.clock.now_utc());

    let orphans = evaluate_orphans(env, &live_processes, &registry, &allowlist)?;
    let bg_manager = load_background_manager(env)?;
    let background_apps = bg_manager.classify_processes(&live_processes);

    let system_memory = env.memory.system_memory_metrics()?;
    let memory_summary = SystemMemorySummary::from_metrics(&system_memory);

    let collector = MetricsCollector::default();
    let category_attribution =
        collector.attribute_categories(&live_processes, &orphans, &ports, &background_apps);

    let installer = env.paths.hook_installer();
    let hooks = installer.inspect_hook_matrix(Some(&registry));

    let sessions: Vec<_> = registry.sessions().cloned().collect();
    let scan_elapsed_ms = env.clock.monotonic_ms().saturating_sub(started_ms);

    let snapshot = SystemSnapshot {
        captured_at: env.clock.now_utc(),
        ports,
        sessions,
        orphans,
        background_apps,
        system_memory,
        hooks,
        scan_elapsed_ms,
    };

    let report = StatusReport {
        snapshot,
        memory_summary,
        category_attribution,
        three_metric_notice: "System RAM, Commit Charge, and per-category Private/WorkingSet footprints are reported separately without claiming a single freed-GB figure.".to_string(),
    };

    if json {
        return CliExit::ok(to_json_pretty(&report, "serializing CLI status snapshot")?);
    }

    CliExit::ok(render_human_status(&report))
}

fn render_human_status(report: &StatusReport) -> String {
    let snap = &report.snapshot;
    let mem = &report.memory_summary;
    let attr = &report.category_attribution;

    let active_ports = snap
        .ports
        .iter()
        .filter(|p| p.status == PortStatus::Active)
        .count();
    let listening_ports = snap
        .ports
        .iter()
        .filter(|p| p.status == PortStatus::Listening)
        .count();
    let unresponsive_ports = snap
        .ports
        .iter()
        .filter(|p| p.status == PortStatus::Zombie)
        .count();
    let folders: BTreeSet<&str> = snap
        .ports
        .iter()
        .map(|p| p.launch_path())
        .filter(|p| !p.is_empty())
        .collect();

    let active_sessions = snap
        .sessions
        .iter()
        .filter(|s| s.state == SessionLifecycleState::Active)
        .count();
    let pending_sessions = snap
        .sessions
        .iter()
        .filter(|s| s.state == SessionLifecycleState::HasPendingRemnants)
        .count();
    let unconfirmed_sessions = snap
        .sessions
        .iter()
        .filter(|s| s.state == SessionLifecycleState::UnconfirmedClose)
        .count();

    let confirmed_orphans = snap
        .orphans
        .iter()
        .filter(|o| o.state == OrphanState::ConfirmedOrphan)
        .count();
    let suspected_orphans = snap
        .orphans
        .iter()
        .filter(|o| o.state == OrphanState::SuspectedOrphan)
        .count();
    let protected_orphans = snap
        .orphans
        .iter()
        .filter(|o| o.state == OrphanState::Protected)
        .count();

    let mut lines = Vec::new();
    lines.push(format!(
        "EASY-LOCALHOST v{} — Live Status ({} ms)",
        env!("CARGO_PKG_VERSION"),
        snap.scan_elapsed_ms
    ));
    lines.push(format!(
        "Localhost: {} folders | {} localhost | {} active | {} listening | {} unresponsive",
        folders.len(),
        snap.ports.len(),
        active_ports,
        listening_ports,
        unresponsive_ports
    ));
    lines.push(format!(
        "AI Sessions: {} total (Active: {}, PendingRemnants: {}, UnconfirmedClose: {})",
        snap.sessions.len(),
        active_sessions,
        pending_sessions,
        unconfirmed_sessions
    ));
    lines.push(format!(
        "Orphan Candidates: {} ConfirmedOrphan | {} SuspectedOrphan | {} Protected",
        confirmed_orphans, suspected_orphans, protected_orphans
    ));
    lines.push(format!(
        "Background Apps: {} identified/selected groups",
        snap.background_apps.len()
    ));
    lines.push(String::new());
    lines.push("System Memory (separated honest metrics — Errata #10):".to_string());
    lines.push(format!(
        "  1. Available Physical RAM: {} / {} ({}% load)",
        format_bytes(mem.available_physical_bytes),
        format_bytes(mem.total_physical_bytes),
        mem.memory_load_percent
    ));
    lines.push(format!(
        "  2. System Commit Charge:   {} / {} ({:.1}%)",
        format_bytes(mem.commit_total_bytes),
        format_bytes(mem.commit_limit_bytes),
        mem.commit_ratio_percent
    ));
    lines.push(format!(
        "  3. Attributed Footprint (unique across {} overlaps): Private {} | WorkingSet {}",
        attr.overlap_process_count,
        format_bytes(attr.unique_total_private_bytes),
        format_bytes(attr.unique_total_working_set_bytes)
    ));
    lines.push(format!(
        "     - AI remnants ({} procs):       Private {} | WorkingSet {}",
        attr.ai_remnants.process_count,
        format_bytes(attr.ai_remnants.private_bytes),
        format_bytes(attr.ai_remnants.working_set_bytes)
    ));
    lines.push(format!(
        "     - Localhost servers ({} procs): Private {} | WorkingSet {}",
        attr.localhost_servers.process_count,
        format_bytes(attr.localhost_servers.private_bytes),
        format_bytes(attr.localhost_servers.working_set_bytes)
    ));
    lines.push(format!(
        "     - Background apps ({} procs):   Private {} | WorkingSet {}",
        attr.background_apps.process_count,
        format_bytes(attr.background_apps.private_bytes),
        format_bytes(attr.background_apps.working_set_bytes)
    ));
    lines.push(String::new());
    lines.push("Hooks Matrix:".to_string());
    for hook in &snap.hooks {
        lines.push(format!(
            "  - {:<16} [{}] installed={} — {}",
            format_tool(&hook.tool),
            format_hook_compat(hook.compatibility),
            hook.installed,
            hook.detail
        ));
    }

    lines.join("\n")
}
