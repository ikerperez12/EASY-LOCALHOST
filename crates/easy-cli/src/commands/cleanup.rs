use std::collections::BTreeSet;

use easy_core::{
    sanitize_command_line, AuditAction, AuditEntry, CleanupOutcome, ClosePlan, MemoryCleanupLevel,
    OrphanCandidate, PortInfo, PostSessionCleanupReport, ProcessIdentity, ProcessNode,
    RawProcessInfo, TreeCloseResult,
};
use easy_localhost::LocalhostScanner;
use easy_monitor::{
    DisabledSystemCacheFlusher, Level2CacheFlushReport, Level2Confirmation, MemoryRecoveryService,
    OrphanCleanupEligibility, PostSessionDryRunPreview, PostSessionPlanRequest, SmartTrimTarget,
    LEVEL2_CACHE_FLUSH_WARNING, SMART_TRIM_HONEST_EXPLANATION,
};
use easy_windows::{is_current_process_elevated, ElevatedAction, ElevationRequest};
use serde::Serialize;

use crate::commands::common::{
    build_close_plan_from_node, build_process_context_maps, build_process_forest, evaluate_orphans,
    load_background_manager, load_registry, raw_to_sanitized_node, reconcile_sessions_in_memory,
    record_audit,
};
use crate::context::{CliEnvironment, CliExit};
use crate::error::{CliError, CliResult};
use crate::format::{format_bytes, sanitize_port_info, to_json_pretty, ThreeMetricMemoryReport};

/// Options controlling `easy-localhost reset`.
#[derive(Debug, Clone, Copy)]
pub struct ResetOptions {
    pub dry_run: bool,
    pub include_apps: bool,
    pub trim: bool,
    pub level2_experimental: bool,
    pub yes: bool,
    pub json: bool,
}

#[derive(Debug, Serialize)]
struct ReapReport {
    dry_run: bool,
    confirmed_plans: Vec<ClosePlan>,
    excluded_suspected: Vec<OrphanCandidate>,
    excluded_protected: Vec<(OrphanCandidate, String)>,
    executed_trees: Vec<TreeCloseResult>,
    memory_metrics: ThreeMetricMemoryReport,
}

#[derive(Debug, Serialize)]
struct ResetReport {
    dry_run: bool,
    level: MemoryCleanupLevel,
    include_apps: bool,
    trim_requested: bool,
    level2_experimental_requested: bool,
    level2_warning: String,
    level2_uac_preview: Option<String>,
    level2_result: Option<Level2CacheFlushReport>,
    level2_skipped_reason: Option<String>,
    forgotten_localhost_ports: Vec<PortInfo>,
    preview: Option<PostSessionDryRunPreview>,
    executed: Option<PostSessionCleanupReport>,
    memory_metrics: ThreeMetricMemoryReport,
}

/// Executes `easy-localhost reap [--dry-run] [--yes] [--json]`.
pub fn run_reap(
    env: &CliEnvironment<'_>,
    dry_run: bool,
    yes: bool,
    json: bool,
) -> CliResult<CliExit> {
    let live_processes = env.processes.list_processes()?;
    let allowlist = env.rules.immutable_allowlist()?;
    let ports = LocalhostScanner::new()
        .scan_lenient(env.processes, env.network, env.docker)
        .unwrap_or_default();

    let mut registry = load_registry(env.paths)?;
    reconcile_sessions_in_memory(&mut registry, &live_processes, &ports, env.clock.now_utc());

    let candidates = evaluate_orphans(env, &live_processes, &registry, &allowlist)?;
    let recovery =
        MemoryRecoveryService::new(allowlist.clone()).with_audit_logger(env.paths.audit_logger());

    let live_by_id: std::collections::BTreeMap<ProcessIdentity, &RawProcessInfo> =
        live_processes.iter().map(|p| (p.identity, p)).collect();

    let mut confirmed_candidates = Vec::new();
    let mut excluded_suspected = Vec::new();
    let mut excluded_protected = Vec::new();

    for candidate in candidates {
        let live_proc = live_by_id.get(&candidate.identity).copied();
        match recovery.classify_orphan_for_cleanup(&candidate, live_proc) {
            OrphanCleanupEligibility::PreSelectedConfirmed => {
                confirmed_candidates.push(candidate);
            }
            OrphanCleanupEligibility::ManualReviewSuspect => {
                excluded_suspected.push(candidate);
            }
            OrphanCleanupEligibility::Blocked { reason } => {
                excluded_protected.push((candidate, reason));
            }
        }
    }

    let confirmed_plans = build_confirmed_orphan_plans(
        &confirmed_candidates,
        &live_processes,
        &ports,
        &allowlist,
        env,
    )?;
    let estimated_private: u64 = confirmed_plans
        .iter()
        .map(|p| p.attributed_private_bytes_before)
        .fold(0u64, u64::saturating_add);

    if dry_run {
        let outcome = CleanupOutcome {
            attributed_private_bytes_before: estimated_private,
            system_available_delta_bytes: 0,
            system_commit_delta_bytes: 0,
        };
        let report = ReapReport {
            dry_run: true,
            confirmed_plans,
            excluded_suspected,
            excluded_protected,
            executed_trees: Vec::new(),
            memory_metrics: ThreeMetricMemoryReport::from_outcome(&outcome, true),
        };
        if json {
            return CliExit::ok(to_json_pretty(&report, "serializing reap dry-run")?);
        }
        return CliExit::ok(render_human_reap(&report));
    }

    if !yes {
        return Err(CliError::ConfirmationRequired(format!(
            "reap found {} ConfirmedOrphan tree(s) ({} private RAM; {} suspected and {} protected excluded); pass --dry-run to preview or --yes to close ONLY ConfirmedOrphan processes",
            confirmed_plans.len(),
            format_bytes(estimated_private),
            excluded_suspected.len(),
            excluded_protected.len()
        )));
    }

    let system_before = env.memory.system_memory_metrics()?;
    let mut attributed_private_bytes_before = 0u64;
    let mut counted = BTreeSet::new();
    for plan in &confirmed_plans {
        for item in &plan.items {
            if !item.protected && counted.insert(item.identity) {
                let priv_b = env
                    .memory
                    .process_memory_metrics(item.identity)?
                    .map(|m| m.private_bytes)
                    .unwrap_or(item.private_bytes);
                attributed_private_bytes_before =
                    attributed_private_bytes_before.saturating_add(priv_b);
            }
        }
    }

    let mut executed_trees = Vec::with_capacity(confirmed_plans.len());
    for plan in &confirmed_plans {
        let result = env.processes.execute_close_plan(plan, &allowlist)?;
        let sanitized_cmd = live_by_id
            .get(&result.root)
            .and_then(|p| p.command_line.as_deref())
            .map(sanitize_command_line);
        record_audit(
            env.paths,
            &AuditEntry {
                timestamp: env.clock.now_utc(),
                session_id: None,
                action: AuditAction::ProcessTreeClosed {
                    root: result.root,
                    terminated_count: result.terminated_count,
                    attributed_private_bytes_before: result.attributed_private_bytes_before,
                },
                outcome: format!(
                    "reap terminated={} already_exited={} skipped={} failed={}",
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

    let system_after = env.memory.system_memory_metrics()?;
    let outcome = CleanupOutcome::from_snapshots(
        attributed_private_bytes_before,
        &system_before,
        &system_after,
    );

    let report = ReapReport {
        dry_run: false,
        confirmed_plans,
        excluded_suspected,
        excluded_protected,
        executed_trees,
        memory_metrics: ThreeMetricMemoryReport::from_outcome(&outcome, false),
    };

    if json {
        return CliExit::ok(to_json_pretty(&report, "serializing reap report")?);
    }

    CliExit::ok(render_human_reap(&report))
}

/// Executes `easy-localhost reset [--dry-run] [--include-apps] [--trim] [--level2-experimental] [--yes] [--json]`.
pub fn run_reset(env: &CliEnvironment<'_>, opts: ResetOptions) -> CliResult<CliExit> {
    let live_processes = env.processes.list_processes()?;
    let allowlist = env.rules.immutable_allowlist()?;
    let ports: Vec<PortInfo> = LocalhostScanner::new()
        .scan_lenient(env.processes, env.network, env.docker)
        .unwrap_or_default()
        .into_iter()
        .map(sanitize_port_info)
        .collect();

    let mut registry = load_registry(env.paths)?;
    reconcile_sessions_in_memory(&mut registry, &live_processes, &ports, env.clock.now_utc());

    let orphans = evaluate_orphans(env, &live_processes, &registry, &allowlist)?;
    let bg_manager = load_background_manager(env)?;
    let background_apps = if opts.include_apps {
        bg_manager.classify_processes(&live_processes)
    } else {
        Vec::new()
    };

    let level = match (opts.trim, opts.include_apps) {
        (false, false) => MemoryCleanupLevel::SafeOrphansOnly,
        (true, false) => MemoryCleanupLevel::OrphansAndWorkingSetTrim,
        (_, true) => MemoryCleanupLevel::OrphansTrimAndSelectedBackgroundApps,
    };

    let trim_candidates: Vec<SmartTrimTarget> = if opts.trim {
        collect_smart_trim_candidates(&live_processes, &background_apps)
    } else {
        Vec::new()
    };

    let forgotten_localhost_ports = collect_forgotten_localhost_ports(&ports, &registry);

    let recovery = MemoryRecoveryService::new(allowlist.clone())
        .with_audit_logger(env.paths.audit_logger())
        .with_level2_enabled(opts.level2_experimental);

    let preview = recovery.build_post_session_preview(
        PostSessionPlanRequest {
            session_id: None,
            level,
            orphans: &orphans,
            approved_suspects: &[],
            trim_candidates: &trim_candidates,
            background_apps: &background_apps,
        },
        env.processes,
        &ports,
        env.clock,
    )?;

    let level2_uac_preview = if opts.level2_experimental {
        let exe = std::env::current_exe().unwrap_or_else(|_| "easy-localhost.exe".into());
        ElevationRequest::for_guarded_action(
            exe,
            ElevatedAction::Level2CachePurge {
                flush_modified_list: true,
                purge_low_priority_standby: true,
            },
            &allowlist,
        )
        .ok()
        .map(|req| {
            let p = req.to_shell_execute_preview();
            format!("{} {} {}", p.verb, p.file.display(), p.parameters)
        })
    } else {
        None
    };

    if opts.dry_run {
        let outcome = CleanupOutcome {
            attributed_private_bytes_before: preview.plan.estimated_attributed_private_bytes(),
            system_available_delta_bytes: 0,
            system_commit_delta_bytes: 0,
        };
        let report = ResetReport {
            dry_run: true,
            level,
            include_apps: opts.include_apps,
            trim_requested: opts.trim,
            level2_experimental_requested: opts.level2_experimental,
            level2_warning: LEVEL2_CACHE_FLUSH_WARNING.to_string(),
            level2_uac_preview,
            level2_result: None,
            level2_skipped_reason: None,
            forgotten_localhost_ports,
            preview: Some(preview),
            executed: None,
            memory_metrics: ThreeMetricMemoryReport::from_outcome(&outcome, true),
        };
        if opts.json {
            return CliExit::ok(to_json_pretty(&report, "serializing reset dry-run")?);
        }
        return CliExit::ok(render_human_reset(&report));
    }

    if !opts.yes {
        return Err(CliError::ConfirmationRequired(format!(
            "reset will target {} ConfirmedOrphan(s), {} SmartTrim candidate(s), and {} selected background app(s) ({} estimated private RAM); pass --dry-run to preview or --yes to execute",
            preview.plan.orphans_block.candidates.len(),
            preview.plan.working_set_trim_block.targets.len(),
            preview.plan.background_apps_block.apps.len(),
            format_bytes(preview.plan.estimated_attributed_private_bytes())
        )));
    }

    let executed = recovery.execute_post_session_plan(
        &preview.plan,
        env.processes,
        env.memory,
        env.clock,
        &ports,
    )?;

    let (level2_result, level2_skipped_reason) = if opts.level2_experimental {
        let disabled = DisabledSystemCacheFlusher;
        let flusher: &dyn easy_monitor::SystemCacheFlusher = env.cache_flusher.unwrap_or(&disabled);
        let elevated = is_current_process_elevated().unwrap_or(false);
        if env.cache_flusher.is_some() || elevated {
            match recovery.run_level2_cache_flush(
                flusher,
                Level2Confirmation {
                    user_confirmed_experimental_uac: true,
                    acknowledged_micro_stutter_warning: true,
                },
                env.memory,
                env.clock,
            ) {
                Ok(res) => (Some(res), None),
                Err(err) => (None, Some(err.to_string())),
            }
        } else {
            (
                None,
                Some("Level 2 experimental cache purge skipped: current process is asInvoker (standard user) and no elevated helper flusher is attached.".to_string()),
            )
        }
    } else {
        (None, None)
    };

    let memory_metrics = ThreeMetricMemoryReport::from_outcome(&executed.outcome, false);
    let report = ResetReport {
        dry_run: false,
        level,
        include_apps: opts.include_apps,
        trim_requested: opts.trim,
        level2_experimental_requested: opts.level2_experimental,
        level2_warning: LEVEL2_CACHE_FLUSH_WARNING.to_string(),
        level2_uac_preview,
        level2_result,
        level2_skipped_reason,
        forgotten_localhost_ports,
        preview: Some(preview),
        executed: Some(executed),
        memory_metrics,
    };

    if opts.json {
        return CliExit::ok(to_json_pretty(&report, "serializing reset report")?);
    }

    CliExit::ok(render_human_reset(&report))
}

fn build_confirmed_orphan_plans(
    confirmed: &[OrphanCandidate],
    live_processes: &[RawProcessInfo],
    ports: &[PortInfo],
    allowlist: &easy_core::ImmutableSystemAllowlist,
    env: &CliEnvironment<'_>,
) -> CliResult<Vec<ClosePlan>> {
    let (accessibility, ports_by_id) = build_process_context_maps(live_processes, ports);
    let forest = build_process_forest(live_processes);
    let mut plans = Vec::new();
    let mut covered = BTreeSet::new();

    for candidate in confirmed {
        if covered.contains(&candidate.identity) {
            continue;
        }
        let tree = match env.processes.build_process_tree(candidate.identity)? {
            Some(tree) => tree,
            None => find_in_forest(&forest, candidate.identity)
                .cloned()
                .or_else(|| {
                    live_processes
                        .iter()
                        .find(|p| p.identity == candidate.identity)
                        .map(raw_to_sanitized_node)
                })
                .ok_or(easy_core::EasyError::ProcessNotFound {
                    identity: candidate.identity,
                })?,
        };
        let plan = build_close_plan_from_node(
            &tree,
            allowlist,
            true,
            true,
            &accessibility,
            &ports_by_id,
            "ConfirmedOrphan AI remnant",
            "Orphaned child process",
        );
        if plan.items.first().is_some_and(|item| item.protected) {
            continue;
        }
        for item in &plan.items {
            covered.insert(item.identity);
        }
        plans.push(plan);
    }

    Ok(plans)
}

fn find_in_forest(forest: &[ProcessNode], target: ProcessIdentity) -> Option<&ProcessNode> {
    for node in forest {
        if node.identity == target {
            return Some(node);
        }
        if let Some(found) = find_in_forest(&node.children, target) {
            return Some(found);
        }
    }
    None
}

fn collect_smart_trim_candidates(
    live_processes: &[RawProcessInfo],
    background_apps: &[easy_core::BackgroundAppEntry],
) -> Vec<SmartTrimTarget> {
    let bg_ids: BTreeSet<ProcessIdentity> = background_apps
        .iter()
        .filter(|app| app.level == easy_core::BackgroundAppLevel::Selected)
        .flat_map(|app| app.processes.iter().copied())
        .collect();

    live_processes
        .iter()
        .filter(|proc_info| {
            proc_info.is_accessible
                && proc_info.identity.is_verified()
                && !proc_info.has_top_level_hwnd
                && bg_ids.contains(&proc_info.identity)
        })
        .map(|proc_info| SmartTrimTarget::from_raw_process(proc_info, true, true))
        .collect()
}

fn collect_forgotten_localhost_ports(
    ports: &[PortInfo],
    registry: &easy_sessions::SessionRegistry,
) -> Vec<PortInfo> {
    ports
        .iter()
        .filter(|port| {
            registry
                .active_session_for_identity(port.identity)
                .is_none()
        })
        .cloned()
        .collect()
}

fn render_human_reap(report: &ReapReport) -> String {
    let mode = if report.dry_run {
        "DRY-RUN PREVIEW"
    } else {
        "EXECUTED"
    };
    let mut lines = vec![format!(
        "Reap [{mode}]: confirmed_trees={} | excluded_suspected={} | excluded_protected={}",
        report.confirmed_plans.len(),
        report.excluded_suspected.len(),
        report.excluded_protected.len()
    )];

    for plan in &report.confirmed_plans {
        lines.push(format!(
            "  [ConfirmedOrphan] root={} (private_before={})",
            plan.root,
            format_bytes(plan.attributed_private_bytes_before)
        ));
        for item in &plan.items {
            lines.push(format!(
                "    - {} ({}) | protected={} | priv={}",
                item.name,
                item.identity,
                item.protected,
                format_bytes(item.private_bytes)
            ));
        }
    }
    if !report.excluded_suspected.is_empty() {
        lines.push(format!(
            "  Excluded SuspectedOrphan (manual review required, NEVER auto-closed): {}",
            report.excluded_suspected.len()
        ));
    }
    if !report.excluded_protected.is_empty() {
        lines.push(format!(
            "  Excluded Protected (allowlist / active / PEB degraded): {}",
            report.excluded_protected.len()
        ));
    }
    if !report.executed_trees.is_empty() {
        lines.push("  Execution Outcomes:".to_string());
        for res in &report.executed_trees {
            lines.push(format!(
                "    root={} terminated={} already_exited={} skipped={} failed={}",
                res.root,
                res.terminated_count,
                res.already_exited_count,
                res.skipped_count,
                res.failed_count
            ));
        }
    }
    lines.push(String::new());
    lines.extend(report.memory_metrics.render_lines());
    lines.join("\n")
}

fn render_human_reset(report: &ResetReport) -> String {
    let mode = if report.dry_run {
        "DRY-RUN PREVIEW"
    } else {
        "EXECUTED"
    };
    let mut lines = vec![format!(
        "Post-Session Reset (Limpieza Post-Sesión) [{mode}] | level={:?}",
        report.level
    )];

    if let Some(preview) = &report.preview {
        lines.push(format!(
            "  Block 1 (ConfirmedOrphan remnants): {} selected (est. private {}), {} review-only suspects, {} protected blocked",
            preview.plan.orphans_block.candidates.len(),
            format_bytes(preview.plan.orphans_block.estimated_private_bytes),
            preview.review_only_suspects.len(),
            preview.blocked_protected_orphans.len()
        ));
        lines.push(format!(
            "  Block 2 (Smart Trim / Forgotten Localhost): {} trim target(s) (enabled={}), {} non-active localhost port(s) observed",
            preview.plan.working_set_trim_block.targets.len(),
            preview.plan.working_set_trim_block.selected,
            report.forgotten_localhost_ports.len()
        ));
        if report.trim_requested {
            lines.push(format!(
                "    Smart Trim note: {SMART_TRIM_HONEST_EXPLANATION}"
            ));
        }
        lines.push(format!(
            "  Block 3 (Selected Background Apps): {} app group(s) (enabled={}, est. private {})",
            preview.plan.background_apps_block.apps.len(),
            preview.plan.background_apps_block.selected,
            format_bytes(preview.plan.background_apps_block.estimated_private_bytes)
        ));
    }

    if report.level2_experimental_requested {
        lines.push(format!(
            "  Level 2 Experimental Warning: {}",
            report.level2_warning
        ));
        if let Some(uac) = &report.level2_uac_preview {
            lines.push(format!("  Level 2 UAC Payload Preview: {uac}"));
        }
        if let Some(reason) = &report.level2_skipped_reason {
            lines.push(format!("  Level 2 Status: {reason}"));
        }
    }

    if let Some(exec) = &report.executed {
        lines.push(format!(
            "  Completed: orphan_trees_closed={} trim_outcomes={} bg_trees_closed={}",
            exec.closed_orphans.len(),
            exec.trim_outcomes.len(),
            exec.closed_background_apps.len()
        ));
    }

    lines.push(String::new());
    lines.extend(report.memory_metrics.render_lines());
    lines.join("\n")
}
