use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use easy_core::{
    sanitize_command_line, AuditAction, AuditEntry, AuditLogger, BackgroundAppEntry,
    BackgroundAppLevel, CleanupBackgroundAppsBlock, CleanupOrphansBlock, CleanupOutcome,
    CleanupTrimBlock, Clock, ClosePhase, ClosePlan, CloseStepOutcome, CloseStepResult, EasyError,
    EasyResult, GracefulCloseMethod, ImmutableSystemAllowlist, MemoryCleanupLevel, MemoryProvider,
    OrphanCandidate, OrphanState, PortInfo, PostSessionCleanupPlan, PostSessionCleanupReport,
    ProcessIdentity, ProcessProvider, RawProcessInfo, SessionId, SmartTrimOutcome,
    SystemMemoryMetrics, TreeCloseResult,
};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::error::{MonitorError, MonitorResult};
use crate::protection::{
    build_accessibility_map, build_close_plan_from_tree, build_ports_by_identity,
    evaluate_process_protection, raw_process_to_node,
};

/// Clear human explanation of what Level 1 Smart Trim does and does not do.
pub const SMART_TRIM_HONEST_EXPLANATION: &str = "Smart Trim reduces a process's apparent Working Set by moving inactive pages to Windows Standby/Modified lists. It does NOT create new physical RAM; if the process becomes active again, Windows reloads those pages via page faults.";

/// Explicit warning displayed before running Level 2 experimental UAC system cache flush.
pub const LEVEL2_CACHE_FLUSH_WARNING: &str = "Experimental UAC action: Flushing Windows Standby/Modified lists via NtSetSystemInformation requires elevation and can cause temporary micro-stutters while applications and disk caches reload from storage.";

/// Result reported by a [`SystemCacheFlusher`] implementation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemCacheFlushResult {
    pub purged_low_priority_standby: bool,
    pub flushed_modified_list: bool,
    pub detail: String,
}

/// Gated Level 2 boundary for elevated `NtSetSystemInformation` standby/modified cache flushing.
pub trait SystemCacheFlusher: Send + Sync {
    fn flush_standby_and_modified_lists(&self) -> EasyResult<SystemCacheFlushResult>;
}

/// Safe default Level 2 implementation that refuses execution when no elevated helper is wired.
#[derive(Debug, Clone, Copy, Default)]
pub struct DisabledSystemCacheFlusher;

impl SystemCacheFlusher for DisabledSystemCacheFlusher {
    fn flush_standby_and_modified_lists(&self) -> EasyResult<SystemCacheFlushResult> {
        Err(EasyError::AccessDenied {
            target: "Level 2 system cache flusher is disabled".to_string(),
        })
    }
}

/// Configuration controlling whether experimental Level 2 cache flushing is opted in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Level2CacheFlushConfig {
    pub enabled: bool,
}

/// Explicit per-invocation confirmation required before Level 2 cache flushing may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Level2Confirmation {
    pub user_confirmed_experimental_uac: bool,
    pub acknowledged_micro_stutter_warning: bool,
}

/// Report produced after an explicitly opted-in Level 2 experimental system cache flush.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Level2CacheFlushReport {
    pub before: SystemMemoryMetrics,
    pub after: SystemMemoryMetrics,
    pub system_available_delta_bytes: i64,
    pub system_commit_delta_bytes: i64,
    pub warning: String,
    pub result: SystemCacheFlushResult,
    pub executed_at: DateTime<Utc>,
}

/// Candidate process evaluated for manual selective Level 1 Smart Trim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartTrimTarget {
    pub identity: ProcessIdentity,
    pub windows_session_id: Option<u32>,
    pub name: String,
    pub exe_path: Option<PathBuf>,
    pub is_accessible: bool,
    pub is_idle: bool,
    pub user_selected: bool,
    pub working_set_bytes: u64,
}

impl SmartTrimTarget {
    /// Builds a [`SmartTrimTarget`] from a live [`RawProcessInfo`].
    pub fn from_raw_process(
        proc_info: &RawProcessInfo,
        is_idle: bool,
        user_selected: bool,
    ) -> Self {
        Self {
            identity: proc_info.identity,
            windows_session_id: proc_info.windows_session_id,
            name: proc_info.name.clone(),
            exe_path: proc_info.exe_path.clone(),
            is_accessible: proc_info.is_accessible,
            is_idle,
            user_selected,
            working_set_bytes: proc_info.memory.working_set_bytes,
        }
    }
}

/// Outcome for an individual target inside a manual [`SmartTrimReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartTrimTargetReport {
    pub identity: ProcessIdentity,
    pub process_name: String,
    pub outcome: SmartTrimOutcome,
}

/// Complete report for a manual selective Level 1 Smart Trim operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartTrimReport {
    pub explanation: String,
    pub results: Vec<SmartTrimTargetReport>,
    pub trimmed_count: usize,
    pub working_set_delta_bytes: i64,
    pub completed_at: DateTime<Utc>,
}

/// Precedence classification of an [`OrphanCandidate`] for cleanup planning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrphanCleanupEligibility {
    PreSelectedConfirmed,
    ManualReviewSuspect,
    Blocked { reason: String },
}

/// Inputs for constructing a 3-block Level 3 post-session cleanup plan and dry-run preview.
#[derive(Debug, Clone)]
pub struct PostSessionPlanRequest<'a> {
    pub session_id: Option<SessionId>,
    pub level: MemoryCleanupLevel,
    pub orphans: &'a [OrphanCandidate],
    pub approved_suspects: &'a [ProcessIdentity],
    pub trim_candidates: &'a [SmartTrimTarget],
    pub background_apps: &'a [BackgroundAppEntry],
}

/// Rich dry-run preview separating pre-selected targets, review-only suspects,
/// blocked protected entries, and exact root-to-child [`ClosePlan`] trees.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PostSessionDryRunPreview {
    pub plan: PostSessionCleanupPlan,
    pub review_only_suspects: Vec<OrphanCandidate>,
    pub blocked_protected_orphans: Vec<(OrphanCandidate, String)>,
    pub orphan_close_plans: Vec<ClosePlan>,
    pub background_close_plans: Vec<ClosePlan>,
    pub smart_trim_explanation: String,
    pub level2_warning: String,
}

/// Optional execution-time overrides for post-session cleanup.
#[derive(Debug, Clone, Default)]
pub struct PostSessionExecuteOptions {
    /// Optional set of identities verified idle right before executing Block 2 Smart Trim.
    pub verified_idle_identities: Option<BTreeSet<ProcessIdentity>>,
}

/// Orchestrates 3-level honest memory management and the "Limpieza Post-Sesión" wizard.
#[derive(Debug, Clone)]
pub struct MemoryRecoveryService {
    allowlist: ImmutableSystemAllowlist,
    level2_config: Level2CacheFlushConfig,
    audit_logger: Option<AuditLogger>,
}

impl MemoryRecoveryService {
    /// Creates a recovery service enforcing `allowlist` with Level 2 disabled by default.
    pub fn new(allowlist: ImmutableSystemAllowlist) -> Self {
        Self {
            allowlist,
            level2_config: Level2CacheFlushConfig::default(),
            audit_logger: None,
        }
    }

    /// Attaches an [`AuditLogger`] for sanitized JSONL recording of cleanup actions.
    pub fn with_audit_logger(mut self, logger: AuditLogger) -> Self {
        self.audit_logger = Some(logger);
        self
    }

    /// Explicitly enables or disables experimental Level 2 UAC cache flushing (`false` by default).
    pub fn with_level2_enabled(mut self, enabled: bool) -> Self {
        self.level2_config.enabled = enabled;
        self
    }

    /// Returns whether experimental Level 2 cache flushing is opted in.
    pub fn is_level2_enabled(&self) -> bool {
        self.level2_config.enabled
    }

    /// Returns the active [`ImmutableSystemAllowlist`].
    pub fn allowlist(&self) -> &ImmutableSystemAllowlist {
        &self.allowlist
    }

    /// Evaluates orphan cleanup precedence strictly enforcing `ConfirmedOrphan` pre-selection,
    /// non-pre-selection for `SuspectedOrphan`, and hard blocking for `Protected` / allowlist /
    /// degraded PEB / unverified identities.
    pub fn classify_orphan_for_cleanup(
        &self,
        candidate: &OrphanCandidate,
        live_proc: Option<&RawProcessInfo>,
    ) -> OrphanCleanupEligibility {
        if candidate.state == OrphanState::Protected {
            return OrphanCleanupEligibility::Blocked {
                reason: "orphan candidate is classified Protected".to_string(),
            };
        }
        if candidate.peb_read_degraded {
            return OrphanCleanupEligibility::Blocked {
                reason: "PEB read degraded; automated/suggested close is blocked".to_string(),
            };
        }

        let session_id = live_proc.and_then(|p| p.windows_session_id);
        let is_accessible = live_proc.map(|p| p.is_accessible).unwrap_or(true);
        let exe_path = candidate
            .exe_path
            .as_deref()
            .or_else(|| live_proc.and_then(|p| p.exe_path.as_deref()));

        if let Some(reason) = evaluate_process_protection(
            candidate.identity,
            session_id,
            &candidate.process_name,
            exe_path,
            is_accessible,
            &self.allowlist,
            true,
        ) {
            return OrphanCleanupEligibility::Blocked { reason };
        }

        match candidate.state {
            OrphanState::ConfirmedOrphan => OrphanCleanupEligibility::PreSelectedConfirmed,
            OrphanState::SuspectedOrphan => OrphanCleanupEligibility::ManualReviewSuspect,
            OrphanState::Protected => OrphanCleanupEligibility::Blocked {
                reason: "orphan candidate is classified Protected".to_string(),
            },
        }
    }

    /// Constructs the 3 reviewable blocks of [`PostSessionCleanupPlan`] for dry-run preview.
    ///
    /// Precedence guard:
    /// - Block 1 (`CleanupOrphansBlock`): pre-selects ONLY verified, non-protected `ConfirmedOrphan`s.
    ///   `SuspectedOrphan`s are NEVER pre-selected, and `Protected` entries are blocked.
    /// - Block 2 (`CleanupTrimBlock`): includes ONLY verified, idle, non-protected, user-selected
    ///   processes not already targeted for termination.
    /// - Block 3 (`CleanupBackgroundAppsBlock`): includes ONLY `BackgroundAppLevel::Selected` entries.
    pub fn build_post_session_plan(
        &self,
        session_id: Option<SessionId>,
        level: MemoryCleanupLevel,
        orphans: &[OrphanCandidate],
        trim_candidates: &[SmartTrimTarget],
        background_apps: &[BackgroundAppEntry],
        clock: &dyn Clock,
    ) -> PostSessionCleanupPlan {
        let (plan, _, _) = self.assemble_post_session_plan(
            PostSessionPlanRequest {
                session_id,
                level,
                orphans,
                approved_suspects: &[],
                trim_candidates,
                background_apps,
            },
            &[],
            clock,
        );
        plan
    }

    /// Builds a complete dry-run preview including review-only suspects, blocked entries,
    /// and exact root-to-child [`ClosePlan`] previews.
    pub fn build_post_session_preview(
        &self,
        request: PostSessionPlanRequest<'_>,
        process_provider: &dyn ProcessProvider,
        ports: &[PortInfo],
        clock: &dyn Clock,
    ) -> MonitorResult<PostSessionDryRunPreview> {
        let live_processes = process_provider.list_processes()?;
        let (plan, review_only_suspects, blocked_protected_orphans) =
            self.assemble_post_session_plan(request, &live_processes, clock);

        let accessibility_map = build_accessibility_map(&live_processes);
        let ports_map = build_ports_by_identity(ports);

        let mut orphan_close_plans = Vec::new();
        let mut seen_orphan_roots = BTreeSet::new();
        for candidate in &plan.orphans_block.candidates {
            if !seen_orphan_roots.insert(candidate.identity) {
                continue;
            }
            if let Some(close_plan) = self.build_orphan_close_plan(
                candidate,
                process_provider,
                &accessibility_map,
                &ports_map,
            )? {
                orphan_close_plans.push(close_plan);
            }
        }

        let mut background_close_plans = Vec::new();
        for app in &plan.background_apps_block.apps {
            let mut plans = self.build_background_entry_close_plans(
                app,
                process_provider,
                &live_processes,
                &accessibility_map,
                &ports_map,
            )?;
            background_close_plans.append(&mut plans);
        }

        Ok(PostSessionDryRunPreview {
            plan,
            review_only_suspects,
            blocked_protected_orphans,
            orphan_close_plans,
            background_close_plans,
            smart_trim_explanation: SMART_TRIM_HONEST_EXPLANATION.to_string(),
            level2_warning: LEVEL2_CACHE_FLUSH_WARNING.to_string(),
        })
    }

    /// Explicitly adds a user-reviewed `SuspectedOrphan` to a [`PostSessionCleanupPlan`]
    /// after validating identity and immutable allowlist protections.
    pub fn approve_suspected_orphan(
        &self,
        plan: &mut PostSessionCleanupPlan,
        suspect: OrphanCandidate,
    ) -> MonitorResult<()> {
        match self.classify_orphan_for_cleanup(&suspect, None) {
            OrphanCleanupEligibility::Blocked { reason } => {
                self.record_protected_blocked(
                    Utc::now(),
                    suspect.identity.pid,
                    &suspect.process_name,
                    &reason,
                    suspect.command_line.as_deref(),
                    plan.session_id.clone(),
                )?;
                Err(MonitorError::ProtectedProcessBlocked {
                    pid: suspect.identity.pid,
                    name: suspect.process_name,
                    reason,
                })
            }
            OrphanCleanupEligibility::PreSelectedConfirmed
            | OrphanCleanupEligibility::ManualReviewSuspect => {
                if !plan
                    .orphans_block
                    .candidates
                    .iter()
                    .any(|c| c.identity == suspect.identity)
                {
                    plan.orphans_block.estimated_private_bytes = plan
                        .orphans_block
                        .estimated_private_bytes
                        .saturating_add(suspect.ram_bytes);
                    plan.orphans_block.candidates.push(suspect);
                    plan.orphans_block.selected = true;
                }
                Ok(())
            }
        }
    }

    /// Executes Level 1 manual selective Smart Trim ONLY on user-selected, idle, verified,
    /// non-protected processes (never automatic background timers).
    pub fn run_smart_trim(
        &self,
        targets: &[SmartTrimTarget],
        memory_provider: &dyn MemoryProvider,
        clock: &dyn Clock,
    ) -> MonitorResult<SmartTrimReport> {
        let mut results = Vec::with_capacity(targets.len());
        let mut trimmed_count = 0usize;
        let mut working_set_delta_bytes = 0i64;
        let mut seen = BTreeSet::new();

        for target in targets {
            if !seen.insert(target.identity) {
                continue;
            }
            if !target.user_selected {
                return Err(MonitorError::SmartTrimBlocked {
                    identity: target.identity,
                    reason: "Smart Trim requires explicit manual user selection".to_string(),
                });
            }

            if let Some(reason) = evaluate_process_protection(
                target.identity,
                target.windows_session_id,
                &target.name,
                target.exe_path.as_deref(),
                target.is_accessible,
                &self.allowlist,
                true,
            ) {
                self.record_protected_blocked(
                    clock.now_utc(),
                    target.identity.pid,
                    &target.name,
                    &reason,
                    None,
                    None,
                )?;
                results.push(SmartTrimTargetReport {
                    identity: target.identity,
                    process_name: target.name.clone(),
                    outcome: SmartTrimOutcome::SkippedProtected { reason },
                });
                continue;
            }

            if !target.is_idle {
                results.push(SmartTrimTargetReport {
                    identity: target.identity,
                    process_name: target.name.clone(),
                    outcome: SmartTrimOutcome::SkippedNotIdle,
                });
                continue;
            }

            let outcome = memory_provider.trim_working_set(target.identity, &self.allowlist)?;
            if let SmartTrimOutcome::Trimmed {
                working_set_before,
                working_set_after,
            } = outcome
            {
                trimmed_count += 1;
                let delta = (working_set_after as i128) - (working_set_before as i128);
                working_set_delta_bytes = working_set_delta_bytes
                    .saturating_add(delta.clamp(i64::MIN as i128, i64::MAX as i128) as i64);
            }
            results.push(SmartTrimTargetReport {
                identity: target.identity,
                process_name: target.name.clone(),
                outcome,
            });
        }

        if let Some(logger) = &self.audit_logger {
            let entry = AuditEntry {
                timestamp: clock.now_utc(),
                session_id: None,
                action: AuditAction::SmartTrimApplied {
                    target_count: results.len(),
                    trimmed_count,
                    working_set_delta_bytes,
                },
                outcome: "smart_trim_completed".to_string(),
                detail: Some(SMART_TRIM_HONEST_EXPLANATION.to_string()),
            };
            logger.record(&entry)?;
        }

        Ok(SmartTrimReport {
            explanation: SMART_TRIM_HONEST_EXPLANATION.to_string(),
            results,
            trimmed_count,
            working_set_delta_bytes,
            completed_at: clock.now_utc(),
        })
    }

    /// Executes Level 2 experimental elevated system cache flush ONLY when opted in AND
    /// explicitly confirmed by the user with acknowledgement of micro-stutters.
    pub fn run_level2_cache_flush(
        &self,
        flusher: &dyn SystemCacheFlusher,
        confirmation: Level2Confirmation,
        memory_provider: &dyn MemoryProvider,
        clock: &dyn Clock,
    ) -> MonitorResult<Level2CacheFlushReport> {
        if !self.level2_config.enabled {
            return Err(MonitorError::SystemCacheFlushDisabled);
        }
        if !confirmation.user_confirmed_experimental_uac
            || !confirmation.acknowledged_micro_stutter_warning
        {
            return Err(MonitorError::SystemCacheFlushNotConfirmed);
        }

        let before = memory_provider.system_memory_metrics()?;
        let result = flusher.flush_standby_and_modified_lists()?;
        let after = memory_provider.system_memory_metrics()?;
        let outcome = CleanupOutcome::from_snapshots(0, &before, &after);

        if let Some(logger) = &self.audit_logger {
            let entry = AuditEntry {
                timestamp: clock.now_utc(),
                session_id: None,
                action: AuditAction::CleanupExecuted {
                    session_id: None,
                    level: MemoryCleanupLevel::OrphansTrimAndSelectedBackgroundApps,
                    attributed_private_bytes_before: 0,
                    system_available_delta_bytes: outcome.system_available_delta_bytes,
                    system_commit_delta_bytes: outcome.system_commit_delta_bytes,
                },
                outcome: "level2_system_cache_flush".to_string(),
                detail: Some(sanitize_command_line(&result.detail)),
            };
            logger.record(&entry)?;
        }

        Ok(Level2CacheFlushReport {
            before,
            after,
            system_available_delta_bytes: outcome.system_available_delta_bytes,
            system_commit_delta_bytes: outcome.system_commit_delta_bytes,
            warning: LEVEL2_CACHE_FLUSH_WARNING.to_string(),
            result,
            executed_at: clock.now_utc(),
        })
    }

    /// Executes a reviewed 3-block [`PostSessionCleanupPlan`] (Level 3 "Limpieza Post-Sesión").
    ///
    /// Sequence:
    /// 1. Revalidates every orphan and background-app target against `ImmutableSystemAllowlist`,
    ///    `ProcessIdentity`, and PEB degradation guards.
    /// 2. Captures `system_before` and fresh live `attributed_private_bytes_before` right before closing.
    /// 3. Executes 3-step cleanup (Orphan `ClosePlan`s -> selective idle `SmartTrim` -> Selected Background `ClosePlan`s).
    /// 4. Captures `system_after` and records sanitized audit entries (`AuditLogger` + `sanitize_command_line`).
    /// 5. Returns [`PostSessionCleanupReport`] with the 3 strictly separated honest metrics.
    pub fn execute_post_session_plan(
        &self,
        plan: &PostSessionCleanupPlan,
        process_provider: &dyn ProcessProvider,
        memory_provider: &dyn MemoryProvider,
        clock: &dyn Clock,
        ports: &[PortInfo],
    ) -> MonitorResult<PostSessionCleanupReport> {
        self.execute_post_session_plan_with_options(
            plan,
            process_provider,
            memory_provider,
            clock,
            ports,
            &PostSessionExecuteOptions::default(),
        )
    }

    /// Executes a [`PostSessionCleanupPlan`] with optional explicit idle verification set for Block 2.
    pub fn execute_post_session_plan_with_options(
        &self,
        plan: &PostSessionCleanupPlan,
        process_provider: &dyn ProcessProvider,
        memory_provider: &dyn MemoryProvider,
        clock: &dyn Clock,
        ports: &[PortInfo],
        options: &PostSessionExecuteOptions,
    ) -> MonitorResult<PostSessionCleanupReport> {
        let live_processes = process_provider.list_processes()?;
        let live_by_id: BTreeMap<ProcessIdentity, &RawProcessInfo> = live_processes
            .iter()
            .map(|proc_info| (proc_info.identity, proc_info))
            .collect();
        let accessibility_map = build_accessibility_map(&live_processes);
        let ports_map = build_ports_by_identity(ports);

        let mut planned_orphan_trees: Vec<(ClosePlan, Option<String>)> = Vec::new();
        let mut closed_orphans: Vec<TreeCloseResult> = Vec::new();
        let mut targeted_close_identities = BTreeSet::new();

        if plan.orphans_block.selected {
            for candidate in &plan.orphans_block.candidates {
                let live_proc = live_by_id.get(&candidate.identity).copied();
                match self.classify_orphan_for_cleanup(candidate, live_proc) {
                    OrphanCleanupEligibility::Blocked { reason } => {
                        self.record_protected_blocked(
                            clock.now_utc(),
                            candidate.identity.pid,
                            &candidate.process_name,
                            &reason,
                            candidate.command_line.as_deref(),
                            plan.session_id.clone(),
                        )?;
                        closed_orphans.push(skipped_tree_result(candidate.identity, reason));
                        continue;
                    }
                    OrphanCleanupEligibility::PreSelectedConfirmed
                    | OrphanCleanupEligibility::ManualReviewSuspect => {}
                }

                if !targeted_close_identities.insert(candidate.identity) {
                    continue;
                }

                match self.build_orphan_close_plan(
                    candidate,
                    process_provider,
                    &accessibility_map,
                    &ports_map,
                )? {
                    Some(close_plan) => {
                        for item in &close_plan.items {
                            targeted_close_identities.insert(item.identity);
                        }
                        let sanitized_cmd = candidate
                            .command_line
                            .as_deref()
                            .or_else(|| live_proc.and_then(|p| p.command_line.as_deref()))
                            .map(sanitize_command_line);
                        planned_orphan_trees.push((close_plan, sanitized_cmd));
                    }
                    None => {
                        closed_orphans.push(already_exited_tree_result(candidate.identity));
                    }
                }
            }
        }

        let mut planned_background_trees: Vec<(ClosePlan, String, Option<String>)> = Vec::new();
        let mut closed_background_apps: Vec<TreeCloseResult> = Vec::new();

        if plan.background_apps_block.selected {
            for entry in &plan.background_apps_block.apps {
                if entry.level == BackgroundAppLevel::Protected {
                    let pid = entry.processes.first().map(|id| id.pid).unwrap_or(0);
                    let reason = "background app is marked Protected".to_string();
                    self.record_protected_blocked(
                        clock.now_utc(),
                        pid,
                        &entry.display_name,
                        &reason,
                        None,
                        plan.session_id.clone(),
                    )?;
                    if let Some(first) = entry.processes.first() {
                        closed_background_apps.push(skipped_tree_result(*first, reason));
                    }
                    continue;
                }
                if entry.level != BackgroundAppLevel::Selected {
                    continue;
                }

                let plans = self.build_background_entry_close_plans(
                    entry,
                    process_provider,
                    &live_processes,
                    &accessibility_map,
                    &ports_map,
                )?;
                for close_plan in plans {
                    if !targeted_close_identities.insert(close_plan.root) {
                        continue;
                    }
                    for item in &close_plan.items {
                        targeted_close_identities.insert(item.identity);
                    }
                    let sanitized_cmd = live_by_id
                        .get(&close_plan.root)
                        .and_then(|p| p.command_line.as_deref())
                        .map(sanitize_command_line);
                    planned_background_trees.push((
                        close_plan,
                        entry.display_name.clone(),
                        sanitized_cmd,
                    ));
                }
            }
        }

        // Capture system_before and fresh live Private Bytes RIGHT BEFORE executing ClosePlans.
        let system_before = memory_provider.system_memory_metrics()?;
        let attributed_private_bytes_before = measure_attributed_private_bytes_before(
            &mut planned_orphan_trees,
            &mut planned_background_trees,
            memory_provider,
        )?;

        // Step 1: Close confirmed orphan trees via ProcessProvider (6-step Win32 algorithm).
        for (close_plan, sanitized_cmd) in &planned_orphan_trees {
            let result = process_provider.execute_close_plan(close_plan, &self.allowlist)?;
            self.record_tree_closed(
                &result,
                plan.session_id.clone(),
                "orphan_tree",
                sanitized_cmd.as_deref(),
                clock,
            )?;
            closed_orphans.push(result);
        }

        // Step 2: Selective Smart Trim ONLY on idle, verified, non-protected non-terminated processes.
        let mut trim_outcomes = Vec::new();
        if plan.working_set_trim_block.selected {
            let mut trimmed_count = 0usize;
            let mut ws_delta_bytes = 0i64;
            let mut seen_trim = BTreeSet::new();

            for target_id in &plan.working_set_trim_block.targets {
                if !seen_trim.insert(*target_id) || targeted_close_identities.contains(target_id) {
                    continue;
                }
                let live_proc = match process_provider.get_process(*target_id)? {
                    Some(proc_info) => proc_info,
                    None => continue,
                };
                if let Some(reason) = evaluate_process_protection(
                    live_proc.identity,
                    live_proc.windows_session_id,
                    &live_proc.name,
                    live_proc.exe_path.as_deref(),
                    live_proc.is_accessible,
                    &self.allowlist,
                    true,
                ) {
                    self.record_protected_blocked(
                        clock.now_utc(),
                        live_proc.identity.pid,
                        &live_proc.name,
                        &reason,
                        live_proc.command_line.as_deref(),
                        plan.session_id.clone(),
                    )?;
                    trim_outcomes.push((*target_id, SmartTrimOutcome::SkippedProtected { reason }));
                    continue;
                }

                if let Some(idle_set) = &options.verified_idle_identities {
                    if !idle_set.contains(target_id) {
                        trim_outcomes.push((*target_id, SmartTrimOutcome::SkippedNotIdle));
                        continue;
                    }
                }

                let outcome = memory_provider.trim_working_set(*target_id, &self.allowlist)?;
                if let SmartTrimOutcome::Trimmed {
                    working_set_before,
                    working_set_after,
                } = outcome
                {
                    trimmed_count += 1;
                    let delta = (working_set_after as i128) - (working_set_before as i128);
                    ws_delta_bytes = ws_delta_bytes
                        .saturating_add(delta.clamp(i64::MIN as i128, i64::MAX as i128) as i64);
                }
                trim_outcomes.push((*target_id, outcome));
            }

            if let Some(logger) = &self.audit_logger {
                logger.record(&AuditEntry {
                    timestamp: clock.now_utc(),
                    session_id: plan.session_id.clone(),
                    action: AuditAction::SmartTrimApplied {
                        target_count: trim_outcomes.len(),
                        trimmed_count,
                        working_set_delta_bytes: ws_delta_bytes,
                    },
                    outcome: "post_session_smart_trim".to_string(),
                    detail: Some(SMART_TRIM_HONEST_EXPLANATION.to_string()),
                })?;
            }
        }

        // Step 3: Close selected background app trees via ProcessProvider.
        for (close_plan, app_name, sanitized_cmd) in &planned_background_trees {
            let result = process_provider.execute_close_plan(close_plan, &self.allowlist)?;
            self.record_tree_closed(
                &result,
                plan.session_id.clone(),
                app_name,
                sanitized_cmd.as_deref(),
                clock,
            )?;
            closed_background_apps.push(result);
        }

        // Capture system_after and build the 3 strictly separated honest metrics.
        let system_after = memory_provider.system_memory_metrics()?;
        let outcome = CleanupOutcome::from_snapshots(
            attributed_private_bytes_before,
            &system_before,
            &system_after,
        );
        let completed_at = clock.now_utc();

        if let Some(logger) = &self.audit_logger {
            let detail = sanitize_command_line(&format!(
                "orphans_closed={} trimmed={} background_closed={} attributed_private_bytes_before={} available_delta={} commit_delta={}",
                closed_orphans.len(),
                trim_outcomes.len(),
                closed_background_apps.len(),
                outcome.attributed_private_bytes_before,
                outcome.system_available_delta_bytes,
                outcome.system_commit_delta_bytes,
            ));
            logger.record(&AuditEntry {
                timestamp: completed_at,
                session_id: plan.session_id.clone(),
                action: AuditAction::CleanupExecuted {
                    session_id: plan.session_id.clone(),
                    level: plan.level,
                    attributed_private_bytes_before: outcome.attributed_private_bytes_before,
                    system_available_delta_bytes: outcome.system_available_delta_bytes,
                    system_commit_delta_bytes: outcome.system_commit_delta_bytes,
                },
                outcome: "post_session_cleanup_executed".to_string(),
                detail: Some(detail),
            })?;
        }

        Ok(PostSessionCleanupReport {
            session_id: plan.session_id.clone(),
            system_before,
            system_after,
            outcome,
            closed_orphans,
            trim_outcomes,
            closed_background_apps,
            completed_at,
        })
    }

    fn assemble_post_session_plan(
        &self,
        request: PostSessionPlanRequest<'_>,
        live_processes: &[RawProcessInfo],
        clock: &dyn Clock,
    ) -> (
        PostSessionCleanupPlan,
        Vec<OrphanCandidate>,
        Vec<(OrphanCandidate, String)>,
    ) {
        let live_by_id: BTreeMap<ProcessIdentity, &RawProcessInfo> =
            live_processes.iter().map(|p| (p.identity, p)).collect();
        let approved_suspect_set: BTreeSet<ProcessIdentity> =
            request.approved_suspects.iter().copied().collect();

        let mut selected_orphans = Vec::new();
        let mut review_only_suspects = Vec::new();
        let mut blocked_protected = Vec::new();
        let mut seen_orphans = BTreeSet::new();
        let mut targeted_for_close = BTreeSet::new();
        let mut orphan_private_bytes = 0u64;

        for candidate in request.orphans {
            if !seen_orphans.insert(candidate.identity) {
                continue;
            }
            let live_proc = live_by_id.get(&candidate.identity).copied();
            match self.classify_orphan_for_cleanup(candidate, live_proc) {
                OrphanCleanupEligibility::PreSelectedConfirmed => {
                    targeted_for_close.insert(candidate.identity);
                    orphan_private_bytes = orphan_private_bytes.saturating_add(candidate.ram_bytes);
                    selected_orphans.push(candidate.clone());
                }
                OrphanCleanupEligibility::ManualReviewSuspect => {
                    if approved_suspect_set.contains(&candidate.identity) {
                        targeted_for_close.insert(candidate.identity);
                        orphan_private_bytes =
                            orphan_private_bytes.saturating_add(candidate.ram_bytes);
                        selected_orphans.push(candidate.clone());
                    } else {
                        review_only_suspects.push(candidate.clone());
                    }
                }
                OrphanCleanupEligibility::Blocked { reason } => {
                    blocked_protected.push((candidate.clone(), reason));
                }
            }
        }

        let mut selected_bg_apps = Vec::new();
        let mut bg_private_bytes = 0u64;
        for entry in request.background_apps {
            if entry.level != BackgroundAppLevel::Selected {
                continue;
            }
            let valid_processes: Vec<ProcessIdentity> = entry
                .processes
                .iter()
                .copied()
                .filter(|id| {
                    if let Some(live) = live_by_id.get(id) {
                        evaluate_process_protection(
                            live.identity,
                            live.windows_session_id,
                            &live.name,
                            live.exe_path.as_deref(),
                            live.is_accessible,
                            &self.allowlist,
                            true,
                        )
                        .is_none()
                    } else {
                        id.is_verified()
                    }
                })
                .collect();
            if valid_processes.is_empty() {
                continue;
            }
            for id in &valid_processes {
                targeted_for_close.insert(*id);
            }
            let mut filtered_entry = entry.clone();
            filtered_entry.processes = valid_processes;
            bg_private_bytes = bg_private_bytes.saturating_add(filtered_entry.total_private_bytes);
            selected_bg_apps.push(filtered_entry);
        }

        let mut trim_targets = Vec::new();
        let mut trim_reclaimable_bytes = 0u64;
        let mut seen_trim = BTreeSet::new();
        for target in request.trim_candidates {
            if !seen_trim.insert(target.identity)
                || targeted_for_close.contains(&target.identity)
                || !target.user_selected
                || !target.is_idle
            {
                continue;
            }
            if evaluate_process_protection(
                target.identity,
                target.windows_session_id,
                &target.name,
                target.exe_path.as_deref(),
                target.is_accessible,
                &self.allowlist,
                true,
            )
            .is_some()
            {
                continue;
            }
            trim_targets.push(target.identity);
            trim_reclaimable_bytes =
                trim_reclaimable_bytes.saturating_add(target.working_set_bytes);
        }

        let trim_enabled = matches!(
            request.level,
            MemoryCleanupLevel::OrphansAndWorkingSetTrim
                | MemoryCleanupLevel::OrphansTrimAndSelectedBackgroundApps
        );
        let bg_enabled = matches!(
            request.level,
            MemoryCleanupLevel::OrphansTrimAndSelectedBackgroundApps
        );

        let plan = PostSessionCleanupPlan {
            session_id: request.session_id,
            level: request.level,
            orphans_block: CleanupOrphansBlock {
                selected: !selected_orphans.is_empty(),
                candidates: selected_orphans,
                estimated_private_bytes: orphan_private_bytes,
            },
            working_set_trim_block: CleanupTrimBlock {
                selected: trim_enabled && !trim_targets.is_empty(),
                targets: trim_targets,
                estimated_reclaimable_bytes: trim_reclaimable_bytes,
            },
            background_apps_block: CleanupBackgroundAppsBlock {
                selected: bg_enabled && !selected_bg_apps.is_empty(),
                apps: selected_bg_apps,
                estimated_private_bytes: bg_private_bytes,
            },
            created_at: clock.now_utc(),
        };

        (plan, review_only_suspects, blocked_protected)
    }

    fn build_orphan_close_plan(
        &self,
        candidate: &OrphanCandidate,
        process_provider: &dyn ProcessProvider,
        accessibility_map: &BTreeMap<ProcessIdentity, bool>,
        ports_map: &BTreeMap<ProcessIdentity, Vec<u16>>,
    ) -> MonitorResult<Option<ClosePlan>> {
        let tree = match process_provider.build_process_tree(candidate.identity)? {
            Some(tree) => tree,
            None => match process_provider.get_process(candidate.identity)? {
                Some(raw) => raw_process_to_node(&raw),
                None => return Ok(None),
            },
        };

        let close_plan = build_close_plan_from_tree(
            &tree,
            &self.allowlist,
            true,
            true,
            accessibility_map,
            ports_map,
            "Orphaned AI session process",
            "Orphaned child process",
        );

        if close_plan
            .items
            .first()
            .is_some_and(|root_item| root_item.protected)
        {
            return Ok(None);
        }

        Ok(Some(close_plan))
    }

    fn build_background_entry_close_plans(
        &self,
        entry: &BackgroundAppEntry,
        process_provider: &dyn ProcessProvider,
        live_processes: &[RawProcessInfo],
        accessibility_map: &BTreeMap<ProcessIdentity, bool>,
        ports_map: &BTreeMap<ProcessIdentity, Vec<u16>>,
    ) -> MonitorResult<Vec<ClosePlan>> {
        let parent_map: BTreeMap<ProcessIdentity, Option<u32>> = live_processes
            .iter()
            .map(|p| (p.identity, p.parent_pid))
            .collect();
        let entry_pids: BTreeSet<u32> = entry.processes.iter().map(|id| id.pid).collect();

        let mut ordered_targets = entry.processes.clone();
        ordered_targets.sort_by_key(|id| {
            let parent_in_entry = parent_map
                .get(id)
                .and_then(|ppid| *ppid)
                .is_some_and(|ppid| entry_pids.contains(&ppid));
            (u8::from(parent_in_entry), *id)
        });

        let mut plans = Vec::new();
        let mut covered = BTreeSet::new();

        for target in ordered_targets {
            if covered.contains(&target) || !target.is_verified() {
                continue;
            }
            let tree = match process_provider.build_process_tree(target)? {
                Some(tree) => tree,
                None => match process_provider.get_process(target)? {
                    Some(raw) => raw_process_to_node(&raw),
                    None => continue,
                },
            };

            let close_plan = build_close_plan_from_tree(
                &tree,
                &self.allowlist,
                true,
                entry.graceful_close,
                accessibility_map,
                ports_map,
                "Background application root",
                "Child / helper process",
            );

            if close_plan
                .items
                .first()
                .is_some_and(|root_item| root_item.protected)
            {
                continue;
            }

            for item in &close_plan.items {
                covered.insert(item.identity);
            }
            if close_plan.items.iter().any(|item| !item.protected) {
                plans.push(close_plan);
            }
        }

        Ok(plans)
    }

    fn record_protected_blocked(
        &self,
        timestamp: DateTime<Utc>,
        pid: u32,
        process_name: &str,
        reason: &str,
        command_line: Option<&str>,
        session_id: Option<SessionId>,
    ) -> MonitorResult<()> {
        warn!(
            pid,
            process_name, reason, "blocked cleanup on protected process"
        );
        let Some(logger) = &self.audit_logger else {
            return Ok(());
        };
        let detail = command_line.map(|cmd| format!("blocked_cmd={}", sanitize_command_line(cmd)));
        logger.record(&AuditEntry {
            timestamp,
            session_id,
            action: AuditAction::ProtectedProcessBlocked {
                pid,
                process_name: process_name.to_string(),
                reason: reason.to_string(),
            },
            outcome: "blocked".to_string(),
            detail,
        })?;
        Ok(())
    }

    fn record_tree_closed(
        &self,
        result: &TreeCloseResult,
        session_id: Option<SessionId>,
        label: &str,
        sanitized_cmd: Option<&str>,
        clock: &dyn Clock,
    ) -> MonitorResult<()> {
        let Some(logger) = &self.audit_logger else {
            return Ok(());
        };
        let detail = match sanitized_cmd {
            Some(cmd) if !cmd.is_empty() => {
                format!("target={} cmd={}", label, sanitize_command_line(cmd))
            }
            _ => format!("target={}", label),
        };
        logger.record(&AuditEntry {
            timestamp: clock.now_utc(),
            session_id,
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
            detail: Some(detail),
        })?;
        Ok(())
    }
}

fn measure_attributed_private_bytes_before(
    orphan_trees: &mut [(ClosePlan, Option<String>)],
    background_trees: &mut [(ClosePlan, String, Option<String>)],
    memory_provider: &dyn MemoryProvider,
) -> MonitorResult<u64> {
    let mut measured_by_id: BTreeMap<ProcessIdentity, u64> = BTreeMap::new();

    for (plan, _) in orphan_trees.iter_mut() {
        let tree_sum = refresh_plan_private_bytes(plan, memory_provider, &mut measured_by_id)?;
        plan.attributed_private_bytes_before = tree_sum;
    }

    for (plan, _, _) in background_trees.iter_mut() {
        let tree_sum = refresh_plan_private_bytes(plan, memory_provider, &mut measured_by_id)?;
        plan.attributed_private_bytes_before = tree_sum;
    }

    Ok(measured_by_id
        .values()
        .copied()
        .fold(0u64, u64::saturating_add))
}

fn refresh_plan_private_bytes(
    plan: &mut ClosePlan,
    memory_provider: &dyn MemoryProvider,
    measured_by_id: &mut BTreeMap<ProcessIdentity, u64>,
) -> MonitorResult<u64> {
    let mut tree_sum = 0u64;
    for item in &mut plan.items {
        if item.protected {
            continue;
        }
        let live_private = if let Some(cached) = measured_by_id.get(&item.identity) {
            *cached
        } else {
            let measured = memory_provider
                .process_memory_metrics(item.identity)?
                .map(|m| m.private_bytes)
                .unwrap_or(item.private_bytes);
            measured_by_id.insert(item.identity, measured);
            measured
        };
        item.private_bytes = live_private;
        tree_sum = tree_sum.saturating_add(live_private);
    }
    Ok(tree_sum)
}

fn skipped_tree_result(root: ProcessIdentity, reason: String) -> TreeCloseResult {
    TreeCloseResult {
        root,
        steps: vec![CloseStepOutcome {
            identity: root,
            phase: ClosePhase::PreValidation,
            graceful_attempted: GracefulCloseMethod::None,
            result: CloseStepResult::SkippedProtected { reason },
            win32_error: None,
            exit_code: None,
        }],
        revalidated_nodes: 1,
        terminated_count: 0,
        already_exited_count: 0,
        skipped_count: 1,
        failed_count: 0,
        survivor_pass_ran: false,
        attributed_private_bytes_before: 0,
    }
}

fn already_exited_tree_result(root: ProcessIdentity) -> TreeCloseResult {
    TreeCloseResult {
        root,
        steps: vec![CloseStepOutcome {
            identity: root,
            phase: ClosePhase::PreValidation,
            graceful_attempted: GracefulCloseMethod::None,
            result: CloseStepResult::AlreadyExited,
            win32_error: None,
            exit_code: None,
        }],
        revalidated_nodes: 1,
        terminated_count: 0,
        already_exited_count: 1,
        skipped_count: 0,
        failed_count: 0,
        survivor_pass_ran: false,
        attributed_private_bytes_before: 0,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    use chrono::Duration;
    use easy_core::{
        immutable_system_allowlist, load_embedded_background_apps, AuditConfig,
        ProcessMemoryMetrics, ProcessNode,
    };
    use tempfile::TempDir;

    use super::*;

    struct FakeClock {
        now: DateTime<Utc>,
    }

    impl Clock for FakeClock {
        fn now_utc(&self) -> DateTime<Utc> {
            self.now
        }

        fn monotonic_ms(&self) -> u64 {
            1_000
        }
    }

    struct FakeProcessProvider {
        processes: Vec<RawProcessInfo>,
        trees: BTreeMap<ProcessIdentity, ProcessNode>,
        executed_plans: Mutex<Vec<ClosePlan>>,
    }

    impl FakeProcessProvider {
        fn new(
            processes: Vec<RawProcessInfo>,
            trees: BTreeMap<ProcessIdentity, ProcessNode>,
        ) -> Self {
            Self {
                processes,
                trees,
                executed_plans: Mutex::new(Vec::new()),
            }
        }
    }

    impl ProcessProvider for FakeProcessProvider {
        fn list_processes(&self) -> EasyResult<Vec<RawProcessInfo>> {
            Ok(self.processes.clone())
        }

        fn get_process(&self, identity: ProcessIdentity) -> EasyResult<Option<RawProcessInfo>> {
            Ok(self
                .processes
                .iter()
                .find(|p| p.identity == identity)
                .cloned())
        }

        fn build_process_tree(&self, root: ProcessIdentity) -> EasyResult<Option<ProcessNode>> {
            Ok(self.trees.get(&root).cloned())
        }

        fn execute_close_plan(
            &self,
            plan: &ClosePlan,
            _allowlist: &ImmutableSystemAllowlist,
        ) -> EasyResult<TreeCloseResult> {
            self.executed_plans.lock().unwrap().push(plan.clone());
            Ok(TreeCloseResult {
                root: plan.root,
                steps: Vec::new(),
                revalidated_nodes: plan.items.len(),
                terminated_count: plan.items.iter().filter(|i| !i.protected).count(),
                already_exited_count: 0,
                skipped_count: plan.items.iter().filter(|i| i.protected).count(),
                failed_count: 0,
                survivor_pass_ran: true,
                attributed_private_bytes_before: plan.attributed_private_bytes_before,
            })
        }
    }

    struct FakeMemoryProvider {
        snapshots: Mutex<Vec<SystemMemoryMetrics>>,
        per_process: BTreeMap<ProcessIdentity, ProcessMemoryMetrics>,
        trim_calls: Mutex<Vec<ProcessIdentity>>,
    }

    impl FakeMemoryProvider {
        fn new(
            before: SystemMemoryMetrics,
            after: SystemMemoryMetrics,
            per_process: BTreeMap<ProcessIdentity, ProcessMemoryMetrics>,
        ) -> Self {
            Self {
                snapshots: Mutex::new(vec![after, before]),
                per_process,
                trim_calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl MemoryProvider for FakeMemoryProvider {
        fn system_memory_metrics(&self) -> EasyResult<SystemMemoryMetrics> {
            let mut guard = self.snapshots.lock().unwrap();
            if guard.len() > 1 {
                Ok(guard.pop().unwrap())
            } else {
                Ok(guard[0])
            }
        }

        fn process_memory_metrics(
            &self,
            identity: ProcessIdentity,
        ) -> EasyResult<Option<ProcessMemoryMetrics>> {
            Ok(self.per_process.get(&identity).copied())
        }

        fn trim_working_set(
            &self,
            identity: ProcessIdentity,
            _allowlist: &ImmutableSystemAllowlist,
        ) -> EasyResult<SmartTrimOutcome> {
            self.trim_calls.lock().unwrap().push(identity);
            let before = self
                .per_process
                .get(&identity)
                .map(|m| m.working_set_bytes)
                .unwrap_or(100_000_000);
            Ok(SmartTrimOutcome::Trimmed {
                working_set_before: before,
                working_set_after: before / 4,
            })
        }
    }

    struct FakeCacheFlusher {
        calls: AtomicUsize,
    }

    impl FakeCacheFlusher {
        fn new() -> Self {
            Self {
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl SystemCacheFlusher for FakeCacheFlusher {
        fn flush_standby_and_modified_lists(&self) -> EasyResult<SystemCacheFlushResult> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(SystemCacheFlushResult {
                purged_low_priority_standby: true,
                flushed_modified_list: true,
                detail: "standby purged cleanly".to_string(),
            })
        }
    }

    fn sys_mem(avail: u64, commit: u64, at: DateTime<Utc>) -> SystemMemoryMetrics {
        SystemMemoryMetrics {
            total_physical_bytes: 32_000_000_000,
            available_physical_bytes: avail,
            memory_load_percent: 65,
            commit_total_bytes: commit,
            commit_limit_bytes: 40_000_000_000,
            pagefile_total_bytes: 8_000_000_000,
            pagefile_available_bytes: 6_000_000_000,
            captured_at: at,
        }
    }

    fn make_raw_proc(
        id: ProcessIdentity,
        session_id: Option<u32>,
        name: &str,
        priv_b: u64,
        ws_b: u64,
        cmd: Option<&str>,
    ) -> RawProcessInfo {
        RawProcessInfo {
            identity: id,
            parent_pid: Some(100),
            windows_session_id: session_id,
            name: name.to_string(),
            exe_path: None,
            cwd: None,
            command_line: cmd.map(str::to_string),
            command_args: Vec::new(),
            env_vars: Vec::new(),
            peb_read_degraded: false,
            has_top_level_hwnd: true,
            in_own_process_group: false,
            in_session_job: false,
            memory: ProcessMemoryMetrics {
                private_bytes: priv_b,
                working_set_bytes: ws_b,
                peak_working_set_bytes: ws_b,
                pagefile_bytes: priv_b,
            },
            is_accessible: true,
        }
    }

    fn make_orphan(
        id: ProcessIdentity,
        name: &str,
        state: OrphanState,
        ram_bytes: u64,
        cmd: Option<&str>,
    ) -> OrphanCandidate {
        let now = Utc::now();
        OrphanCandidate {
            identity: id,
            process_name: name.to_string(),
            exe_path: None,
            command_line: cmd.map(str::to_string),
            state,
            reason: "session ended".to_string(),
            ram_bytes,
            confidence: 0.92,
            peb_read_degraded: false,
            cpu_percent: Some(0.0),
            evidence: vec!["session_end".to_string()],
            attribution: None,
            event_detected_at: now - Duration::seconds(150),
            grace_period_secs: 120,
        }
    }

    #[test]
    fn precedence_guard_and_three_block_dry_run_plan() {
        let cfg = load_embedded_background_apps().unwrap();
        let allowlist = immutable_system_allowlist(&cfg).with_self_pid(Some(9999));
        let clock = FakeClock { now: Utc::now() };
        let service = MemoryRecoveryService::new(allowlist);

        let id_confirmed = ProcessIdentity::new(1001, 100).unwrap();
        let id_suspect = ProcessIdentity::new(1002, 101).unwrap();
        let id_protected = ProcessIdentity::new(1003, 102).unwrap();
        let id_allowlisted = ProcessIdentity::new(700, 103).unwrap();
        let id_idle_trim = ProcessIdentity::new(2001, 200).unwrap();
        let id_active_no_trim = ProcessIdentity::new(2002, 201).unwrap();
        let id_unselected_no_trim = ProcessIdentity::new(2003, 202).unwrap();
        let id_bg_selected = ProcessIdentity::new(3001, 300).unwrap();
        let id_bg_identified = ProcessIdentity::new(3002, 301).unwrap();

        let orphans = vec![
            make_orphan(
                id_confirmed,
                "node.exe",
                OrphanState::ConfirmedOrphan,
                400_000_000,
                None,
            ),
            make_orphan(
                id_suspect,
                "python.exe",
                OrphanState::SuspectedOrphan,
                250_000_000,
                None,
            ),
            make_orphan(
                id_protected,
                "node.exe",
                OrphanState::Protected,
                150_000_000,
                None,
            ),
            // Even if marked ConfirmedOrphan, immutable allowlist blocks lsass.exe!
            make_orphan(
                id_allowlisted,
                "lsass.exe",
                OrphanState::ConfirmedOrphan,
                50_000_000,
                None,
            ),
        ];

        let trim_candidates = vec![
            SmartTrimTarget {
                identity: id_idle_trim,
                windows_session_id: Some(1),
                name: "slack.exe".to_string(),
                exe_path: None,
                is_accessible: true,
                is_idle: true,
                user_selected: true,
                working_set_bytes: 180_000_000,
            },
            SmartTrimTarget {
                identity: id_active_no_trim,
                windows_session_id: Some(1),
                name: "figma.exe".to_string(),
                exe_path: None,
                is_accessible: true,
                is_idle: false,
                user_selected: true,
                working_set_bytes: 120_000_000,
            },
            SmartTrimTarget {
                identity: id_unselected_no_trim,
                windows_session_id: Some(1),
                name: "notion.exe".to_string(),
                exe_path: None,
                is_accessible: true,
                is_idle: true,
                user_selected: false,
                working_set_bytes: 90_000_000,
            },
            // Confirmed orphan should not be duplicated into trim block.
            SmartTrimTarget {
                identity: id_confirmed,
                windows_session_id: Some(1),
                name: "node.exe".to_string(),
                exe_path: None,
                is_accessible: true,
                is_idle: true,
                user_selected: true,
                working_set_bytes: 400_000_000,
            },
        ];

        let bg_apps = vec![
            BackgroundAppEntry {
                rule_id: "steam".to_string(),
                display_name: "Steam".to_string(),
                category: "game_launcher".to_string(),
                level: BackgroundAppLevel::Selected,
                processes: vec![id_bg_selected],
                total_private_bytes: 300_000_000,
                total_working_set_bytes: 350_000_000,
                warning_hint: "steam".to_string(),
                graceful_close: true,
            },
            BackgroundAppEntry {
                rule_id: "spotify".to_string(),
                display_name: "Spotify".to_string(),
                category: "media".to_string(),
                level: BackgroundAppLevel::Identified,
                processes: vec![id_bg_identified],
                total_private_bytes: 110_000_000,
                total_working_set_bytes: 150_000_000,
                warning_hint: "spotify".to_string(),
                graceful_close: true,
            },
        ];

        let plan = service.build_post_session_plan(
            Some(SessionId::parse("sess-dryrun").unwrap()),
            MemoryCleanupLevel::OrphansTrimAndSelectedBackgroundApps,
            &orphans,
            &trim_candidates,
            &bg_apps,
            &clock,
        );

        assert!(plan.orphans_block.selected);
        assert_eq!(plan.orphans_block.candidates.len(), 1);
        assert_eq!(plan.orphans_block.candidates[0].identity, id_confirmed);
        assert_eq!(plan.orphans_block.estimated_private_bytes, 400_000_000);

        assert!(plan.working_set_trim_block.selected);
        assert_eq!(plan.working_set_trim_block.targets, vec![id_idle_trim]);
        assert_eq!(
            plan.working_set_trim_block.estimated_reclaimable_bytes,
            180_000_000
        );

        assert!(plan.background_apps_block.selected);
        assert_eq!(plan.background_apps_block.apps.len(), 1);
        assert_eq!(plan.background_apps_block.apps[0].rule_id, "steam");
        assert_eq!(
            plan.background_apps_block.estimated_private_bytes,
            300_000_000
        );

        assert_eq!(plan.estimated_attributed_private_bytes(), 700_000_000);
    }

    #[test]
    fn execute_post_session_plan_produces_three_honest_metrics_and_sanitized_audit_logs() {
        let tmp = TempDir::new().unwrap();
        let audit_path = tmp.path().join("audit").join("cleanup.jsonl");
        let logger = AuditLogger::with_config(&audit_path, AuditConfig::default());

        let cfg = load_embedded_background_apps().unwrap();
        let allowlist = immutable_system_allowlist(&cfg).with_self_pid(Some(9999));
        let now = Utc::now();
        let clock = FakeClock { now };
        let service = MemoryRecoveryService::new(allowlist).with_audit_logger(logger.clone());

        let id_orphan = ProcessIdentity::new(5001, 700).unwrap();
        let id_protected_tampered = ProcessIdentity::new(5002, 701).unwrap();
        let id_bg = ProcessIdentity::new(6001, 800).unwrap();
        let id_trim = ProcessIdentity::new(7001, 900).unwrap();

        let orphan_cmd = r#"node.exe mcp.js --api-key=sk-secret-999 --token tok_live_abc https://u:pw@host.local/x"#;
        let orphan_proc = make_raw_proc(
            id_orphan,
            Some(1),
            "node.exe",
            450_000_000,
            510_000_000,
            Some(orphan_cmd),
        );
        let bg_proc = make_raw_proc(
            id_bg,
            Some(1),
            "steam.exe",
            250_000_000,
            300_000_000,
            Some("steam.exe --silent"),
        );
        let trim_proc = make_raw_proc(
            id_trim,
            Some(1),
            "slack.exe",
            100_000_000,
            200_000_000,
            Some("slack.exe"),
        );

        let mut trees = BTreeMap::new();
        trees.insert(id_orphan, raw_process_to_node(&orphan_proc));
        trees.insert(id_bg, raw_process_to_node(&bg_proc));

        let process_provider =
            FakeProcessProvider::new(vec![orphan_proc, bg_proc, trim_proc], trees);

        // Simulate realistic Windows lag: available RAM drops slightly (-50 MB) even though
        // 700 MB of private bytes were closed and Commit Charge fell by -680 MB.
        let before = sys_mem(10_000_000_000, 24_000_000_000, now);
        let after = sys_mem(9_950_000_000, 23_320_000_000, now + Duration::seconds(2));

        let mut per_process = BTreeMap::new();
        // Measured right before closing: orphan grew from 400MB -> 450MB!
        per_process.insert(
            id_orphan,
            ProcessMemoryMetrics {
                private_bytes: 450_000_000,
                working_set_bytes: 510_000_000,
                peak_working_set_bytes: 520_000_000,
                pagefile_bytes: 450_000_000,
            },
        );
        per_process.insert(
            id_bg,
            ProcessMemoryMetrics {
                private_bytes: 250_000_000,
                working_set_bytes: 300_000_000,
                peak_working_set_bytes: 310_000_000,
                pagefile_bytes: 250_000_000,
            },
        );
        per_process.insert(
            id_trim,
            ProcessMemoryMetrics {
                private_bytes: 100_000_000,
                working_set_bytes: 200_000_000,
                peak_working_set_bytes: 210_000_000,
                pagefile_bytes: 100_000_000,
            },
        );
        let memory_provider = FakeMemoryProvider::new(before, after, per_process);

        let plan = PostSessionCleanupPlan {
            session_id: Some(SessionId::parse("sess-post-01").unwrap()),
            level: MemoryCleanupLevel::OrphansTrimAndSelectedBackgroundApps,
            orphans_block: CleanupOrphansBlock {
                candidates: vec![
                    make_orphan(
                        id_orphan,
                        "node.exe",
                        OrphanState::ConfirmedOrphan,
                        400_000_000,
                        Some(orphan_cmd),
                    ),
                    // Tampered protected orphan must be blocked and logged.
                    make_orphan(
                        id_protected_tampered,
                        "node.exe",
                        OrphanState::Protected,
                        999_000_000,
                        Some("node.exe --secret super_secret_value"),
                    ),
                ],
                estimated_private_bytes: 400_000_000,
                selected: true,
            },
            working_set_trim_block: CleanupTrimBlock {
                targets: vec![id_trim],
                estimated_reclaimable_bytes: 200_000_000,
                selected: true,
            },
            background_apps_block: CleanupBackgroundAppsBlock {
                apps: vec![BackgroundAppEntry {
                    rule_id: "steam".to_string(),
                    display_name: "Steam".to_string(),
                    category: "game_launcher".to_string(),
                    level: BackgroundAppLevel::Selected,
                    processes: vec![id_bg],
                    total_private_bytes: 250_000_000,
                    total_working_set_bytes: 300_000_000,
                    warning_hint: "steam".to_string(),
                    graceful_close: true,
                }],
                estimated_private_bytes: 250_000_000,
                selected: true,
            },
            created_at: now,
        };

        let report = service
            .execute_post_session_plan(&plan, &process_provider, &memory_provider, &clock, &[])
            .unwrap();

        // 3 strictly separated honest values (including negative available_delta):
        assert_eq!(report.outcome.attributed_private_bytes_before, 700_000_000);
        assert_eq!(report.outcome.system_available_delta_bytes, -50_000_000);
        assert_eq!(report.outcome.system_commit_delta_bytes, -680_000_000);

        // Tampered Protected orphan was blocked, never executed against ProcessProvider.
        let executed = process_provider.executed_plans.lock().unwrap();
        assert_eq!(executed.len(), 2);
        assert!(!executed.iter().any(|p| p.root == id_protected_tampered));
        assert_eq!(report.closed_orphans.len(), 2);
        assert_eq!(report.trim_outcomes.len(), 1);
        assert_eq!(report.closed_background_apps.len(), 1);

        // Verify JSONL audit log sanitized all secrets.
        let raw_jsonl = std::fs::read_to_string(&audit_path).unwrap();
        assert!(!raw_jsonl.contains("sk-secret-999"));
        assert!(!raw_jsonl.contains("tok_live_abc"));
        assert!(!raw_jsonl.contains("u:pw"));
        assert!(!raw_jsonl.contains("super_secret_value"));
        assert!(raw_jsonl.contains("[REDACTED]"));

        let entries = logger.read_entries().unwrap();
        assert!(entries
            .iter()
            .any(|e| matches!(e.action, AuditAction::ProtectedProcessBlocked { .. })));
        assert!(entries.iter().any(|e| matches!(
            e.action,
            AuditAction::CleanupExecuted {
                attributed_private_bytes_before: 700_000_000,
                system_available_delta_bytes: -50_000_000,
                system_commit_delta_bytes: -680_000_000,
                ..
            }
        )));
    }

    #[test]
    fn smart_trim_enforces_manual_idle_non_protected_safety_guards() {
        let cfg = load_embedded_background_apps().unwrap();
        let allowlist = immutable_system_allowlist(&cfg).with_self_pid(Some(9999));
        let now = Utc::now();
        let clock = FakeClock { now };
        let service = MemoryRecoveryService::new(allowlist);

        let id_idle = ProcessIdentity::new(8100, 10).unwrap();
        let id_active = ProcessIdentity::new(8101, 11).unwrap();
        let id_protected = ProcessIdentity::new(8102, 12).unwrap();

        let mut per_process = BTreeMap::new();
        per_process.insert(
            id_idle,
            ProcessMemoryMetrics {
                private_bytes: 50_000_000,
                working_set_bytes: 200_000_000,
                peak_working_set_bytes: 200_000_000,
                pagefile_bytes: 50_000_000,
            },
        );
        let memory_provider = FakeMemoryProvider::new(
            sys_mem(10_000, 20_000, now),
            sys_mem(10_000, 20_000, now),
            per_process,
        );

        // Unselected target must fail immediately before touching MemoryProvider.
        let err = service
            .run_smart_trim(
                &[SmartTrimTarget {
                    identity: id_idle,
                    windows_session_id: Some(1),
                    name: "discord.exe".to_string(),
                    exe_path: None,
                    is_accessible: true,
                    is_idle: true,
                    user_selected: false,
                    working_set_bytes: 200_000_000,
                }],
                &memory_provider,
                &clock,
            )
            .unwrap_err();
        assert!(matches!(err, MonitorError::SmartTrimBlocked { .. }));

        let report = service
            .run_smart_trim(
                &[
                    SmartTrimTarget {
                        identity: id_idle,
                        windows_session_id: Some(1),
                        name: "discord.exe".to_string(),
                        exe_path: None,
                        is_accessible: true,
                        is_idle: true,
                        user_selected: true,
                        working_set_bytes: 200_000_000,
                    },
                    SmartTrimTarget {
                        identity: id_active,
                        windows_session_id: Some(1),
                        name: "spotify.exe".to_string(),
                        exe_path: None,
                        is_accessible: true,
                        is_idle: false,
                        user_selected: true,
                        working_set_bytes: 150_000_000,
                    },
                    SmartTrimTarget {
                        identity: id_protected,
                        windows_session_id: Some(1),
                        name: "Code.exe".to_string(),
                        exe_path: None,
                        is_accessible: true,
                        is_idle: true,
                        user_selected: true,
                        working_set_bytes: 400_000_000,
                    },
                ],
                &memory_provider,
                &clock,
            )
            .unwrap();

        assert!(report
            .explanation
            .contains("does NOT create new physical RAM"));
        assert_eq!(report.trimmed_count, 1);
        assert_eq!(report.working_set_delta_bytes, -150_000_000);
        assert_eq!(*memory_provider.trim_calls.lock().unwrap(), vec![id_idle]);
        assert!(matches!(
            report.results[1].outcome,
            SmartTrimOutcome::SkippedNotIdle
        ));
        assert!(matches!(
            report.results[2].outcome,
            SmartTrimOutcome::SkippedProtected { .. }
        ));
    }

    #[test]
    fn level2_system_cache_flusher_is_disabled_by_default_and_requires_confirmation() {
        let cfg = load_embedded_background_apps().unwrap();
        let allowlist = immutable_system_allowlist(&cfg);
        let now = Utc::now();
        let clock = FakeClock { now };
        let flusher = FakeCacheFlusher::new();
        let memory_provider = FakeMemoryProvider::new(
            sys_mem(10_000_000_000, 20_000_000_000, now),
            sys_mem(11_500_000_000, 20_000_000_000, now),
            BTreeMap::new(),
        );

        let default_service = MemoryRecoveryService::new(allowlist.clone());
        assert!(!default_service.is_level2_enabled());
        assert!(matches!(
            default_service.run_level2_cache_flush(
                &flusher,
                Level2Confirmation {
                    user_confirmed_experimental_uac: true,
                    acknowledged_micro_stutter_warning: true,
                },
                &memory_provider,
                &clock
            ),
            Err(MonitorError::SystemCacheFlushDisabled)
        ));
        assert_eq!(flusher.calls.load(Ordering::SeqCst), 0);

        let opted_in_service = MemoryRecoveryService::new(allowlist).with_level2_enabled(true);
        assert!(matches!(
            opted_in_service.run_level2_cache_flush(
                &flusher,
                Level2Confirmation {
                    user_confirmed_experimental_uac: true,
                    acknowledged_micro_stutter_warning: false,
                },
                &memory_provider,
                &clock
            ),
            Err(MonitorError::SystemCacheFlushNotConfirmed)
        ));
        assert_eq!(flusher.calls.load(Ordering::SeqCst), 0);

        let report = opted_in_service
            .run_level2_cache_flush(
                &flusher,
                Level2Confirmation {
                    user_confirmed_experimental_uac: true,
                    acknowledged_micro_stutter_warning: true,
                },
                &memory_provider,
                &clock,
            )
            .unwrap();
        assert_eq!(flusher.calls.load(Ordering::SeqCst), 1);
        assert_eq!(report.system_available_delta_bytes, 1_500_000_000);
        assert!(report.warning.contains("micro-stutters"));
    }

    #[test]
    fn post_session_preview_separates_confirmed_suspects_blocked_and_children() {
        let cfg = load_embedded_background_apps().unwrap();
        let allowlist = immutable_system_allowlist(&cfg).with_self_pid(Some(9999));
        let now = Utc::now();
        let clock = FakeClock { now };
        let service = MemoryRecoveryService::new(allowlist);

        let id_confirmed = ProcessIdentity::new(1100, 10).unwrap();
        let id_child_mcp = ProcessIdentity::new(1101, 11).unwrap();
        let id_child_ide = ProcessIdentity::new(1102, 12).unwrap();
        let id_suspect = ProcessIdentity::new(1200, 20).unwrap();
        let id_degraded = ProcessIdentity::new(1300, 30).unwrap();
        let id_protected = ProcessIdentity::new(1400, 40).unwrap();

        let parent_proc = make_raw_proc(
            id_confirmed,
            Some(1),
            "node.exe",
            200_000_000,
            250_000_000,
            None,
        );
        let child_mcp = make_raw_proc(
            id_child_mcp,
            Some(1),
            "python.exe",
            80_000_000,
            100_000_000,
            None,
        );
        let child_ide = make_raw_proc(
            id_child_ide,
            Some(1),
            "Code.exe",
            500_000_000,
            550_000_000,
            None,
        );

        let mut parent_node = raw_process_to_node(&parent_proc);
        parent_node.children = vec![
            raw_process_to_node(&child_mcp),
            raw_process_to_node(&child_ide),
        ];

        let mut trees = BTreeMap::new();
        trees.insert(id_confirmed, parent_node);
        let process_provider =
            FakeProcessProvider::new(vec![parent_proc, child_mcp, child_ide], trees);

        let mut degraded_orphan = make_orphan(
            id_degraded,
            "node.exe",
            OrphanState::ConfirmedOrphan,
            50_000_000,
            None,
        );
        degraded_orphan.peb_read_degraded = true;

        let suspect_orphan = make_orphan(
            id_suspect,
            "python.exe",
            OrphanState::SuspectedOrphan,
            90_000_000,
            None,
        );
        let protected_orphan = make_orphan(
            id_protected,
            "node.exe",
            OrphanState::Protected,
            70_000_000,
            None,
        );

        let preview = service
            .build_post_session_preview(
                PostSessionPlanRequest {
                    session_id: None,
                    level: MemoryCleanupLevel::SafeOrphansOnly,
                    orphans: &[
                        make_orphan(
                            id_confirmed,
                            "node.exe",
                            OrphanState::ConfirmedOrphan,
                            200_000_000,
                            None,
                        ),
                        suspect_orphan.clone(),
                        degraded_orphan,
                        protected_orphan.clone(),
                    ],
                    approved_suspects: &[],
                    trim_candidates: &[],
                    background_apps: &[],
                },
                &process_provider,
                &[],
                &clock,
            )
            .unwrap();

        assert_eq!(preview.plan.orphans_block.candidates.len(), 1);
        assert_eq!(preview.review_only_suspects.len(), 1);
        assert_eq!(preview.review_only_suspects[0].identity, id_suspect);
        assert_eq!(preview.blocked_protected_orphans.len(), 2);
        assert!(!preview.plan.working_set_trim_block.selected);
        assert!(!preview.plan.background_apps_block.selected);

        // Tree preview includes child MCP and marks IDE child protected!
        assert_eq!(preview.orphan_close_plans.len(), 1);
        let items = &preview.orphan_close_plans[0].items;
        assert_eq!(items.len(), 3);
        assert!(!items[1].protected);
        assert!(items[2].protected);
        assert_eq!(
            preview.orphan_close_plans[0].attributed_private_bytes_before,
            200_000_000 + 80_000_000
        );

        // Explicitly approving a protected orphan is refused; approving a suspect succeeds.
        let mut plan = preview.plan;
        assert!(matches!(
            service.approve_suspected_orphan(&mut plan, protected_orphan),
            Err(MonitorError::ProtectedProcessBlocked { .. })
        ));
        service
            .approve_suspected_orphan(&mut plan, suspect_orphan)
            .unwrap();
        assert_eq!(plan.orphans_block.candidates.len(), 2);
        assert_eq!(plan.orphans_block.estimated_private_bytes, 290_000_000);
    }

    #[test]
    fn already_exited_orphan_contributes_zero_attributed_private_bytes_before() {
        let cfg = load_embedded_background_apps().unwrap();
        let allowlist = immutable_system_allowlist(&cfg);
        let now = Utc::now();
        let clock = FakeClock { now };
        let service = MemoryRecoveryService::new(allowlist);

        let id_missing = ProcessIdentity::new(9876, 999).unwrap();
        let process_provider = FakeProcessProvider::new(Vec::new(), BTreeMap::new());
        let memory_provider = FakeMemoryProvider::new(
            sys_mem(10_000_000_000, 20_000_000_000, now),
            sys_mem(10_000_000_000, 20_000_000_000, now),
            BTreeMap::new(),
        );

        let plan = service.build_post_session_plan(
            None,
            MemoryCleanupLevel::SafeOrphansOnly,
            &[make_orphan(
                id_missing,
                "node.exe",
                OrphanState::ConfirmedOrphan,
                300_000_000,
                None,
            )],
            &[],
            &[],
            &clock,
        );

        let report = service
            .execute_post_session_plan(&plan, &process_provider, &memory_provider, &clock, &[])
            .unwrap();
        assert_eq!(report.outcome.attributed_private_bytes_before, 0);
        assert_eq!(report.closed_orphans.len(), 1);
        assert_eq!(report.closed_orphans[0].already_exited_count, 1);
    }
}
