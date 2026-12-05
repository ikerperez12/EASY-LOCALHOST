use std::collections::HashMap;

use chrono::{DateTime, Utc};
use easy_core::{
    sanitize_command_line, AiAttribution, AiSession, Clock, ImmutableSystemAllowlist,
    OrphanCandidate, OrphanState, ProcessIdentity, RawProcessInfo, SessionLifecycleState,
};
use tracing::debug;

use crate::fingerprint::{collect_verified_ancestors, AiFingerprintEngine};
use crate::registry::{CloseConfirmation, SessionRegistry};

/// Configuration for conservative multi-tick orphan detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReaperConfig {
    /// Minimum consecutive snapshots required before an orphan can become `ConfirmedOrphan` (>= 2).
    pub required_consecutive_cycles: usize,
    /// Fallback grace period (seconds) when no rule-specific grace window applies.
    pub default_grace_period_secs: u64,
    /// Minimum enforced grace period (seconds) from `event_detected_at` (Errata #5: 90–120s).
    pub enforce_min_grace_secs: u64,
}

impl Default for ReaperConfig {
    fn default() -> Self {
        Self {
            required_consecutive_cycles: 3,
            default_grace_period_secs: 120,
            enforce_min_grace_secs: 90,
        }
    }
}

impl ReaperConfig {
    /// Creates a configuration enforcing `required_consecutive_cycles >= 2`.
    pub fn with_required_cycles(mut self, cycles: usize) -> Self {
        self.required_consecutive_cycles = cycles.max(2);
        self
    }
}

#[derive(Debug, Clone)]
struct CandidateObservation {
    event_detected_at: DateTime<Utc>,
    consecutive_cycles: usize,
    last_seen_cycle: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParentStatus {
    Alive(ProcessIdentity),
    VerifiedDisappeared {
        previous: ProcessIdentity,
        reused: bool,
    },
    MissingNeverObserved,
}

/// Conservative multi-tick orphan detector obeying Errata #5, #6, and #7.
///
/// Key safety invariants:
/// - Tracks `event_detected_at` when `SessionEnd` arrives or parent disappearance is first observed.
/// - Measures the 90–120s grace window strictly from `event_detected_at`, NEVER from `creation_time`.
/// - Requires 2–3 consecutive snapshot cycles before confirming any orphan.
/// - Verifies parent disappearance using full `ProcessIdentity` (`pid` + `creation_time`);
///   missing `PPID` alone NEVER yields `ConfirmedOrphan`.
/// - Treats `cpu_percent` strictly as informational context, never as orphan proof.
/// - Marks `ImmutableSystemAllowlist`, Session 0, active/shared session processes, and
///   `AccessDenied` / degraded-PEB processes as `OrphanState::Protected`.
/// - Keeps `SessionLifecycleState::UnconfirmedClose` candidates conservatively at `SuspectedOrphan`.
#[derive(Debug, Clone)]
pub struct OrphanReaper {
    config: ReaperConfig,
    engine: AiFingerprintEngine,
    cycle_id: u64,
    parent_history: HashMap<ProcessIdentity, ProcessIdentity>,
    observations: HashMap<ProcessIdentity, CandidateObservation>,
}

impl OrphanReaper {
    /// Creates a new `OrphanReaper` with the given configuration and fingerprint engine.
    pub fn new(config: ReaperConfig, engine: AiFingerprintEngine) -> Self {
        let mut normalized = config;
        normalized.required_consecutive_cycles = normalized.required_consecutive_cycles.max(2);
        Self {
            config: normalized,
            engine,
            cycle_id: 0,
            parent_history: HashMap::new(),
            observations: HashMap::new(),
        }
    }

    /// Creates a new `OrphanReaper` with default settings and embedded AI signatures.
    pub fn with_defaults() -> crate::error::SessionsResult<Self> {
        Ok(Self::new(
            ReaperConfig::default(),
            AiFingerprintEngine::from_embedded()?,
        ))
    }

    /// Returns the active reaper configuration.
    pub fn config(&self) -> &ReaperConfig {
        &self.config
    }

    /// Returns the number of snapshot ticks evaluated so far.
    pub fn cycle_count(&self) -> u64 {
        self.cycle_id
    }

    /// Reconciles `Active` registry sessions whose root process is no longer present in the
    /// live process snapshot into `SessionLifecycleState::UnconfirmedClose`.
    pub fn reconcile_missing_active_roots(
        registry: &mut SessionRegistry,
        processes: &[RawProcessInfo],
        clock: &dyn Clock,
    ) -> crate::error::SessionsResult<Vec<easy_core::SessionId>> {
        let now = clock.now_utc();
        let active_missing: Vec<(easy_core::SessionId, Vec<ProcessIdentity>)> = registry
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
                    let surviving_children = session
                        .tracked_children
                        .iter()
                        .copied()
                        .filter(|child| {
                            processes.iter().any(|p| {
                                child.matches_live(p.identity.pid, p.identity.creation_time)
                            })
                        })
                        .collect();
                    Some((session.id.clone(), surviving_children))
                }
            })
            .collect();

        let mut transitioned = Vec::with_capacity(active_missing.len());
        for (id, children) in active_missing {
            let _ = registry.reconcile_closure(
                &id,
                CloseConfirmation::Unconfirmed,
                children,
                now,
            )?;
            transitioned.push(id);
        }
        if !transitioned.is_empty() {
            registry.save()?;
        }
        Ok(transitioned)
    }

    /// Evaluates one snapshot cycle across `processes` without external CPU samples.
    pub fn tick(
        &mut self,
        processes: &[RawProcessInfo],
        registry: &SessionRegistry,
        allowlist: &ImmutableSystemAllowlist,
        clock: &dyn Clock,
    ) -> Vec<OrphanCandidate> {
        self.tick_with_cpu(processes, registry, allowlist, clock, None)
    }

    /// Evaluates one snapshot cycle across `processes`, optionally attaching informational
    /// `cpu_percent` readings per `ProcessIdentity`.
    pub fn tick_with_cpu(
        &mut self,
        processes: &[RawProcessInfo],
        registry: &SessionRegistry,
        allowlist: &ImmutableSystemAllowlist,
        clock: &dyn Clock,
        cpu_samples: Option<&HashMap<ProcessIdentity, f32>>,
    ) -> Vec<OrphanCandidate> {
        self.cycle_id = self.cycle_id.saturating_add(1);
        let now = clock.now_utc();

        let mut live_by_pid: HashMap<u32, &RawProcessInfo> = HashMap::with_capacity(processes.len());
        let mut live_by_identity: HashMap<ProcessIdentity, &RawProcessInfo> =
            HashMap::with_capacity(processes.len());
        for proc in processes {
            live_by_pid.insert(proc.identity.pid, proc);
            live_by_identity.insert(proc.identity, proc);
        }

        // Drop state for exited processes so reused PIDs start cleanly with new `creation_time`.
        self.observations
            .retain(|identity, _| live_by_identity.contains_key(identity));
        self.parent_history
            .retain(|identity, _| live_by_identity.contains_key(identity));

        let mut candidates = Vec::new();

        for proc in processes {
            let pid = proc.identity.pid;
            let parent_status = self.evaluate_parent_status(proc, &live_by_pid);
            let ancestors = collect_verified_ancestors(proc, &live_by_pid);

            let active_session = find_session_by_state(
                proc,
                &ancestors,
                &live_by_pid,
                registry,
                |s| s.state == SessionLifecycleState::Active,
            );
            let ended_session = find_session_by_state(
                proc,
                &ancestors,
                &live_by_pid,
                registry,
                |s| s.state != SessionLifecycleState::Active,
            );

            // Kernel pseudo-processes (Idle/System) are skipped in full scans unless bound to a session.
            if (pid == 0 || pid == 4) && active_session.is_none() && ended_session.is_none() {
                continue;
            }

            let attribution = self.engine.attribute_process(proc, processes, Some(registry));
            let allowlist_reason = allowlist.is_protected(
                pid,
                proc.windows_session_id,
                &proc.name,
                proc.exe_path.as_deref(),
            );

            let is_candidate = should_evaluate_candidate(
                proc,
                parent_status,
                active_session,
                ended_session,
                attribution.as_ref(),
            );

            if !is_candidate {
                self.observations.remove(&proc.identity);
                continue;
            }

            let candidate = self.build_candidate(
                proc,
                now,
                parent_status,
                active_session,
                ended_session,
                attribution,
                allowlist_reason,
                cpu_samples.and_then(|m| m.get(&proc.identity).copied()),
            );

            candidates.push(candidate);
        }

        debug!(
            cycle = self.cycle_id,
            candidate_count = candidates.len(),
            "orphan reaper cycle completed"
        );

        candidates
    }

    /// Evaluates a single process explicitly (useful for inspecting protected OS/Session 0
    /// or `AccessDenied` processes regardless of whether they triggered a scan filter).
    pub fn evaluate_process(
        &mut self,
        proc: &RawProcessInfo,
        snapshot: &[RawProcessInfo],
        registry: &SessionRegistry,
        allowlist: &ImmutableSystemAllowlist,
        clock: &dyn Clock,
        cpu_percent: Option<f32>,
    ) -> OrphanCandidate {
        if self.cycle_id == 0 {
            self.cycle_id = 1;
        }
        let now = clock.now_utc();
        let mut live_by_pid: HashMap<u32, &RawProcessInfo> = HashMap::with_capacity(snapshot.len());
        for p in snapshot {
            live_by_pid.insert(p.identity.pid, p);
        }
        let parent_status = self.evaluate_parent_status(proc, &live_by_pid);
        let ancestors = collect_verified_ancestors(proc, &live_by_pid);
        let active_session = find_session_by_state(
            proc,
            &ancestors,
            &live_by_pid,
            registry,
            |s| s.state == SessionLifecycleState::Active,
        );
        let ended_session = find_session_by_state(
            proc,
            &ancestors,
            &live_by_pid,
            registry,
            |s| s.state != SessionLifecycleState::Active,
        );
        let attribution = self.engine.attribute_process(proc, snapshot, Some(registry));
        let allowlist_reason = allowlist.is_protected(
            proc.identity.pid,
            proc.windows_session_id,
            &proc.name,
            proc.exe_path.as_deref(),
        );

        self.build_candidate(
            proc,
            now,
            parent_status,
            active_session,
            ended_session,
            attribution,
            allowlist_reason,
            cpu_percent,
        )
    }

    fn evaluate_parent_status(
        &mut self,
        proc: &RawProcessInfo,
        live_by_pid: &HashMap<u32, &RawProcessInfo>,
    ) -> ParentStatus {
        let previously_recorded = self.parent_history.get(&proc.identity).copied();

        match proc.parent_pid {
            None | Some(0) => match previously_recorded {
                Some(prev) => ParentStatus::VerifiedDisappeared {
                    previous: prev,
                    reused: false,
                },
                None => ParentStatus::MissingNeverObserved,
            },
            Some(ppid) => match live_by_pid.get(&ppid) {
                None => match previously_recorded {
                    Some(prev) if prev.pid == ppid => ParentStatus::VerifiedDisappeared {
                        previous: prev,
                        reused: false,
                    },
                    Some(prev) => ParentStatus::VerifiedDisappeared {
                        previous: prev,
                        reused: false,
                    },
                    None => ParentStatus::MissingNeverObserved,
                },
                Some(live_parent) => {
                    if proc.identity.creation_time > 0
                        && live_parent.identity.creation_time > proc.identity.creation_time
                    {
                        let previous = previously_recorded.unwrap_or(ProcessIdentity {
                            pid: ppid,
                            creation_time: 0,
                        });
                        ParentStatus::VerifiedDisappeared {
                            previous,
                            reused: true,
                        }
                    } else if let Some(prev) = previously_recorded {
                        if prev != live_parent.identity {
                            ParentStatus::VerifiedDisappeared {
                                previous: prev,
                                reused: true,
                            }
                        } else {
                            ParentStatus::Alive(live_parent.identity)
                        }
                    } else {
                        self.parent_history
                            .insert(proc.identity, live_parent.identity);
                        ParentStatus::Alive(live_parent.identity)
                    }
                }
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_candidate(
        &mut self,
        proc: &RawProcessInfo,
        now: DateTime<Utc>,
        parent_status: ParentStatus,
        active_session: Option<&AiSession>,
        ended_session: Option<&AiSession>,
        attribution: Option<AiAttribution>,
        allowlist_reason: Option<String>,
        cpu_percent: Option<f32>,
    ) -> OrphanCandidate {
        let tracked_session_end = ended_session.and_then(|s| {
            let tracked = s.tracked_children.contains(&proc.identity)
                || s.root_identity == Some(proc.identity);
            if tracked || self.cycle_id == 1 {
                s.ended_at
            } else {
                None
            }
        });
        let initial_detected_at = tracked_session_end.unwrap_or(now);

        let observation = self
            .observations
            .entry(proc.identity)
            .and_modify(|obs| {
                if obs.last_seen_cycle + 1 == self.cycle_id {
                    obs.consecutive_cycles = obs.consecutive_cycles.saturating_add(1);
                } else if obs.last_seen_cycle != self.cycle_id {
                    obs.consecutive_cycles = 1;
                }
                obs.last_seen_cycle = self.cycle_id;
                if let Some(session_end) = tracked_session_end {
                    if session_end < obs.event_detected_at {
                        obs.event_detected_at = session_end;
                    }
                }
            })
            .or_insert_with(|| CandidateObservation {
                event_detected_at: initial_detected_at,
                consecutive_cycles: 1,
                last_seen_cycle: self.cycle_id,
            })
            .clone();

        let grace_period_secs = resolve_grace_period_secs(
            &self.config,
            &self.engine,
            attribution.as_ref(),
        );

        let elapsed_secs = now
            .signed_duration_since(observation.event_detected_at)
            .num_seconds();
        let grace_elapsed = elapsed_secs >= grace_period_secs as i64;
        let remaining_secs = if elapsed_secs <= 0 {
            grace_period_secs
        } else {
            grace_period_secs.saturating_sub(elapsed_secs as u64)
        };

        let access_degraded =
            !proc.is_accessible || proc.peb_read_degraded || !proc.identity.is_verified();
        let is_protected = allowlist_reason.is_some()
            || active_session.is_some()
            || access_degraded;

        let session_is_unconfirmed = ended_session
            .is_some_and(|s| s.state == SessionLifecycleState::UnconfirmedClose);
        let confirmed_session_end = ended_session.is_some_and(|s| {
            matches!(
                s.state,
                SessionLifecycleState::ClosedCleanly | SessionLifecycleState::HasPendingRemnants
            )
        });
        let verified_parent_gone = matches!(parent_status, ParentStatus::VerifiedDisappeared { .. });
        let parent_missing = !matches!(parent_status, ParentStatus::Alive(_));

        let has_ai_or_session_attribution = attribution.is_some() || confirmed_session_end;
        let cycles_met = observation.consecutive_cycles >= self.config.required_consecutive_cycles;

        let has_corroborating_evidence = !session_is_unconfirmed
            && has_ai_or_session_attribution
            && (confirmed_session_end || verified_parent_gone)
            && cycles_met;

        let state = OrphanCandidate::classify_orphan_state(
            parent_missing,
            has_corroborating_evidence,
            grace_elapsed,
            is_protected,
        );

        let reason = build_human_reason(
            state,
            proc,
            attribution.as_ref(),
            allowlist_reason.as_deref(),
            active_session,
            ended_session,
            parent_status,
            &observation,
            self.config.required_consecutive_cycles,
            remaining_secs,
            grace_period_secs,
        );

        let evidence = build_technical_evidence(
            proc,
            parent_status,
            active_session,
            ended_session,
            attribution.as_ref(),
            allowlist_reason.as_deref(),
            &observation,
            self.config.required_consecutive_cycles,
            grace_period_secs,
            grace_elapsed,
            cpu_percent,
        );

        let confidence = attribution
            .as_ref()
            .map(|a| a.confidence_score)
            .unwrap_or(if confirmed_session_end { 0.70 } else { 0.25 });

        OrphanCandidate {
            identity: proc.identity,
            process_name: proc.name.clone(),
            exe_path: proc.exe_path.clone(),
            command_line: proc.command_line.as_deref().map(sanitize_command_line),
            state,
            reason,
            ram_bytes: proc.memory.private_bytes,
            confidence,
            peb_read_degraded: proc.peb_read_degraded,
            cpu_percent,
            evidence,
            attribution,
            event_detected_at: observation.event_detected_at,
            grace_period_secs,
        }
    }
}

fn should_evaluate_candidate(
    proc: &RawProcessInfo,
    parent_status: ParentStatus,
    active_session: Option<&AiSession>,
    ended_session: Option<&AiSession>,
    attribution: Option<&AiAttribution>,
) -> bool {
    if active_session.is_some() {
        // An active session process is only reported (as Protected) if an ended session
        // also references it (shared process) or its direct parent disappeared.
        return ended_session.is_some() || !matches!(parent_status, ParentStatus::Alive(_));
    }

    if ended_session.is_some() {
        return true;
    }

    match parent_status {
        ParentStatus::Alive(_) => false,
        ParentStatus::VerifiedDisappeared { .. } => true,
        ParentStatus::MissingNeverObserved => {
            // Do not flag top-level GUI IDE windows or pre-existing OS boot services as orphans
            // purely because their launcher exited before monitoring began.
            attribution.is_some_and(|attr| !(attr.category == "ai_ide" && proc.has_top_level_hwnd))
        }
    }
}

fn find_session_by_state<'a, F>(
    proc: &RawProcessInfo,
    ancestors: &[&RawProcessInfo],
    live_by_pid: &HashMap<u32, &RawProcessInfo>,
    registry: &'a SessionRegistry,
    predicate: F,
) -> Option<&'a AiSession>
where
    F: Fn(&AiSession) -> bool,
{
    registry.sessions().find(|session| {
        if !predicate(session) {
            return false;
        }
        if session.root_identity == Some(proc.identity)
            || session.tracked_children.contains(&proc.identity)
        {
            return true;
        }
        if let Some(root) = session.root_identity {
            let pid_reused_by_unrelated_live_parent = live_by_pid
                .get(&root.pid)
                .is_some_and(|live| !root.matches_live(live.identity.pid, live.identity.creation_time));

            if !pid_reused_by_unrelated_live_parent
                && proc.parent_pid == Some(root.pid)
                && (proc.identity.creation_time == 0
                    || proc.identity.creation_time >= root.creation_time)
            {
                return true;
            }
        }
        ancestors.iter().any(|anc| {
            session.root_identity == Some(anc.identity)
                || session.tracked_children.contains(&anc.identity)
        })
    })
}

fn resolve_grace_period_secs(
    config: &ReaperConfig,
    engine: &AiFingerprintEngine,
    attribution: Option<&AiAttribution>,
) -> u64 {
    let base = attribution
        .and_then(|attr| engine.rule_for(&attr.tool_id))
        .map(|rule| rule.grace_period_secs)
        .unwrap_or(config.default_grace_period_secs);
    base.max(config.enforce_min_grace_secs)
}

#[allow(clippy::too_many_arguments)]
fn build_human_reason(
    state: OrphanState,
    proc: &RawProcessInfo,
    attribution: Option<&AiAttribution>,
    allowlist_reason: Option<&str>,
    active_session: Option<&AiSession>,
    ended_session: Option<&AiSession>,
    parent_status: ParentStatus,
    obs: &CandidateObservation,
    required_cycles: usize,
    remaining_secs: u64,
    grace_period_secs: u64,
) -> String {
    let tool_label = attribution
        .map(|a| a.display_name.as_str())
        .unwrap_or(proc.name.as_str());

    match state {
        OrphanState::Protected => {
            if let Some(reason) = allowlist_reason {
                return format!(
                    "Proceso protegido del sistema ({reason}); cierre bloqueado."
                );
            }
            if let Some(active) = active_session {
                return format!(
                    "Proceso compartido o activo en la sesión {} ({:?}); cierre bloqueado.",
                    active.id, active.tool
                );
            }
            if !proc.is_accessible || proc.peb_read_degraded || !proc.identity.is_verified() {
                return format!(
                    "No se pudieron verificar de forma segura los datos de '{}' (permisos insuficientes o lectura PEB limitada); protegido por seguridad.",
                    proc.name
                );
            }
            "Proceso protegido por política de seguridad; cierre bloqueado.".to_string()
        }
        OrphanState::ConfirmedOrphan => {
            format!(
                "Resto confirmado de {tool_label}: la sesión o proceso padre terminó, verificado en {}/{} comprobaciones y superada la espera de {}s.",
                obs.consecutive_cycles, required_cycles, grace_period_secs
            )
        }
        OrphanState::SuspectedOrphan => {
            if ended_session.is_some_and(|s| s.state == SessionLifecycleState::UnconfirmedClose) {
                return format!(
                    "Posible resto de {tool_label} con cierre de sesión no confirmado (posible caída o timeout del terminal); requiere revisión manual."
                );
            }
            if matches!(parent_status, ParentStatus::MissingNeverObserved)
                && ended_session.is_none()
            {
                return format!(
                    "Proceso {tool_label} sin proceso padre visible, pero sin sesión cerrada ni historial previo que confirme que sea un resto; revisar manualmente."
                );
            }
            if remaining_secs > 0 {
                return format!(
                    "Posible resto de {tool_label}; esperando ventana de gracia ({remaining_secs}s restantes) y confirmación multi-ciclo ({}/{}).",
                    obs.consecutive_cycles, required_cycles
                );
            }
            if obs.consecutive_cycles < required_cycles {
                return format!(
                    "Posible resto de {tool_label}; confirmando persistencia multi-ciclo ({}/{}).",
                    obs.consecutive_cycles, required_cycles
                );
            }
            format!(
                "Posible resto de {tool_label} con evidencia parcial; requiere revisión manual antes de cerrar."
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_technical_evidence(
    proc: &RawProcessInfo,
    parent_status: ParentStatus,
    active_session: Option<&AiSession>,
    ended_session: Option<&AiSession>,
    attribution: Option<&AiAttribution>,
    allowlist_reason: Option<&str>,
    obs: &CandidateObservation,
    required_cycles: usize,
    grace_period_secs: u64,
    grace_elapsed: bool,
    cpu_percent: Option<f32>,
) -> Vec<String> {
    let mut evidence = Vec::new();
    evidence.push(format!("identity={}", proc.identity));

    match parent_status {
        ParentStatus::Alive(parent) => evidence.push(format!("parent_status=alive({parent})")),
        ParentStatus::VerifiedDisappeared { previous, reused } => evidence.push(format!(
            "parent_status=verified_disappeared(previous={previous}, pid_reused={reused})"
        )),
        ParentStatus::MissingNeverObserved => {
            evidence.push(format!(
                "parent_status=missing_never_observed(ppid={:?})",
                proc.parent_pid
            ));
        }
    }

    if let Some(active) = active_session {
        evidence.push(format!(
            "active_session={} (tool={:?}, source={:?})",
            active.id, active.tool, active.source
        ));
    }
    if let Some(ended) = ended_session {
        evidence.push(format!(
            "ended_session={} (state={:?}, source={:?}, ended_at={:?})",
            ended.id, ended.state, ended.source, ended.ended_at
        ));
    }
    if let Some(allow_reason) = allowlist_reason {
        evidence.push(format!("allowlist_protected={allow_reason}"));
    }

    evidence.push(format!(
        "event_detected_at={}",
        obs.event_detected_at.to_rfc3339()
    ));
    evidence.push(format!(
        "grace_window={}s (elapsed={grace_elapsed})",
        grace_period_secs
    ));
    evidence.push(format!(
        "consecutive_cycles={}/{}",
        obs.consecutive_cycles, required_cycles
    ));
    evidence.push(format!(
        "is_accessible={}, peb_read_degraded={}",
        proc.is_accessible, proc.peb_read_degraded
    ));

    if let Some(cpu) = cpu_percent {
        evidence.push(format!(
            "cpu_percent={cpu:.1}% (informational context only; never orphan proof)"
        ));
    }

    if let Some(attr) = attribution {
        for reason in &attr.reasons {
            evidence.push(format!("attribution({}): {reason}", attr.tool_id));
        }
    }

    evidence
}
