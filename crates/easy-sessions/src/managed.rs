use std::collections::BTreeSet;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use easy_core::{
    AiSession, Clock, JobController, MinimalSessionRecord, ProcessIdentity, ProcessProvider,
    RawListeningSocket, RawProcessInfo, SessionId, SessionLifecycleState, SessionSource,
    SessionTool,
};
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use crate::error::{SessionsError, SessionsResult};
use crate::hooks::collect_live_descendants;
use crate::registry::{deduplicate_identities, CloseConfirmation, SessionRegistry};

/// Report describing live containment and escape status for a wrapped session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedSessionReport {
    pub session_id: SessionId,
    pub state: SessionLifecycleState,
    pub root_alive: bool,
    pub job_children: Vec<ProcessIdentity>,
    pub escaped_children: Vec<ProcessIdentity>,
    pub verification_degraded: bool,
    pub event_detected_at: Option<DateTime<Utc>>,
}

/// Report emitted when closing a wrapped session via its Windows Job Object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedCloseReport {
    pub session_id: SessionId,
    pub state: SessionLifecycleState,
    pub job_terminated_count: usize,
    pub remaining_job_processes: Vec<ProcessIdentity>,
    pub escaped_children: Vec<ProcessIdentity>,
    pub verification_degraded: bool,
    pub closed_at: DateTime<Utc>,
}

/// Coordinates Managed (`wrap`) sessions over Windows Job Objects and passive process backup.
///
/// Never assumes 100% containment by the Job Object alone (COM/DCOM out-of-proc activations
/// or `ShellExecute` breakaways can escape), so every reconciliation and closure verifies
/// surviving descendants through `ProcessProvider`.
pub struct ManagedSessionLauncher<'a> {
    jobs: &'a dyn JobController,
    processes: &'a dyn ProcessProvider,
    clock: &'a dyn Clock,
}

impl<'a> ManagedSessionLauncher<'a> {
    /// Creates a new `ManagedSessionLauncher` backed by hexagonal `JobController`,
    /// `ProcessProvider`, and `Clock` traits.
    pub fn new(
        jobs: &'a dyn JobController,
        processes: &'a dyn ProcessProvider,
        clock: &'a dyn Clock,
    ) -> Self {
        Self {
            jobs,
            processes,
            clock,
        }
    }

    /// Registers a `wrap` session bound to a Job Object and persists privacy-minimized metadata.
    pub fn start_wrapped_session(
        &self,
        registry: &mut SessionRegistry,
        tool: SessionTool,
        root_identity: ProcessIdentity,
        workspace_root: Option<PathBuf>,
        session_id: Option<SessionId>,
    ) -> SessionsResult<AiSession> {
        root_identity.validate_for_mutation()?;

        let session_id = session_id.unwrap_or_else(SessionId::new_v4);
        let job_name = self
            .jobs
            .assign_to_session_job(&session_id, root_identity)
            .map_err(|err| SessionsError::JobContainment {
                session_id: session_id.clone(),
                identity: root_identity,
                message: err.to_string(),
            })?;

        let now = self.clock.now_utc();
        let initial_children = self
            .jobs
            .list_job_processes(&job_name)
            .unwrap_or_default()
            .into_iter()
            .filter(|id| *id != root_identity)
            .collect::<Vec<_>>();

        let session = AiSession {
            id: session_id.clone(),
            tool: tool.clone(),
            source: SessionSource::WrapJob,
            state: SessionLifecycleState::Active,
            root_identity: Some(root_identity),
            job_object_name: Some(job_name),
            workspace_root: workspace_root.clone(),
            started_at: now,
            ended_at: None,
            last_seen_at: now,
            tracked_children: deduplicate_identities(initial_children),
            associated_ports: Vec::new(),
        };

        let minimal = MinimalSessionRecord {
            tool,
            session_id,
            identity: root_identity,
            cwd: workspace_root,
            timestamp: now,
        };

        registry.record_minimal(minimal)?;
        registry.upsert_session(session.clone())?;
        registry.save()?;

        debug!(
            session_id = %session.id,
            pid = root_identity.pid,
            job = ?session.job_object_name,
            "started managed wrap session"
        );

        Ok(session)
    }

    /// Refreshes child processes from both the Job Object and passive OS snapshot,
    /// detecting breakaway escapes and unexpected root disappearance.
    pub fn reconcile_session(
        &self,
        registry: &mut SessionRegistry,
        session_id: &SessionId,
    ) -> SessionsResult<ManagedSessionReport> {
        let now = self.clock.now_utc();
        let session =
            registry
                .get(session_id)
                .cloned()
                .ok_or_else(|| SessionsError::SessionNotFound {
                    session_id: session_id.clone(),
                })?;

        let (snapshot, verification_degraded) = match self.processes.list_processes() {
            Ok(list) => (list, false),
            Err(err) => {
                warn!(session_id = %session_id, error = %err, "process snapshot degraded during wrap reconciliation");
                (Vec::new(), true)
            }
        };

        let job_members = match &session.job_object_name {
            Some(job_name) => self.jobs.list_job_processes(job_name).unwrap_or_default(),
            None => Vec::new(),
        };

        let root_alive = if verification_degraded {
            session.state == SessionLifecycleState::Active
        } else {
            session.root_identity.is_some_and(|root| {
                snapshot
                    .iter()
                    .any(|p| root.matches_live(p.identity.pid, p.identity.creation_time))
            })
        };

        let job_children = filter_children(
            &job_members,
            session.root_identity,
            &snapshot,
            !verification_degraded,
        );
        let escaped_children = detect_escaped_children(
            &snapshot,
            session.root_identity,
            &session.tracked_children,
            &job_children,
        );

        let mut all_children = Vec::with_capacity(job_children.len() + escaped_children.len());
        all_children.extend_from_slice(&job_children);
        all_children.extend_from_slice(&escaped_children);
        let all_children = deduplicate_identities(all_children);

        let next_state = if root_alive {
            registry.update_tracked_children(session_id, all_children, now)?;
            SessionLifecycleState::Active
        } else {
            // Root disappeared without explicit `close_session`: always conservative `UnconfirmedClose`.
            registry.reconcile_closure(
                session_id,
                CloseConfirmation::Unconfirmed,
                all_children,
                now,
            )?
        };

        registry.save()?;

        let event_detected_at = registry.get(session_id).and_then(|s| s.ended_at);

        Ok(ManagedSessionReport {
            session_id: session_id.clone(),
            state: next_state,
            root_alive,
            job_children,
            escaped_children,
            verification_degraded,
            event_detected_at,
        })
    }

    /// Terminates the wrapped session's Job Object and verifies whether any escaped
    /// descendants remain alive (`ClosedCleanly` vs `HasPendingRemnants` vs `UnconfirmedClose`).
    pub fn close_session(
        &self,
        registry: &mut SessionRegistry,
        session_id: &SessionId,
    ) -> SessionsResult<ManagedCloseReport> {
        let now = self.clock.now_utc();
        let session =
            registry
                .get(session_id)
                .cloned()
                .ok_or_else(|| SessionsError::SessionNotFound {
                    session_id: session_id.clone(),
                })?;

        let (job_terminated_count, job_termination_failed) = match &session.job_object_name {
            Some(job_name) => match self.jobs.terminate_session_job(job_name) {
                Ok(count) => (count, false),
                Err(err) => {
                    warn!(session_id = %session_id, error = %err, "Job Object termination failed");
                    (0, true)
                }
            },
            None => (0, false),
        };

        let (snapshot, snapshot_failed) = match self.processes.list_processes() {
            Ok(list) => (list, false),
            Err(err) => {
                warn!(session_id = %session_id, error = %err, "post-close process scan failed");
                (Vec::new(), true)
            }
        };

        let verification_degraded = job_termination_failed || snapshot_failed;

        let remaining_job_processes = match &session.job_object_name {
            Some(job_name) => match self.jobs.list_job_processes(job_name) {
                Ok(list) => {
                    if snapshot_failed {
                        list
                    } else {
                        list.into_iter()
                            .filter(|id| {
                                snapshot.iter().any(|p| {
                                    id.matches_live(p.identity.pid, p.identity.creation_time)
                                })
                            })
                            .collect()
                    }
                }
                Err(_) => Vec::new(),
            },
            None => Vec::new(),
        };

        let escaped_children = if snapshot_failed {
            Vec::new()
        } else {
            detect_escaped_children(
                &snapshot,
                session.root_identity,
                &session.tracked_children,
                &remaining_job_processes,
            )
        };

        let mut remnants =
            Vec::with_capacity(remaining_job_processes.len() + escaped_children.len());
        remnants.extend_from_slice(&remaining_job_processes);
        remnants.extend_from_slice(&escaped_children);
        let remnants = deduplicate_identities(remnants);

        let confirmation = if verification_degraded && remnants.is_empty() {
            CloseConfirmation::Unconfirmed
        } else {
            CloseConfirmation::Confirmed
        };

        let next_state = registry.reconcile_closure(session_id, confirmation, remnants, now)?;
        registry.save()?;

        Ok(ManagedCloseReport {
            session_id: session_id.clone(),
            state: next_state,
            job_terminated_count,
            remaining_job_processes,
            escaped_children,
            verification_degraded,
            closed_at: now,
        })
    }

    /// Associates listening localhost socket ports owned by the session root or tracked children.
    pub fn attach_listening_ports(
        &self,
        registry: &mut SessionRegistry,
        session_id: &SessionId,
        sockets: &[RawListeningSocket],
    ) -> SessionsResult<Vec<u16>> {
        let now = self.clock.now_utc();
        let session = registry
            .get(session_id)
            .ok_or_else(|| SessionsError::SessionNotFound {
                session_id: session_id.clone(),
            })?;

        let mut pids = BTreeSet::new();
        if let Some(root) = session.root_identity {
            pids.insert(root.pid);
        }
        for child in &session.tracked_children {
            pids.insert(child.pid);
        }

        let ports: Vec<u16> = sockets
            .iter()
            .filter(|s| pids.contains(&s.pid))
            .map(|s| s.port)
            .collect();

        registry.update_associated_ports(session_id, ports, now)?;
        registry.save()?;

        Ok(registry
            .get(session_id)
            .map(|s| s.associated_ports.clone())
            .unwrap_or_default())
    }
}

fn filter_children(
    job_members: &[ProcessIdentity],
    root: Option<ProcessIdentity>,
    snapshot: &[RawProcessInfo],
    snapshot_available: bool,
) -> Vec<ProcessIdentity> {
    job_members
        .iter()
        .copied()
        .filter(|id| Some(*id) != root)
        .filter(|id| {
            !snapshot_available
                || snapshot
                    .iter()
                    .any(|p| id.matches_live(p.identity.pid, p.identity.creation_time))
        })
        .collect()
}

fn detect_escaped_children(
    snapshot: &[RawProcessInfo],
    root: Option<ProcessIdentity>,
    previously_tracked: &[ProcessIdentity],
    job_children: &[ProcessIdentity],
) -> Vec<ProcessIdentity> {
    let job_set: BTreeSet<ProcessIdentity> = job_children.iter().copied().collect();
    let descendants = collect_live_descendants(snapshot, root, previously_tracked);

    descendants
        .into_iter()
        .filter(|id| Some(*id) != root && !job_set.contains(id))
        .collect()
}
