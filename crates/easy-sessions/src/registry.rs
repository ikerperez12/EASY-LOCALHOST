use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use easy_core::{
    AiSession, MinimalSessionRecord, ProcessIdentity, SessionId, SessionLifecycleState,
};
use serde::{Deserialize, Serialize};

use crate::error::{SessionsError, SessionsResult};

static TMP_WRITE_SEQ: AtomicU64 = AtomicU64::new(1);

const REGISTRY_SCHEMA_VERSION: u32 = 1;

/// Configuration bounding local lightweight registry retention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistryConfig {
    pub max_minimal_records: usize,
    pub max_closed_sessions: usize,
}

impl Default for RegistryConfig {
    fn default() -> Self {
        Self {
            max_minimal_records: 500,
            max_closed_sessions: 200,
        }
    }
}

/// Indicates whether session closure was cleanly confirmed or remains unconfirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseConfirmation {
    Confirmed,
    Unconfirmed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedRegistry {
    version: u32,
    #[serde(default)]
    sessions: Vec<AiSession>,
    #[serde(default)]
    minimal_records: Vec<MinimalSessionRecord>,
}

impl Default for PersistedRegistry {
    fn default() -> Self {
        Self {
            version: REGISTRY_SCHEMA_VERSION,
            sessions: Vec::new(),
            minimal_records: Vec::new(),
        }
    }
}

/// Resolves the default user-local JSON registry path under `%LOCALAPPDATA%`.
pub fn default_registry_path() -> PathBuf {
    let base = env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("AppData\\Local")))
        .unwrap_or_else(env::temp_dir);

    base.join("EasyLocalhost")
        .join("sessions")
        .join("registry.json")
}

/// Atomically writes bytes to `target` using a unique sibling temporary file.
///
/// Closes the file handle before renaming so Windows `MoveFileExW` never hits
/// sharing violations.
pub(crate) fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> SessionsResult<()> {
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| SessionsError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }

    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("state.tmp");
    let seq = TMP_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{}.tmp.{}.{}", file_name, std::process::id(), seq);
    let tmp_path = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    {
        let mut file = File::create(&tmp_path).map_err(|source| SessionsError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        file.write_all(bytes).map_err(|source| SessionsError::Io {
            path: tmp_path.clone(),
            source,
        })?;
        file.flush().map_err(|source| SessionsError::Io {
            path: tmp_path.clone(),
            source,
        })?;
    }

    if let Err(source) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SessionsError::Io {
            path: target.to_path_buf(),
            source,
        });
    }

    Ok(())
}

/// Returns `true` when transitioning from `from` to `to` obeys session lifecycle invariants.
pub fn is_valid_transition(from: SessionLifecycleState, to: SessionLifecycleState) -> bool {
    match from {
        SessionLifecycleState::Active => matches!(
            to,
            SessionLifecycleState::Active
                | SessionLifecycleState::ClosedCleanly
                | SessionLifecycleState::UnconfirmedClose
                | SessionLifecycleState::HasPendingRemnants
        ),
        SessionLifecycleState::UnconfirmedClose => matches!(
            to,
            SessionLifecycleState::UnconfirmedClose
                | SessionLifecycleState::ClosedCleanly
                | SessionLifecycleState::HasPendingRemnants
                | SessionLifecycleState::Active
        ),
        SessionLifecycleState::HasPendingRemnants => matches!(
            to,
            SessionLifecycleState::HasPendingRemnants
                | SessionLifecycleState::ClosedCleanly
                | SessionLifecycleState::UnconfirmedClose
        ),
        SessionLifecycleState::ClosedCleanly => matches!(
            to,
            SessionLifecycleState::ClosedCleanly | SessionLifecycleState::HasPendingRemnants
        ),
    }
}

/// Lightweight local JSON persistence store for AI sessions and privacy-minimized hook records.
///
/// Strictly stores execution metadata only (`tool`, `session_id`, `identity`, `cwd`, `timestamp`).
/// Never reads, parses, or stores prompts, chat histories, or agent transcripts (Errata #12).
#[derive(Debug, Clone)]
pub struct SessionRegistry {
    path: Option<PathBuf>,
    config: RegistryConfig,
    sessions: BTreeMap<SessionId, AiSession>,
    minimal_records: Vec<MinimalSessionRecord>,
}

impl SessionRegistry {
    /// Creates an in-memory registry (no disk persistence) for isolated evaluation or tests.
    pub fn in_memory() -> Self {
        Self {
            path: None,
            config: RegistryConfig::default(),
            sessions: BTreeMap::new(),
            minimal_records: Vec::new(),
        }
    }

    /// Opens or initializes a disk-backed registry at `path` using default retention bounds.
    pub fn open(path: impl Into<PathBuf>) -> SessionsResult<Self> {
        Self::open_with_config(path, RegistryConfig::default())
    }

    /// Opens or initializes a disk-backed registry with explicit retention bounds.
    pub fn open_with_config(
        path: impl Into<PathBuf>,
        config: RegistryConfig,
    ) -> SessionsResult<Self> {
        let mut registry = Self {
            path: Some(path.into()),
            config,
            sessions: BTreeMap::new(),
            minimal_records: Vec::new(),
        };
        registry.reload()?;
        Ok(registry)
    }

    /// Opens the default user-local registry under `%LOCALAPPDATA%\EasyLocalhost\sessions\registry.json`.
    pub fn open_default() -> SessionsResult<Self> {
        Self::open(default_registry_path())
    }

    /// Returns the backing registry file path, if disk-backed.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Reloads session and minimal-record state from disk (`Ok(())` if the file does not yet exist).
    pub fn reload(&mut self) -> SessionsResult<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if !path.exists() {
            self.sessions.clear();
            self.minimal_records.clear();
            return Ok(());
        }

        let raw = fs::read_to_string(path).map_err(|source| SessionsError::Io {
            path: path.clone(),
            source,
        })?;
        if raw.trim().is_empty() {
            self.sessions.clear();
            self.minimal_records.clear();
            return Ok(());
        }

        let parsed: PersistedRegistry =
            serde_json::from_str(&raw).map_err(|err| SessionsError::RegistryPersistence {
                path: path.clone(),
                message: format!("invalid registry JSON: {err}"),
            })?;

        if parsed.version != REGISTRY_SCHEMA_VERSION {
            return Err(SessionsError::RegistryPersistence {
                path: path.clone(),
                message: format!("unsupported registry schema version {}", parsed.version),
            });
        }

        self.sessions.clear();
        for session in parsed.sessions {
            self.sessions.insert(session.id.clone(), session);
        }
        self.minimal_records = parsed.minimal_records;
        self.enforce_retention_bounds();
        Ok(())
    }

    /// Persists the current registry state atomically to disk (no-op for in-memory registries).
    pub fn save(&mut self) -> SessionsResult<()> {
        self.enforce_retention_bounds();
        let Some(path) = &self.path else {
            return Ok(());
        };

        let payload = PersistedRegistry {
            version: REGISTRY_SCHEMA_VERSION,
            sessions: self.sessions.values().cloned().collect(),
            minimal_records: self.minimal_records.clone(),
        };

        let serialized = serde_json::to_vec_pretty(&payload).map_err(|err| {
            SessionsError::RegistryPersistence {
                path: path.clone(),
                message: format!("serialization failed: {err}"),
            }
        })?;

        atomic_write_bytes(path, &serialized)
    }

    /// Inserts or replaces an `AiSession` in memory. Call [`SessionRegistry::save`] to persist.
    pub fn upsert_session(&mut self, session: AiSession) -> SessionsResult<()> {
        self.sessions.insert(session.id.clone(), session);
        Ok(())
    }

    /// Appends a privacy-minimized metadata record (`tool`, `session_id`, `identity`, `cwd`, `timestamp`).
    pub fn record_minimal(&mut self, record: MinimalSessionRecord) -> SessionsResult<()> {
        self.minimal_records.push(record);
        self.enforce_retention_bounds();
        Ok(())
    }

    /// Returns a session by ID.
    pub fn get(&self, session_id: &SessionId) -> Option<&AiSession> {
        self.sessions.get(session_id)
    }

    /// Returns a mutable reference to a session by ID.
    pub fn get_mut(&mut self, session_id: &SessionId) -> Option<&mut AiSession> {
        self.sessions.get_mut(session_id)
    }

    /// Removes and returns a session (and its minimal records) by ID.
    pub fn remove_session(&mut self, session_id: &SessionId) -> Option<AiSession> {
        self.minimal_records
            .retain(|record| &record.session_id != session_id);
        self.sessions.remove(session_id)
    }

    /// Returns all tracked sessions in deterministic ID order.
    pub fn sessions(&self) -> impl Iterator<Item = &AiSession> {
        self.sessions.values()
    }

    /// Returns all sessions currently in `SessionLifecycleState::Active`.
    pub fn active_sessions(&self) -> Vec<&AiSession> {
        self.sessions
            .values()
            .filter(|s| s.state == SessionLifecycleState::Active)
            .collect()
    }

    /// Returns all sessions with pending remnants or unconfirmed closures.
    pub fn sessions_needing_attention(&self) -> Vec<&AiSession> {
        self.sessions
            .values()
            .filter(|s| {
                matches!(
                    s.state,
                    SessionLifecycleState::HasPendingRemnants
                        | SessionLifecycleState::UnconfirmedClose
                )
            })
            .collect()
    }

    /// Returns stored privacy-minimized hook/session events.
    pub fn minimal_records(&self) -> &[MinimalSessionRecord] {
        &self.minimal_records
    }

    /// Transitions a session to `next_state` while enforcing valid lifecycle state transitions.
    pub fn transition_state(
        &mut self,
        session_id: &SessionId,
        next_state: SessionLifecycleState,
        at: DateTime<Utc>,
    ) -> SessionsResult<()> {
        let session =
            self.sessions
                .get_mut(session_id)
                .ok_or_else(|| SessionsError::SessionNotFound {
                    session_id: session_id.clone(),
                })?;

        if !is_valid_transition(session.state, next_state) {
            return Err(SessionsError::InvalidLifecycleTransition {
                session_id: session_id.clone(),
                from: session.state,
                to: next_state,
            });
        }

        session.state = next_state;
        session.last_seen_at = at;
        match next_state {
            SessionLifecycleState::Active => {
                session.ended_at = None;
            }
            SessionLifecycleState::ClosedCleanly => {
                session.ended_at.get_or_insert(at);
                session.tracked_children.clear();
            }
            SessionLifecycleState::UnconfirmedClose | SessionLifecycleState::HasPendingRemnants => {
                session.ended_at.get_or_insert(at);
            }
        }
        Ok(())
    }

    /// Reconciles closure of a session based on confirmation status and observed live remnants.
    pub fn reconcile_closure(
        &mut self,
        session_id: &SessionId,
        confirmation: CloseConfirmation,
        live_remnants: Vec<ProcessIdentity>,
        at: DateTime<Utc>,
    ) -> SessionsResult<SessionLifecycleState> {
        let deduplicated = deduplicate_identities(live_remnants);
        let next_state = match confirmation {
            CloseConfirmation::Unconfirmed => SessionLifecycleState::UnconfirmedClose,
            CloseConfirmation::Confirmed if deduplicated.is_empty() => {
                SessionLifecycleState::ClosedCleanly
            }
            CloseConfirmation::Confirmed => SessionLifecycleState::HasPendingRemnants,
        };

        let session =
            self.sessions
                .get_mut(session_id)
                .ok_or_else(|| SessionsError::SessionNotFound {
                    session_id: session_id.clone(),
                })?;

        if !is_valid_transition(session.state, next_state) {
            return Err(SessionsError::InvalidLifecycleTransition {
                session_id: session_id.clone(),
                from: session.state,
                to: next_state,
            });
        }

        session.state = next_state;
        session.last_seen_at = at;
        session.ended_at.get_or_insert(at);
        session.tracked_children = if next_state == SessionLifecycleState::ClosedCleanly {
            Vec::new()
        } else {
            deduplicated
        };
        Ok(next_state)
    }

    /// Updates tracked child identities for a session and stamps `last_seen_at`.
    pub fn update_tracked_children(
        &mut self,
        session_id: &SessionId,
        children: Vec<ProcessIdentity>,
        at: DateTime<Utc>,
    ) -> SessionsResult<()> {
        let session =
            self.sessions
                .get_mut(session_id)
                .ok_or_else(|| SessionsError::SessionNotFound {
                    session_id: session_id.clone(),
                })?;
        session.tracked_children = deduplicate_identities(children);
        session.last_seen_at = at;
        Ok(())
    }

    /// Updates listening localhost ports attributed to a session.
    pub fn update_associated_ports(
        &mut self,
        session_id: &SessionId,
        ports: Vec<u16>,
        at: DateTime<Utc>,
    ) -> SessionsResult<()> {
        let session =
            self.sessions
                .get_mut(session_id)
                .ok_or_else(|| SessionsError::SessionNotFound {
                    session_id: session_id.clone(),
                })?;
        let unique: BTreeSet<u16> = ports.into_iter().collect();
        session.associated_ports = unique.into_iter().collect();
        session.last_seen_at = at;
        Ok(())
    }

    /// Returns the first `Active` session owning or sharing `identity`, if any.
    pub fn active_session_for_identity(&self, identity: ProcessIdentity) -> Option<&AiSession> {
        self.sessions.values().find(|session| {
            session.state == SessionLifecycleState::Active
                && (session.root_identity == Some(identity)
                    || session.tracked_children.contains(&identity))
        })
    }

    /// Prunes `ClosedCleanly` sessions older than `cutoff` while keeping active and remnant sessions.
    pub fn prune_closed_older_than(&mut self, cutoff: DateTime<Utc>) -> usize {
        let before = self.sessions.len();
        self.sessions.retain(|_, session| {
            if session.state != SessionLifecycleState::ClosedCleanly {
                return true;
            }
            let ref_time = session.ended_at.unwrap_or(session.last_seen_at);
            ref_time >= cutoff
        });
        before.saturating_sub(self.sessions.len())
    }

    fn enforce_retention_bounds(&mut self) {
        if self.minimal_records.len() > self.config.max_minimal_records {
            let drain_count = self.minimal_records.len() - self.config.max_minimal_records;
            self.minimal_records.drain(0..drain_count);
        }

        let mut closed_sessions: Vec<(SessionId, DateTime<Utc>)> = self
            .sessions
            .values()
            .filter(|s| s.state == SessionLifecycleState::ClosedCleanly)
            .map(|s| (s.id.clone(), s.ended_at.unwrap_or(s.last_seen_at)))
            .collect();

        if closed_sessions.len() > self.config.max_closed_sessions {
            closed_sessions.sort_by_key(|(_, ts)| *ts);
            let remove_count = closed_sessions.len() - self.config.max_closed_sessions;
            for (id, _) in closed_sessions.into_iter().take(remove_count) {
                self.sessions.remove(&id);
            }
        }
    }
}

pub(crate) fn deduplicate_identities(identities: Vec<ProcessIdentity>) -> Vec<ProcessIdentity> {
    let unique: BTreeSet<ProcessIdentity> = identities.into_iter().collect();
    unique.into_iter().collect()
}
