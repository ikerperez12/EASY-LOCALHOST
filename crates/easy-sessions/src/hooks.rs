use std::collections::{BTreeSet, HashSet};
use std::env;
use std::fs;
use std::path::{Component, Path, PathBuf};

use chrono::{DateTime, Utc};
use easy_core::{
    AiSession, Clock, HookCompatibility, HookStatus, MinimalSessionRecord, ProcessIdentity,
    ProcessProvider, RawProcessInfo, SessionId, SessionLifecycleState, SessionSource, SessionTool,
};
use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::error::{SessionsError, SessionsResult};
use crate::registry::{atomic_write_bytes, CloseConfirmation, SessionRegistry};

const BACKUP_MANIFEST_VERSION: u32 = 1;
const REPO_CONFIG_DOT_DIRS: &[&str] = &[".claude", ".vscode", ".codex", ".cursor", ".orca"];
const REPO_ROOT_MARKERS: &[&str] = &[
    ".git",
    "Cargo.toml",
    "package.json",
    "pyproject.toml",
    "go.mod",
];

/// Builds the default hook compatibility status entries for supported AI coding tools.
pub fn default_hook_matrix() -> Vec<HookStatus> {
    let tools = [
        SessionTool::ClaudeCode,
        SessionTool::CodexCli,
        SessionTool::Orca,
        SessionTool::Antigravity,
        SessionTool::VsCodeCursor,
    ];

    tools
        .into_iter()
        .map(|tool| {
            let compatibility = tool.default_hook_compatibility();
            let detail = match compatibility {
                HookCompatibility::NativeVerified => "not configured".to_string(),
                HookCompatibility::WrapOrPassiveOnly => {
                    "uses `wrap` + passive scanning (no official stable native hooks)".to_string()
                }
                HookCompatibility::CustomCliHook => "custom CLI hook".to_string(),
            };
            HookStatus {
                tool,
                compatibility,
                installed: false,
                hook_path: None,
                last_heartbeat: None,
                detail,
            }
        })
        .collect()
}

/// Input metadata for fast `hook start` invocation (privacy-minimized).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookStartInput {
    pub tool: SessionTool,
    pub session_id: SessionId,
    pub identity: ProcessIdentity,
    pub cwd: Option<PathBuf>,
}

/// Input metadata for fast `hook stop` invocation (privacy-minimized).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookStopInput {
    pub tool: SessionTool,
    pub session_id: SessionId,
    pub identity: Option<ProcessIdentity>,
    pub cwd: Option<PathBuf>,
    pub unconfirmed: bool,
    pub live_descendants: Vec<ProcessIdentity>,
}

/// Outcome returned after processing `handle_hook_stop`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookStopOutcome {
    pub session: AiSession,
    pub event_detected_at: DateTime<Utc>,
    pub minimal_record: MinimalSessionRecord,
}

/// Hook event kind parsed from native tool stdin payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeHookEventKind {
    Start,
    Stop,
    UnconfirmedStop,
}

/// Privacy-minimized native hook event parsed from Claude Code or Codex CLI JSON payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeHookEvent {
    pub kind: NativeHookEventKind,
    pub tool: SessionTool,
    pub session_id: SessionId,
    pub identity: ProcessIdentity,
    pub cwd: Option<PathBuf>,
}

/// Parses a native Claude Code or Codex CLI JSON hook payload extracting ONLY minimal metadata.
///
/// Explicitly ignores `transcript_path`, `prompt`, `messages`, `chat_history`, and all
/// conversation fields without ever opening or reading external transcript files (Errata #12).
pub fn parse_native_hook_payload(
    tool: SessionTool,
    payload_json: &str,
    pid: u32,
    processes: Option<&dyn ProcessProvider>,
) -> SessionsResult<NativeHookEvent> {
    let value: serde_json::Value =
        serde_json::from_str(payload_json).map_err(|err| SessionsError::InvalidHookPayload {
            tool: tool.clone(),
            message: format!("malformed JSON payload: {err}"),
        })?;

    let obj = value
        .as_object()
        .ok_or_else(|| SessionsError::InvalidHookPayload {
            tool: tool.clone(),
            message: "hook payload must be a JSON object".to_string(),
        })?;

    let raw_session_id = obj
        .get("session_id")
        .or_else(|| obj.get("sessionId"))
        .or_else(|| obj.get("thread_id"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| SessionsError::InvalidHookPayload {
            tool: tool.clone(),
            message: "missing string `session_id` (or `thread_id`) field".to_string(),
        })?;

    let session_id = SessionId::parse(raw_session_id)?;

    let cwd = obj
        .get("cwd")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let event_name = obj
        .get("hook_event_name")
        .or_else(|| obj.get("event"))
        .or_else(|| obj.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("SessionStart")
        .to_ascii_lowercase();

    let timed_out = obj
        .get("timed_out")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let kind = if timed_out || event_name.contains("timeout") {
        NativeHookEventKind::UnconfirmedStop
    } else if event_name.contains("end") || event_name.contains("stop") {
        NativeHookEventKind::Stop
    } else {
        NativeHookEventKind::Start
    };

    let identity = resolve_pid_identity(pid, processes)?;

    Ok(NativeHookEvent {
        kind,
        tool,
        session_id,
        identity,
        cwd,
    })
}

/// Resolves a `ProcessIdentity` from a live PID via `ProcessProvider`, falling back to
/// `ProcessIdentity::unverified_pid` if unavailable.
pub fn resolve_pid_identity(
    pid: u32,
    processes: Option<&dyn ProcessProvider>,
) -> SessionsResult<ProcessIdentity> {
    if let Some(provider) = processes {
        if let Ok(list) = provider.list_processes() {
            if let Some(found) = list.into_iter().find(|p| p.identity.pid == pid) {
                return Ok(found.identity);
            }
        }
    }
    Ok(ProcessIdentity::unverified_pid(pid)?)
}

/// Fast `hook start` handler recording minimal metadata and activating the session in `SessionRegistry`.
pub fn handle_hook_start(
    registry: &mut SessionRegistry,
    clock: &dyn Clock,
    input: HookStartInput,
) -> SessionsResult<AiSession> {
    let now = clock.now_utc();
    let minimal = MinimalSessionRecord {
        tool: input.tool.clone(),
        session_id: input.session_id.clone(),
        identity: input.identity,
        cwd: input.cwd.clone(),
        timestamp: now,
    };

    let existing = registry.get(&input.session_id).cloned();
    let session = match existing {
        Some(mut prev) => {
            prev.tool = input.tool;
            prev.source = SessionSource::Hook;
            prev.state = SessionLifecycleState::Active;
            prev.root_identity = Some(input.identity);
            if input.cwd.is_some() {
                prev.workspace_root = input.cwd;
            }
            prev.ended_at = None;
            prev.last_seen_at = now;
            prev
        }
        None => AiSession {
            id: input.session_id,
            tool: input.tool,
            source: SessionSource::Hook,
            state: SessionLifecycleState::Active,
            root_identity: Some(input.identity),
            job_object_name: None,
            workspace_root: input.cwd,
            started_at: now,
            ended_at: None,
            last_seen_at: now,
            tracked_children: Vec::new(),
            associated_ports: Vec::new(),
        },
    };

    registry.record_minimal(minimal)?;
    registry.upsert_session(session.clone())?;
    registry.save()?;

    debug!(
        session_id = %session.id,
        tool = ?session.tool,
        pid = input.identity.pid,
        "hook start recorded"
    );

    Ok(session)
}

/// Fast `hook stop` handler setting `event_detected_at` and updating lifecycle state.
pub fn handle_hook_stop(
    registry: &mut SessionRegistry,
    clock: &dyn Clock,
    input: HookStopInput,
) -> SessionsResult<HookStopOutcome> {
    let now = clock.now_utc();
    let existing = registry.get(&input.session_id).cloned();

    let resolved_identity = match input.identity {
        Some(id) => id,
        None => existing
            .as_ref()
            .and_then(|s| s.root_identity)
            .unwrap_or(ProcessIdentity::unverified_pid(std::process::id())?),
    };

    let resolved_cwd = input
        .cwd
        .or_else(|| existing.as_ref().and_then(|s| s.workspace_root.clone()));

    let minimal = MinimalSessionRecord {
        tool: input.tool.clone(),
        session_id: input.session_id.clone(),
        identity: resolved_identity,
        cwd: resolved_cwd.clone(),
        timestamp: now,
    };

    let confirmation = if input.unconfirmed {
        CloseConfirmation::Unconfirmed
    } else {
        CloseConfirmation::Confirmed
    };

    if existing.is_some() {
        let _ = registry.reconcile_closure(
            &input.session_id,
            confirmation,
            input.live_descendants,
            now,
        )?;
    } else {
        let initial_state = match confirmation {
            CloseConfirmation::Unconfirmed => SessionLifecycleState::UnconfirmedClose,
            CloseConfirmation::Confirmed if input.live_descendants.is_empty() => {
                SessionLifecycleState::ClosedCleanly
            }
            CloseConfirmation::Confirmed => SessionLifecycleState::HasPendingRemnants,
        };
        let session = AiSession {
            id: input.session_id.clone(),
            tool: input.tool,
            source: SessionSource::Hook,
            state: initial_state,
            root_identity: input.identity,
            job_object_name: None,
            workspace_root: resolved_cwd,
            started_at: now,
            ended_at: Some(now),
            last_seen_at: now,
            tracked_children: if initial_state == SessionLifecycleState::ClosedCleanly {
                Vec::new()
            } else {
                input.live_descendants
            },
            associated_ports: Vec::new(),
        };
        registry.upsert_session(session)?;
    }

    registry.record_minimal(minimal.clone())?;
    registry.save()?;

    let updated =
        registry
            .get(&input.session_id)
            .cloned()
            .ok_or_else(|| SessionsError::SessionNotFound {
                session_id: input.session_id.clone(),
            })?;

    Ok(HookStopOutcome {
        session: updated,
        event_detected_at: now,
        minimal_record: minimal,
    })
}

/// Processes `hook stop` while probing `ProcessProvider` for any surviving descendants.
pub fn handle_hook_stop_with_processes(
    registry: &mut SessionRegistry,
    clock: &dyn Clock,
    processes: &dyn ProcessProvider,
    mut input: HookStopInput,
) -> SessionsResult<HookStopOutcome> {
    if let Ok(snapshot) = processes.list_processes() {
        let existing = registry.get(&input.session_id);
        let root_identity = input
            .identity
            .or_else(|| existing.and_then(|s| s.root_identity));
        let tracked_children = existing
            .map(|s| s.tracked_children.as_slice())
            .unwrap_or(&[]);

        let mut live = collect_live_descendants(&snapshot, root_identity, tracked_children);
        live.extend(input.live_descendants);
        input.live_descendants = live;
    }

    handle_hook_stop(registry, clock, input)
}

pub(crate) fn collect_live_descendants(
    snapshot: &[RawProcessInfo],
    root: Option<ProcessIdentity>,
    tracked_children: &[ProcessIdentity],
) -> Vec<ProcessIdentity> {
    let mut found = BTreeSet::new();

    if let Some(root_id) = root {
        let mut queue = vec![root_id];
        let mut visited_pids = HashSet::new();
        visited_pids.insert(root_id.pid);

        while let Some(parent) = queue.pop() {
            for proc in snapshot {
                if proc.parent_pid == Some(parent.pid)
                    && proc.identity != parent
                    && proc.identity.creation_time >= parent.creation_time
                    && visited_pids.insert(proc.identity.pid)
                {
                    found.insert(proc.identity);
                    queue.push(proc.identity);
                }
            }
        }
    }

    for child in tracked_children {
        if snapshot
            .iter()
            .any(|proc| child.matches_live(proc.identity.pid, proc.identity.creation_time))
        {
            found.insert(*child);
        }
    }

    found.into_iter().collect()
}

/// Exact preview of file modifications before installing a hook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookInstallPreview {
    pub tool: SessionTool,
    pub target_path: PathBuf,
    pub before_snippet: String,
    pub after_snippet: String,
    pub unified_diff: String,
    pub requires_repo_authorization: bool,
    pub already_installed: bool,
}

/// Result returned by [`HookInstaller::install`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookInstallOutcome {
    pub preview: HookInstallPreview,
    pub backup_path: Option<PathBuf>,
    pub modified: bool,
}

/// Result returned by [`HookInstaller::uninstall`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookUninstallOutcome {
    pub tool: SessionTool,
    pub target_path: PathBuf,
    pub restored_from_backup: Option<PathBuf>,
    pub existed_before: bool,
}

/// Report produced by [`HookInstaller::verify_hooks`] active round-trip self-test.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookVerificationReport {
    pub tool: SessionTool,
    pub compatibility: HookCompatibility,
    pub round_trip_ok: bool,
    pub persisted_start_verified: bool,
    pub persisted_stop_verified: bool,
    pub privacy_minimized: bool,
    pub config_hook_present: bool,
    pub elapsed_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BackupRecord {
    tool: SessionTool,
    target_path: PathBuf,
    backup_file: Option<PathBuf>,
    existed_before: bool,
    created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BackupManifest {
    version: u32,
    records: Vec<BackupRecord>,
}

impl Default for BackupManifest {
    fn default() -> Self {
        Self {
            version: BACKUP_MANIFEST_VERSION,
            records: Vec::new(),
        }
    }
}

/// Safe, reversible hook installer with diff preview, timestamped backups,
/// strict repository-directory protection, and active self-verification.
#[derive(Debug, Clone)]
pub struct HookInstaller {
    user_home: Option<PathBuf>,
    backup_dir: PathBuf,
    hook_command_binary: String,
}

impl HookInstaller {
    /// Creates a `HookInstaller` storing timestamped backups in `backup_dir`.
    pub fn new(backup_dir: impl Into<PathBuf>) -> Self {
        let user_home = env::var_os("USERPROFILE")
            .or_else(|| env::var_os("HOME"))
            .map(PathBuf::from);
        Self {
            user_home,
            backup_dir: backup_dir.into(),
            hook_command_binary: "easy-localhost".to_string(),
        }
    }

    /// Creates a `HookInstaller` using the default `%LOCALAPPDATA%\EasyLocalhost\hook-backups` folder.
    pub fn default_local_app_data() -> Self {
        let base = env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .or_else(|| env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("AppData\\Local")))
            .unwrap_or_else(env::temp_dir);
        Self::new(base.join("EasyLocalhost").join("hook-backups"))
    }

    /// Overrides the detected user home directory (useful for deterministic testing).
    pub fn with_user_home(mut self, user_home: impl Into<PathBuf>) -> Self {
        self.user_home = Some(user_home.into());
        self
    }

    /// Overrides the hook CLI binary name embedded in generated hook commands.
    pub fn with_hook_binary(mut self, binary: impl Into<String>) -> Self {
        self.hook_command_binary = binary.into();
        self
    }

    /// Resolves the default user-level hook config path for a supported tool.
    pub fn default_target_path(&self, tool: &SessionTool) -> SessionsResult<PathBuf> {
        ensure_hook_installable(tool)?;
        let home = self.user_home.clone().unwrap_or_else(env::temp_dir);

        let path = match tool {
            SessionTool::ClaudeCode => home.join(".claude").join("settings.json"),
            SessionTool::CodexCli => home.join(".codex").join("config.toml"),
            SessionTool::Custom(_) => home
                .join("Documents")
                .join("PowerShell")
                .join("Microsoft.PowerShell_profile.ps1"),
            SessionTool::Orca | SessionTool::Antigravity | SessionTool::VsCodeCursor => {
                return Err(SessionsError::UnsupportedNativeHook {
                    tool: tool.clone(),
                    compatibility: tool.default_hook_compatibility(),
                });
            }
        };
        Ok(path)
    }

    /// Builds a live hook matrix enriched with disk installation status and registry heartbeats.
    pub fn inspect_hook_matrix(&self, registry: Option<&SessionRegistry>) -> Vec<HookStatus> {
        default_hook_matrix()
            .into_iter()
            .map(|mut status| {
                let last_heartbeat = registry.and_then(|reg| {
                    reg.minimal_records()
                        .iter()
                        .rev()
                        .find(|r| r.tool == status.tool)
                        .map(|r| r.timestamp)
                });
                status.last_heartbeat = last_heartbeat;

                if status.compatibility == HookCompatibility::NativeVerified {
                    if let Ok(path) = self.default_target_path(&status.tool) {
                        status.hook_path = Some(path.clone());
                        if let Ok(content) = fs::read_to_string(&path) {
                            let installed = content_contains_easy_hook(
                                &status.tool,
                                &content,
                                &self.hook_command_binary,
                            );
                            status.installed = installed;
                            status.detail = if installed {
                                "hook configured".to_string()
                            } else {
                                "config present without EASY-LOCALHOST hook".to_string()
                            };
                        }
                    }
                }
                status
            })
            .collect()
    }

    /// Computes an exact diff preview without mutating any file on disk.
    pub fn preview_install(
        &self,
        tool: &SessionTool,
        target_path: Option<&Path>,
    ) -> SessionsResult<HookInstallPreview> {
        ensure_hook_installable(tool)?;
        let resolved_path = match target_path {
            Some(p) => p.to_path_buf(),
            None => self.default_target_path(tool)?,
        };

        let before_snippet = if resolved_path.exists() {
            fs::read_to_string(&resolved_path).map_err(|source| SessionsError::Io {
                path: resolved_path.clone(),
                source,
            })?
        } else {
            String::new()
        };

        let (after_snippet, already_installed) = render_updated_config(
            tool,
            &resolved_path,
            &before_snippet,
            &self.hook_command_binary,
        )?;

        let unified_diff = build_unified_diff(&resolved_path, &before_snippet, &after_snippet);
        let requires_repo_authorization =
            detect_repo_root(&resolved_path, self.user_home.as_deref()).is_some();

        Ok(HookInstallPreview {
            tool: tool.clone(),
            target_path: resolved_path,
            before_snippet,
            after_snippet,
            unified_diff,
            requires_repo_authorization,
            already_installed,
        })
    }

    /// Installs the hook safely after verifying repository protection and saving a timestamped backup.
    pub fn install(
        &self,
        tool: &SessionTool,
        target_path: Option<&Path>,
        allow_project_dir: Option<&Path>,
        clock: &dyn Clock,
    ) -> SessionsResult<HookInstallOutcome> {
        let preview = self.preview_install(tool, target_path)?;
        self.enforce_repo_guard(&preview.target_path, allow_project_dir)?;

        if preview.already_installed {
            return Ok(HookInstallOutcome {
                preview,
                backup_path: None,
                modified: false,
            });
        }

        let backup_path = self.create_timestamped_backup(
            tool,
            &preview.target_path,
            preview.target_path.exists(),
            clock.now_utc(),
        )?;

        atomic_write_bytes(&preview.target_path, preview.after_snippet.as_bytes())?;

        Ok(HookInstallOutcome {
            preview,
            backup_path,
            modified: true,
        })
    }

    /// Restores the exact original config file from its recorded backup (1-click uninstall).
    pub fn uninstall(
        &self,
        tool: &SessionTool,
        target_path: Option<&Path>,
    ) -> SessionsResult<HookUninstallOutcome> {
        ensure_hook_installable(tool)?;
        let resolved_path = match target_path {
            Some(p) => p.to_path_buf(),
            None => self.default_target_path(tool)?,
        };

        let mut manifest = self.load_manifest()?;
        let normalized_target = normalize_path_key(&resolved_path);
        let idx = manifest
            .records
            .iter()
            .rposition(|rec| {
                &rec.tool == tool && normalize_path_key(&rec.target_path) == normalized_target
            })
            .ok_or_else(|| SessionsError::BackupNotFound {
                tool: tool.clone(),
                target_path: resolved_path.clone(),
            })?;

        let record = manifest.records.remove(idx);
        if record.existed_before {
            let backup_file =
                record
                    .backup_file
                    .as_ref()
                    .ok_or_else(|| SessionsError::BackupNotFound {
                        tool: tool.clone(),
                        target_path: resolved_path.clone(),
                    })?;
            let original_bytes = fs::read(backup_file).map_err(|source| SessionsError::Io {
                path: backup_file.clone(),
                source,
            })?;
            atomic_write_bytes(&resolved_path, &original_bytes)?;
        } else if resolved_path.exists() {
            fs::remove_file(&resolved_path).map_err(|source| SessionsError::Io {
                path: resolved_path.clone(),
                source,
            })?;
        }

        self.save_manifest(&manifest)?;
        if let Some(backup_file) = &record.backup_file {
            let still_referenced = manifest
                .records
                .iter()
                .any(|r| r.backup_file.as_ref() == Some(backup_file));
            if !still_referenced && backup_file.exists() {
                let _ = fs::remove_file(backup_file);
            }
        }

        Ok(HookUninstallOutcome {
            tool: tool.clone(),
            target_path: resolved_path,
            restored_from_backup: record.backup_file,
            existed_before: record.existed_before,
        })
    }

    /// Runs an active controlled round-trip self-test against `verification_registry_path`.
    pub fn verify_hooks(
        &self,
        tool: &SessionTool,
        target_path: Option<&Path>,
        verification_registry_path: &Path,
        clock: &dyn Clock,
    ) -> SessionsResult<HookVerificationReport> {
        ensure_hook_installable(tool)?;
        let start_ms = clock.monotonic_ms();

        let config_hook_present = if let Some(path) = target_path {
            if !path.is_file() {
                return Err(SessionsError::HookVerificationFailed {
                    tool: tool.clone(),
                    reason: format!("hook config file '{}' does not exist", path.display()),
                });
            }
            let content = fs::read_to_string(path).map_err(|source| SessionsError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            if !content_contains_easy_hook(tool, &content, &self.hook_command_binary) {
                return Err(SessionsError::HookVerificationFailed {
                    tool: tool.clone(),
                    reason: format!(
                        "hook config '{}' does not contain configured EASY-LOCALHOST hook",
                        path.display()
                    ),
                });
            }
            true
        } else {
            false
        };

        let synthetic_id = SessionId::parse(format!(
            "verify-{}-{}",
            tool_cli_slug(tool),
            clock.now_utc().timestamp_millis()
        ))?;
        let synthetic_identity = ProcessIdentity::new(
            std::process::id().max(1),
            clock.now_utc().timestamp_nanos_opt().unwrap_or(1).max(1) as u64,
        )?;

        let mut registry = SessionRegistry::open(verification_registry_path)?;
        handle_hook_start(
            &mut registry,
            clock,
            HookStartInput {
                tool: tool.clone(),
                session_id: synthetic_id.clone(),
                identity: synthetic_identity,
                cwd: None,
            },
        )?;

        let reloaded_start = SessionRegistry::open(verification_registry_path)?;
        let persisted_start_verified = reloaded_start
            .get(&synthetic_id)
            .is_some_and(|s| s.state == SessionLifecycleState::Active)
            && reloaded_start
                .minimal_records()
                .iter()
                .any(|r| r.session_id == synthetic_id);

        let raw_json =
            fs::read_to_string(verification_registry_path).map_err(|source| SessionsError::Io {
                path: verification_registry_path.to_path_buf(),
                source,
            })?;
        let privacy_minimized = verify_no_sensitive_transcript_keys(&raw_json);

        let _ = handle_hook_stop(
            &mut registry,
            clock,
            HookStopInput {
                tool: tool.clone(),
                session_id: synthetic_id.clone(),
                identity: Some(synthetic_identity),
                cwd: None,
                unconfirmed: false,
                live_descendants: Vec::new(),
            },
        )?;

        let reloaded_stop = SessionRegistry::open(verification_registry_path)?;
        let persisted_stop_verified = reloaded_stop
            .get(&synthetic_id)
            .is_some_and(|s| s.state == SessionLifecycleState::ClosedCleanly);

        let _ = registry.remove_session(&synthetic_id);
        registry.save()?;

        let round_trip_ok =
            persisted_start_verified && persisted_stop_verified && privacy_minimized;
        if !round_trip_ok {
            return Err(SessionsError::HookVerificationFailed {
                tool: tool.clone(),
                reason: format!(
                    "start_verified={persisted_start_verified}, stop_verified={persisted_stop_verified}, privacy_minimized={privacy_minimized}"
                ),
            });
        }

        let elapsed_ms = clock.monotonic_ms().saturating_sub(start_ms);
        Ok(HookVerificationReport {
            tool: tool.clone(),
            compatibility: tool.default_hook_compatibility(),
            round_trip_ok,
            persisted_start_verified,
            persisted_stop_verified,
            privacy_minimized,
            config_hook_present,
            elapsed_ms,
            detail: "synthetic hook start/stop round-trip verified and cleaned up".to_string(),
        })
    }

    fn enforce_repo_guard(
        &self,
        target_path: &Path,
        allow_project_dir: Option<&Path>,
    ) -> SessionsResult<()> {
        let Some(repo_root) = detect_repo_root(target_path, self.user_home.as_deref()) else {
            return Ok(());
        };

        let Some(authorized) = allow_project_dir else {
            return Err(SessionsError::RepositoryProtectionBlocked {
                target_path: target_path.to_path_buf(),
                repo_root,
            });
        };

        let auth_norm = normalize_path_key(authorized);
        let repo_norm = normalize_path_key(&repo_root);
        let target_norm = normalize_path_key(target_path);
        let target_parent_norm = target_path.parent().map(normalize_path_key);

        let exact_authorized = auth_norm == repo_norm
            || auth_norm == target_norm
            || target_parent_norm.as_deref() == Some(auth_norm.as_str());

        if !exact_authorized {
            return Err(SessionsError::RepositoryProtectionBlocked {
                target_path: target_path.to_path_buf(),
                repo_root,
            });
        }

        Ok(())
    }

    fn manifest_path(&self) -> PathBuf {
        self.backup_dir.join("manifest.json")
    }

    fn load_manifest(&self) -> SessionsResult<BackupManifest> {
        let path = self.manifest_path();
        if !path.exists() {
            return Ok(BackupManifest::default());
        }
        let raw = fs::read_to_string(&path).map_err(|source| SessionsError::Io {
            path: path.clone(),
            source,
        })?;
        if raw.trim().is_empty() {
            return Ok(BackupManifest::default());
        }
        serde_json::from_str(&raw).map_err(|err| SessionsError::ConfigParse {
            path,
            message: format!("invalid backup manifest: {err}"),
        })
    }

    fn save_manifest(&self, manifest: &BackupManifest) -> SessionsResult<()> {
        let path = self.manifest_path();
        let data =
            serde_json::to_vec_pretty(manifest).map_err(|err| SessionsError::ConfigParse {
                path: path.clone(),
                message: format!("failed to serialize backup manifest: {err}"),
            })?;
        atomic_write_bytes(&path, &data)
    }

    fn create_timestamped_backup(
        &self,
        tool: &SessionTool,
        target_path: &Path,
        existed_before: bool,
        now: DateTime<Utc>,
    ) -> SessionsResult<Option<PathBuf>> {
        fs::create_dir_all(&self.backup_dir).map_err(|source| SessionsError::Io {
            path: self.backup_dir.clone(),
            source,
        })?;

        let backup_file = if existed_before {
            let bytes = fs::read(target_path).map_err(|source| SessionsError::Io {
                path: target_path.to_path_buf(),
                source,
            })?;
            let stem = target_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("config");
            let stamp = now.format("%Y%m%d-%H%M%S%3fZ");
            let slug = tool_cli_slug(tool);
            let backup_name = format!("{slug}.{stem}.{stamp}.bak");
            let backup_path = self.backup_dir.join(backup_name);
            atomic_write_bytes(&backup_path, &bytes)?;
            Some(backup_path)
        } else {
            None
        };

        let mut manifest = self.load_manifest()?;
        manifest.records.push(BackupRecord {
            tool: tool.clone(),
            target_path: target_path.to_path_buf(),
            backup_file: backup_file.clone(),
            existed_before,
            created_at: now,
        });
        self.save_manifest(&manifest)?;
        Ok(backup_file)
    }
}

fn ensure_hook_installable(tool: &SessionTool) -> SessionsResult<()> {
    let compat = tool.default_hook_compatibility();
    if compat == HookCompatibility::WrapOrPassiveOnly {
        return Err(SessionsError::UnsupportedNativeHook {
            tool: tool.clone(),
            compatibility: compat,
        });
    }
    Ok(())
}

fn tool_cli_slug(tool: &SessionTool) -> String {
    match tool {
        SessionTool::ClaudeCode => "claude".to_string(),
        SessionTool::CodexCli => "codex".to_string(),
        SessionTool::Orca => "orca".to_string(),
        SessionTool::Antigravity => "antigravity".to_string(),
        SessionTool::VsCodeCursor => "vscode-cursor".to_string(),
        SessionTool::Custom(name) => {
            let sanitized: String = name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c.to_ascii_lowercase()
                    } else {
                        '-'
                    }
                })
                .collect();
            if sanitized.is_empty() {
                "custom".to_string()
            } else {
                sanitized
            }
        }
    }
}

fn verify_no_sensitive_transcript_keys(raw_json: &str) -> bool {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_json) else {
        return false;
    };
    let forbidden_keys = [
        "prompt",
        "prompts",
        "transcript",
        "transcript_path",
        "chat_history",
        "messages",
        "conversation",
    ];
    !json_contains_any_key(&val, &forbidden_keys)
}

fn json_contains_any_key(value: &serde_json::Value, keys: &[&str]) -> bool {
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if keys.iter().any(|forbidden| *forbidden == lower) {
                    return true;
                }
                if json_contains_any_key(v, keys) {
                    return true;
                }
            }
            false
        }
        serde_json::Value::Array(items) => {
            items.iter().any(|item| json_contains_any_key(item, keys))
        }
        _ => false,
    }
}

fn detect_repo_root(target_path: &Path, user_home: Option<&Path>) -> Option<PathBuf> {
    let home_norm = user_home.map(normalize_path_key);
    let abs_target = absolutize_lexical(target_path);

    // 1. Protect repository-local tool directories (.claude/, .vscode/, .codex/, etc.)
    let mut accumulated = PathBuf::new();
    for component in abs_target.components() {
        if let Component::Normal(part) = component {
            if let Some(part_str) = part.to_str() {
                let lower = part_str.to_ascii_lowercase();
                if REPO_CONFIG_DOT_DIRS.contains(&lower.as_str()) {
                    let container_norm = normalize_path_key(&accumulated);
                    let is_user_home = home_norm.as_deref() == Some(container_norm.as_str());
                    if !is_user_home && !accumulated.as_os_str().is_empty() {
                        return Some(accumulated);
                    }
                }
            }
        }
        accumulated.push(component);
    }

    // 2. Protect any path situated beneath a repository root marker (.git, Cargo.toml, etc.)
    let mut cursor = abs_target.parent();
    while let Some(dir) = cursor {
        let dir_norm = normalize_path_key(dir);
        if home_norm.as_deref() == Some(dir_norm.as_str()) {
            break;
        }
        if REPO_ROOT_MARKERS
            .iter()
            .any(|marker| dir.join(marker).exists())
        {
            return Some(dir.to_path_buf());
        }
        cursor = dir.parent();
    }

    None
}

fn absolutize_lexical(path: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    normalize_lexical_components(&joined)
}

fn normalize_lexical_components(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(component);
                }
            }
            _ => out.push(component),
        }
    }
    out
}

fn normalize_path_key(path: &Path) -> String {
    let resolved = path
        .canonicalize()
        .unwrap_or_else(|_| absolutize_lexical(path));
    let raw = resolved.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    stripped
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn render_updated_config(
    tool: &SessionTool,
    target_path: &Path,
    before: &str,
    hook_binary: &str,
) -> SessionsResult<(String, bool)> {
    match tool {
        SessionTool::ClaudeCode => render_claude_settings_json(target_path, before, hook_binary),
        SessionTool::CodexCli => render_codex_config_toml(target_path, before, hook_binary),
        SessionTool::Custom(_) => Ok(render_powershell_profile(tool, before, hook_binary)),
        SessionTool::Orca | SessionTool::Antigravity | SessionTool::VsCodeCursor => {
            Err(SessionsError::UnsupportedNativeHook {
                tool: tool.clone(),
                compatibility: tool.default_hook_compatibility(),
            })
        }
    }
}

fn render_claude_settings_json(
    target_path: &Path,
    before: &str,
    hook_binary: &str,
) -> SessionsResult<(String, bool)> {
    let mut root: serde_json::Value = if before.trim().is_empty() {
        serde_json::json!({})
    } else {
        serde_json::from_str(before).map_err(|err| SessionsError::ConfigParse {
            path: target_path.to_path_buf(),
            message: format!("invalid Claude settings.json: {err}"),
        })?
    };

    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| SessionsError::ConfigParse {
            path: target_path.to_path_buf(),
            message: "Claude settings.json root must be a JSON object".to_string(),
        })?;

    let hooks_val = root_obj
        .entry("hooks")
        .or_insert_with(|| serde_json::json!({}));
    let hooks_obj = hooks_val
        .as_object_mut()
        .ok_or_else(|| SessionsError::ConfigParse {
            path: target_path.to_path_buf(),
            message: "`hooks` field in Claude settings.json must be an object".to_string(),
        })?;

    let shell_binary = if hook_binary == "easy-localhost" {
        hook_binary.to_string()
    } else {
        format!(
            "'{}'",
            hook_binary.replace('\\', "/").replace('\'', "'\"'\"'")
        )
    };
    let start_cmd = format!("{shell_binary} hook start --tool claude");
    let stop_cmd = format!("{shell_binary} hook stop --tool claude");

    let start_added = ensure_claude_hook_event(hooks_obj, "SessionStart", &start_cmd, target_path)?;
    let stop_added = ensure_claude_hook_event(hooks_obj, "SessionEnd", &stop_cmd, target_path)?;

    if !start_added && !stop_added {
        return Ok((before.to_string(), true));
    }

    let mut rendered =
        serde_json::to_string_pretty(&root).map_err(|err| SessionsError::ConfigParse {
            path: target_path.to_path_buf(),
            message: format!("failed to serialize Claude settings.json: {err}"),
        })?;
    rendered.push('\n');
    Ok((rendered, false))
}

fn ensure_claude_hook_event(
    hooks_obj: &mut serde_json::Map<String, serde_json::Value>,
    event_name: &str,
    command: &str,
    target_path: &Path,
) -> SessionsResult<bool> {
    let entries = hooks_obj
        .entry(event_name)
        .or_insert_with(|| serde_json::json!([]));
    let list = entries
        .as_array_mut()
        .ok_or_else(|| SessionsError::ConfigParse {
            path: target_path.to_path_buf(),
            message: format!("`hooks.{event_name}` must be an array"),
        })?;

    for handler in list
        .iter_mut()
        .filter_map(|entry| {
            entry
                .get_mut("hooks")
                .and_then(serde_json::Value::as_array_mut)
        })
        .flatten()
    {
        if handler.get("command").and_then(serde_json::Value::as_str) == Some(command) {
            return Ok(false);
        }
        if handler
            .get("statusMessage")
            .and_then(serde_json::Value::as_str)
            == Some(HOOK_STATUS_MESSAGE)
        {
            handler["command"] = serde_json::Value::String(command.into());
            return Ok(true);
        }
    }

    list.push(serde_json::json!({
        "hooks": [
            {
                "type": "command",
                "command": command,
                "statusMessage": HOOK_STATUS_MESSAGE
            }
        ]
    }));

    Ok(true)
}

fn render_codex_config_toml(
    target_path: &Path,
    before: &str,
    hook_binary: &str,
) -> SessionsResult<(String, bool)> {
    let mut table: toml::map::Map<String, toml::Value> = if before.trim().is_empty() {
        toml::map::Map::new()
    } else {
        toml::from_str(before).map_err(|err| SessionsError::ConfigParse {
            path: target_path.to_path_buf(),
            message: format!("invalid Codex config.toml: {err}"),
        })?
    };

    let hooks_entry = table
        .entry("hooks")
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    let hooks_table = hooks_entry
        .as_table_mut()
        .ok_or_else(|| SessionsError::ConfigParse {
            path: target_path.to_path_buf(),
            message: "`[hooks]` in Codex config.toml must be a table".to_string(),
        })?;

    if hook_binary.chars().any(char::is_control) {
        return Err(SessionsError::ConfigParse {
            path: target_path.to_path_buf(),
            message: "Codex hook executable path contains control characters".into(),
        });
    }
    let shell_binary = if hook_binary.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'/' | b'\\' | b'-' | b'_' | b'.')
    }) {
        hook_binary.to_string()
    } else {
        format!("& {}", powershell_literal(hook_binary))
    };
    let start_cmd = format!("{shell_binary} hook start --tool codex");
    let stop_cmd = format!("{shell_binary} hook stop --tool codex");

    let start_added = ensure_toml_hook_array(hooks_table, "SessionStart", &start_cmd, target_path)?;
    let stop_added = ensure_toml_hook_array(hooks_table, "SessionEnd", &stop_cmd, target_path)?;
    let legacy_start_removed = remove_legacy_codex_hook(hooks_table, "session_start", "start");
    let legacy_stop_removed = remove_legacy_codex_hook(hooks_table, "session_end", "stop");

    if !start_added && !stop_added && !legacy_start_removed && !legacy_stop_removed {
        return Ok((before.to_string(), true));
    }

    let rendered = toml::to_string_pretty(&table).map_err(|err| SessionsError::ConfigParse {
        path: target_path.to_path_buf(),
        message: format!("failed to serialize Codex config.toml: {err}"),
    })?;
    Ok((rendered, false))
}

fn ensure_toml_hook_array(
    hooks_table: &mut toml::map::Map<String, toml::Value>,
    key: &str,
    command: &str,
    target_path: &Path,
) -> SessionsResult<bool> {
    let entry = hooks_table
        .entry(key)
        .or_insert_with(|| toml::Value::Array(Vec::new()));
    let arr = entry
        .as_array_mut()
        .ok_or_else(|| SessionsError::ConfigParse {
            path: target_path.to_path_buf(),
            message: format!("`hooks.{key}` in Codex config.toml must be an array"),
        })?;

    for handler in arr
        .iter_mut()
        .filter_map(|group| group.get_mut("hooks").and_then(toml::Value::as_array_mut))
        .flatten()
        .filter_map(toml::Value::as_table_mut)
        .filter(|handler| handler.get("type").and_then(toml::Value::as_str) == Some("command"))
    {
        if handler.get("commandWindows").and_then(toml::Value::as_str) == Some(command) {
            return Ok(false);
        }
        if handler.get("statusMessage").and_then(toml::Value::as_str) == Some(HOOK_STATUS_MESSAGE) {
            handler.insert("commandWindows".into(), command.into());
            return Ok(true);
        }
    }

    let timeout = if key == "SessionEnd" { 3_i64 } else { 5_i64 };
    let handler = toml::Table::from_iter([
        ("type".into(), "command".into()),
        ("command".into(), "true".into()),
        ("commandWindows".into(), command.into()),
        ("statusMessage".into(), HOOK_STATUS_MESSAGE.into()),
        ("timeout".into(), timeout.into()),
    ]);
    let group = toml::Table::from_iter([(
        "hooks".into(),
        toml::Value::Array(vec![toml::Value::Table(handler)]),
    )]);
    arr.push(toml::Value::Table(group));
    Ok(true)
}

fn remove_legacy_codex_hook(
    hooks_table: &mut toml::map::Map<String, toml::Value>,
    key: &str,
    action: &str,
) -> bool {
    let Some(entries) = hooks_table.get_mut(key).and_then(toml::Value::as_array_mut) else {
        return false;
    };
    let suffix = format!(" hook {action} --tool codex");
    let before = entries.len();
    entries.retain(|entry| {
        entry.get("name").and_then(toml::Value::as_str) != Some("easy-localhost")
            || !entry
                .get("command")
                .and_then(toml::Value::as_str)
                .is_some_and(|command| command.ends_with(&suffix))
    });
    let changed = before != entries.len();
    if changed && entries.is_empty() {
        hooks_table.remove(key);
    }
    changed
}

const HOOK_STATUS_MESSAGE: &str = "Easy Localhost";

fn powershell_literal(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('\'');
    for ch in value.chars() {
        if matches!(ch, '\'' | '‘' | '’' | '‚' | '‛') {
            quoted.push(ch);
        }
        quoted.push(ch);
    }
    quoted.push('\'');
    quoted
}

fn render_powershell_profile(
    tool: &SessionTool,
    before: &str,
    hook_binary: &str,
) -> (String, bool) {
    let slug = tool_cli_slug(tool);
    let marker_start = format!("# >>> EASY-LOCALHOST HOOK START ({slug}) >>>");
    let marker_end = format!("# <<< EASY-LOCALHOST HOOK END ({slug}) <<<");

    if before.contains(&marker_start) && before.contains(&marker_end) {
        return (before.to_string(), true);
    }

    let shell_binary = powershell_literal(hook_binary);
    let block = format!(
        "{marker_start}\n\
function Invoke-EasyLocalhostHookStart {{ param([string]$SessionId) & {shell_binary} hook start --tool '{slug}' --session-id $SessionId --pid $PID --cwd (Get-Location).Path }}\n\
function Invoke-EasyLocalhostHookStop  {{ param([string]$SessionId) & {shell_binary} hook stop --tool '{slug}' --session-id $SessionId }}\n\
{marker_end}\n"
    );

    let mut out = before.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&block);
    (out, false)
}

fn content_contains_easy_hook(tool: &SessionTool, content: &str, hook_binary: &str) -> bool {
    let slug = tool_cli_slug(tool);
    match tool {
        SessionTool::ClaudeCode | SessionTool::CodexCli => {
            render_updated_config(tool, Path::new(""), content, hook_binary)
                .is_ok_and(|(_, already_installed)| already_installed)
        }
        SessionTool::Custom(_) => {
            content.contains(&format!("# >>> EASY-LOCALHOST HOOK START ({slug}) >>>"))
        }
        SessionTool::Orca | SessionTool::Antigravity | SessionTool::VsCodeCursor => false,
    }
}

/// Generates a readable unified diff between `before` and `after` text.
pub(crate) fn build_unified_diff(target_path: &Path, before: &str, after: &str) -> String {
    let display_path = target_path.to_string_lossy();
    if before == after {
        return format!("--- a/{display_path}\n+++ b/{display_path}\n(no changes)\n");
    }

    let old_lines: Vec<&str> = if before.is_empty() {
        Vec::new()
    } else {
        before.lines().collect()
    };
    let new_lines: Vec<&str> = if after.is_empty() {
        Vec::new()
    } else {
        after.lines().collect()
    };

    let ops = diff_lines_lcs(&old_lines, &new_lines);
    let mut out = format!("--- a/{display_path}\n+++ b/{display_path}\n");
    let old_len = old_lines.len();
    let new_len = new_lines.len();
    out.push_str(&format!(
        "@@ -{},{} +{},{} @@\n",
        if old_len == 0 { 0 } else { 1 },
        old_len,
        if new_len == 0 { 0 } else { 1 },
        new_len
    ));

    for op in ops {
        match op {
            DiffOp::Same(line) => {
                out.push(' ');
                out.push_str(line);
                out.push('\n');
            }
            DiffOp::Remove(line) => {
                out.push('-');
                out.push_str(line);
                out.push('\n');
            }
            DiffOp::Add(line) => {
                out.push('+');
                out.push_str(line);
                out.push('\n');
            }
        }
    }

    out
}

enum DiffOp<'a> {
    Same(&'a str),
    Remove(&'a str),
    Add(&'a str),
}

fn diff_lines_lcs<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<DiffOp<'a>> {
    // Guard against huge files inflating an O(N*M) DP matrix.
    if old.len().saturating_mul(new.len()) > 250_000 {
        let mut ops = Vec::with_capacity(old.len() + new.len());
        for line in old {
            ops.push(DiffOp::Remove(line));
        }
        for line in new {
            ops.push(DiffOp::Add(line));
        }
        return ops;
    }

    let n = old.len();
    let m = new.len();
    let mut dp = vec![vec![0usize; m + 1]; n + 1];

    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if old[i] == new[j] {
                1 + dp[i + 1][j + 1]
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    let mut ops = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if old[i] == new[j] {
            ops.push(DiffOp::Same(old[i]));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            ops.push(DiffOp::Remove(old[i]));
            i += 1;
        } else {
            ops.push(DiffOp::Add(new[j]));
            j += 1;
        }
    }
    while i < n {
        ops.push(DiffOp::Remove(old[i]));
        i += 1;
    }
    while j < m {
        ops.push(DiffOp::Add(new[j]));
        j += 1;
    }
    ops
}
