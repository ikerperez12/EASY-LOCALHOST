use std::collections::HashMap;
use std::env;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use easy_core::{
    sanitize_command_line, AiSession, AuditAction, AuditEntry, JobController, MinimalSessionRecord,
    ProcessIdentity, SessionId, SessionLifecycleState, SessionSource, SessionTool,
};
use easy_sessions::ManagedSessionLauncher;
use easy_windows::{prepare_wrapped_process, WindowsJobController, WrappedSpawnRequest};

use crate::cli::parse_session_tool;
use crate::commands::common::{load_registry, record_audit};
use crate::context::{CliEnvironment, CliExit};
use crate::error::{CliError, CliResult};

/// Runs `easy-localhost wrap [--tool <name>] [--session-id <id>] -- <command...>`.
pub fn run(
    env: &CliEnvironment<'_>,
    tool_arg: Option<&str>,
    session_id_arg: Option<&str>,
    command: &[String],
) -> CliResult<CliExit> {
    if command.is_empty() {
        return Err(CliError::InvalidInput(
            "wrap requires a command after `--`".to_string(),
        ));
    }

    let session_id = match session_id_arg {
        Some(raw) => SessionId::parse(raw)?,
        None => SessionId::new_v4(),
    };
    let tool = match tool_arg {
        Some(raw) => parse_session_tool(raw)?,
        None => infer_tool_from_command(command),
    };

    let (program, args) = resolve_wrapped_command(command)?;
    let cwd = env::current_dir().ok();

    let mut req = WrappedSpawnRequest::new(session_id.clone(), &program, args);
    req.current_dir = cwd.clone();
    req.create_new_process_group = true;
    req.create_no_window = false;
    req.allow_passive_fallback_on_job_denied = true;

    let controller = WindowsJobController::new();
    let mut registry = load_registry(env.paths)?;
    let suspended = prepare_wrapped_process(&req).map_err(|err| CliError::WrappedLaunch {
        command: sanitize_command_line(&command.join(" ")),
        reason: err.to_string(),
    })?;

    let wrapped = suspended.register_and_resume(|wrapped| -> CliResult<()> {
        let job_adapter = PreAssignedJobController::new(
            &controller,
            session_id.clone(),
            wrapped.identity,
            wrapped.job_name.clone(),
        );
        let launcher = ManagedSessionLauncher::new(&job_adapter, env.processes, env.clock);

        if wrapped.job_assigned {
            launcher.start_wrapped_session(
                &mut registry,
                tool.clone(),
                wrapped.identity,
                cwd.clone(),
                Some(session_id.clone()),
            )?;
        } else {
            let now = env.clock.now_utc();
            let session = AiSession {
                id: session_id.clone(),
                tool: tool.clone(),
                source: SessionSource::WrapJob,
                state: SessionLifecycleState::Active,
                root_identity: Some(wrapped.identity),
                job_object_name: None,
                workspace_root: cwd.clone(),
                started_at: now,
                ended_at: None,
                last_seen_at: now,
                tracked_children: Vec::new(),
                associated_ports: Vec::new(),
            };
            registry.record_minimal(MinimalSessionRecord {
                tool: tool.clone(),
                session_id: session_id.clone(),
                identity: wrapped.identity,
                cwd: cwd.clone(),
                timestamp: now,
            })?;
            registry.upsert_session(session)?;
            registry.save()?;
        }

        record_audit(
            env.paths,
            &AuditEntry {
                timestamp: env.clock.now_utc(),
                session_id: Some(session_id.clone()),
                action: AuditAction::SessionStarted {
                    session_id: session_id.clone(),
                    tool: tool.clone(),
                    source: SessionSource::WrapJob,
                },
                outcome: format!(
                    "job_assigned={} passive_backup_required={}",
                    wrapped.job_assigned, wrapped.passive_backup_required
                ),
                detail: Some(sanitize_command_line(&command.join(" "))),
            },
        )?;
        Ok(())
    })?;

    let job_adapter = PreAssignedJobController::new(
        &controller,
        session_id.clone(),
        wrapped.identity,
        wrapped.job_name.clone(),
    );
    let launcher = ManagedSessionLauncher::new(&job_adapter, env.processes, env.clock);

    tracing::debug!(
        session_id = %session_id,
        pid = wrapped.identity.pid,
        job_assigned = wrapped.job_assigned,
        passive_reason = %wrapped.passive_backup_reason,
        "wrapped process launched"
    );

    let exit_code = loop {
        match wrapped.wait(250)? {
            Some(code) => break code,
            None => std::thread::yield_now(),
        }
    };

    // Passive fallback verification & Job cleanup after root exit.
    let close_report = launcher.close_session(&mut registry, &session_id)?;
    record_audit(
        env.paths,
        &AuditEntry {
            timestamp: env.clock.now_utc(),
            session_id: Some(session_id.clone()),
            action: AuditAction::SessionEnded {
                session_id,
                state: close_report.state,
            },
            outcome: format!(
                "exit_code={} job_terminated={} escaped_children={} degraded={}",
                exit_code,
                close_report.job_terminated_count,
                close_report.escaped_children.len(),
                close_report.verification_degraded
            ),
            detail: None,
        },
    )?;

    Ok(CliExit::with_code(String::new(), exit_code))
}

/// Bridges an already-assigned [`prepare_wrapped_process`] handle with [`ManagedSessionLauncher`]
/// without attempting a duplicate `AssignProcessToJobObject` call.
struct PreAssignedJobController<'a> {
    inner: &'a WindowsJobController,
    preassigned: Mutex<HashMap<(SessionId, ProcessIdentity), Option<String>>>,
}

impl<'a> PreAssignedJobController<'a> {
    fn new(
        inner: &'a WindowsJobController,
        session_id: SessionId,
        identity: ProcessIdentity,
        job_name: Option<String>,
    ) -> Self {
        let mut map = HashMap::new();
        map.insert((session_id, identity), job_name);
        Self {
            inner,
            preassigned: Mutex::new(map),
        }
    }
}

impl JobController for PreAssignedJobController<'_> {
    fn assign_to_session_job(
        &self,
        session_id: &SessionId,
        identity: ProcessIdentity,
    ) -> easy_core::EasyResult<String> {
        if let Ok(guard) = self.preassigned.lock() {
            if let Some(Some(job_name)) = guard.get(&(session_id.clone(), identity)) {
                return Ok(job_name.clone());
            }
        }
        self.inner.assign_to_session_job(session_id, identity)
    }

    fn list_job_processes(&self, job_name: &str) -> easy_core::EasyResult<Vec<ProcessIdentity>> {
        self.inner.list_job_processes(job_name)
    }

    fn terminate_session_job(&self, job_name: &str) -> easy_core::EasyResult<usize> {
        self.inner.terminate_session_job(job_name)
    }
}

/// Resolves `command[0]` to a concrete executable path for Win32 `CreateProcessW(lpApplicationName)`.
///
/// `.cmd` / `.bat` shims (common for `npm install -g` CLIs on Windows) are cleanly routed through `cmd.exe /c`.
pub fn resolve_wrapped_command(command: &[String]) -> CliResult<(PathBuf, Vec<String>)> {
    let raw_prog = command.first().map(|s| s.trim()).unwrap_or("");
    if raw_prog.is_empty() {
        return Err(CliError::InvalidInput(
            "wrapped command executable cannot be empty".to_string(),
        ));
    }

    let resolved = find_executable_on_windows(raw_prog).ok_or_else(|| CliError::WrappedLaunch {
        command: sanitize_command_line(raw_prog),
        reason: format!("executable '{raw_prog}' not found on PATH"),
    })?;

    let is_batch = resolved
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat"));

    if is_batch {
        let cmd_exe = find_executable_on_windows("cmd.exe")
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\cmd.exe"));
        let mut wrapped_args = Vec::with_capacity(command.len() + 1);
        wrapped_args.push("/c".to_string());
        wrapped_args.push(resolved.to_string_lossy().into_owned());
        wrapped_args.extend(command.iter().skip(1).cloned());
        Ok((cmd_exe, wrapped_args))
    } else {
        Ok((resolved, command.iter().skip(1).cloned().collect()))
    }
}

fn find_executable_on_windows(raw_prog: &str) -> Option<PathBuf> {
    let candidate = Path::new(raw_prog);
    let pathext = env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
    let extensions: Vec<String> = pathext
        .split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.trim_start_matches('.').to_ascii_lowercase())
        .collect();

    let has_dir_sep = raw_prog.contains('\\') || raw_prog.contains('/') || raw_prog.contains(':');
    if has_dir_sep {
        return resolve_in_dir_with_exts(candidate, &extensions);
    }

    let mut search_dirs: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = env::current_dir() {
        search_dirs.push(cwd);
    }
    if let Some(path_var) = env::var_os("PATH") {
        search_dirs.extend(env::split_paths(&path_var));
    }
    search_dirs.push(PathBuf::from(r"C:\Windows\System32"));

    for dir in search_dirs {
        let joined = dir.join(raw_prog);
        if let Some(found) = resolve_in_dir_with_exts(&joined, &extensions) {
            return Some(found);
        }
    }

    None
}

fn resolve_in_dir_with_exts(path: &Path, extensions: &[String]) -> Option<PathBuf> {
    if path.is_file() {
        return Some(path.to_path_buf());
    }
    if path.extension().is_none() {
        for ext in extensions {
            let mut with_ext = path.to_path_buf();
            with_ext.set_extension(ext);
            if with_ext.is_file() {
                return Some(with_ext);
            }
        }
    }
    None
}

/// Infers a [`SessionTool`] label from command line tokens when `--tool` is omitted.
pub fn infer_tool_from_command(command: &[String]) -> SessionTool {
    let first_stem = command
        .first()
        .and_then(|s| Path::new(s).file_stem())
        .and_then(|s| s.to_str())
        .unwrap_or("custom")
        .to_ascii_lowercase();

    let joined_lower = command.join(" ").to_ascii_lowercase();
    if first_stem == "claude" || joined_lower.contains("@anthropic-ai/claude-code") {
        SessionTool::ClaudeCode
    } else if first_stem == "codex" || joined_lower.contains("@openai/codex") {
        SessionTool::CodexCli
    } else if first_stem == "orca" || joined_lower.contains("orca-agent") {
        SessionTool::Orca
    } else if first_stem == "antigravity" || joined_lower.contains("antigravity") {
        SessionTool::Antigravity
    } else if first_stem == "code" || first_stem == "cursor" {
        SessionTool::VsCodeCursor
    } else {
        SessionTool::Custom(first_stem)
    }
}
