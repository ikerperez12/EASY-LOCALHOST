use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};

use easy_core::{ProcessIdentity, ProcessProvider, SessionId, SessionTool};
use easy_sessions::{
    handle_hook_start, handle_hook_stop, parse_native_hook_payload, HookInstallOutcome,
    HookInstallPreview, HookInstaller, HookStartInput, HookStopInput, HookStopOutcome,
    HookUninstallOutcome, HookVerificationReport, NativeHookEventKind, SessionRegistry,
};
use serde::Serialize;

use crate::cli::{parse_session_tool, HookCommands};
use crate::commands::common::load_registry;
use crate::context::{CliEnvironment, CliExit};
use crate::error::{CliError, CliResult};
use crate::format::{format_hook_compat, format_tool, to_json_pretty};

const MAX_HOOK_STDIN_BYTES: usize = 256 * 1024;

#[derive(Debug, Serialize)]
struct HookVerifyAllReport {
    all_ok: bool,
    reports: Vec<HookVerificationReport>,
    hook_matrix: Vec<easy_core::HookStatus>,
}

/// Dispatches `easy-localhost hook ...` subcommands.
pub fn run(command: HookCommands, env: &CliEnvironment<'_>) -> CliResult<CliExit> {
    match command {
        HookCommands::Install {
            tool,
            dry_run,
            allow_project_dir,
            target,
            json,
        } => run_install(
            env,
            &tool,
            dry_run,
            allow_project_dir.as_deref(),
            target.as_deref(),
            json,
        ),
        HookCommands::Uninstall { tool, target, json } => {
            run_uninstall(env, &tool, target.as_deref(), json)
        }
        HookCommands::Verify { tool, target, json } => {
            run_verify(env, tool.as_deref(), target.as_deref(), json)
        }
        HookCommands::Start {
            tool,
            session_id,
            pid,
            cwd,
            json,
        } => {
            let stdin_payload = read_optional_piped_stdin()?;
            run_hook_start_with_stdin(
                env,
                &tool,
                session_id.as_deref(),
                pid,
                cwd,
                stdin_payload.as_deref(),
                json,
            )
        }
        HookCommands::Stop {
            tool,
            session_id,
            pid,
            cwd,
            unconfirmed,
            json,
        } => {
            let stdin_payload = read_optional_piped_stdin()?;
            run_hook_stop_with_stdin(
                env,
                &tool,
                session_id.as_deref(),
                pid,
                cwd,
                unconfirmed,
                stdin_payload.as_deref(),
                json,
            )
        }
    }
}

fn run_install(
    env: &CliEnvironment<'_>,
    raw_tool: &str,
    dry_run: bool,
    allow_project_dir: Option<&Path>,
    target: Option<&Path>,
    json: bool,
) -> CliResult<CliExit> {
    let tool = parse_session_tool(raw_tool)?;
    let installer = env.paths.hook_installer();

    if dry_run {
        let preview = installer.preview_install(&tool, target)?;
        if json {
            return CliExit::ok(to_json_pretty(
                &preview,
                "serializing hook install preview",
            )?);
        }
        return CliExit::ok(render_install_preview(&preview));
    }

    let outcome = installer.install(&tool, target, allow_project_dir, env.clock)?;
    if json {
        return CliExit::ok(to_json_pretty(
            &outcome,
            "serializing hook install outcome",
        )?);
    }
    CliExit::ok(render_install_outcome(&outcome))
}

fn run_uninstall(
    env: &CliEnvironment<'_>,
    raw_tool: &str,
    target: Option<&Path>,
    json: bool,
) -> CliResult<CliExit> {
    let tool = parse_session_tool(raw_tool)?;
    let installer = env.paths.hook_installer();
    let outcome = installer.uninstall(&tool, target)?;

    if json {
        return CliExit::ok(to_json_pretty(
            &outcome,
            "serializing hook uninstall outcome",
        )?);
    }
    CliExit::ok(render_uninstall_outcome(&outcome))
}

fn run_verify(
    env: &CliEnvironment<'_>,
    raw_tool: Option<&str>,
    explicit_target: Option<&Path>,
    json: bool,
) -> CliResult<CliExit> {
    let installer = env.paths.hook_installer();
    let verify_dir = env.paths.hook_backup_dir.join("verify-tmp");
    std::fs::create_dir_all(&verify_dir)?;
    let verify_reg_path = verify_dir.join(format!("verify-{}.json", std::process::id()));

    let outcome = if let Some(raw) = raw_tool {
        let tool = parse_session_tool(raw)?;
        let target_to_check = resolve_verify_target(&installer, &tool, explicit_target)?;
        let report = installer.verify_hooks(
            &tool,
            target_to_check.as_deref(),
            &verify_reg_path,
            env.clock,
        );
        cleanup_verify_file(&verify_reg_path);
        let report = report?;
        if json {
            CliExit::ok(to_json_pretty(
                &report,
                "serializing hook verification report",
            )?)
        } else {
            CliExit::ok(render_verify_single(&report))
        }
    } else {
        let registry = load_registry(env.paths).ok();
        let hook_matrix = installer.inspect_hook_matrix(registry.as_ref());
        let tools_to_verify = [
            SessionTool::ClaudeCode,
            SessionTool::CodexCli,
            SessionTool::Custom("custom".to_string()),
        ];

        let mut reports = Vec::with_capacity(tools_to_verify.len());
        for tool in &tools_to_verify {
            let target_to_check = resolve_verify_target(&installer, tool, None)?;
            match installer.verify_hooks(
                tool,
                target_to_check.as_deref(),
                &verify_reg_path,
                env.clock,
            ) {
                Ok(r) => reports.push(r),
                Err(err) => {
                    cleanup_verify_file(&verify_reg_path);
                    return Err(err.into());
                }
            }
        }
        cleanup_verify_file(&verify_reg_path);

        let all_ok = reports
            .iter()
            .all(|r| r.round_trip_ok && r.privacy_minimized);
        let payload = HookVerifyAllReport {
            all_ok,
            reports,
            hook_matrix,
        };
        if json {
            CliExit::ok(to_json_pretty(
                &payload,
                "serializing hook verification matrix",
            )?)
        } else {
            CliExit::ok(render_verify_all(&payload))
        }
    };

    outcome
}

fn resolve_verify_target(
    installer: &HookInstaller,
    tool: &SessionTool,
    explicit_target: Option<&Path>,
) -> CliResult<Option<PathBuf>> {
    if let Some(explicit) = explicit_target {
        return Ok(Some(explicit.to_path_buf()));
    }
    let default_path = installer.default_target_path(tool)?;
    if default_path.is_file() {
        Ok(Some(default_path))
    } else {
        Ok(None)
    }
}

fn cleanup_verify_file(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// Fast `hook start` handler (also testable directly with explicit optional stdin JSON payload).
pub fn run_hook_start_with_stdin(
    env: &CliEnvironment<'_>,
    raw_tool: &str,
    session_id_arg: Option<&str>,
    pid_arg: Option<u32>,
    cwd_arg: Option<PathBuf>,
    stdin_payload: Option<&str>,
    json: bool,
) -> CliResult<CliExit> {
    let tool = parse_session_tool(raw_tool)?;

    let parsed_stdin = match stdin_payload.map(str::trim).filter(|s| !s.is_empty()) {
        Some(payload) => Some(parse_native_hook_payload(
            tool.clone(),
            payload,
            pid_arg.unwrap_or_else(std::process::id),
            None,
        )?),
        None => None,
    };

    let session_id = match session_id_arg {
        Some(raw) => SessionId::parse(raw)?,
        None => parsed_stdin
            .as_ref()
            .map(|ev| ev.session_id.clone())
            .ok_or_else(|| {
                CliError::InvalidInput(
                    "hook start requires `--session-id <id>` or native JSON payload on stdin"
                        .to_string(),
                )
            })?,
    };

    let native =
        parsed_stdin.is_some() && matches!(tool, SessionTool::ClaudeCode | SessionTool::CodexCli);
    let identity = resolve_fast_start_identity(env.processes, pid_arg, native.then_some(&tool))?;
    let cwd = cwd_arg.or_else(|| parsed_stdin.and_then(|ev| ev.cwd));

    let mut registry = SessionRegistry::open(&env.paths.registry_path)?;
    let session = handle_hook_start(
        &mut registry,
        env.clock,
        HookStartInput {
            tool,
            session_id,
            identity,
            cwd,
        },
    )?;

    if json {
        return CliExit::ok(to_json_pretty(&session, "serializing hook start session")?);
    }
    if native {
        return CliExit::ok("{}");
    }

    CliExit::ok(format!(
        "hook start ok: session={} state={:?} pid={}",
        session.id, session.state, identity.pid
    ))
}

/// Fast `hook stop` handler (also testable directly with explicit optional stdin JSON payload).
#[allow(clippy::too_many_arguments)]
pub fn run_hook_stop_with_stdin(
    env: &CliEnvironment<'_>,
    raw_tool: &str,
    session_id_arg: Option<&str>,
    pid_arg: Option<u32>,
    cwd_arg: Option<PathBuf>,
    unconfirmed_flag: bool,
    stdin_payload: Option<&str>,
    json: bool,
) -> CliResult<CliExit> {
    let tool = parse_session_tool(raw_tool)?;

    let parsed_stdin = match stdin_payload.map(str::trim).filter(|s| !s.is_empty()) {
        Some(payload) => Some(parse_native_hook_payload(
            tool.clone(),
            payload,
            pid_arg.unwrap_or_else(std::process::id),
            None,
        )?),
        None => None,
    };

    let session_id = match session_id_arg {
        Some(raw) => SessionId::parse(raw)?,
        None => parsed_stdin
            .as_ref()
            .map(|ev| ev.session_id.clone())
            .ok_or_else(|| {
                CliError::InvalidInput(
                    "hook stop requires `--session-id <id>` or native JSON payload on stdin"
                        .to_string(),
                )
            })?,
    };

    let native =
        parsed_stdin.is_some() && matches!(tool, SessionTool::ClaudeCode | SessionTool::CodexCli);
    let unconfirmed = unconfirmed_flag
        || parsed_stdin
            .as_ref()
            .is_some_and(|ev| ev.kind == NativeHookEventKind::UnconfirmedStop);
    let cwd = cwd_arg.or_else(|| parsed_stdin.and_then(|ev| ev.cwd));

    let mut registry = SessionRegistry::open(&env.paths.registry_path)?;
    let identity = match pid_arg {
        Some(pid) => Some(resolve_single_pid_fast(env.processes, pid)?),
        None => registry.get(&session_id).and_then(|s| s.root_identity),
    };

    // Fast targeted check ONLY on already-tracked children (avoids full 300-process OS scan).
    let live_descendants = match registry.get(&session_id) {
        Some(existing) if !existing.tracked_children.is_empty() => existing
            .tracked_children
            .iter()
            .copied()
            .filter(|child| {
                env.processes
                    .get_process(*child)
                    .ok()
                    .flatten()
                    .is_some_and(|live| {
                        child.matches_live(live.identity.pid, live.identity.creation_time)
                    })
            })
            .collect(),
        _ => Vec::new(),
    };

    let outcome: HookStopOutcome = handle_hook_stop(
        &mut registry,
        env.clock,
        HookStopInput {
            tool,
            session_id,
            identity,
            cwd,
            unconfirmed,
            live_descendants,
        },
    )?;

    if json {
        return CliExit::ok(to_json_pretty(&outcome, "serializing hook stop outcome")?);
    }
    if native {
        return CliExit::ok("{}");
    }

    CliExit::ok(format!(
        "hook stop ok: session={} state={:?} event_detected_at={}",
        outcome.session.id,
        outcome.session.state,
        outcome.event_detected_at.to_rfc3339()
    ))
}

fn resolve_fast_start_identity(
    processes: &dyn ProcessProvider,
    pid_arg: Option<u32>,
    native_tool: Option<&SessionTool>,
) -> CliResult<ProcessIdentity> {
    if let Some(pid) = pid_arg {
        return resolve_single_pid_fast(processes, pid);
    }

    let self_pid = std::process::id().max(1);
    if let Some(tool) = native_tool {
        let exe = if *tool == SessionTool::ClaudeCode {
            "claude.exe"
        } else {
            "codex.exe"
        };
        let fallback = ProcessIdentity::unverified_pid(self_pid)?;
        let Ok(Some(mut node)) = processes.get_process(fallback) else {
            return Ok(fallback);
        };
        for _ in 0..6 {
            let Some(parent) = node
                .parent_pid
                .filter(|&pid| pid != 0 && pid != node.identity.pid)
            else {
                break;
            };
            let parent = ProcessIdentity::unverified_pid(parent)?;
            let Ok(Some(next)) = processes.get_process(parent) else {
                break;
            };
            if !next.identity.is_verified()
                || !node.identity.is_verified()
                || next.identity.creation_time > node.identity.creation_time
            {
                break;
            }
            if next.name.eq_ignore_ascii_case(exe) {
                return Ok(next.identity);
            }
            node = next;
        }
        return Ok(fallback);
    }
    if let Ok(unverified_self) = ProcessIdentity::unverified_pid(self_pid) {
        if let Ok(Some(self_info)) = processes.get_process(unverified_self) {
            if let Some(ppid) = self_info.parent_pid.filter(|&p| p > 0) {
                return resolve_single_pid_fast(processes, ppid);
            }
            return Ok(self_info.identity);
        }
    }
    Ok(ProcessIdentity::unverified_pid(self_pid)?)
}

fn resolve_single_pid_fast(
    processes: &dyn ProcessProvider,
    pid: u32,
) -> CliResult<ProcessIdentity> {
    let unverified = ProcessIdentity::unverified_pid(pid)?;
    if let Ok(Some(live)) = processes.get_process(unverified) {
        return Ok(live.identity);
    }
    Ok(unverified)
}

fn read_optional_piped_stdin() -> CliResult<Option<String>> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Ok(None);
    }
    let mut buffer = Vec::new();
    let mut handle = stdin.take(MAX_HOOK_STDIN_BYTES as u64);
    handle.read_to_end(&mut buffer)?;
    if buffer.is_empty() {
        return Ok(None);
    }
    let text = String::from_utf8_lossy(&buffer).into_owned();
    Ok(Some(text))
}

fn render_install_preview(preview: &HookInstallPreview) -> String {
    let mut lines = vec![
        format!(
            "Hook Install [DRY-RUN PREVIEW] -> {}",
            format_tool(&preview.tool)
        ),
        format!("Target: {}", preview.target_path.display()),
        format!("Already Installed: {}", preview.already_installed),
        format!(
            "Requires Explicit Repo Authorization (--allow-project-dir): {}",
            preview.requires_repo_authorization
        ),
        String::new(),
        preview.unified_diff.clone(),
    ];
    if preview.requires_repo_authorization {
        lines.push(
            "Warning: Target lies inside a repository; installation requires `--allow-project-dir <repo-root>`."
                .to_string(),
        );
    }
    lines.join("\n")
}

fn render_install_outcome(outcome: &HookInstallOutcome) -> String {
    let mut lines = vec![
        format!("Hook Installed -> {}", format_tool(&outcome.preview.tool)),
        format!("Target: {}", outcome.preview.target_path.display()),
        format!("Modified: {}", outcome.modified),
    ];
    if let Some(backup) = &outcome.backup_path {
        lines.push(format!("Backup: {}", backup.display()));
    }
    lines.push(String::new());
    lines.push(outcome.preview.unified_diff.clone());
    lines.join("\n")
}

fn render_uninstall_outcome(outcome: &HookUninstallOutcome) -> String {
    let mut lines = vec![
        format!("Hook Uninstalled -> {}", format_tool(&outcome.tool)),
        format!("Target: {}", outcome.target_path.display()),
        format!("Existed Before Install: {}", outcome.existed_before),
    ];
    if let Some(backup) = &outcome.restored_from_backup {
        lines.push(format!("Restored From Backup: {}", backup.display()));
    } else {
        lines.push("Action: Removed newly created hook config file.".to_string());
    }
    lines.join("\n")
}

fn render_verify_single(report: &HookVerificationReport) -> String {
    format!(
        "Hook Verify [{} | {}]: round_trip_ok={} start={} stop={} privacy_minimized={} config_present={} ({} ms)\nDetail: {}",
        format_tool(&report.tool),
        format_hook_compat(report.compatibility),
        report.round_trip_ok,
        report.persisted_start_verified,
        report.persisted_stop_verified,
        report.privacy_minimized,
        report.config_hook_present,
        report.elapsed_ms,
        report.detail
    )
}

fn render_verify_all(payload: &HookVerifyAllReport) -> String {
    let mut lines = vec![format!(
        "Hook Verification Matrix: all_ok={}",
        payload.all_ok
    )];
    for report in &payload.reports {
        lines.push(format!("  - {}", render_verify_single(report)));
    }
    lines.push(String::new());
    lines.push("Tool Compatibility Matrix:".to_string());
    for entry in &payload.hook_matrix {
        lines.push(format!(
            "  - {:<16} [{}] installed={} — {}",
            format_tool(&entry.tool),
            format_hook_compat(entry.compatibility),
            entry.installed,
            entry.detail
        ));
    }
    lines.join("\n")
}
