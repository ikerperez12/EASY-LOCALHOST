use std::path::PathBuf;

use clap::{Parser, Subcommand};
use easy_core::SessionTool;

use crate::error::{CliError, CliResult};

/// EASY-LOCALHOST v4.x CLI entrypoint.
#[derive(Debug, Parser)]
#[command(
    name = "easy-localhost",
    version,
    about = "EASY-LOCALHOST v4.x CLI, hook receiver, and JSON diagnostics tool"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,
}

/// Top-level CLI subcommands matching `docs/UI-UX-SPEC.md` Section 5 & `MASTER-ROADMAP.md` Section 8.3.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Live summary of localhost ports, AI sessions/orphans, and real system memory.
    Status {
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Discover localhost listeners, attribute project/monorepo roots, and run 3-layer health probes.
    Projects {
        #[command(subcommand)]
        command: ProjectsCommands,
    },
    /// Inspect process hierarchy and conservative orphan classifications.
    Processes {
        #[command(subcommand)]
        command: ProcessesCommands,
    },
    /// List, inspect, or safely terminate tracked AI/dev sessions.
    Sessions {
        #[command(subcommand)]
        command: SessionsCommands,
    },
    /// Launch a command in Managed Mode inside an anti-race Windows Job Object.
    Wrap {
        /// AI/dev tool label (`claude`, `codex`, `orca`, `antigravity`, `custom`, ...).
        #[arg(long)]
        tool: Option<String>,
        /// Explicit session identifier (defaults to a fresh UUID v4).
        #[arg(long, value_name = "ID")]
        session_id: Option<String>,
        /// Command and arguments to run inside the managed Job Object.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
    /// Safe hook installer, verifier, and fast low-latency `start`/`stop` endpoints.
    Hook {
        #[command(subcommand)]
        command: HookCommands,
    },
    /// Preview or safely close ONLY `ConfirmedOrphan` remnants (requires `--yes` unless `--dry-run`).
    Reap {
        /// Preview affected processes without terminating anything.
        #[arg(long)]
        dry_run: bool,
        /// Explicitly confirm destructive termination of `ConfirmedOrphan` remnants.
        #[arg(long)]
        yes: bool,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Post-session 3-block cleanup wizard ("Limpieza Post-Sesión") with 3 honest RAM metrics.
    Reset {
        /// Preview the 3 cleanup blocks without terminating or trimming any process.
        #[arg(long)]
        dry_run: bool,
        /// Include user-selected non-critical background apps (`BackgroundAppLevel::Selected`).
        #[arg(long)]
        include_apps: bool,
        /// Include manual selective Level 1 Smart Trim (`EmptyWorkingSet`) on idle non-protected processes.
        #[arg(long)]
        trim: bool,
        /// Request experimental Level 2 elevated system cache flush (opt-in only; disabled by default).
        #[arg(long)]
        level2_experimental: bool,
        /// Explicitly confirm execution of cleanup mutations.
        #[arg(long)]
        yes: bool,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Diagnose elevation (`asInvoker`), PEB/WOW64 access, hooks, Docker pipe, WSL2, rules, and allowlist.
    Doctor {
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Validate and print loaded declarative rule counts.
    Rules {
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Print CLI and workspace version.
    Version,
}

#[derive(Debug, Subcommand)]
pub enum ProjectsCommands {
    /// Scan localhost TCP ports, resolve project/monorepo roots, and probe 3-layer health.
    Scan {
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProcessesCommands {
    /// Render the live parent-child process tree with `ProcessIdentity` and orphan status.
    Tree {
        /// Show only evaluated orphan candidates (`ConfirmedOrphan`, `SuspectedOrphan`, `Protected`).
        #[arg(long)]
        orphans: bool,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum SessionsCommands {
    /// List active, closed, unconfirmed, and pending-remnant sessions.
    List {
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Inspect full technical details of a single session (privacy-minimized, sanitized CommandLine).
    Inspect {
        /// Session identifier (`1..=128` ASCII `[A-Za-z0-9_-]`).
        session_id: String,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Preview or safely terminate a session and its attributed descendants (3-step + 6-step tree close).
    Terminate {
        /// Session identifier (`1..=128` ASCII `[A-Za-z0-9_-]`).
        session_id: String,
        /// Preview affected processes without mutating anything.
        #[arg(long)]
        dry_run: bool,
        /// Explicitly confirm destructive termination.
        #[arg(long)]
        yes: bool,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum HookCommands {
    /// Preview or safely install hooks with timestamped backup and repository protection guard.
    Install {
        /// Target tool (`claude`, `codex`, `custom`, `custom:<name>`; `orca`/`antigravity` refused).
        #[arg(long)]
        tool: String,
        /// Show exact unified diff and target path without modifying files on disk.
        #[arg(long)]
        dry_run: bool,
        /// Explicit authorization for a repository-local directory when targeting `.claude/` or `.codex/`.
        #[arg(long, value_name = "PATH")]
        allow_project_dir: Option<PathBuf>,
        /// Optional explicit target config path override.
        #[arg(long, value_name = "PATH")]
        target: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Restore the original configuration file from its timestamped backup.
    Uninstall {
        /// Target tool (`claude`, `codex`, `custom`, `custom:<name>`).
        #[arg(long)]
        tool: String,
        /// Optional explicit target config path override.
        #[arg(long, value_name = "PATH")]
        target: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Run active cold round-trip hook self-verification and check hook installation status.
    Verify {
        /// Optional tool to verify (`claude`, `codex`, `custom`); verifies all compatible tools if omitted.
        #[arg(long)]
        tool: Option<String>,
        /// Optional explicit target config path override when verifying a specific tool.
        #[arg(long, value_name = "PATH")]
        target: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Fast session-start hook endpoint (minimal metadata only; supports native JSON on stdin).
    Start {
        /// Tool name (`claude`, `codex`, `custom`, ...).
        #[arg(long)]
        tool: String,
        /// Session identifier (optional when native hook JSON is supplied on stdin).
        #[arg(long)]
        session_id: Option<String>,
        /// Owning process PID.
        #[arg(long)]
        pid: Option<u32>,
        /// Workspace working directory.
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Fast session-stop hook endpoint (sets `event_detected_at`; supports native JSON on stdin).
    Stop {
        /// Tool name (`claude`, `codex`, `custom`, ...).
        #[arg(long)]
        tool: String,
        /// Session identifier (optional when native hook JSON is supplied on stdin).
        #[arg(long)]
        session_id: Option<String>,
        /// Owning process PID.
        #[arg(long)]
        pid: Option<u32>,
        /// Workspace working directory.
        #[arg(long)]
        cwd: Option<PathBuf>,
        /// Mark closure as unconfirmed (timeout / abrupt exit).
        #[arg(long)]
        unconfirmed: bool,
        /// Emit structured JSON output.
        #[arg(long)]
        json: bool,
    },
}

/// Parses a CLI `--tool` flag into [`SessionTool`], preserving `WrapOrPassiveOnly` tools
/// (`orca`, `antigravity`, `vscode-cursor`) so hook installers can refuse them strictly.
pub fn parse_session_tool(raw: &str) -> CliResult<SessionTool> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::InvalidInput(
            "--tool value cannot be empty".to_string(),
        ));
    }

    let lower = trimmed.to_ascii_lowercase();
    match lower.as_str() {
        "claude" | "claude-code" | "claudecode" => Ok(SessionTool::ClaudeCode),
        "codex" | "codex-cli" | "codexcli" => Ok(SessionTool::CodexCli),
        "orca" | "orca-agent" => Ok(SessionTool::Orca),
        "antigravity" => Ok(SessionTool::Antigravity),
        "vscode" | "cursor" | "vscode-cursor" | "vscode/cursor" => Ok(SessionTool::VsCodeCursor),
        "custom" => Ok(SessionTool::Custom("custom".to_string())),
        _ => {
            if let Some(rest) = trimmed.strip_prefix("custom:") {
                let name = rest.trim();
                if name.is_empty() {
                    return Err(CliError::InvalidInput(
                        "`custom:<name>` requires a non-empty custom hook name".to_string(),
                    ));
                }
                return Ok(SessionTool::Custom(name.to_string()));
            }
            Ok(SessionTool::Custom(trimmed.to_string()))
        }
    }
}
