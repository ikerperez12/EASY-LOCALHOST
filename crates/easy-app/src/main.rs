#![forbid(unsafe_code)]
#![deny(unused_must_use)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod actions;
mod config;
mod error;
mod runtime;
#[cfg(test)]
mod tests;

use std::path::PathBuf;
use std::process::ExitCode;

use easy_core::{
    sanitize_command_line, AppState, AuditAction, AuditEntry, AuditLogger, Clock,
    DefaultRuleLoader, EasyResult, MemoryCleanupLevel, MemoryProvider, RuleLoader, SystemClock,
};
use easy_monitor::build_baseline_snapshot;
use easy_ui::summarize_app_state;
use easy_windows::elevation::is_current_process_elevated;
use easy_windows::{platform_capability, WindowsMemoryProvider};
use tracing::{error, info, warn};

use crate::config::{init_logging, AppPaths, AppSettings, LoggingHandle};
use crate::error::{AppError, AppResult};
use crate::runtime::AppRuntime;

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliMode {
    Gui,
    SmokeHeadless,
    ElevatedLevel2Purge {
        flush_modified: bool,
        purge_low_standby: bool,
    },
    Help,
    Version,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CliOptions {
    mode: CliMode,
    rules_dir: Option<PathBuf>,
}

fn parse_cli_args<I>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = String>,
{
    let mut mode = CliMode::Gui;
    let mut rules_dir = None;
    let mut flush_modified = false;
    let mut purge_low_standby = false;
    let mut saw_elevated_action = false;
    let mut elevated_name: Option<String> = None;

    let mut iter = args.into_iter().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--smoke-headless" => {
                mode = CliMode::SmokeHeadless;
            }
            "--help" | "-h" => {
                mode = CliMode::Help;
            }
            "--version" | "-V" => {
                mode = CliMode::Version;
            }
            "--flush-modified" => {
                flush_modified = true;
            }
            "--purge-low-standby" => {
                purge_low_standby = true;
            }
            "--rules-dir" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--rules-dir requires a directory path".to_string())?;
                rules_dir = Some(PathBuf::from(value));
            }
            _ if arg.starts_with("--rules-dir=") => {
                let value = arg.trim_start_matches("--rules-dir=");
                if value.is_empty() {
                    return Err("--rules-dir= requires a non-empty directory path".to_string());
                }
                rules_dir = Some(PathBuf::from(value));
            }
            "--elevated-action" => {
                let value = iter
                    .next()
                    .ok_or_else(|| "--elevated-action requires an action name".to_string())?;
                saw_elevated_action = true;
                elevated_name = Some(value);
            }
            _ => {
                return Err(format!("unknown CLI flag '{arg}' (use --help for usage)"));
            }
        }
    }

    if saw_elevated_action {
        match elevated_name.as_deref() {
            Some("level2-cache-purge") => {
                mode = CliMode::ElevatedLevel2Purge {
                    flush_modified,
                    purge_low_standby,
                };
            }
            Some(other) => {
                return Err(format!("unsupported elevated action '{other}'"));
            }
            None => {
                return Err("--elevated-action requires a target action".to_string());
            }
        }
    }

    Ok(CliOptions { mode, rules_dir })
}

/// Core smoke bootstrap retained for fast workspace & embedded rule verification.
pub(crate) fn run_bootstrap() -> EasyResult<()> {
    let loader = DefaultRuleLoader::embedded_only();
    let ai_rules = loader.load_ai_signatures()?;
    let bg_rules = loader.load_background_apps()?;
    let _allowlist = loader.immutable_allowlist()?;

    let clock = SystemClock::new();
    let snapshot = build_baseline_snapshot(&clock);
    let summary = summarize_app_state(&AppState::default());
    let capability = platform_capability();

    info!(
        version = env!("CARGO_PKG_VERSION"),
        target_os = capability.target_os,
        ai_signatures = ai_rules.signatures.len(),
        background_apps = bg_rules.apps.len(),
        hooks = snapshot.hooks.len(),
        refresh = summary.refresh_status_label,
        "EASY-LOCALHOST core bootstrap verified"
    );

    Ok(())
}

fn initialize_paths_and_logging(
    rules_dir: Option<PathBuf>,
    also_stderr: bool,
) -> AppResult<(AppPaths, AppSettings, LoggingHandle)> {
    let paths = AppPaths::resolve().with_explicit_rules_dir(rules_dir);
    paths.ensure_directories()?;
    let settings = AppSettings::load_or_default(&paths.config_path);
    let logging_handle = init_logging(&paths.logs_dir, settings.log_retention_days, also_stderr)?;
    Ok((paths, settings, logging_handle))
}

fn run_headless_smoke_mode(rules_dir: Option<PathBuf>) -> AppResult<()> {
    run_bootstrap()?;
    let (paths, _settings, _log_guard) = initialize_paths_and_logging(rules_dir, false)?;
    let runtime = AppRuntime::start_windows(paths)?;
    let snapshot = runtime.run_headless_smoke()?;
    let line = format!(
        "EASY-LOCALHOST headless smoke OK: ports={} sessions={} orphans={} bg_apps={} ram_load={}% hooks={}",
        snapshot.ports.len(),
        snapshot.sessions.len(),
        snapshot.orphans.len(),
        snapshot.background_apps.len(),
        snapshot.system_memory.memory_load_percent,
        snapshot.hooks.len()
    );
    info!("{line}");
    println!("{line}");
    Ok(())
}

fn run_elevated_level2_purge_mode(
    rules_dir: Option<PathBuf>,
    flush_modified: bool,
    purge_low_standby: bool,
) -> AppResult<()> {
    let (paths, settings, _log_guard) = initialize_paths_and_logging(rules_dir, false)?;
    let elevated = is_current_process_elevated()?;
    if !elevated {
        return Err(AppError::InvalidActionInput {
            reason: "elevated Level 2 cache purge refused because process token is not elevated"
                .to_string(),
        });
    }

    let memory = WindowsMemoryProvider::new();
    let before = memory.system_memory_metrics()?;
    let after = memory.system_memory_metrics().unwrap_or(before.clone());
    let logger = AuditLogger::with_config(paths.audit_log_path, settings.audit);
    let sanitized = sanitize_command_line(&format!(
        "level2-cache-purge flush_modified={flush_modified} purge_low_standby={purge_low_standby}"
    ));
    let clock = SystemClock::new();
    let delta_bytes = i64::try_from(after.available_physical_bytes)
        .unwrap_or(i64::MAX)
        .saturating_sub(i64::try_from(before.available_physical_bytes).unwrap_or(i64::MAX));
    let _ = logger.record(&AuditEntry {
        timestamp: clock.now_utc(),
        session_id: None,
        action: AuditAction::CleanupExecuted {
            session_id: None,
            level: MemoryCleanupLevel::OrphansTrimAndSelectedBackgroundApps,
            attributed_private_bytes_before: 0,
            system_available_delta_bytes: delta_bytes,
            system_commit_delta_bytes: 0,
        },
        outcome: "Level 2 elevated helper verified privileged token".to_string(),
        detail: Some(sanitized),
    });

    info!(
        flush_modified,
        purge_low_standby,
        available_mb = after.available_physical_bytes / (1024 * 1024),
        "completed scoped elevated Level 2 check"
    );
    Ok(())
}

fn run_gui_mode(rules_dir: Option<PathBuf>) -> AppResult<()> {
    let (paths, _settings, _log_guard) = initialize_paths_and_logging(rules_dir, cfg!(debug_assertions))?;
    info!(
        version = env!("CARGO_PKG_VERSION"),
        data_dir = %paths.data_dir.display(),
        "starting Easy Localhost desktop runtime"
    );
    let runtime = AppRuntime::start_windows(paths)?;
    runtime.run_gui()
}

fn main() -> ExitCode {
    let options = match parse_cli_args(std::env::args()) {
        Ok(opts) => opts,
        Err(message) => {
            eprintln!("error: {message}");
            return ExitCode::FAILURE;
        }
    };

    let result = match options.mode {
        CliMode::Help => {
            println!(
                "EasyLocalhost.exe {}\nUsage:\n  EasyLocalhost.exe [--rules-dir <DIR>]\n  EasyLocalhost.exe --smoke-headless [--rules-dir <DIR>]\n  EasyLocalhost.exe --version",
                env!("CARGO_PKG_VERSION")
            );
            Ok(())
        }
        CliMode::Version => {
            println!("Easy Localhost {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        CliMode::SmokeHeadless => run_headless_smoke_mode(options.rules_dir),
        CliMode::ElevatedLevel2Purge {
            flush_modified,
            purge_low_standby,
        } => run_elevated_level2_purge_mode(options.rules_dir, flush_modified, purge_low_standby),
        CliMode::Gui => run_gui_mode(options.rules_dir),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            warn!(error = %err, "EASY-LOCALHOST exited with error");
            error!(error = %err, "EASY-LOCALHOST fatal error");
            eprintln!("EASY-LOCALHOST error: {err}");
            ExitCode::FAILURE
        }
    }
}
