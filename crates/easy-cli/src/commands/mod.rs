pub mod cleanup;
pub mod common;
pub mod doctor;
pub mod hook;
pub mod processes;
pub mod projects;
pub mod sessions;
pub mod status;
pub mod wrap;

use easy_windows::platform_capability;
use serde::Serialize;

use crate::cli::{Cli, Commands};
use crate::context::{CliEnvironment, CliExit};
use crate::error::CliResult;
use crate::format::to_json_pretty;

/// Executes a parsed [`Cli`] command against the injected [`CliEnvironment`].
pub fn dispatch_cli(cli: Cli, env: &CliEnvironment<'_>) -> CliResult<CliExit> {
    match cli.command.unwrap_or(Commands::Status { json: false }) {
        Commands::Status { json } => status::run(env, json),
        Commands::Projects { command } => projects::run(command, env),
        Commands::Processes { command } => processes::run(command, env),
        Commands::Sessions { command } => sessions::run(command, env),
        Commands::Wrap {
            tool,
            session_id,
            command,
        } => wrap::run(env, tool.as_deref(), session_id.as_deref(), &command),
        Commands::Hook { command } => hook::run(command, env),
        Commands::Reap { dry_run, yes, json } => cleanup::run_reap(env, dry_run, yes, json),
        Commands::Reset {
            dry_run,
            include_apps,
            trim,
            level2_experimental,
            yes,
            json,
        } => cleanup::run_reset(
            env,
            cleanup::ResetOptions {
                dry_run,
                include_apps,
                trim,
                level2_experimental,
                yes,
                json,
            },
        ),
        Commands::Doctor { json } => doctor::run(env, json),
        Commands::Rules { json } => run_rules(env, json),
        Commands::Version => CliExit::ok(format!("easy-localhost {}", env!("CARGO_PKG_VERSION"))),
    }
}

#[derive(Debug, Serialize)]
struct RulesSummary {
    target_os: &'static str,
    win32_adapter_ready: bool,
    ai_signatures: usize,
    background_apps: usize,
    protected_exes: usize,
    protected_path_prefixes: usize,
    rules_override_dir: Option<String>,
}

fn run_rules(env: &CliEnvironment<'_>, json: bool) -> CliResult<CliExit> {
    let ai = env.rules.load_ai_signatures()?;
    let bg = env.rules.load_background_apps()?;
    let allowlist = env.rules.immutable_allowlist()?;
    let cap = platform_capability();

    if json {
        let payload = RulesSummary {
            target_os: cap.target_os,
            win32_adapter_ready: cap.win32_adapter_ready,
            ai_signatures: ai.signatures.len(),
            background_apps: bg.apps.len(),
            protected_exes: allowlist.protected_executables().len(),
            protected_path_prefixes: allowlist.protected_path_prefixes().len(),
            rules_override_dir: env
                .paths
                .rules_dir
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
        };
        return CliExit::ok(to_json_pretty(&payload, "serializing rules summary")?);
    }

    CliExit::ok(format!(
        "os={} ai_signatures={} background_apps={} protected_exes={}",
        cap.target_os,
        ai.signatures.len(),
        bg.apps.len(),
        allowlist.protected_executables().len()
    ))
}
