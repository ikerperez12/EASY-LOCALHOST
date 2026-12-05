#![forbid(unsafe_code)]
#![deny(unused_must_use)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use easy_core::{DefaultRuleLoader, EasyResult, RuleLoader, SystemClock};
use easy_monitor::build_baseline_snapshot;
use easy_windows::platform_capability;

#[derive(Debug, Parser)]
#[command(
    name = "easy-localhost",
    version,
    about = "EASY-LOCALHOST v4.x CLI and diagnostics tool"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Emit baseline JSON monitor status (hooks, platform readiness, rules summary).
    Status,
    /// Validate and print loaded declarative rule counts.
    Rules,
    /// Print CLI and workspace version.
    Version,
}

fn run_cli(cli: Cli) -> EasyResult<String> {
    let loader = DefaultRuleLoader::embedded_only();
    match cli.command.unwrap_or(Commands::Status) {
        Commands::Status => {
            let clock = SystemClock::new();
            let snapshot = build_baseline_snapshot(&clock);
            serde_json::to_string_pretty(&snapshot).map_err(|source| {
                easy_core::EasyError::Serialization {
                    context: "serializing CLI status snapshot".to_string(),
                    source,
                }
            })
        }
        Commands::Rules => {
            let ai = loader.load_ai_signatures()?;
            let bg = loader.load_background_apps()?;
            let allowlist = loader.immutable_allowlist()?;
            let cap = platform_capability();
            Ok(format!(
                "os={} ai_signatures={} background_apps={} protected_exes={}",
                cap.target_os,
                ai.signatures.len(),
                bg.apps.len(),
                allowlist.protected_executables().len()
            ))
        }
        Commands::Version => Ok(format!("easy-localhost {}", env!("CARGO_PKG_VERSION"))),
    }
}

fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init();

    let cli = Cli::parse();
    match run_cli(cli) {
        Ok(output) => {
            println!("{output}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_and_executes_rules_and_status_commands() {
        let rules_out = run_cli(Cli {
            command: Some(Commands::Rules),
        })
        .unwrap();
        assert!(rules_out.contains("ai_signatures=12"));
        assert!(rules_out.contains("background_apps=13"));

        let status_out = run_cli(Cli {
            command: Some(Commands::Status),
        })
        .unwrap();
        assert!(status_out.contains("\"hooks\""));
    }
}
