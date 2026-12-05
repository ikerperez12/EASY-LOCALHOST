#![forbid(unsafe_code)]
#![deny(unused_must_use)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use std::process::ExitCode;

use easy_core::{AppState, DefaultRuleLoader, EasyResult, RuleLoader, SystemClock};
use easy_monitor::build_baseline_snapshot;
use easy_ui::summarize_app_state;
use easy_windows::platform_capability;
use tracing::{error, info};

fn run_bootstrap() -> EasyResult<()> {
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

fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init();

    match run_bootstrap() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!(error = %err, "EASY-LOCALHOST failed to bootstrap");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_bootstrap_succeeds_with_embedded_rules() {
        assert!(run_bootstrap().is_ok());
    }
}
