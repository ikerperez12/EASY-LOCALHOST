#![forbid(unsafe_code)]
#![deny(unused_must_use)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use std::process::ExitCode;

use clap::Parser;
use easy_cli::{dispatch_cli, Cli, CliPaths, ProductionAdapters};

fn map_exit_code(code: u32) -> ExitCode {
    if code == 0 {
        return ExitCode::SUCCESS;
    }
    match u8::try_from(code) {
        Ok(small) => ExitCode::from(small),
        Err(_) => ExitCode::from(1),
    }
}

fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init();

    let cli = Cli::parse();
    let adapters = ProductionAdapters::new(CliPaths::from_env());
    let env = adapters.as_env();

    match dispatch_cli(cli, &env) {
        Ok(exit) => {
            if !exit.output.is_empty() {
                println!("{}", exit.output);
            }
            map_exit_code(exit.exit_code)
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
