#![forbid(unsafe_code)]
#![deny(unused_must_use)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Production CLI library for EASY-LOCALHOST v4.x (`easy-localhost.exe`).

pub mod cli;
pub mod commands;
pub mod context;
pub mod error;
pub mod format;

pub use cli::{parse_session_tool, Cli, Commands};
pub use commands::dispatch_cli;
pub use context::{CliEnvironment, CliExit, CliPaths, ProductionAdapters};
pub use error::{CliError, CliResult};

#[cfg(test)]
mod tests;
