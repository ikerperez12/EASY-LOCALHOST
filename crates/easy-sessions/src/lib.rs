#![forbid(unsafe_code)]
#![deny(unused_must_use)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! AI coding session lifecycle tracking, safe hook installation, multi-signal
//! fingerprinting, managed `wrap` sessions, and conservative orphan attribution.

pub mod error;
pub mod fingerprint;
pub mod hooks;
pub mod managed;
pub mod reaper;
pub mod registry;

pub use error::{SessionsError, SessionsResult};
pub use fingerprint::AiFingerprintEngine;
pub use hooks::{
    default_hook_matrix, handle_hook_start, handle_hook_stop, handle_hook_stop_with_processes,
    parse_native_hook_payload, resolve_pid_identity, HookInstallOutcome, HookInstallPreview,
    HookInstaller, HookStartInput, HookStopInput, HookStopOutcome, HookUninstallOutcome,
    HookVerificationReport, NativeHookEvent, NativeHookEventKind,
};
pub use managed::{ManagedCloseReport, ManagedSessionLauncher, ManagedSessionReport};
pub use reaper::{OrphanReaper, ReaperConfig};
pub use registry::{
    default_registry_path, is_valid_transition, CloseConfirmation, RegistryConfig, SessionRegistry,
};

#[cfg(test)]
mod tests;
