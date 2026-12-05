#![forbid(unsafe_code)]
#![deny(unused_must_use)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Core domain models, identity primitives, declarative rules, audit logger,
//! and Hexagonal Dependency-Inversion traits for EASY-LOCALHOST v4.x.

pub mod audit;
pub mod errors;
pub mod identity;
pub mod models;
pub mod ports;
pub mod rules;

pub use audit::{sanitize_command_line, AuditAction, AuditConfig, AuditEntry, AuditLogger};
pub use errors::{EasyError, EasyResult};
pub use identity::{ProcessIdentity, SessionId};
pub use models::*;
pub use ports::{
    Clock, DefaultRuleLoader, DockerClient, DockerPortMapping, JobController, MemoryProvider,
    NetworkProvider, ProcessProvider, RawListeningSocket, RawProcessInfo, RuleLoader, SystemClock,
};
pub use rules::{
    evaluate_ai_signature_match, immutable_system_allowlist, is_generic_executable,
    load_embedded_ai_signatures, load_embedded_background_apps, parse_ai_signatures_toml,
    parse_background_apps_toml, validate_ai_signatures, validate_background_apps,
    AiSignatureRule, AiSignaturesConfig, BackgroundAppRule, BackgroundAppsConfig,
    ImmutableSystemAllowlist, ProcessFingerprintContext, SystemAllowlistConfig,
    DEFAULT_AI_SIGNATURES_TOML, DEFAULT_BACKGROUND_APPS_TOML, GENERIC_RUNTIME_EXECUTABLES,
    HARDCODED_SYSTEM_ALLOWLIST_EXES, HARDCODED_SYSTEM_ALLOWLIST_PATHS,
};
