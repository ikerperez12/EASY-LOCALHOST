use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use chrono::{DateTime, Utc};

use crate::errors::{EasyError, EasyResult};
use crate::identity::{ProcessIdentity, SessionId};
use crate::models::{
    ClosePlan, PortHealthProbe, ProcessMemoryMetrics, ProcessNode, Protocol, SmartTrimOutcome,
    SocketAddressKind, SystemMemoryMetrics, TreeCloseResult,
};
use crate::rules::{
    immutable_system_allowlist, load_embedded_ai_signatures, load_embedded_background_apps,
    parse_ai_signatures_toml, parse_background_apps_toml, AiSignaturesConfig, BackgroundAppsConfig,
    ImmutableSystemAllowlist,
};

/// Raw process snapshot produced by an OS adapter prior to domain classification.
///
/// PEB-derived fields (`command_line`, `command_args`, `cwd`, `env_vars`) are strictly
/// best-effort: when reading remote process PEB fails or is restricted, `peb_read_degraded`
/// MUST be set to `true` without blocking process enumeration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawProcessInfo {
    pub identity: ProcessIdentity,
    pub parent_pid: Option<u32>,
    pub windows_session_id: Option<u32>,
    pub name: String,
    pub exe_path: Option<PathBuf>,
    pub cwd: Option<PathBuf>,
    pub command_line: Option<String>,
    pub command_args: Vec<String>,
    pub env_vars: Vec<(String, String)>,
    pub peb_read_degraded: bool,
    pub has_top_level_hwnd: bool,
    pub in_own_process_group: bool,
    pub in_session_job: bool,
    pub memory: ProcessMemoryMetrics,
    pub is_accessible: bool,
}

/// Raw listening socket entry returned by OS networking adapters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawListeningSocket {
    pub protocol: Protocol,
    pub local_ip: String,
    pub port: u16,
    pub pid: u32,
    pub address_kind: SocketAddressKind,
}

/// Port forwarding mapping inspected from local Docker Desktop / daemon metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerPortMapping {
    pub container_id: String,
    pub container_name: String,
    pub compose_project: Option<String>,
    pub host_ip: String,
    pub host_port: u16,
    pub container_port: u16,
    pub protocol: Protocol,
}

/// Hexagonal boundary for enumerating processes, building trees, and safely closing trees.
pub trait ProcessProvider: Send + Sync {
    fn list_processes(&self) -> EasyResult<Vec<RawProcessInfo>>;

    /// Gets a single snapshot containing only processes whose PIDs were requested.
    fn list_processes_by_pid(&self, pids: &HashSet<u32>) -> EasyResult<Vec<RawProcessInfo>> {
        let mut processes = self.list_processes()?;
        processes.retain(|process| pids.contains(&process.identity.pid));
        Ok(processes)
    }

    fn get_process(&self, identity: ProcessIdentity) -> EasyResult<Option<RawProcessInfo>>;
    fn build_process_tree(&self, root: ProcessIdentity) -> EasyResult<Option<ProcessNode>>;
    fn execute_close_plan(
        &self,
        plan: &ClosePlan,
        allowlist: &ImmutableSystemAllowlist,
    ) -> EasyResult<TreeCloseResult>;
}

/// Hexagonal boundary for listening socket enumeration and local-only health probing.
pub trait NetworkProvider: Send + Sync {
    fn list_listening_sockets(&self) -> EasyResult<Vec<RawListeningSocket>>;
    fn probe_localhost_health(&self, port: u16, timeout_ms: u64) -> EasyResult<PortHealthProbe>;
}

/// Hexagonal boundary for Windows Job Object containment of wrapped AI sessions.
pub trait JobController: Send + Sync {
    fn assign_to_session_job(
        &self,
        session_id: &SessionId,
        identity: ProcessIdentity,
    ) -> EasyResult<String>;
    fn list_job_processes(&self, job_name: &str) -> EasyResult<Vec<ProcessIdentity>>;
    fn terminate_session_job(&self, job_name: &str) -> EasyResult<usize>;
}

/// Hexagonal boundary for system RAM metrics, per-process counters, and working-set trimming.
pub trait MemoryProvider: Send + Sync {
    fn system_memory_metrics(&self) -> EasyResult<SystemMemoryMetrics>;
    fn process_memory_metrics(
        &self,
        identity: ProcessIdentity,
    ) -> EasyResult<Option<ProcessMemoryMetrics>>;
    fn trim_working_set(
        &self,
        identity: ProcessIdentity,
        allowlist: &ImmutableSystemAllowlist,
    ) -> EasyResult<SmartTrimOutcome>;
}

/// Hexagonal boundary for optional read-only Docker Desktop container port attribution.
pub trait DockerClient: Send + Sync {
    fn is_available(&self) -> bool;
    fn list_port_mappings(&self) -> EasyResult<Vec<DockerPortMapping>>;
}

/// Deterministic time source abstraction for unit testing grace windows and audit logs.
pub trait Clock: Send + Sync {
    fn now_utc(&self) -> DateTime<Utc>;
    fn monotonic_ms(&self) -> u64;
}

/// Production wall-clock and monotonic timer implementation.
#[derive(Debug, Clone)]
pub struct SystemClock {
    started: Instant,
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemClock {
    /// Creates a `SystemClock` anchored at instantiation time for monotonic ticks.
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
        }
    }
}

impl Clock for SystemClock {
    fn now_utc(&self) -> DateTime<Utc> {
        Utc::now()
    }

    fn monotonic_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }
}

/// Hexagonal boundary for loading declarative AI signature and background app rules.
pub trait RuleLoader: Send + Sync {
    fn load_ai_signatures(&self) -> EasyResult<AiSignaturesConfig>;
    fn load_background_apps(&self) -> EasyResult<BackgroundAppsConfig>;
    fn immutable_allowlist(&self) -> EasyResult<ImmutableSystemAllowlist>;
}

/// Default rule loader combining embedded TOML defaults with optional disk overrides.
#[derive(Debug, Clone, Default)]
pub struct DefaultRuleLoader {
    rules_dir: Option<PathBuf>,
}

impl DefaultRuleLoader {
    /// Uses embedded clean-room rules only.
    pub fn embedded_only() -> Self {
        Self { rules_dir: None }
    }

    /// Reads overrides from `rules_dir` when present, falling back to embedded defaults.
    pub fn with_override_dir(rules_dir: impl Into<PathBuf>) -> Self {
        Self {
            rules_dir: Some(rules_dir.into()),
        }
    }

    fn read_override_file(&self, filename: &str) -> EasyResult<Option<(String, String)>> {
        let Some(dir) = &self.rules_dir else {
            return Ok(None);
        };
        let path = dir.join(filename);
        if !path.is_file() {
            return Ok(None);
        }
        let content = fs::read_to_string(&path).map_err(|source| EasyError::RuleIo {
            path: path.clone(),
            source,
        })?;
        Ok(Some((content, path.to_string_lossy().into_owned())))
    }
}

impl RuleLoader for DefaultRuleLoader {
    fn load_ai_signatures(&self) -> EasyResult<AiSignaturesConfig> {
        if let Some((content, source_name)) = self.read_override_file("ai-signatures.toml")? {
            return parse_ai_signatures_toml(&content, &source_name);
        }
        load_embedded_ai_signatures()
    }

    fn load_background_apps(&self) -> EasyResult<BackgroundAppsConfig> {
        if let Some((content, source_name)) = self.read_override_file("background-apps.toml")? {
            return parse_background_apps_toml(&content, &source_name);
        }
        load_embedded_background_apps()
    }

    fn immutable_allowlist(&self) -> EasyResult<ImmutableSystemAllowlist> {
        let config = self.load_background_apps()?;
        Ok(immutable_system_allowlist(&config))
    }
}
