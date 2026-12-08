use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::identity::{ProcessIdentity, SessionId};
use crate::rules::is_shared_listener_process;

/// Default graceful close wait window in milliseconds (within 1.5s-3.0s).
pub const DEFAULT_GRACEFUL_WAIT_MS: u64 = 2_000;

/// Transport protocol for a monitored local socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    #[default]
    Tcp,
    Udp,
}

/// Classification of the bound local socket address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SocketAddressKind {
    LoopbackV4,
    LoopbackV6,
    WildcardV4,
    WildcardV6,
    #[default]
    Other,
}

impl SocketAddressKind {
    /// Classifies an IP address string into a localhost-monitoring category.
    pub fn from_ip(ip: &str) -> Self {
        match ip.trim() {
            "127.0.0.1" => Self::LoopbackV4,
            "::1" => Self::LoopbackV6,
            "0.0.0.0" => Self::WildcardV4,
            "::" | "[::]" => Self::WildcardV6,
            _ => Self::Other,
        }
    }

    /// Returns `true` for loopback and wildcard bind-all addresses tracked by EASY-LOCALHOST.
    pub fn is_localhost_scope(self) -> bool {
        matches!(
            self,
            Self::LoopbackV4 | Self::LoopbackV6 | Self::WildcardV4 | Self::WildcardV6
        )
    }
}

/// Origin environment hosting a listening localhost socket.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ListenerOrigin {
    #[default]
    Native,
    Wsl2Relay,
    DockerContainer {
        container_name: Option<String>,
        compose_project: Option<String>,
    },
}

/// HTTP probe method used when testing a listening port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpProbeMethod {
    Head,
    GetFallback,
}

/// Layer 2 HTTP response classification independent from TCP reachability.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HttpResponseKind {
    Success {
        status_code: u16,
        method: HttpProbeMethod,
    },
    ClientOrServerError {
        status_code: u16,
        method: HttpProbeMethod,
    },
    AbruptDisconnectAfterTcp,
    NonHttpResponse,
    TimedOut,
    #[default]
    NotProbed,
}

/// Layer 3 semantic application health classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AppHealthStatus {
    Healthy,
    Degraded,
    NonHttpListener,
    Unreachable,
    #[default]
    Unknown,
}

/// Three-layer localhost health probe result separating TCP, HTTP, and application health.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub struct PortHealthProbe {
    pub tcp_available: bool,
    pub http_response: HttpResponseKind,
    pub app_status: AppHealthStatus,
    pub fallback_used: bool,
}

impl PortHealthProbe {
    /// Returns `true` when an initial `HEAD` probe should fall back to `GET`.
    ///
    /// Covers `405 Method Not Allowed`, `501 Not Implemented`, `400 Bad Request`,
    /// `403 Forbidden`, or abrupt disconnects right after TCP handshake.
    pub fn should_fallback_to_get(status_code: Option<u16>, abrupt_disconnect: bool) -> bool {
        abrupt_disconnect || matches!(status_code, Some(400 | 403 | 405 | 501))
    }

    /// Maps the detailed three-layer probe to the summary `HealthStatus` enum.
    pub fn to_health_status(&self) -> HealthStatus {
        if !self.tcp_available {
            return match self.http_response {
                HttpResponseKind::TimedOut => HealthStatus::NoResponseTimeout,
                _ => HealthStatus::Unknown,
            };
        }
        match self.http_response {
            HttpResponseKind::Success { status_code, .. } => HealthStatus::HttpOk(status_code),
            HttpResponseKind::ClientOrServerError { status_code, .. } => {
                HealthStatus::HttpError(status_code)
            }
            HttpResponseKind::TimedOut => HealthStatus::NoResponseTimeout,
            HttpResponseKind::NonHttpResponse | HttpResponseKind::AbruptDisconnectAfterTcp => {
                HealthStatus::TcpOpenNonHttp
            }
            HttpResponseKind::NotProbed => HealthStatus::Unknown,
        }
    }
}

/// Summary health status for a monitored localhost port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(tag = "kind", content = "status_code", rename_all = "snake_case")]
pub enum HealthStatus {
    HttpOk(u16),
    HttpError(u16),
    TcpOpenNonHttp,
    NoResponseTimeout,
    #[default]
    Unknown,
}

impl HealthStatus {
    /// Converts to v3.0.4-compatible `PortStatus` classification.
    pub fn to_port_status(self) -> PortStatus {
        match self {
            Self::HttpOk(_) | Self::HttpError(_) => PortStatus::Active,
            Self::TcpOpenNonHttp => PortStatus::Listening,
            Self::NoResponseTimeout => PortStatus::Zombie,
            Self::Unknown => PortStatus::Unknown,
        }
    }

    /// Extracts the HTTP status code when an HTTP response was received.
    pub fn http_status_code(self) -> Option<u16> {
        match self {
            Self::HttpOk(code) | Self::HttpError(code) => Some(code),
            _ => None,
        }
    }
}

/// v3.0.4-compatible status classification for UI parity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PortStatus {
    Active,
    Listening,
    Zombie,
    #[default]
    Unknown,
}

/// Confidence level assigned to project root resolution.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum ProjectConfidence {
    #[default]
    None,
    Low,
    Medium,
    High,
}

/// Individual piece of local filesystem or process evidence used to match a project.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProjectEvidence {
    pub source: String,
    pub matched_path: PathBuf,
    pub marker: Option<String>,
    pub detail: String,
}

/// Resolved project ownership metadata for a process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectMatch {
    pub project_name: String,
    pub project_root: PathBuf,
    pub monorepo_package: Option<String>,
    pub confidence: ProjectConfidence,
    pub evidence: Vec<ProjectEvidence>,
}

/// Monitored localhost port and owning process metadata (v3.0.4 parity + v4.x extensions).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortInfo {
    pub port: u16,
    pub identity: ProcessIdentity,
    pub process_name: String,
    pub exe_path: String,
    pub cwd: String,
    pub project_name: String,
    pub project_root: String,
    pub status: PortStatus,
    pub health: HealthStatus,
    pub probe: PortHealthProbe,
    pub protocol: Protocol,
    pub address_kind: SocketAddressKind,
    pub command_line: Option<String>,
    pub command_args: Vec<String>,
    pub http_status_code: Option<u16>,
    pub origin: ListenerOrigin,
    pub project_confidence: ProjectConfidence,
    pub project_evidence: Vec<ProjectEvidence>,
    pub monorepo_package: Option<String>,
    pub peb_read_degraded: bool,
}

impl PortInfo {
    /// Creates a minimal `PortInfo` with sensible defaults for new v4 fields.
    pub fn new(
        port: u16,
        identity: ProcessIdentity,
        process_name: impl Into<String>,
        status: PortStatus,
    ) -> Self {
        Self {
            port,
            identity,
            process_name: process_name.into(),
            exe_path: String::new(),
            cwd: String::new(),
            project_name: String::new(),
            project_root: String::new(),
            status,
            health: HealthStatus::Unknown,
            probe: PortHealthProbe::default(),
            protocol: Protocol::Tcp,
            address_kind: SocketAddressKind::LoopbackV4,
            command_line: None,
            command_args: Vec::new(),
            http_status_code: None,
            origin: ListenerOrigin::Native,
            project_confidence: ProjectConfidence::None,
            project_evidence: Vec::new(),
            monorepo_package: None,
            peb_read_degraded: false,
        }
    }

    /// Returns the OS PID for parity with v3.0.4.
    pub fn pid(&self) -> u32 {
        self.identity.pid
    }

    /// Returns the localhost URL (`http://localhost:{port}`).
    pub fn url(&self) -> String {
        format!("http://localhost:{}", self.port)
    }

    /// Returns the best available display name for this port's project.
    pub fn display_name(&self) -> &str {
        if !self.project_name.is_empty() && self.project_name != "Unknown" {
            &self.project_name
        } else {
            &self.process_name
        }
    }

    /// Returns whether the listener is reached through shared Docker or WSL infrastructure.
    pub fn is_forwarded(&self) -> bool {
        !matches!(self.origin, ListenerOrigin::Native)
            || is_shared_listener_process(&self.process_name)
            || Path::new(&self.exe_path)
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(is_shared_listener_process)
    }

    /// Returns the best available local path for project folder actions.
    pub fn launch_path(&self) -> &str {
        if self.is_forwarded() {
            ""
        } else if !self.project_root.is_empty() {
            &self.project_root
        } else if !self.cwd.is_empty() {
            &self.cwd
        } else {
            &self.exe_path
        }
    }

    /// Returns the first existing local file referenced by `command_args[1..]`.
    pub fn command_file_path(&self) -> Option<PathBuf> {
        self.command_file_path_with(|candidate| candidate.is_file())
    }

    /// Pure version of [`PortInfo::command_file_path`] allowing deterministic testing without disk I/O.
    pub fn command_file_path_with<F>(&self, is_file: F) -> Option<PathBuf>
    where
        F: Fn(&Path) -> bool,
    {
        for raw_arg in self.command_args.iter().skip(1) {
            if raw_arg.is_empty() || raw_arg.starts_with('-') {
                continue;
            }
            let cleaned = raw_arg.trim_matches('"');
            if cleaned.is_empty() {
                continue;
            }
            let raw_path = Path::new(cleaned);
            if is_file(raw_path) {
                return Some(normalize_lexical_path(raw_path));
            }
            if !self.cwd.is_empty() && !raw_path.is_absolute() {
                let joined = Path::new(&self.cwd).join(raw_path);
                if is_file(&joined) {
                    return Some(normalize_lexical_path(&joined));
                }
            }
        }
        None
    }

    /// Returns the most precise path to show in the UI.
    pub fn source_display_path(&self) -> String {
        if let Some(script_path) = self.command_file_path() {
            return script_path.to_string_lossy().into_owned();
        }
        self.launch_path().to_string()
    }

    /// Returns a command-line preview string when available.
    pub fn command_preview(&self) -> String {
        if let Some(cmd) = &self.command_line {
            if !cmd.is_empty() {
                return cmd.clone();
            }
        }
        if !self.command_args.is_empty() {
            return self.command_args.join(" ");
        }
        String::new()
    }

    /// Applies resolved project match metadata to this port entry.
    pub fn apply_project_match(&mut self, matched: ProjectMatch) {
        self.project_name = matched.project_name;
        self.project_root = matched.project_root.to_string_lossy().into_owned();
        self.monorepo_package = matched.monorepo_package;
        self.project_confidence = matched.confidence;
        self.project_evidence = matched.evidence;
    }

    /// Applies three-layer health probe results and keeps `health`, `status`, and `http_status_code` synced.
    pub fn apply_health_probe(&mut self, probe: PortHealthProbe) {
        let health = probe.to_health_status();
        self.status = health.to_port_status();
        self.http_status_code = health.http_status_code();
        self.health = health;
        self.probe = probe;
    }
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !normalized.pop() {
                    normalized.push(component);
                }
            }
            _ => normalized.push(component),
        }
    }
    normalized
}

/// Available UI refresh cadence modes matching v3.0.4 behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RefreshMode {
    #[default]
    Auto,
    Fixed10s,
    Fixed5s,
    Manual,
}

impl RefreshMode {
    /// Default Auto refresh interval while the desktop window is visible.
    pub const AUTO_INTERVAL_MS: u64 = 7_000;

    /// Cycles through the supported refresh modes in UI order: Auto -> 10s -> 5s -> Manual -> Auto.
    pub fn next(self) -> Self {
        match self {
            Self::Auto => Self::Fixed10s,
            Self::Fixed10s => Self::Fixed5s,
            Self::Fixed5s => Self::Manual,
            Self::Manual => Self::Auto,
        }
    }

    /// Returns the effective refresh interval in milliseconds (`None` for Manual).
    pub fn interval_ms(self) -> Option<u64> {
        match self {
            Self::Auto => Some(Self::AUTO_INTERVAL_MS),
            Self::Fixed10s => Some(10_000),
            Self::Fixed5s => Some(5_000),
            Self::Manual => None,
        }
    }

    /// Returns the button label displayed in the header control.
    pub fn button_label(self) -> &'static str {
        match self {
            Self::Auto => "Refresh: Auto",
            Self::Fixed10s => "Refresh: 10s",
            Self::Fixed5s => "Refresh: 5s",
            Self::Manual => "Refresh: Manual",
        }
    }

    /// Returns the compact status label displayed in footer/summary areas.
    pub fn status_label(self) -> &'static str {
        match self {
            Self::Auto => "Auto (7s)",
            Self::Fixed10s => "10s",
            Self::Fixed5s => "5s",
            Self::Manual => "Manual",
        }
    }
}

/// Presentation density/vocabulary mode for the desktop UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UiMode {
    #[default]
    Human,
    Technical,
}

/// Top-level interactive UI state preserving v3.0.4 collapsed-by-default group behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppState {
    pub ports: Vec<PortInfo>,
    pub last_scan_time: Option<DateTime<Utc>>,
    pub refresh_mode: RefreshMode,
    pub ui_mode: UiMode,
    pub is_scanning: bool,
    pub always_on_top: bool,
    pub total_scans: u64,
    pub expanded_groups: BTreeSet<String>,
    pub known_groups: BTreeSet<String>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            ports: Vec::new(),
            last_scan_time: None,
            refresh_mode: RefreshMode::Auto,
            ui_mode: UiMode::Human,
            is_scanning: false,
            always_on_top: true,
            total_scans: 0,
            expanded_groups: BTreeSet::new(),
            known_groups: BTreeSet::new(),
        }
    }
}

impl AppState {
    /// Returns the active interval in milliseconds, if automatic refresh is enabled.
    pub fn scan_interval_ms(&self) -> Option<u64> {
        self.refresh_mode.interval_ms()
    }

    /// Returns the header button text for the active refresh mode.
    pub fn refresh_button_text(&self) -> &'static str {
        self.refresh_mode.button_label()
    }

    /// Returns the compact footer/status text for the active refresh mode.
    pub fn refresh_status_text(&self) -> &'static str {
        self.refresh_mode.status_label()
    }
}

/// Returns up to `limit` compact port chips (`":3000"`) for collapsed folder summaries.
pub fn summarize_port_chips(ports: &[PortInfo], limit: usize) -> Vec<String> {
    ports
        .iter()
        .take(limit)
        .map(|port| format!(":{}", port.port))
        .collect()
}

/// Registers newly discovered localhost groups without auto-expanding them.
///
/// Folder expansion is user-owned state: newly discovered groups stay collapsed
/// until the user explicitly opens them.
pub fn merge_group_visibility_state(
    expanded_groups: &BTreeSet<String>,
    known_groups: &BTreeSet<String>,
    groups: &[(&str, usize)],
) -> (BTreeSet<String>, BTreeSet<String>) {
    let next_expanded = expanded_groups.clone();
    let mut next_known = known_groups.clone();

    for (group_key, _active_count) in groups {
        next_known.insert((*group_key).to_string());
    }

    (next_expanded, next_known)
}

/// Per-process Windows memory counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub struct ProcessMemoryMetrics {
    pub private_bytes: u64,
    pub working_set_bytes: u64,
    pub peak_working_set_bytes: u64,
    pub pagefile_bytes: u64,
}

/// Hierarchical OS process tree node used for inspection and tree-close planning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessNode {
    pub identity: ProcessIdentity,
    pub parent_pid: Option<u32>,
    pub windows_session_id: Option<u32>,
    pub name: String,
    pub exe_path: Option<PathBuf>,
    pub command_line: Option<String>,
    pub cwd: Option<PathBuf>,
    pub peb_read_degraded: bool,
    pub has_top_level_hwnd: bool,
    pub in_own_process_group: bool,
    pub in_session_job: bool,
    pub memory: ProcessMemoryMetrics,
    pub children: Vec<ProcessNode>,
}

/// Safe graceful close strategy applicable to a specific node.
///
/// Never uses `AttachConsole`/`FreeConsole` from a GUI main process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum GracefulCloseMethod {
    #[default]
    None,
    WmClose,
    CtrlBreakOwnGroup,
    JobObjectTerminate,
}

/// Single node preview entry before executing a process tree close.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosePreviewItem {
    pub identity: ProcessIdentity,
    pub parent_pid: Option<u32>,
    pub depth: usize,
    pub name: String,
    pub role: String,
    pub protected: bool,
    pub protection_reason: Option<String>,
    pub graceful_method: GracefulCloseMethod,
    pub private_bytes: u64,
    pub ports: Vec<u16>,
}

/// Explicit root-to-child close execution plan reflecting non-recursive `TerminateProcess` semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosePlan {
    pub root: ProcessIdentity,
    pub items: Vec<ClosePreviewItem>,
    pub graceful_wait_ms: u64,
    pub second_survivor_pass: bool,
    pub attributed_private_bytes_before: u64,
}

impl ClosePlan {
    /// Builds a validated `ClosePlan` with a 2000ms graceful wait and survivor pass enabled.
    pub fn new(root: ProcessIdentity, items: Vec<ClosePreviewItem>) -> Self {
        let attributed_private_bytes_before = items
            .iter()
            .filter(|item| !item.protected)
            .map(|item| item.private_bytes)
            .fold(0u64, u64::saturating_add);

        Self {
            root,
            items,
            graceful_wait_ms: DEFAULT_GRACEFUL_WAIT_MS,
            second_survivor_pass: true,
            attributed_private_bytes_before,
        }
    }
}

/// Execution phase during a tree close sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClosePhase {
    PreValidation,
    GracefulSignal,
    ForcedRootToChildPass,
    SecondSurvivorPass,
}

/// Result of attempting to close an individual node after `(pid, creation_time)` revalidation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CloseStepResult {
    GracefulExited,
    ForceTerminated,
    AlreadyExited,
    SkippedProtected { reason: String },
    IdentityMismatch { actual_creation_time: u64 },
    AccessDenied,
    Failed { reason: String },
}

/// Audited step record for a single process node during tree close.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloseStepOutcome {
    pub identity: ProcessIdentity,
    pub phase: ClosePhase,
    pub graceful_attempted: GracefulCloseMethod,
    pub result: CloseStepResult,
    pub win32_error: Option<u32>,
    pub exit_code: Option<u32>,
}

/// Aggregate result of closing a process tree with per-node revalidation and survivor pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeCloseResult {
    pub root: ProcessIdentity,
    pub steps: Vec<CloseStepOutcome>,
    pub revalidated_nodes: usize,
    pub terminated_count: usize,
    pub already_exited_count: usize,
    pub skipped_count: usize,
    pub failed_count: usize,
    pub survivor_pass_ran: bool,
    pub attributed_private_bytes_before: u64,
}

/// Supported AI coding tools and custom CLI wrappers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionTool {
    ClaudeCode,
    CodexCli,
    Orca,
    Antigravity,
    VsCodeCursor,
    Custom(String),
}

/// Hook integration compatibility level per AI tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HookCompatibility {
    NativeVerified,
    WrapOrPassiveOnly,
    CustomCliHook,
}

impl SessionTool {
    /// Returns the documented hook compatibility level for this tool.
    pub fn default_hook_compatibility(&self) -> HookCompatibility {
        match self {
            Self::ClaudeCode | Self::CodexCli => HookCompatibility::NativeVerified,
            Self::Orca | Self::Antigravity | Self::VsCodeCursor => {
                HookCompatibility::WrapOrPassiveOnly
            }
            Self::Custom(_) => HookCompatibility::CustomCliHook,
        }
    }
}

/// How an AI coding session was discovered or registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionSource {
    Hook,
    WrapJob,
    PassiveDiscovery,
}

/// Lifecycle state of a tracked AI session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionLifecycleState {
    Active,
    ClosedCleanly,
    UnconfirmedClose,
    HasPendingRemnants,
}

/// Privacy-minimized session registration payload stored by hooks and local registry.
///
/// Intentionally stores ONLY execution metadata and NEVER stores prompts,
/// chat transcripts, conversation histories, or file contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MinimalSessionRecord {
    pub tool: SessionTool,
    pub session_id: SessionId,
    pub identity: ProcessIdentity,
    pub cwd: Option<PathBuf>,
    pub timestamp: DateTime<Utc>,
}

/// Active or recently ended AI coding session tracked by EASY-LOCALHOST.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiSession {
    pub id: SessionId,
    pub tool: SessionTool,
    pub source: SessionSource,
    pub state: SessionLifecycleState,
    pub root_identity: Option<ProcessIdentity>,
    pub job_object_name: Option<String>,
    pub workspace_root: Option<PathBuf>,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub last_seen_at: DateTime<Utc>,
    pub tracked_children: Vec<ProcessIdentity>,
    pub associated_ports: Vec<u16>,
}

/// Corroborated attribution linking a process to an AI tool or runtime signature.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AiAttribution {
    pub tool_id: String,
    pub display_name: String,
    pub category: String,
    pub confidence_score: f32,
    pub reasons: Vec<String>,
    pub session_id: Option<SessionId>,
}

/// Classification of an orphan candidate process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrphanState {
    ConfirmedOrphan,
    SuspectedOrphan,
    Protected,
}

/// Candidate orphaned AI child/tool process detected after session end or parent loss.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OrphanCandidate {
    pub identity: ProcessIdentity,
    pub process_name: String,
    pub exe_path: Option<PathBuf>,
    pub command_line: Option<String>,
    pub state: OrphanState,
    pub reason: String,
    pub ram_bytes: u64,
    pub confidence: f32,
    pub peb_read_degraded: bool,
    /// Purely informational CPU context; never treated as proof that a process is an orphan.
    pub cpu_percent: Option<f32>,
    pub evidence: Vec<String>,
    pub attribution: Option<AiAttribution>,
    /// Timestamp when `SessionEnd` arrived or parent disappearance was first observed.
    pub event_detected_at: DateTime<Utc>,
    pub grace_period_secs: u64,
}

impl OrphanCandidate {
    /// Returns remaining grace seconds measured strictly from `event_detected_at`,
    /// never from process `creation_time`.
    pub fn grace_remaining_secs_at(&self, now: DateTime<Utc>) -> u64 {
        let elapsed_secs = now
            .signed_duration_since(self.event_detected_at)
            .num_seconds();
        if elapsed_secs <= 0 {
            return self.grace_period_secs;
        }
        self.grace_period_secs.saturating_sub(elapsed_secs as u64)
    }

    /// Returns `true` once the grace window after `event_detected_at` has fully elapsed.
    pub fn is_grace_elapsed(&self, now: DateTime<Utc>) -> bool {
        self.grace_remaining_secs_at(now) == 0
    }

    /// Enforces conservative orphan classification: missing PPID alone NEVER marks `ConfirmedOrphan`.
    pub fn classify_orphan_state(
        _missing_ppid: bool,
        has_corroborating_evidence: bool,
        grace_elapsed: bool,
        is_protected: bool,
    ) -> OrphanState {
        if is_protected {
            return OrphanState::Protected;
        }
        if has_corroborating_evidence && grace_elapsed {
            OrphanState::ConfirmedOrphan
        } else {
            OrphanState::SuspectedOrphan
        }
    }
}

/// Status of tool hook integration on the local machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookStatus {
    pub tool: SessionTool,
    pub compatibility: HookCompatibility,
    pub installed: bool,
    pub hook_path: Option<PathBuf>,
    pub last_heartbeat: Option<DateTime<Utc>>,
    pub detail: String,
}

/// Selection state for non-critical user background apps in post-session cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BackgroundAppLevel {
    #[default]
    Identified,
    Selected,
    Protected,
}

/// Group of processes matching a user-space background app rule (e.g., Steam, Discord).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackgroundAppEntry {
    pub rule_id: String,
    pub display_name: String,
    pub category: String,
    pub level: BackgroundAppLevel,
    pub processes: Vec<ProcessIdentity>,
    pub total_private_bytes: u64,
    pub total_working_set_bytes: u64,
    pub warning_hint: String,
    pub graceful_close: bool,
}

/// System-wide Windows physical and commit memory snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemMemoryMetrics {
    pub total_physical_bytes: u64,
    pub available_physical_bytes: u64,
    pub memory_load_percent: u8,
    pub commit_total_bytes: u64,
    pub commit_limit_bytes: u64,
    pub pagefile_total_bytes: u64,
    pub pagefile_available_bytes: u64,
    pub captured_at: DateTime<Utc>,
}

/// Outcome of trimming working set for a single process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SmartTrimOutcome {
    Trimmed {
        working_set_before: u64,
        working_set_after: u64,
    },
    SkippedProtected {
        reason: String,
    },
    SkippedNotIdle,
    Failed {
        reason: String,
    },
}

/// User-selected cleanup depth for post-session reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum MemoryCleanupLevel {
    #[default]
    SafeOrphansOnly,
    OrphansAndWorkingSetTrim,
    OrphansTrimAndSelectedBackgroundApps,
}

/// Block 1 of a post-session cleanup plan: orphaned AI session processes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CleanupOrphansBlock {
    pub candidates: Vec<OrphanCandidate>,
    pub estimated_private_bytes: u64,
    pub selected: bool,
}

/// Block 2 of a post-session cleanup plan: safe working-set trim targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupTrimBlock {
    pub targets: Vec<ProcessIdentity>,
    pub estimated_reclaimable_bytes: u64,
    pub selected: bool,
}

/// Block 3 of a post-session cleanup plan: user-selected non-critical background apps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupBackgroundAppsBlock {
    pub apps: Vec<BackgroundAppEntry>,
    pub estimated_private_bytes: u64,
    pub selected: bool,
}

/// Three reviewable blocks presented to the user before executing a post-session cleanup.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PostSessionCleanupPlan {
    pub session_id: Option<SessionId>,
    pub level: MemoryCleanupLevel,
    pub orphans_block: CleanupOrphansBlock,
    pub working_set_trim_block: CleanupTrimBlock,
    pub background_apps_block: CleanupBackgroundAppsBlock,
    pub created_at: DateTime<Utc>,
}

impl PostSessionCleanupPlan {
    /// Returns the estimated private RAM bytes attributed to selected process-termination blocks.
    pub fn estimated_attributed_private_bytes(&self) -> u64 {
        let mut total = 0u64;
        if self.orphans_block.selected {
            total = total.saturating_add(self.orphans_block.estimated_private_bytes);
        }
        if self.background_apps_block.selected {
            total = total.saturating_add(self.background_apps_block.estimated_private_bytes);
        }
        total
    }
}

/// Honest, non-collapsed RAM measurement report separating private bytes and system deltas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupOutcome {
    /// Sum of private bytes of targeted processes measured right before closing.
    pub attributed_private_bytes_before: u64,
    /// `available_physical_after - available_physical_before` (signed; OS reclaim may lag or fluctuate).
    pub system_available_delta_bytes: i64,
    /// `commit_total_after - commit_total_before` (signed; negative indicates reduced commit charge).
    pub system_commit_delta_bytes: i64,
}

impl CleanupOutcome {
    /// Computes honest signed deltas between pre-cleanup and post-cleanup system snapshots.
    pub fn from_snapshots(
        attributed_private_bytes_before: u64,
        before: &SystemMemoryMetrics,
        after: &SystemMemoryMetrics,
    ) -> Self {
        let avail_delta =
            (after.available_physical_bytes as i128) - (before.available_physical_bytes as i128);
        let commit_delta = (after.commit_total_bytes as i128) - (before.commit_total_bytes as i128);

        Self {
            attributed_private_bytes_before,
            system_available_delta_bytes: clamp_i128_to_i64(avail_delta),
            system_commit_delta_bytes: clamp_i128_to_i64(commit_delta),
        }
    }
}

fn clamp_i128_to_i64(value: i128) -> i64 {
    value.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

/// Complete post-session reset report with separated before/after memory measurements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostSessionCleanupReport {
    pub session_id: Option<SessionId>,
    pub system_before: SystemMemoryMetrics,
    pub system_after: SystemMemoryMetrics,
    pub outcome: CleanupOutcome,
    pub closed_orphans: Vec<TreeCloseResult>,
    pub trim_outcomes: Vec<(ProcessIdentity, SmartTrimOutcome)>,
    pub closed_background_apps: Vec<TreeCloseResult>,
    pub completed_at: DateTime<Utc>,
}

/// Full read-only monitor snapshot emitted to UI and CLI consumers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SystemSnapshot {
    pub captured_at: DateTime<Utc>,
    pub ports: Vec<PortInfo>,
    pub sessions: Vec<AiSession>,
    pub orphans: Vec<OrphanCandidate>,
    pub background_apps: Vec<BackgroundAppEntry>,
    pub system_memory: SystemMemoryMetrics,
    pub hooks: Vec<HookStatus>,
    pub scan_elapsed_ms: u64,
}

/// Consent settings for optional desktop I/O and shell actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DesktopSecuritySettings {
    pub probe_localhost: bool,
    pub query_docker: bool,
    pub open_project_folders: bool,
    pub allow_process_actions: bool,
}

impl Default for DesktopSecuritySettings {
    fn default() -> Self {
        Self {
            probe_localhost: true,
            query_docker: true,
            open_project_folders: true,
            allow_process_actions: true,
        }
    }
}

/// Commands dispatched from UI or CLI controllers into the core orchestration layer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum UiCommand {
    RefreshNow,
    SetRefreshMode {
        mode: RefreshMode,
    },
    SetUiMode {
        mode: UiMode,
    },
    ToggleAlwaysOnTop {
        enabled: bool,
    },
    ToggleGroupExpanded {
        group_key: String,
        expanded: bool,
    },
    ExpandAllGroups,
    CollapseAllGroups,
    OpenInBrowser {
        port: u16,
    },
    OpenProjectFolder {
        path: PathBuf,
    },
    PreviewCloseProcess {
        identity: ProcessIdentity,
    },
    CloseProcessTree {
        plan: ClosePlan,
    },
    EndSessionCleanup {
        plan: PostSessionCleanupPlan,
    },
    RunSmartTrim {
        targets: Vec<ProcessIdentity>,
    },
    SetBackgroundAppLevel {
        rule_id: String,
        level: BackgroundAppLevel,
    },
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;

    #[test]
    fn refresh_mode_cycles_with_v3_parity() {
        let mut mode = RefreshMode::Auto;
        assert_eq!(mode.interval_ms(), Some(7_000));
        assert_eq!(mode.button_label(), "Refresh: Auto");
        assert_eq!(mode.status_label(), "Auto (7s)");

        mode = mode.next();
        assert_eq!(mode, RefreshMode::Fixed10s);
        assert_eq!(mode.interval_ms(), Some(10_000));

        mode = mode.next();
        assert_eq!(mode, RefreshMode::Fixed5s);
        assert_eq!(mode.interval_ms(), Some(5_000));

        mode = mode.next();
        assert_eq!(mode, RefreshMode::Manual);
        assert_eq!(mode.interval_ms(), None);

        mode = mode.next();
        assert_eq!(mode, RefreshMode::Auto);
    }

    #[test]
    fn presentation_helpers_keep_new_groups_collapsed_and_limit_chips() {
        let mut expanded = BTreeSet::new();
        expanded.insert("existing".to_string());
        let mut known = BTreeSet::new();
        known.insert("existing".to_string());

        let (next_expanded, next_known) = merge_group_visibility_state(
            &expanded,
            &known,
            &[("existing", 2), ("active-new", 1), ("listening-new", 0)],
        );
        assert_eq!(next_expanded, expanded);
        assert!(next_known.contains("active-new"));
        assert!(next_known.contains("listening-new"));

        let id = ProcessIdentity::new(10, 100).unwrap();
        let ports = [3000u16, 5173, 8000, 8765]
            .into_iter()
            .map(|p| PortInfo::new(p, id, "node.exe", PortStatus::Active))
            .collect::<Vec<_>>();
        assert_eq!(
            summarize_port_chips(&ports, 3),
            vec![":3000", ":5173", ":8000"]
        );
    }

    #[test]
    fn port_info_command_file_and_monorepo_helpers_work() {
        let id = ProcessIdentity::new(42, 900).unwrap();
        let mut port = PortInfo::new(5173, id, "node.exe", PortStatus::Listening);
        port.cwd = r"C:\work\mono".to_string();
        port.command_args = vec![
            "node.exe".to_string(),
            "--watch".to_string(),
            "apps\\web\\server.js".to_string(),
        ];

        let found =
            port.command_file_path_with(|p| p == Path::new(r"C:\work\mono\apps\web\server.js"));
        assert_eq!(
            found,
            Some(PathBuf::from(r"C:\work\mono\apps\web\server.js"))
        );

        port.apply_project_match(ProjectMatch {
            project_name: "mono".to_string(),
            project_root: PathBuf::from(r"C:\work\mono"),
            monorepo_package: Some("@mono/web".to_string()),
            confidence: ProjectConfidence::High,
            evidence: vec![ProjectEvidence {
                source: "package.json".to_string(),
                matched_path: PathBuf::from(r"C:\work\mono\apps\web\package.json"),
                marker: Some("workspaces".to_string()),
                detail: "matched workspace package".to_string(),
            }],
        });

        assert_eq!(port.display_name(), "mono");
        assert_eq!(port.monorepo_package.as_deref(), Some("@mono/web"));
        assert_eq!(port.url(), "http://localhost:5173");
    }

    #[test]
    fn health_probe_get_fallback_and_three_layer_mapping() {
        assert!(PortHealthProbe::should_fallback_to_get(Some(405), false));
        assert!(PortHealthProbe::should_fallback_to_get(Some(501), false));
        assert!(PortHealthProbe::should_fallback_to_get(Some(400), false));
        assert!(PortHealthProbe::should_fallback_to_get(Some(403), false));
        assert!(PortHealthProbe::should_fallback_to_get(None, true));
        assert!(!PortHealthProbe::should_fallback_to_get(Some(200), false));
        assert!(!PortHealthProbe::should_fallback_to_get(Some(404), false));

        let probe = PortHealthProbe {
            tcp_available: true,
            http_response: HttpResponseKind::Success {
                status_code: 200,
                method: HttpProbeMethod::GetFallback,
            },
            app_status: AppHealthStatus::Healthy,
            fallback_used: true,
        };
        assert_eq!(probe.to_health_status(), HealthStatus::HttpOk(200));
        assert_eq!(
            probe.to_health_status().to_port_status(),
            PortStatus::Active
        );
    }

    #[test]
    fn hook_compatibility_matrix_matches_errata() {
        assert_eq!(
            SessionTool::ClaudeCode.default_hook_compatibility(),
            HookCompatibility::NativeVerified
        );
        assert_eq!(
            SessionTool::CodexCli.default_hook_compatibility(),
            HookCompatibility::NativeVerified
        );
        assert_eq!(
            SessionTool::Orca.default_hook_compatibility(),
            HookCompatibility::WrapOrPassiveOnly
        );
        assert_eq!(
            SessionTool::Antigravity.default_hook_compatibility(),
            HookCompatibility::WrapOrPassiveOnly
        );
        assert_eq!(
            SessionTool::Custom("my-hook".to_string()).default_hook_compatibility(),
            HookCompatibility::CustomCliHook
        );
    }

    #[test]
    fn orphan_grace_window_measures_from_event_detected_at_not_creation_time() {
        let detected = Utc::now() - Duration::seconds(40);
        let candidate = OrphanCandidate {
            identity: ProcessIdentity::new(777, 1).unwrap(),
            process_name: "node.exe".to_string(),
            exe_path: None,
            command_line: None,
            state: OrphanState::SuspectedOrphan,
            reason: "session ended".to_string(),
            ram_bytes: 1024,
            confidence: 0.85,
            peb_read_degraded: false,
            cpu_percent: Some(0.0),
            evidence: vec!["session_end".to_string()],
            attribution: None,
            event_detected_at: detected,
            grace_period_secs: 120,
        };

        let now = detected + Duration::seconds(40);
        assert_eq!(candidate.grace_remaining_secs_at(now), 80);
        assert!(!candidate.is_grace_elapsed(now));

        let later = detected + Duration::seconds(125);
        assert_eq!(candidate.grace_remaining_secs_at(later), 0);
        assert!(candidate.is_grace_elapsed(later));

        // Missing PPID alone must never confirm an orphan.
        assert_eq!(
            OrphanCandidate::classify_orphan_state(true, false, true, false),
            OrphanState::SuspectedOrphan
        );
        assert_eq!(
            OrphanCandidate::classify_orphan_state(true, true, true, false),
            OrphanState::ConfirmedOrphan
        );
        assert_eq!(
            OrphanCandidate::classify_orphan_state(true, true, true, true),
            OrphanState::Protected
        );
    }

    #[test]
    fn honest_ram_reporting_keeps_three_separate_signed_fields() {
        let before = SystemMemoryMetrics {
            total_physical_bytes: 32_000_000_000,
            available_physical_bytes: 10_000_000_000,
            memory_load_percent: 68,
            commit_total_bytes: 24_000_000_000,
            commit_limit_bytes: 40_000_000_000,
            pagefile_total_bytes: 8_000_000_000,
            pagefile_available_bytes: 6_000_000_000,
            captured_at: Utc::now(),
        };
        let after = SystemMemoryMetrics {
            available_physical_bytes: 10_750_000_000,
            commit_total_bytes: 23_100_000_000,
            ..before
        };
        let outcome = CleanupOutcome::from_snapshots(950_000_000, &before, &after);
        assert_eq!(outcome.attributed_private_bytes_before, 950_000_000);
        assert_eq!(outcome.system_available_delta_bytes, 750_000_000);
        assert_eq!(outcome.system_commit_delta_bytes, -900_000_000);
    }
}
