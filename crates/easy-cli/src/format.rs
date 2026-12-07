use serde::Serialize;

use easy_core::{
    sanitize_command_line, AppHealthStatus, CleanupOutcome, HookCompatibility, HttpProbeMethod,
    HttpResponseKind, ListenerOrigin, OrphanState, PortHealthProbe, PortInfo, PortStatus,
    SessionLifecycleState, SessionSource, SessionTool,
};

use crate::error::{CliError, CliResult};

/// Honest 3-metric memory report required by Binding Errata #10.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ThreeMetricMemoryReport {
    pub attributed_private_bytes_before: u64,
    pub system_available_delta_bytes: i64,
    pub system_commit_delta_bytes: i64,
    pub attributed_private_human: String,
    pub system_available_delta_human: String,
    pub system_commit_delta_human: String,
    pub honest_note: String,
}

impl ThreeMetricMemoryReport {
    /// Builds an honest 3-metric view from [`CleanupOutcome`] without collapsing counters.
    pub fn from_outcome(outcome: &CleanupOutcome, is_dry_run: bool) -> Self {
        let honest_note = if is_dry_run {
            "Dry-run preview only: system deltas remain 0 until execution (--yes). Windows Available RAM and Commit Charge are reported separately from attributed process private bytes."
                .to_string()
        } else if outcome.system_available_delta_bytes <= 0 {
            "Honest note: Windows global Available Physical RAM may lag or drop due to parallel OS/app activity even when attributed private bytes and Commit Charge decreased."
                .to_string()
        } else if outcome.system_commit_delta_bytes > 0 {
            "Honest note: Windows Available Physical RAM increased while parallel activity increased Commit Charge during the measurement window."
                .to_string()
        } else {
            "Measured before/after via Windows GlobalMemoryStatusEx & GetPerformanceInfo: all 3 metrics remain strictly separated."
                .to_string()
        };

        Self {
            attributed_private_bytes_before: outcome.attributed_private_bytes_before,
            system_available_delta_bytes: outcome.system_available_delta_bytes,
            system_commit_delta_bytes: outcome.system_commit_delta_bytes,
            attributed_private_human: format_bytes(outcome.attributed_private_bytes_before),
            system_available_delta_human: format_signed_bytes(outcome.system_available_delta_bytes),
            system_commit_delta_human: format_signed_bytes(outcome.system_commit_delta_bytes),
            honest_note,
        }
    }

    /// Formats the 3 strictly separated metrics for human CLI output.
    pub fn render_lines(&self) -> Vec<String> {
        vec![
            "Memory Metrics (3 separated counters — Errata #10):".to_string(),
            format!(
                "  attributed_private_bytes_before: {} B ({})",
                self.attributed_private_bytes_before, self.attributed_private_human
            ),
            format!(
                "  system_available_delta_bytes:    {:+} B ({})",
                self.system_available_delta_bytes, self.system_available_delta_human
            ),
            format!(
                "  system_commit_delta_bytes:       {:+} B ({})",
                self.system_commit_delta_bytes, self.system_commit_delta_human
            ),
            format!("  note: {}", self.honest_note),
        ]
    }
}

/// Serializes any output payload to pretty-printed JSON.
pub fn to_json_pretty<T: Serialize>(value: &T, context: &str) -> CliResult<String> {
    serde_json::to_string_pretty(value).map_err(|source| CliError::Json {
        context: context.to_string(),
        source,
    })
}

/// Sanitizes command-line secrets inside a [`PortInfo`] before printing or auditing.
pub fn sanitize_port_info(mut port: PortInfo) -> PortInfo {
    port.command_line = port.command_line.as_deref().map(sanitize_command_line);
    if !port.command_args.is_empty() {
        let joined = port.command_args.join(" ");
        let clean = sanitize_command_line(&joined);
        port.command_args = clean.split_whitespace().map(str::to_string).collect();
    }
    port
}

/// Formats an unsigned byte count in binary IEC units (`B`, `KB`, `MB`, `GB`).
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Formats a signed byte delta with explicit `+` / `-` sign.
pub fn format_signed_bytes(delta: i64) -> String {
    if delta == 0 {
        return "0 B".to_string();
    }
    let sign = if delta > 0 { '+' } else { '-' };
    format!("{sign}{}", format_bytes(delta.unsigned_abs()))
}

/// Formats a [`SessionTool`] into a stable display label.
pub fn format_tool(tool: &SessionTool) -> String {
    match tool {
        SessionTool::ClaudeCode => "Claude Code".to_string(),
        SessionTool::CodexCli => "Codex CLI".to_string(),
        SessionTool::Orca => "Orca".to_string(),
        SessionTool::Antigravity => "Antigravity".to_string(),
        SessionTool::VsCodeCursor => "VS Code / Cursor".to_string(),
        SessionTool::Custom(name) => format!("Custom ({name})"),
    }
}

/// Formats a [`SessionLifecycleState`] with both internal and Human Mode labels.
pub fn format_session_state(state: SessionLifecycleState) -> &'static str {
    match state {
        SessionLifecycleState::Active => "Active (Activa)",
        SessionLifecycleState::ClosedCleanly => "ClosedCleanly (Cerrada limpiamente)",
        SessionLifecycleState::UnconfirmedClose => "UnconfirmedClose (Cierre no confirmado)",
        SessionLifecycleState::HasPendingRemnants => "HasPendingRemnants (Con restos pendientes)",
    }
}

/// Formats a [`SessionSource`] cleanly.
pub fn format_session_source(source: SessionSource) -> &'static str {
    match source {
        SessionSource::Hook => "Hook",
        SessionSource::WrapJob => "WrapJob",
        SessionSource::PassiveDiscovery => "PassiveDiscovery",
    }
}

/// Formats a [`HookCompatibility`] matrix tier cleanly.
pub fn format_hook_compat(compat: HookCompatibility) -> &'static str {
    match compat {
        HookCompatibility::NativeVerified => "NativeVerified",
        HookCompatibility::WrapOrPassiveOnly => "WrapOrPassiveOnly",
        HookCompatibility::CustomCliHook => "CustomCliHook",
    }
}

/// Formats an [`OrphanState`] with both internal and Human Mode labels.
pub fn format_orphan_state(state: OrphanState) -> &'static str {
    match state {
        OrphanState::ConfirmedOrphan => "ConfirmedOrphan (Cierre recomendado)",
        OrphanState::SuspectedOrphan => "SuspectedOrphan (Revisar)",
        OrphanState::Protected => "Protected (Protegido)",
    }
}

/// Formats a [`ListenerOrigin`] tag cleanly.
pub fn format_origin(origin: &ListenerOrigin) -> String {
    match origin {
        ListenerOrigin::Native => "Native".to_string(),
        ListenerOrigin::Wsl2Relay => "WSL2".to_string(),
        ListenerOrigin::DockerContainer {
            container_name,
            compose_project,
        } => match (compose_project, container_name) {
            (Some(proj), Some(name)) => format!("Docker ({name} / compose:{proj})"),
            (None, Some(name)) => format!("Docker ({name})"),
            (Some(proj), None) => format!("Docker (compose:{proj})"),
            (None, None) => "Docker".to_string(),
        },
    }
}

/// Formats the 3 independent probe axes (TCP, HTTP, App) for a port.
pub fn format_probe_layers(
    probe: &PortHealthProbe,
    status: PortStatus,
) -> (String, String, String) {
    let tcp = if probe.tcp_available {
        "Open".to_string()
    } else if matches!(probe.http_response, HttpResponseKind::TimedOut) {
        "Timeout".to_string()
    } else {
        "Refused/Unprobed".to_string()
    };

    let http = match &probe.http_response {
        HttpResponseKind::Success {
            status_code,
            method,
        } => format!("Code({status_code}, {})", format_probe_method(*method)),
        HttpResponseKind::ClientOrServerError {
            status_code,
            method,
        } => format!("Error({status_code}, {})", format_probe_method(*method)),
        HttpResponseKind::AbruptDisconnectAfterTcp => "AbruptClose".to_string(),
        HttpResponseKind::NonHttpResponse => "NonHttp".to_string(),
        HttpResponseKind::TimedOut => "Timeout".to_string(),
        HttpResponseKind::NotProbed => "NotProbed".to_string(),
    };

    let app = match probe.app_status {
        AppHealthStatus::Healthy => "HttpOk".to_string(),
        AppHealthStatus::Degraded => "HttpError/Degraded".to_string(),
        AppHealthStatus::NonHttpListener => "TcpOpenNonHttp".to_string(),
        AppHealthStatus::Unreachable => "Unresponsive".to_string(),
        AppHealthStatus::Unknown => match status {
            PortStatus::Active => "HttpOk".to_string(),
            PortStatus::Listening => "TcpOpenNonHttp".to_string(),
            PortStatus::Zombie => "Unresponsive".to_string(),
            PortStatus::Unknown => "Unknown".to_string(),
        },
    };

    (tcp, http, app)
}

fn format_probe_method(method: HttpProbeMethod) -> &'static str {
    match method {
        HttpProbeMethod::Head => "HEAD",
        HttpProbeMethod::GetFallback => "GET fallback",
    }
}
