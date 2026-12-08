use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use easy_core::{
    merge_group_visibility_state, sanitize_command_line, summarize_port_chips, AiSession,
    AppHealthStatus, AppState, AuditConfig, AuditEntry, BackgroundAppLevel,
    CleanupBackgroundAppsBlock, CleanupOrphansBlock, CleanupOutcome, CleanupTrimBlock, ClosePlan,
    ClosePreviewItem, DesktopSecuritySettings, GracefulCloseMethod, HealthStatus,
    HookCompatibility, HttpProbeMethod, HttpResponseKind, ListenerOrigin, MemoryCleanupLevel,
    OrphanCandidate, OrphanState, PortInfo, PortStatus, PostSessionCleanupPlan,
    PostSessionCleanupReport, ProcessIdentity, ProcessNode, SessionId, SessionLifecycleState,
    SessionSource, SessionTool, SystemMemoryMetrics, SystemSnapshot, UiCommand, UiMode,
};
use egui::Color32;
use tokio::sync::{mpsc, watch};

use crate::error::{UiError, UiResult};
use crate::theme::{
    ACCENT, ACCENT_DEEP, DANGER, DANGER_DEEP, TEXT_SOFT, UNKNOWN, UNKNOWN_DEEP, WARNING,
    WARNING_DEEP,
};

/// Top-level navigation views inside EASY-LOCALHOST v4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ActiveView {
    #[default]
    Localhost,
    AiSessions,
    BackgroundApps,
    Cleanup,
    Settings,
}

impl ActiveView {
    /// Returns the user-facing Spanish/domain label for navigation tabs.
    pub const fn tab_label(self) -> &'static str {
        match self {
            Self::Localhost => "Localhost",
            Self::AiSessions => "Sesiones IA",
            Self::BackgroundApps => "Apps 2º plano",
            Self::Cleanup => "Limpieza",
            Self::Settings => "Ajustes",
        }
    }

    /// All views in canonical navigation order.
    pub const ALL: [Self; 5] = [
        Self::Localhost,
        Self::AiSessions,
        Self::BackgroundApps,
        Self::Cleanup,
        Self::Settings,
    ];
}

/// Window geometry mode: compact floating v3.0.4 style vs expanded workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum WindowLayoutMode {
    #[default]
    CompactFloating,
    ExpandedWorkspace,
}

impl WindowLayoutMode {
    pub const fn toggle(self) -> Self {
        match self {
            Self::CompactFloating => Self::ExpandedWorkspace,
            Self::ExpandedWorkspace => Self::CompactFloating,
        }
    }

    pub const fn button_label(self) -> &'static str {
        match self {
            Self::CompactFloating => "Workspace",
            Self::ExpandedWorkspace => "Compact",
        }
    }
}

/// Extended UI actions outside [`UiCommand`] handled by `easy-app`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtendedUiAction {
    PreviewHookDiff {
        tool: SessionTool,
        allow_repo_paths: bool,
    },
    InstallHook {
        tool: SessionTool,
        allow_repo_paths: bool,
    },
    UninstallHook {
        tool: SessionTool,
    },
    VerifyHooks,
    ReloadRules,
    RefreshAuditLog {
        max_entries: usize,
    },
    UpdateAuditConfig(AuditConfig),
    UpdateDesktopSecurity(DesktopSecuritySettings),
    RunLevel2SystemCachePurge,
    WindowVisibilityChanged {
        visible: bool,
    },
    QuitRequested,
}

/// Visual diff preview produced by the safe hook installer backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookDiffPreview {
    pub tool: SessionTool,
    pub target_path: PathBuf,
    pub requires_repo_authorization: bool,
    pub backup_note: String,
    pub diff_lines: Vec<String>,
}

/// Hook self-verification result returned to View 5.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookVerifyReport {
    pub ok: bool,
    pub summary: String,
    pub details: Vec<String>,
}

/// Async feedback events pushed from `easy-app` into the UI thread without blocking.
#[derive(Debug, Clone, PartialEq)]
pub enum UiUpdateEvent {
    ClosePreviewReady {
        plan: ClosePlan,
        source_label: String,
    },
    CleanupReportReady(PostSessionCleanupReport),
    HookDiffPreviewReady(HookDiffPreview),
    HookVerifyReady(HookVerifyReport),
    AuditEntriesLoaded(Vec<AuditEntry>),
    DesktopSecurityLoaded(DesktopSecuritySettings),
    DesktopPreferencesLoaded {
        refresh_mode: easy_core::RefreshMode,
        ui_mode: UiMode,
        always_on_top: bool,
    },
    StatusMessage {
        message: String,
        is_error: bool,
    },
}

/// Non-blocking command and extended action dispatcher owned by the UI.
#[derive(Clone, Default)]
pub struct UiCommandSink {
    cmd_tx: Option<mpsc::UnboundedSender<UiCommand>>,
    ext_tx: Option<mpsc::UnboundedSender<ExtendedUiAction>>,
}

impl UiCommandSink {
    /// Creates a disconnected sink (useful for pure rendering previews).
    pub fn disconnected() -> Self {
        Self::default()
    }

    /// Creates a sink connected to async `tokio::sync::mpsc` channels.
    pub fn new(
        cmd_tx: mpsc::UnboundedSender<UiCommand>,
        ext_tx: mpsc::UnboundedSender<ExtendedUiAction>,
    ) -> Self {
        Self {
            cmd_tx: Some(cmd_tx),
            ext_tx: Some(ext_tx),
        }
    }

    /// Creates a wired `(sink, cmd_rx, ext_rx)` tuple for `easy-app` and unit tests.
    pub fn channel_pair() -> (
        Self,
        mpsc::UnboundedReceiver<UiCommand>,
        mpsc::UnboundedReceiver<ExtendedUiAction>,
    ) {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (ext_tx, ext_rx) = mpsc::unbounded_channel();
        (Self::new(cmd_tx, ext_tx), cmd_rx, ext_rx)
    }

    /// Emits a domain [`UiCommand`] without blocking.
    pub fn send_command(&self, cmd: UiCommand) -> UiResult<()> {
        if let Some(tx) = &self.cmd_tx {
            tx.send(cmd).map_err(|_| UiError::CommandDispatch {
                command: "UiCommand",
            })?;
        }
        Ok(())
    }

    /// Emits an [`ExtendedUiAction`] without blocking.
    pub fn send_extended(&self, action: ExtendedUiAction) -> UiResult<()> {
        if let Some(tx) = &self.ext_tx {
            tx.send(action).map_err(|_| UiError::CommandDispatch {
                command: "ExtendedUiAction",
            })?;
        }
        Ok(())
    }
}

/// Visual badge styling tuple (`label`, `fg`, `bg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadgeStyle {
    pub label: &'static str,
    pub fg: Color32,
    pub bg: Color32,
}

/// Maps port health (`HealthStatus` + fallback `PortStatus`) to the 4 core status badges.
pub fn port_health_badge(health: HealthStatus, fallback_status: PortStatus) -> BadgeStyle {
    match health {
        HealthStatus::HttpOk(_) => BadgeStyle {
            label: "HTTP OK",
            fg: ACCENT,
            bg: ACCENT_DEEP,
        },
        HealthStatus::HttpError(_) => BadgeStyle {
            label: "HTTP Error",
            fg: WARNING,
            bg: WARNING_DEEP,
        },
        HealthStatus::TcpOpenNonHttp => BadgeStyle {
            label: "TCP No-HTTP",
            fg: WARNING,
            bg: WARNING_DEEP,
        },
        HealthStatus::NoResponseTimeout => BadgeStyle {
            label: "Sin respuesta",
            fg: DANGER,
            bg: DANGER_DEEP,
        },
        HealthStatus::Unknown => match fallback_status {
            PortStatus::Active => BadgeStyle {
                label: "HTTP OK",
                fg: ACCENT,
                bg: ACCENT_DEEP,
            },
            PortStatus::Listening => BadgeStyle {
                label: "Escuchando",
                fg: WARNING,
                bg: WARNING_DEEP,
            },
            PortStatus::Zombie => BadgeStyle {
                label: "Sin respuesta",
                fg: DANGER,
                bg: DANGER_DEEP,
            },
            PortStatus::Unknown => BadgeStyle {
                label: "Sin respuesta",
                fg: UNKNOWN,
                bg: UNKNOWN_DEEP,
            },
        },
    }
}

/// Maps AI session lifecycle state to UI badge text and Graphite/Lime palette.
pub fn session_state_badge(state: SessionLifecycleState) -> BadgeStyle {
    match state {
        SessionLifecycleState::Active => BadgeStyle {
            label: "Activa",
            fg: ACCENT,
            bg: ACCENT_DEEP,
        },
        SessionLifecycleState::ClosedCleanly => BadgeStyle {
            label: "Cerrada limpiamente",
            fg: TEXT_SOFT,
            bg: UNKNOWN_DEEP,
        },
        SessionLifecycleState::UnconfirmedClose => BadgeStyle {
            label: "Cierre no confirmado",
            fg: WARNING,
            bg: WARNING_DEEP,
        },
        SessionLifecycleState::HasPendingRemnants => BadgeStyle {
            label: "Con restos pendientes",
            fg: DANGER,
            bg: DANGER_DEEP,
        },
    }
}

/// Maps conservative orphan classification to Human Mode badges (`Cierre recomendado` / `Revisar` / `Protegido`).
pub fn orphan_state_badge(state: OrphanState) -> BadgeStyle {
    match state {
        OrphanState::ConfirmedOrphan => BadgeStyle {
            label: "Cierre recomendado",
            fg: DANGER,
            bg: DANGER_DEEP,
        },
        OrphanState::SuspectedOrphan => BadgeStyle {
            label: "Revisar",
            fg: WARNING,
            bg: WARNING_DEEP,
        },
        OrphanState::Protected => BadgeStyle {
            label: "Protegido",
            fg: UNKNOWN,
            bg: UNKNOWN_DEEP,
        },
    }
}

/// Maps hook compatibility matrix level to badge metadata.
pub fn hook_compatibility_badge(compat: HookCompatibility) -> BadgeStyle {
    match compat {
        HookCompatibility::NativeVerified => BadgeStyle {
            label: "Nativo verificado",
            fg: ACCENT,
            bg: ACCENT_DEEP,
        },
        HookCompatibility::WrapOrPassiveOnly => BadgeStyle {
            label: "Wrap / Pasivo",
            fg: WARNING,
            bg: WARNING_DEEP,
        },
        HookCompatibility::CustomCliHook => BadgeStyle {
            label: "Hook CLI custom",
            fg: TEXT_SOFT,
            bg: UNKNOWN_DEEP,
        },
    }
}

/// Maps background app selection level to Human Mode labels.
pub fn background_level_badge(level: BackgroundAppLevel) -> BadgeStyle {
    match level {
        BackgroundAppLevel::Identified => BadgeStyle {
            label: "Identificada",
            fg: TEXT_SOFT,
            bg: UNKNOWN_DEEP,
        },
        BackgroundAppLevel::Selected => BadgeStyle {
            label: "Seleccionada",
            fg: WARNING,
            bg: WARNING_DEEP,
        },
        BackgroundAppLevel::Protected => BadgeStyle {
            label: "Protegida",
            fg: ACCENT,
            bg: ACCENT_DEEP,
        },
    }
}

/// Human-readable display name for a [`SessionTool`].
pub fn session_tool_label(tool: &SessionTool) -> String {
    match tool {
        SessionTool::ClaudeCode => "Claude Code".to_string(),
        SessionTool::CodexCli => "Codex CLI".to_string(),
        SessionTool::Orca => "Orca".to_string(),
        SessionTool::Antigravity => "Antigravity".to_string(),
        SessionTool::VsCodeCursor => "VS Code / Cursor".to_string(),
        SessionTool::Custom(name) => {
            if name.trim().is_empty() {
                "Custom CLI".to_string()
            } else {
                format!("Custom: {}", name.trim())
            }
        }
    }
}

/// Human-readable description for a [`SessionSource`].
pub fn session_source_label(source: SessionSource) -> &'static str {
    match source {
        SessionSource::Hook => "Hook nativo/CLI",
        SessionSource::WrapJob => "Modo Gestionado (Job Object)",
        SessionSource::PassiveDiscovery => "Detección pasiva",
    }
}

/// Human-readable label for a [`GracefulCloseMethod`].
pub fn graceful_method_label(method: GracefulCloseMethod) -> &'static str {
    match method {
        GracefulCloseMethod::None => "Solo terminación segura",
        GracefulCloseMethod::WmClose => "WM_CLOSE (ventana)",
        GracefulCloseMethod::CtrlBreakOwnGroup => "CTRL_BREAK (grupo propio)",
        GracefulCloseMethod::JobObjectTerminate => "Job Object",
    }
}

/// Truncates a filesystem path for compact header display matching `src/utils.py::truncate_path`.
pub fn truncate_path(path: &str, max_length: usize) -> String {
    let char_count = path.chars().count();
    if char_count <= max_length {
        return path.to_string();
    }
    let normalized = path.replace('/', "\\");
    let parts: Vec<&str> = normalized.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.len() <= 3 {
        if max_length <= 3 {
            return "...".chars().take(max_length).collect();
        }
        let prefix: String = path.chars().take(max_length - 3).collect();
        return format!("{prefix}...");
    }
    let head = if normalized.starts_with("\\\\") {
        format!("\\\\{}\\{}", parts[0], parts[1])
    } else {
        format!("{}\\{}", parts[0], parts[1])
    };
    let tail_prev = parts[parts.len() - 2];
    let tail_last = parts[parts.len() - 1];
    format!("{head}\\...\\{tail_prev}\\{tail_last}")
}

/// Formats an unsigned byte count in human-readable binary units (`B`, `KB`, `MB`, `GB`).
pub fn format_bytes_binary(bytes: u64) -> String {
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

/// Formats a signed byte delta cleanly with explicit `+` / `-` sign (`+510.0 MB`, `-720.0 MB`).
pub fn format_signed_bytes_delta(delta: i64) -> String {
    if delta == 0 {
        return "0 B".to_string();
    }
    let sign = if delta > 0 { '+' } else { '-' };
    let abs_bytes = delta.unsigned_abs();
    format!("{sign}{}", format_bytes_binary(abs_bytes))
}

/// Three strictly separated honest memory metric lines (Errata #10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreeMetricMemorySummary {
    pub attributed_private_value: String,
    pub available_ram_delta_value: String,
    pub commit_charge_delta_value: String,
    pub system_note: String,
}

/// Builds the 3 strictly separated memory outcome cards without collapsing into a single claim.
pub fn format_three_metric_summary(outcome: &CleanupOutcome) -> ThreeMetricMemorySummary {
    let attributed_private_value = format_bytes_binary(outcome.attributed_private_bytes_before);
    let available_ram_delta_value = format_signed_bytes_delta(outcome.system_available_delta_bytes);
    let commit_charge_delta_value = format_signed_bytes_delta(outcome.system_commit_delta_bytes);

    let system_note = if outcome.system_available_delta_bytes <= 0 {
        "Nota honesta: la RAM física disponible global puede tardar en reflejar el cierre o descender por actividad paralela de Windows/otras apps, aunque el Commit Charge se haya reducido."
            .to_string()
    } else if outcome.system_commit_delta_bytes > 0 {
        "Nota honesta: la RAM física disponible subió, aunque otros procesos comprometieron memoria en paralelo durante la medición."
            .to_string()
    } else {
        "Medición directa antes/después vía Windows GlobalMemoryStatusEx: las tres cifras son independientes y reflejan huella atribuida, RAM física y Commit Charge."
            .to_string()
    };

    ThreeMetricMemorySummary {
        attributed_private_value,
        available_ram_delta_value,
        commit_charge_delta_value,
        system_note,
    }
}

/// Formats the v3.0.4 summary bar (`"{groups} folders | {ports} localhost | {active} active | {elapsed} ms"`).
pub fn format_localhost_summary_bar(
    group_count: usize,
    port_count: usize,
    active_count: usize,
    elapsed_ms: u64,
) -> String {
    format!(
        "{group_count} folders | {port_count} localhost | {active_count} active | {elapsed_ms} ms"
    )
}

/// Human confidence level description from normalized `[0.0, 1.0]` score.
pub fn human_confidence_label(score: f32) -> &'static str {
    if score >= 0.85 {
        "Alta"
    } else if score >= 0.60 {
        "Media"
    } else {
        "Baja"
    }
}

/// Presentation view model for a single listening port inside View 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortRowViewModel {
    pub port: PortInfo,
    pub badge: BadgeStyle,
    pub origin_chips: Vec<String>,
    pub monorepo_tag: Option<String>,
    pub sanitized_command: String,
    pub tcp_label: &'static str,
    pub http_label: String,
    pub app_health_label: &'static str,
    pub human_summary: String,
    pub source_label: &'static str,
    pub source_path: String,
    pub launch_path: String,
}

impl PortRowViewModel {
    /// Derives a pure presentation model from [`PortInfo`], sanitizing command strings.
    pub fn from_port(port: PortInfo) -> Self {
        let badge = port_health_badge(port.health, port.status);
        let mut origin_chips = Vec::new();
        match &port.origin {
            ListenerOrigin::Native => {}
            ListenerOrigin::Wsl2Relay => origin_chips.push("WSL2".to_string()),
            ListenerOrigin::DockerContainer {
                container_name,
                compose_project,
            } => {
                origin_chips.push("Docker".to_string());
                if let Some(proj) = compose_project {
                    origin_chips.push(format!("Compose: {proj}"));
                } else if let Some(name) = container_name {
                    origin_chips.push(format!("Contenedor: {name}"));
                }
            }
        }

        let tcp_label = if port.probe.tcp_available {
            "TCP Open"
        } else if matches!(port.health, HealthStatus::NoResponseTimeout) {
            "TCP Timeout"
        } else if port.status == PortStatus::Listening
            && port.probe.app_status == AppHealthStatus::Unknown
        {
            "TCP sin sonda"
        } else {
            "TCP Refused/Unprobed"
        };

        let http_label = match &port.probe.http_response {
            HttpResponseKind::Success {
                status_code,
                method,
            } => format!("HTTP {status_code} ({})", probe_method_tag(*method)),
            HttpResponseKind::ClientOrServerError {
                status_code,
                method,
            } => format!("HTTP {status_code} ({})", probe_method_tag(*method)),
            HttpResponseKind::AbruptDisconnectAfterTcp => "Cierre abrupto tras TCP".to_string(),
            HttpResponseKind::NonHttpResponse => "No-HTTP (TCP binario)".to_string(),
            HttpResponseKind::TimedOut => "HTTP Timeout".to_string(),
            HttpResponseKind::NotProbed => port
                .http_status_code
                .map_or_else(|| "Sin sonda HTTP".to_string(), |c| format!("HTTP {c}")),
        };

        let app_health_label = match port.probe.app_status {
            AppHealthStatus::Healthy => "Saludable",
            AppHealthStatus::Degraded => "Degradado",
            AppHealthStatus::NonHttpListener => "Servicio TCP no-HTTP",
            AppHealthStatus::Unreachable => "No responde",
            AppHealthStatus::Unknown => match port.status {
                PortStatus::Active => "Saludable",
                PortStatus::Listening => "Escucha detectada sin sonda",
                PortStatus::Zombie => "No responde",
                PortStatus::Unknown => "Sin verificar",
            },
        };

        let human_summary = match port.health {
            HealthStatus::HttpOk(code) => {
                format!("Servidor web activo en :{} (HTTP {code})", port.port)
            }
            HealthStatus::HttpError(code) => {
                format!("Responde en :{} con error HTTP {code}", port.port)
            }
            HealthStatus::TcpOpenNonHttp => {
                format!(
                    "Servicio TCP escuchando en :{} (BD, Redis, gRPC o socket)",
                    port.port
                )
            }
            HealthStatus::NoResponseTimeout => {
                format!("Puerto :{} no responde al sondeo local", port.port)
            }
            HealthStatus::Unknown => {
                format!("Proceso '{}' en puerto :{}", port.process_name, port.port)
            }
        };

        let raw_cmd = port.command_preview();
        let sanitized_command = if raw_cmd.is_empty() {
            String::new()
        } else {
            sanitize_command_line(&raw_cmd)
        };

        let command_file = port.command_file_path_with(|_| false);
        let source_label = if command_file.is_some() {
            "File"
        } else {
            "Path"
        };
        let launch_path = port.launch_path().to_string();
        let source_path = launch_path.clone();
        let monorepo_tag = port.monorepo_package.clone();

        Self {
            port,
            badge,
            origin_chips,
            monorepo_tag,
            sanitized_command,
            tcp_label,
            http_label,
            app_health_label,
            human_summary,
            source_label,
            source_path,
            launch_path,
        }
    }
}

const fn probe_method_tag(method: HttpProbeMethod) -> &'static str {
    match method {
        HttpProbeMethod::Head => "HEAD",
        HttpProbeMethod::GetFallback => "GET fallback",
    }
}

/// Presentation view model for a collapsed/expandable project group in View 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortGroupViewModel {
    pub key: String,
    pub title: String,
    pub path: String,
    pub truncated_path: String,
    pub active_count: usize,
    pub chips: Vec<String>,
    pub origin_summary_chips: Vec<String>,
    pub monorepo_packages: Vec<String>,
    pub rows: Vec<PortRowViewModel>,
}

/// Derives deterministic group path purely lexically (zero disk I/O on GUI thread).
pub fn derive_group_path(port: &PortInfo) -> String {
    if port.is_forwarded() {
        return String::new();
    }
    if !port.project_root.is_empty() {
        return port.project_root.clone();
    }
    if !port.cwd.is_empty() {
        return port.cwd.clone();
    }
    if !port.exe_path.is_empty() {
        let p = Path::new(&port.exe_path);
        if let Some(parent) = p.parent() {
            let parent_str = parent.to_string_lossy();
            if !parent_str.is_empty() {
                return parent_str.into_owned();
            }
        }
        return port.exe_path.clone();
    }
    String::new()
}

/// Derives deterministic group title matching `src/app.py::_group_title`.
pub fn derive_group_title(port: &PortInfo, group_path: &str) -> String {
    if !port.project_name.is_empty() && port.project_name != "Unknown" {
        return port.project_name.clone();
    }
    if !group_path.is_empty() {
        if let Some(name) = Path::new(group_path).file_name().and_then(|s| s.to_str()) {
            if !name.is_empty() {
                return name.to_string();
            }
        }
        return group_path.to_string();
    }
    if !port.process_name.is_empty() {
        return port.process_name.clone();
    }
    "Easy Localhost".to_string()
}

const fn port_status_priority(status: PortStatus) -> u8 {
    match status {
        PortStatus::Active => 0,
        PortStatus::Listening => 1,
        PortStatus::Zombie => 2,
        PortStatus::Unknown => 3,
    }
}

/// Groups, sorts, and summarizes localhost ports with v3.0.4 parity (`PAR-PRES-02..05`).
pub fn build_port_groups(ports: &[PortInfo]) -> Vec<PortGroupViewModel> {
    struct Accumulator {
        key: String,
        title: String,
        path: String,
        ports: Vec<PortInfo>,
    }

    let mut grouped: BTreeMap<String, Accumulator> = BTreeMap::new();
    for port in ports {
        let key_path = derive_group_path(port);
        let group_key = if !key_path.is_empty() {
            key_path.to_lowercase()
        } else {
            format!("unresolved:{}", port.display_name().to_lowercase())
        };
        let title = derive_group_title(port, &key_path);
        let entry = grouped
            .entry(group_key.clone())
            .or_insert_with(|| Accumulator {
                key: group_key,
                title,
                path: key_path,
                ports: Vec::new(),
            });
        entry.ports.push(port.clone());
    }

    let mut result = Vec::with_capacity(grouped.len());
    for mut acc in grouped.into_values() {
        acc.ports.sort_by(|a, b| {
            (
                port_status_priority(a.status),
                a.process_name.to_lowercase(),
                a.port,
            )
                .cmp(&(
                    port_status_priority(b.status),
                    b.process_name.to_lowercase(),
                    b.port,
                ))
        });

        let active_count = acc
            .ports
            .iter()
            .filter(|p| p.status == PortStatus::Active)
            .count();
        let chips = summarize_port_chips(&acc.ports, 3);

        let mut origin_set = BTreeSet::new();
        let mut mono_set = BTreeSet::new();
        let mut rows = Vec::with_capacity(acc.ports.len());
        for p in acc.ports {
            let row = PortRowViewModel::from_port(p);
            for chip in &row.origin_chips {
                origin_set.insert(chip.clone());
            }
            if let Some(pkg) = &row.monorepo_tag {
                mono_set.insert(pkg.clone());
            }
            rows.push(row);
        }

        let truncated_path = if acc.path.is_empty() {
            "No folder resolved".to_string()
        } else {
            truncate_path(&acc.path, 56)
        };

        result.push(PortGroupViewModel {
            key: acc.key,
            title: acc.title,
            path: acc.path,
            truncated_path,
            active_count,
            chips,
            origin_summary_chips: origin_set.into_iter().collect(),
            monorepo_packages: mono_set.into_iter().collect(),
            rows,
        });
    }

    result.sort_by(|a, b| {
        let a_has_active = if a.active_count > 0 { 0u8 } else { 1u8 };
        let b_has_active = if b.active_count > 0 { 0u8 } else { 1u8 };
        (
            a_has_active,
            Reverse(a.active_count),
            Reverse(a.rows.len()),
            a.title.to_lowercase(),
            a.path.to_lowercase(),
        )
            .cmp(&(
                b_has_active,
                Reverse(b.active_count),
                Reverse(b.rows.len()),
                b.title.to_lowercase(),
                b.path.to_lowercase(),
            ))
    });

    result
}

/// Modal state for the mandatory Close Subtree Preview before terminating any process tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosePreviewModalState {
    pub source_label: String,
    pub awaiting_backend_tree: bool,
    pub plan: ClosePlan,
}

/// Builds a full [`ClosePlan`] recursively from a [`ProcessNode`] tree, linking live ports per node.
pub fn build_close_plan_from_tree(
    root: ProcessIdentity,
    tree: Option<&ProcessNode>,
    ports: &[PortInfo],
    fallback_name: &str,
    fallback_private_bytes: u64,
) -> ClosePlan {
    let mut ports_by_pid: BTreeMap<u32, Vec<u16>> = BTreeMap::new();
    for p in ports {
        ports_by_pid.entry(p.pid()).or_default().push(p.port);
    }

    let mut items = Vec::new();
    if let Some(root_node) = tree {
        collect_tree_items(root_node, 0, &ports_by_pid, &mut items);
    } else {
        let node_ports = ports_by_pid.get(&root.pid).cloned().unwrap_or_default();
        let unverified = !root.is_verified();
        items.push(ClosePreviewItem {
            identity: root,
            parent_pid: None,
            depth: 0,
            name: fallback_name.to_string(),
            role: if node_ports.is_empty() {
                "Proceso objetivo".to_string()
            } else {
                "Servidor localhost".to_string()
            },
            protected: unverified,
            protection_reason: if unverified {
                Some(
                    "Sin creation_time verificado (AccessDenied / identidad incompleta)"
                        .to_string(),
                )
            } else {
                None
            },
            graceful_method: GracefulCloseMethod::None,
            private_bytes: fallback_private_bytes,
            ports: node_ports,
        });
    }

    ClosePlan::new(root, items)
}

fn collect_tree_items(
    node: &ProcessNode,
    depth: usize,
    ports_by_pid: &BTreeMap<u32, Vec<u16>>,
    out: &mut Vec<ClosePreviewItem>,
) {
    let node_ports = ports_by_pid
        .get(&node.identity.pid)
        .cloned()
        .unwrap_or_default();
    let is_session_zero = node.windows_session_id == Some(0);
    let unverified = !node.identity.is_verified();
    let protected = is_session_zero || unverified || node.peb_read_degraded;
    let protection_reason = if is_session_zero {
        Some("Proceso en Sesión 0 del sistema operativo".to_string())
    } else if unverified {
        Some("Identidad (pid, creation_time) no verificable".to_string())
    } else if node.peb_read_degraded {
        Some("Lectura PEB restringida (Access Denied / WOW64)".to_string())
    } else {
        None
    };

    let graceful_method = if node.in_session_job {
        GracefulCloseMethod::JobObjectTerminate
    } else if node.has_top_level_hwnd {
        GracefulCloseMethod::WmClose
    } else if node.in_own_process_group {
        GracefulCloseMethod::CtrlBreakOwnGroup
    } else {
        GracefulCloseMethod::None
    };

    let role = if depth == 0 {
        if node_ports.is_empty() {
            "Proceso raíz".to_string()
        } else {
            "Servidor raíz".to_string()
        }
    } else if !node_ports.is_empty() {
        "Subproceso con puerto".to_string()
    } else {
        "Subproceso hijo".to_string()
    };

    out.push(ClosePreviewItem {
        identity: node.identity,
        parent_pid: node.parent_pid,
        depth,
        name: node.name.clone(),
        role,
        protected,
        protection_reason,
        graceful_method,
        private_bytes: node.memory.private_bytes,
        ports: node_ports,
    });

    for child in &node.children {
        collect_tree_items(child, depth + 1, ports_by_pid, out);
    }
}

/// Interactive checkbox selections for the 3-block Post-Session Cleanup wizard (View 4).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CleanupWizardSelection {
    pub selected_orphans: BTreeMap<(u32, u64), bool>,
    pub selected_ports: BTreeMap<(u16, u32, u64), bool>,
    pub selected_bg_apps: BTreeMap<String, bool>,
    pub smart_trim_targets: BTreeSet<(u32, u64)>,
    /// Level 2 experimental system cache purge (disabled by default!).
    pub level2_experimental_enabled: bool,
}

impl CleanupWizardSelection {
    /// Synchronizes checkbox states with a fresh [`SystemSnapshot`] while preserving user edits.
    ///
    /// - `ConfirmedOrphan`: preselected (`true`) on first discovery.
    /// - `SuspectedOrphan`: unchecked (`false`) by default.
    /// - `Protected`: forced `false`.
    /// - Localhost ports: unchecked (`false`) if tied to an `Active` session; otherwise unchecked by default until reviewed or if orphaned.
    /// - Background apps: preselected (`true`) ONLY when `level == BackgroundAppLevel::Selected`.
    pub fn sync_with_snapshot(&mut self, snapshot: &SystemSnapshot) {
        let mut live_orphans = BTreeSet::new();
        for orphan in &snapshot.orphans {
            let key = (orphan.identity.pid, orphan.identity.creation_time);
            live_orphans.insert(key);
            match orphan.state {
                OrphanState::Protected => {
                    self.selected_orphans.insert(key, false);
                }
                OrphanState::ConfirmedOrphan => {
                    self.selected_orphans.entry(key).or_insert(true);
                }
                OrphanState::SuspectedOrphan => {
                    self.selected_orphans.entry(key).or_insert(false);
                }
            }
        }
        self.selected_orphans
            .retain(|k, _| live_orphans.contains(k));

        let mut live_ports = BTreeSet::new();
        for port in &snapshot.ports {
            let key = (port.port, port.identity.pid, port.identity.creation_time);
            live_ports.insert(key);
            let tied_to_active_session = is_port_in_active_session(port, &snapshot.sessions);
            if tied_to_active_session {
                self.selected_ports.insert(key, false);
            } else {
                self.selected_ports.entry(key).or_insert(false);
            }
        }
        self.selected_ports.retain(|k, _| live_ports.contains(k));

        let mut live_bg = BTreeSet::new();
        for app in &snapshot.background_apps {
            live_bg.insert(app.rule_id.clone());
            match app.level {
                BackgroundAppLevel::Selected => {
                    self.selected_bg_apps
                        .entry(app.rule_id.clone())
                        .or_insert(true);
                }
                BackgroundAppLevel::Identified | BackgroundAppLevel::Protected => {
                    self.selected_bg_apps.insert(app.rule_id.clone(), false);
                }
            }
        }
        self.selected_bg_apps.retain(|k, _| live_bg.contains(k));
    }
}

/// Checks if a localhost port belongs to an active AI coding session.
pub fn is_port_in_active_session(port: &PortInfo, sessions: &[AiSession]) -> bool {
    sessions.iter().any(|session| {
        session.state == SessionLifecycleState::Active
            && (session.associated_ports.contains(&port.port)
                || session.root_identity == Some(port.identity)
                || session.tracked_children.contains(&port.identity))
    })
}

/// Single line item inside the mandatory `dry-run` preview modal of Post-Session Cleanup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupDryRunItem {
    pub block_name: &'static str,
    pub display_name: String,
    pub identity: ProcessIdentity,
    pub badge: BadgeStyle,
    pub private_bytes: u64,
    pub warning: Option<String>,
    pub blocked_protected: bool,
}

/// Complete `dry-run` preview rendered before any Post-Session Cleanup execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupDryRunPreview {
    pub items: Vec<CleanupDryRunItem>,
    pub executable_target_count: usize,
    pub protected_skipped_count: usize,
    pub estimated_attributed_private_bytes: u64,
    pub smart_trim_count: usize,
}

/// Builds both the mandatory [`CleanupDryRunPreview`] and [`PostSessionCleanupPlan`] from the 3 wizard blocks.
pub fn build_post_session_cleanup_preview(
    snapshot: &SystemSnapshot,
    selection: &CleanupWizardSelection,
    now: DateTime<Utc>,
) -> (CleanupDryRunPreview, PostSessionCleanupPlan) {
    let mut preview_items = Vec::new();
    let mut selected_orphan_candidates = Vec::new();
    let mut selected_bg_entries = Vec::new();
    let mut seen_identities: BTreeSet<(u32, u64)> = BTreeSet::new();
    let mut orphan_bytes: u64 = 0;
    let mut bg_bytes: u64 = 0;
    let mut executable_target_count = 0usize;
    let mut protected_skipped_count = 0usize;

    // Block 1: Restos de sesiones IA
    for orphan in &snapshot.orphans {
        let key = (orphan.identity.pid, orphan.identity.creation_time);
        let checked = selection
            .selected_orphans
            .get(&key)
            .copied()
            .unwrap_or(false);
        if !checked {
            continue;
        }
        let badge = orphan_state_badge(orphan.state);
        if orphan.state == OrphanState::Protected || !orphan.identity.is_verified() {
            protected_skipped_count += 1;
            preview_items.push(CleanupDryRunItem {
                block_name: "Restos IA",
                display_name: orphan.process_name.clone(),
                identity: orphan.identity,
                badge,
                private_bytes: orphan.ram_bytes,
                warning: Some("Protegido o sin identidad verificable — omitido".to_string()),
                blocked_protected: true,
            });
            continue;
        }

        if seen_identities.insert(key) {
            orphan_bytes = orphan_bytes.saturating_add(orphan.ram_bytes);
            executable_target_count += 1;
        }
        selected_orphan_candidates.push(orphan.clone());
        preview_items.push(CleanupDryRunItem {
            block_name: "Restos IA",
            display_name: orphan.process_name.clone(),
            identity: orphan.identity,
            badge,
            private_bytes: orphan.ram_bytes,
            warning: if orphan.peb_read_degraded {
                Some("Lectura PEB degradada".to_string())
            } else {
                None
            },
            blocked_protected: false,
        });
    }

    // Block 2: Servidores localhost olvidados (mapped safely into orphans_block candidates when included)
    for port in &snapshot.ports {
        let key = (port.port, port.identity.pid, port.identity.creation_time);
        let checked = selection.selected_ports.get(&key).copied().unwrap_or(false);
        if !checked {
            continue;
        }
        let id_key = (port.identity.pid, port.identity.creation_time);
        let active_session = is_port_in_active_session(port, &snapshot.sessions);
        if active_session || !port.identity.is_verified() {
            protected_skipped_count += 1;
            preview_items.push(CleanupDryRunItem {
                block_name: "Localhost",
                display_name: format!(":{} ({})", port.port, port.display_name()),
                identity: port.identity,
                badge: BadgeStyle {
                    label: "Protegido",
                    fg: UNKNOWN,
                    bg: UNKNOWN_DEEP,
                },
                private_bytes: 0,
                warning: Some(if active_session {
                    "Asociado a sesión IA activa — protegido".to_string()
                } else {
                    "Sin ProcessIdentity verificable — omitido".to_string()
                }),
                blocked_protected: true,
            });
            continue;
        }

        if seen_identities.insert(id_key) {
            executable_target_count += 1;
            selected_orphan_candidates.push(OrphanCandidate {
                identity: port.identity,
                process_name: port.process_name.clone(),
                exe_path: if port.exe_path.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(&port.exe_path))
                },
                command_line: port.command_line.as_deref().map(sanitize_command_line),
                state: OrphanState::ConfirmedOrphan,
                reason: format!("Servidor localhost olvidado en :{}", port.port),
                ram_bytes: 0,
                confidence: 1.0,
                peb_read_degraded: port.peb_read_degraded,
                cpu_percent: None,
                evidence: vec![format!("Puerto :{}", port.port)],
                attribution: None,
                event_detected_at: now,
                grace_period_secs: 0,
            });
        }
        preview_items.push(CleanupDryRunItem {
            block_name: "Localhost",
            display_name: format!(":{} ({})", port.port, port.display_name()),
            identity: port.identity,
            badge: BadgeStyle {
                label: "Localhost olvidado",
                fg: WARNING,
                bg: WARNING_DEEP,
            },
            private_bytes: 0,
            warning: None,
            blocked_protected: false,
        });
    }

    // Block 3: Apps secundarias seleccionadas
    for app in &snapshot.background_apps {
        let checked = selection
            .selected_bg_apps
            .get(&app.rule_id)
            .copied()
            .unwrap_or(false);
        if !checked {
            continue;
        }
        if app.level != BackgroundAppLevel::Selected {
            protected_skipped_count += app.processes.len().max(1);
            continue;
        }

        let mut verified_procs = Vec::new();
        for proc_id in &app.processes {
            if !proc_id.is_verified() {
                protected_skipped_count += 1;
                continue;
            }
            if seen_identities.insert((proc_id.pid, proc_id.creation_time)) {
                executable_target_count += 1;
            }
            verified_procs.push(*proc_id);
            preview_items.push(CleanupDryRunItem {
                block_name: "App 2º plano",
                display_name: app.display_name.clone(),
                identity: *proc_id,
                badge: background_level_badge(app.level),
                private_bytes: if verified_procs.len() == 1 {
                    app.total_private_bytes
                } else {
                    0
                },
                warning: if app.warning_hint.is_empty() {
                    None
                } else {
                    Some(app.warning_hint.clone())
                },
                blocked_protected: false,
            });
        }

        if !verified_procs.is_empty() {
            bg_bytes = bg_bytes.saturating_add(app.total_private_bytes);
            let mut app_copy = app.clone();
            app_copy.processes = verified_procs;
            selected_bg_entries.push(app_copy);
        }
    }

    let trim_targets: Vec<ProcessIdentity> = selection
        .smart_trim_targets
        .iter()
        .filter_map(|(pid, ct)| ProcessIdentity::new(*pid, *ct).ok())
        .collect();

    let level = if !selected_bg_entries.is_empty() {
        MemoryCleanupLevel::OrphansTrimAndSelectedBackgroundApps
    } else if !trim_targets.is_empty() {
        MemoryCleanupLevel::OrphansAndWorkingSetTrim
    } else {
        MemoryCleanupLevel::SafeOrphansOnly
    };

    let plan = PostSessionCleanupPlan {
        session_id: None,
        level,
        orphans_block: CleanupOrphansBlock {
            candidates: selected_orphan_candidates,
            estimated_private_bytes: orphan_bytes,
            selected: !preview_items.is_empty() || orphan_bytes > 0,
        },
        working_set_trim_block: CleanupTrimBlock {
            targets: trim_targets.clone(),
            estimated_reclaimable_bytes: 0,
            selected: !trim_targets.is_empty(),
        },
        background_apps_block: CleanupBackgroundAppsBlock {
            apps: selected_bg_entries,
            estimated_private_bytes: bg_bytes,
            selected: bg_bytes > 0,
        },
        created_at: now,
    };

    let estimated_attributed_private_bytes = orphan_bytes.saturating_add(bg_bytes);
    let preview = CleanupDryRunPreview {
        items: preview_items,
        executable_target_count,
        protected_skipped_count,
        estimated_attributed_private_bytes,
        smart_trim_count: trim_targets.len(),
    };

    (preview, plan)
}

/// Formats elapsed duration since a session or detection event in concise Spanish.
pub fn format_relative_age(past: DateTime<Utc>, now: DateTime<Utc>) -> String {
    let secs = now.signed_duration_since(past).num_seconds().max(0);
    if secs < 60 {
        format!("hace {secs} s")
    } else if secs < 3_600 {
        format!("hace {} min", secs / 60)
    } else {
        format!("hace {} h", secs / 3_600)
    }
}

/// Top-level presentation state for all 5 views, modals, and window lifecycle.
#[derive(Debug, Clone)]
pub struct UiPresentationState {
    pub app_state: AppState,
    pub snapshot: Arc<SystemSnapshot>,
    pub active_view: ActiveView,
    pub layout_mode: WindowLayoutMode,
    pub window_visible: bool,
    pub desktop_security: DesktopSecuritySettings,
    pub hide_to_tray_on_close: bool,
    pub allow_exit_now: bool,

    // View 1 (Localhost) filters & cached grouped view
    pub localhost_filter: String,
    pub localhost_status_filter: Option<PortStatus>,
    pub port_groups: Vec<PortGroupViewModel>,

    // View 2 (Sesiones IA & Restos)
    pub sessions_filter: String,
    pub expanded_session_details: BTreeSet<String>,
    pub expanded_orphan_details: BTreeSet<(u32, u64)>,

    // View 3 (Apps en segundo plano)
    pub background_filter: String,
    pub background_level_filter: Option<BackgroundAppLevel>,

    // View 4 (Limpieza Post-Sesión)
    pub cleanup_selection: CleanupWizardSelection,
    pub cleanup_dry_run_modal: Option<CleanupDryRunPreview>,
    pub pending_cleanup_plan: Option<PostSessionCleanupPlan>,
    pub last_cleanup_report: Option<PostSessionCleanupReport>,

    // View 5 (Ajustes & Hooks)
    pub selected_hook_tool: SessionTool,
    pub custom_hook_repo_authorized: bool,
    pub hook_diff_preview: Option<HookDiffPreview>,
    pub hook_verify_report: Option<HookVerifyReport>,
    pub audit_config: AuditConfig,
    pub audit_entries: Vec<AuditEntry>,

    // Shared close subtree preview modal
    pub close_preview_modal: Option<ClosePreviewModalState>,

    // Footer status
    pub status_message: String,
    pub status_is_error: bool,
}

impl Default for UiPresentationState {
    fn default() -> Self {
        Self::new(Arc::new(SystemSnapshot {
            captured_at: Utc::now(),
            ports: Vec::new(),
            sessions: Vec::new(),
            orphans: Vec::new(),
            background_apps: Vec::new(),
            system_memory: SystemMemoryMetrics {
                total_physical_bytes: 0,
                available_physical_bytes: 0,
                memory_load_percent: 0,
                commit_total_bytes: 0,
                commit_limit_bytes: 0,
                pagefile_total_bytes: 0,
                pagefile_available_bytes: 0,
                captured_at: Utc::now(),
            },
            hooks: Vec::new(),
            scan_elapsed_ms: 0,
        }))
    }
}

impl UiPresentationState {
    /// Initializes UI presentation state from an initial [`SystemSnapshot`].
    pub fn new(initial_snapshot: Arc<SystemSnapshot>) -> Self {
        let mut state = Self {
            app_state: AppState::default(),
            snapshot: Arc::clone(&initial_snapshot),
            active_view: ActiveView::Localhost,
            layout_mode: WindowLayoutMode::CompactFloating,
            window_visible: true,
            desktop_security: DesktopSecuritySettings::default(),
            hide_to_tray_on_close: true,
            allow_exit_now: false,
            localhost_filter: String::new(),
            localhost_status_filter: None,
            port_groups: Vec::new(),
            sessions_filter: String::new(),
            expanded_session_details: BTreeSet::new(),
            expanded_orphan_details: BTreeSet::new(),
            background_filter: String::new(),
            background_level_filter: None,
            cleanup_selection: CleanupWizardSelection::default(),
            cleanup_dry_run_modal: None,
            pending_cleanup_plan: None,
            last_cleanup_report: None,
            selected_hook_tool: SessionTool::ClaudeCode,
            custom_hook_repo_authorized: false,
            hook_diff_preview: None,
            hook_verify_report: None,
            audit_config: AuditConfig::default(),
            audit_entries: Vec::new(),
            close_preview_modal: None,
            status_message: "Ready".to_string(),
            status_is_error: false,
        };
        state.ingest_snapshot(initial_snapshot, false);
        state
    }

    /// Applies a new immutable [`SystemSnapshot`] while preserving collapsed-by-default group visibility.
    pub fn ingest_snapshot(&mut self, snapshot: Arc<SystemSnapshot>, count_scan: bool) {
        if self.snapshot.ports != snapshot.ports
            || (self.port_groups.is_empty() && !snapshot.ports.is_empty())
        {
            let groups = build_port_groups(&snapshot.ports);
            let group_pairs: Vec<(&str, usize)> = groups
                .iter()
                .map(|g| (g.key.as_str(), g.active_count))
                .collect();
            let (next_expanded, next_known) = merge_group_visibility_state(
                &self.app_state.expanded_groups,
                &self.app_state.known_groups,
                &group_pairs,
            );

            self.app_state.expanded_groups = next_expanded;
            self.app_state.known_groups = next_known;
            self.app_state.ports = groups
                .iter()
                .flat_map(|g| g.rows.iter().map(|r| r.port.clone()))
                .collect();
            self.port_groups = groups;
        }
        self.app_state.is_scanning = false;
        if count_scan || snapshot.scan_elapsed_ms > 0 {
            self.app_state.last_scan_time = Some(snapshot.captured_at);
        }
        if count_scan {
            self.app_state.total_scans = self.app_state.total_scans.saturating_add(1);
        }

        self.cleanup_selection.sync_with_snapshot(&snapshot);
        self.snapshot = snapshot;

        if count_scan {
            let port_count = self.app_state.ports.len();
            let group_count = self.port_groups.len();
            self.status_message = if port_count > 0 {
                format!(
                    "Watching {port_count} ports in {group_count} folders. Refresh: {}.",
                    self.app_state.refresh_status_text()
                )
            } else {
                format!(
                    "No localhost processes detected. Refresh: {}.",
                    self.app_state.refresh_status_text()
                )
            };
            self.status_is_error = false;
        }
    }

    /// Applies an async [`UiUpdateEvent`] received from `easy-app`.
    pub fn apply_update_event(&mut self, event: UiUpdateEvent) {
        match event {
            UiUpdateEvent::ClosePreviewReady { plan, source_label } => {
                self.close_preview_modal = Some(ClosePreviewModalState {
                    source_label,
                    awaiting_backend_tree: false,
                    plan,
                });
            }
            UiUpdateEvent::CleanupReportReady(report) => {
                self.last_cleanup_report = Some(report);
                self.cleanup_dry_run_modal = None;
                self.pending_cleanup_plan = None;
                self.status_message =
                    "Limpieza post-sesión completada con métricas reales.".to_string();
                self.status_is_error = false;
            }
            UiUpdateEvent::HookDiffPreviewReady(preview) => {
                self.hook_diff_preview = Some(preview);
                self.status_message = "Vista previa Diff de hook generada.".to_string();
                self.status_is_error = false;
            }
            UiUpdateEvent::HookVerifyReady(report) => {
                self.status_is_error = !report.ok;
                self.status_message = report.summary.clone();
                self.hook_verify_report = Some(report);
            }
            UiUpdateEvent::AuditEntriesLoaded(entries) => {
                self.audit_entries = entries.into_iter().map(|e| e.sanitized()).collect();
            }
            UiUpdateEvent::DesktopSecurityLoaded(settings) => self.desktop_security = settings,
            UiUpdateEvent::DesktopPreferencesLoaded {
                refresh_mode,
                ui_mode,
                always_on_top,
            } => {
                self.app_state.refresh_mode = refresh_mode;
                self.app_state.ui_mode = ui_mode;
                self.app_state.always_on_top = always_on_top;
            }
            UiUpdateEvent::StatusMessage { message, is_error } => {
                self.status_message = message;
                self.status_is_error = is_error;
            }
        }
    }

    /// Toggles always-on-top state and dispatches `UiCommand::ToggleAlwaysOnTop`.
    pub fn toggle_always_on_top(&mut self, sink: &UiCommandSink) {
        self.app_state.always_on_top = !self.app_state.always_on_top;
        self.dispatch_command(
            sink,
            UiCommand::ToggleAlwaysOnTop {
                enabled: self.app_state.always_on_top,
            },
        );
        self.set_status(
            if self.app_state.always_on_top {
                "Window pinned to top."
            } else {
                "Window unpinned from top."
            },
            false,
        );
    }

    /// Cycles refresh cadence (`Auto` -> `10s` -> `5s` -> `Manual` -> `Auto`) and dispatches `SetRefreshMode`.
    pub fn cycle_refresh_mode(&mut self, sink: &UiCommandSink) {
        self.app_state.refresh_mode = self.app_state.refresh_mode.next();
        self.dispatch_command(
            sink,
            UiCommand::SetRefreshMode {
                mode: self.app_state.refresh_mode,
            },
        );
        self.set_status(
            format!(
                "Refresh mode set to {}.",
                self.app_state.refresh_status_text()
            ),
            false,
        );
    }

    /// Toggles Human vs Technical mode and dispatches `SetUiMode`.
    pub fn toggle_ui_mode(&mut self, sink: &UiCommandSink) {
        self.app_state.ui_mode = match self.app_state.ui_mode {
            UiMode::Human => UiMode::Technical,
            UiMode::Technical => UiMode::Human,
        };
        self.dispatch_command(
            sink,
            UiCommand::SetUiMode {
                mode: self.app_state.ui_mode,
            },
        );
        self.set_status(
            match self.app_state.ui_mode {
                UiMode::Human => "Modo Humano activado.",
                UiMode::Technical => "Modo Técnico activado.",
            },
            false,
        );
    }

    /// Expands all current localhost groups (`PAR-PRES-06`).
    pub fn expand_all_groups(&mut self, sink: &UiCommandSink) {
        self.app_state.expanded_groups = self.port_groups.iter().map(|g| g.key.clone()).collect();
        self.dispatch_command(sink, UiCommand::ExpandAllGroups);
        self.set_status("All folders expanded.", false);
    }

    /// Collapses all current localhost groups (`PAR-PRES-06`).
    pub fn collapse_all_groups(&mut self, sink: &UiCommandSink) {
        self.app_state.expanded_groups.clear();
        self.dispatch_command(sink, UiCommand::CollapseAllGroups);
        self.set_status("All folders collapsed.", false);
    }

    /// Toggles a single localhost group open/closed.
    pub fn toggle_group_expanded(&mut self, group_key: &str, sink: &UiCommandSink) {
        let expanded = if self.app_state.expanded_groups.contains(group_key) {
            self.app_state.expanded_groups.remove(group_key);
            false
        } else {
            self.app_state.expanded_groups.insert(group_key.to_string());
            true
        };
        self.dispatch_command(
            sink,
            UiCommand::ToggleGroupExpanded {
                group_key: group_key.to_string(),
                expanded,
            },
        );
    }

    /// Requests immediate scan refresh (`Reload` / `<F5>`).
    pub fn request_refresh_now(&mut self, sink: &UiCommandSink) {
        self.app_state.is_scanning = true;
        self.set_status("Scanning localhost ports...", false);
        self.dispatch_command(sink, UiCommand::RefreshNow);
    }

    /// Opens the mandatory Close Subtree Preview Modal for a target process and requests live tree preview.
    pub fn open_close_preview_for_process(
        &mut self,
        identity: ProcessIdentity,
        process_name: &str,
        private_bytes: u64,
        source_label: String,
        sink: &UiCommandSink,
    ) {
        let fallback_plan = build_close_plan_from_tree(
            identity,
            None,
            &self.snapshot.ports,
            process_name,
            private_bytes,
        );
        self.close_preview_modal = Some(ClosePreviewModalState {
            source_label,
            awaiting_backend_tree: true,
            plan: fallback_plan,
        });
        self.dispatch_command(sink, UiCommand::PreviewCloseProcess { identity });
    }

    /// Confirms the Close Subtree Preview Modal and emits `UiCommand::CloseProcessTree`.
    pub fn confirm_close_preview(&mut self, sink: &UiCommandSink) {
        if let Some(modal) = self.close_preview_modal.take() {
            let root = modal.plan.root;
            self.dispatch_command(sink, UiCommand::CloseProcessTree { plan: modal.plan });
            self.set_status(format!("Cierre seguro solicitado para {root}."), false);
        }
    }

    /// Opens the mandatory `dry-run` preview modal for Post-Session Cleanup.
    pub fn open_cleanup_dry_run_modal(&mut self, now: DateTime<Utc>) {
        let (preview, plan) =
            build_post_session_cleanup_preview(&self.snapshot, &self.cleanup_selection, now);
        self.cleanup_dry_run_modal = Some(preview);
        self.pending_cleanup_plan = Some(plan);
    }

    /// Confirms the Post-Session Cleanup `dry-run` modal and emits `UiCommand::EndSessionCleanup`.
    pub fn confirm_cleanup_execution(&mut self, sink: &UiCommandSink) {
        if let Some(plan) = self.pending_cleanup_plan.take() {
            self.cleanup_dry_run_modal = None;
            self.dispatch_command(sink, UiCommand::EndSessionCleanup { plan });
            self.set_status("Ejecutando limpieza post-sesión segura...", false);
        }
    }

    /// Updates footer status banner.
    pub fn set_status(&mut self, message: impl Into<String>, is_error: bool) {
        self.status_message = message.into();
        self.status_is_error = is_error;
    }

    /// Dispatches a `UiCommand` via the sink, surfacing channel errors cleanly in status.
    pub fn dispatch_command(&mut self, sink: &UiCommandSink, cmd: UiCommand) {
        if let Err(err) = sink.send_command(cmd) {
            self.set_status(err.to_string(), true);
        }
    }

    /// Dispatches an `ExtendedUiAction` via the sink, surfacing channel errors cleanly in status.
    pub fn dispatch_extended(&mut self, sink: &UiCommandSink, action: ExtendedUiAction) {
        if let Err(err) = sink.send_extended(action) {
            self.set_status(err.to_string(), true);
        }
    }

    /// Summary bar text for View 1 header (`N folders | M localhost | A active | X ms`).
    pub fn localhost_summary_text(&self) -> String {
        let active_count = self
            .app_state
            .ports
            .iter()
            .filter(|p| p.status == PortStatus::Active)
            .count();
        format_localhost_summary_bar(
            self.port_groups.len(),
            self.app_state.ports.len(),
            active_count,
            self.snapshot.scan_elapsed_ms,
        )
    }
}

/// Non-blocking snapshot watch receiver wrapper for the GUI thread.
pub struct SnapshotReceiver {
    rx: watch::Receiver<Arc<SystemSnapshot>>,
}

impl SnapshotReceiver {
    /// Wraps a `tokio::sync::watch::Receiver<Arc<SystemSnapshot>>`.
    pub fn new(rx: watch::Receiver<Arc<SystemSnapshot>>) -> Self {
        Self { rx }
    }

    /// Returns the initial snapshot without marking anything pending.
    pub fn current_snapshot(&self) -> Arc<SystemSnapshot> {
        Arc::clone(&self.rx.borrow())
    }

    /// Checks non-blockingly whether a newer snapshot arrived since the last UI pass.
    pub fn take_if_changed(&mut self) -> Option<Arc<SystemSnapshot>> {
        match self.rx.has_changed() {
            Ok(true) => Some(Arc::clone(&self.rx.borrow_and_update())),
            Ok(false) | Err(_) => None,
        }
    }
}

/// Async helper that wakes the `eframe` UI (`0 Hz` idle) ONLY when a new [`SystemSnapshot`] publishes.
pub async fn forward_snapshot_repaints(
    mut rx: watch::Receiver<Arc<SystemSnapshot>>,
    ctx: egui::Context,
) {
    while rx.changed().await.is_ok() {
        ctx.request_repaint();
    }
}

/// Helper to build a test/fallback [`SessionId`] without panics.
pub fn session_display_id(id: &SessionId) -> &str {
    id.as_str()
}
