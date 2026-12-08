use std::collections::{BTreeSet, HashMap};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use easy_core::{
    sanitize_command_line, AuditAction, AuditEntry, ClosePlan, CloseStepResult, EasyError,
    GracefulCloseMethod, ImmutableSystemAllowlist, PortInfo, ProcessIdentity, ProcessNode,
    RawProcessInfo, SessionLifecycleState, SessionTool, UiCommand,
};
use easy_monitor::{
    is_protected_ide_executable, is_protected_self_executable, BackgroundAppManager,
    CommandOutcome, MemoryRecoveryService, MonitorError, MonitorResult, PostSessionExecuteOptions,
    SmartTrimTarget, UiCommandHandler,
};
use easy_sessions::{AiFingerprintEngine, OrphanReaper, ReaperConfig, SessionsError};
use easy_ui::{
    build_close_plan_from_tree, session_tool_label, ExtendedUiAction, HookDiffPreview,
    HookVerifyReport, UiUpdateEvent,
};
use easy_windows::elevation::ElevationLaunchOutcome;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::config::normalize_audit_config;
use crate::error::{AppError, AppResult};
use crate::runtime::{BackendProviders, SharedEngineState, UiEventSender};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Abstracts desktop launches so UI commands stay safe and testable.
pub trait ShellLauncher: Send + Sync {
    fn open_loopback_url(&self, url: &str) -> AppResult<()>;
    fn open_local_directory(&self, dir: &Path) -> AppResult<()>;
}

/// Production Windows launcher for Chrome and Explorer.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsShellLauncher;

impl ShellLauncher for WindowsShellLauncher {
    fn open_loopback_url(&self, url: &str) -> AppResult<()> {
        let validated = validate_loopback_url_string(url)?;
        let browser = match find_chrome(easy_windows::shell::chrome_install_roots()) {
            Some(browser) => browser,
            None => easy_windows::shell::system_explorer().map_err(EasyError::from)?,
        };
        spawn_desktop_target(&browser, &validated)
    }

    fn open_local_directory(&self, dir: &Path) -> AppResult<()> {
        let validated = validate_local_folder_target(dir)?;
        let explorer = easy_windows::shell::system_explorer().map_err(EasyError::from)?;
        spawn_desktop_target(&explorer, &validated)
    }
}

pub(crate) fn find_chrome(install_roots: impl IntoIterator<Item = PathBuf>) -> Option<PathBuf> {
    install_roots
        .into_iter()
        .map(|root| root.join(r"Google\Chrome\Application\chrome.exe"))
        .find_map(|candidate| easy_windows::shell::local_shell_executable(&candidate).ok())
}

fn spawn_desktop_target(program: &Path, target: impl AsRef<std::ffi::OsStr>) -> AppResult<()> {
    let directory = program
        .parent()
        .ok_or_else(|| AppError::InvalidActionInput {
            reason: "El programa de Windows debe tener una ruta absoluta.".to_string(),
        })?;
    Command::new(program)
        .current_dir(directory)
        .arg(target)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|source| AppError::Io {
            context: "launching a validated desktop program".to_string(),
            path: None,
            source,
        })?;
    Ok(())
}

/// Abstracts scoped UAC elevation requests (`easy_windows::elevation`) for safe testing.
pub trait ElevationExecutor: Send + Sync {
    fn execute_level2_purge(
        &self,
        allowlist: &ImmutableSystemAllowlist,
    ) -> AppResult<ElevationLaunchOutcome>;
}

/// Keeps Level 2 unavailable until a Windows cache flusher is implemented.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsElevationExecutor;

impl ElevationExecutor for WindowsElevationExecutor {
    fn execute_level2_purge(
        &self,
        _allowlist: &ImmutableSystemAllowlist,
    ) -> AppResult<ElevationLaunchOutcome> {
        Err(AppError::Level2Unavailable)
    }
}

/// Builds and validates a loopback-only browser URL (`http://localhost:{port}`).
pub fn validate_loopback_browser_url(port: u16) -> AppResult<String> {
    if port == 0 {
        return Err(AppError::InvalidActionInput {
            reason: "port 0 is not a valid loopback HTTP port".to_string(),
        });
    }
    let url = format!("http://localhost:{port}");
    validate_loopback_url_string(&url)
}

/// Validates that a URL string strictly matches `http://localhost:<1..=65535>`.
pub fn validate_loopback_url_string(url: &str) -> AppResult<String> {
    let trimmed = url.trim();
    let Some(port_part) = trimmed.strip_prefix("http://localhost:") else {
        return Err(AppError::InvalidActionInput {
            reason: "La dirección del navegador debe ser HTTP localhost.".to_string(),
        });
    };
    if port_part.is_empty() || !port_part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AppError::InvalidActionInput {
            reason: "El puerto de localhost debe ser numérico.".to_string(),
        });
    }
    let port: u16 = port_part
        .parse()
        .map_err(|_| AppError::InvalidActionInput {
            reason: "El puerto de localhost supera el rango válido.".to_string(),
        })?;
    if port == 0 {
        return Err(AppError::InvalidActionInput {
            reason: "port 0 is not allowed".to_string(),
        });
    }
    Ok(format!("http://localhost:{port}"))
}

/// Validates the target before handing it to Explorer.
pub fn validate_local_folder_target(path: &Path) -> AppResult<PathBuf> {
    easy_windows::shell::local_project_folder(path).map_err(|error| AppError::InvalidActionInput {
        reason: error.to_string(),
    })
}

/// Core command and extended-action executor bridging `easy-ui` to Windows and domain services.
#[derive(Clone)]
pub struct AppActionExecutor {
    pub(crate) state: Arc<Mutex<SharedEngineState>>,
    pub(crate) providers: BackendProviders,
    pub(crate) shell: Arc<dyn ShellLauncher>,
    pub(crate) elevation: Arc<dyn ElevationExecutor>,
    pub(crate) ui_events: UiEventSender,
}

impl AppActionExecutor {
    /// Creates a wired [`AppActionExecutor`].
    pub fn new(
        state: Arc<Mutex<SharedEngineState>>,
        providers: BackendProviders,
        shell: Arc<dyn ShellLauncher>,
        elevation: Arc<dyn ElevationExecutor>,
        ui_events: UiEventSender,
    ) -> Self {
        Self {
            state,
            providers,
            shell,
            elevation,
            ui_events,
        }
    }

    /// Executes a non-cadence [`UiCommand`] inside `tokio::task::spawn_blocking`.
    pub async fn execute_ui_command(&self, command: UiCommand) -> MonitorResult<CommandOutcome> {
        let executor = self.clone();
        match tokio::task::spawn_blocking(move || executor.execute_ui_command_blocking(command))
            .await
        {
            Ok(res) => res,
            Err(err) => {
                warn!(error = %err, "blocking UI command task panicked or cancelled");
                Ok(CommandOutcome::default())
            }
        }
    }

    /// Executes an [`ExtendedUiAction`] dispatched from Settings, Cleanup, or System Tray.
    pub async fn execute_extended_action(
        &self,
        action: ExtendedUiAction,
        shutdown_token: &CancellationToken,
    ) -> AppResult<bool> {
        if matches!(action, ExtendedUiAction::QuitRequested) {
            info!("quit requested from UI/tray; cancelling background coordinator");
            shutdown_token.cancel();
            return Ok(false);
        }

        let executor = self.clone();
        match tokio::task::spawn_blocking(move || executor.execute_extended_blocking(action)).await
        {
            Ok(res) => res,
            Err(err) => Err(AppError::Io {
                context: "joining extended UI action task".to_string(),
                path: None,
                source: std::io::Error::other(err.to_string()),
            }),
        }
    }

    fn execute_ui_command_blocking(&self, command: UiCommand) -> MonitorResult<CommandOutcome> {
        match command {
            UiCommand::RefreshNow => Ok(CommandOutcome {
                request_immediate_refresh: true,
            }),
            UiCommand::SetRefreshMode { mode } => {
                if let Err(err) = self.update_settings(|s| s.refresh_mode = mode) {
                    self.report_error("guardar modo de refresco", &err);
                }
                Ok(CommandOutcome::default())
            }
            UiCommand::SetUiMode { mode } => {
                if let Err(err) = self.update_settings(|s| s.ui_mode = mode) {
                    self.report_error("guardar modo de presentación", &err);
                }
                Ok(CommandOutcome::default())
            }
            UiCommand::ToggleAlwaysOnTop { enabled } => {
                if let Err(err) = self.update_settings(|s| s.always_on_top = enabled) {
                    self.report_error("guardar preferencia always-on-top", &err);
                }
                Ok(CommandOutcome::default())
            }
            UiCommand::ToggleGroupExpanded {
                group_key,
                expanded,
            } => {
                debug!(%group_key, expanded, "localhost group visibility toggled");
                Ok(CommandOutcome::default())
            }
            UiCommand::ExpandAllGroups => {
                debug!("expanded all localhost groups");
                Ok(CommandOutcome::default())
            }
            UiCommand::CollapseAllGroups => {
                debug!("collapsed all localhost groups");
                Ok(CommandOutcome::default())
            }
            UiCommand::OpenInBrowser { port } => {
                match validate_loopback_browser_url(port).and_then(|url| {
                    self.shell.open_loopback_url(&url)?;
                    Ok(url)
                }) {
                    Ok(url) => {
                        self.ui_events
                            .send_status(format!("Abierto en navegador: {url}"), false);
                    }
                    Err(err) => self.report_error("abrir navegador local", &err),
                }
                Ok(CommandOutcome::default())
            }
            UiCommand::OpenProjectFolder { path } => {
                let result = self
                    .lock_state()
                    .map(|state| state.settings.security.open_project_folders)
                    .and_then(|enabled| {
                        require_enabled(
                            enabled,
                            "La apertura de carpetas está desactivada en Ajustes.",
                        )
                    })
                    .and_then(|()| self.shell.open_local_directory(&path));
                match result {
                    Ok(()) => {
                        self.ui_events
                            .send_status(format!("Carpeta abierta: {}", path.display()), false);
                    }
                    Err(err) => self.report_error("abrir carpeta en Explorer", &err),
                }
                Ok(CommandOutcome::default())
            }
            UiCommand::PreviewCloseProcess { identity } => {
                match self.handle_preview_close(identity) {
                    Ok((plan, source_label)) => {
                        self.ui_events
                            .send(UiUpdateEvent::ClosePreviewReady { plan, source_label });
                    }
                    Err(err) => self.report_error("previsualizar árbol de procesos", &err),
                }
                Ok(CommandOutcome::default())
            }
            UiCommand::CloseProcessTree { plan } => match self.handle_close_process_tree(plan) {
                Ok(msg) => {
                    self.ui_events.send_status(msg, false);
                    self.push_recent_audit_entries(50);
                    Ok(CommandOutcome {
                        request_immediate_refresh: true,
                    })
                }
                Err(err) => {
                    self.report_error("cerrar árbol de procesos", &err);
                    Ok(CommandOutcome::default())
                }
            },
            UiCommand::EndSessionCleanup { plan } => match self.handle_end_session_cleanup(plan) {
                Ok(report) => {
                    self.ui_events
                        .send(UiUpdateEvent::CleanupReportReady(report));
                    self.push_recent_audit_entries(50);
                    Ok(CommandOutcome {
                        request_immediate_refresh: true,
                    })
                }
                Err(err) => {
                    self.report_error("ejecutar limpieza post-sesión", &err);
                    Ok(CommandOutcome::default())
                }
            },
            UiCommand::RunSmartTrim { targets } => match self.handle_smart_trim(&targets) {
                Ok(msg) => {
                    self.ui_events.send_status(msg, false);
                    self.push_recent_audit_entries(50);
                    Ok(CommandOutcome {
                        request_immediate_refresh: true,
                    })
                }
                Err(err) => {
                    self.report_error("aplicar Smart Trim manual", &err);
                    Ok(CommandOutcome::default())
                }
            },
            UiCommand::SetBackgroundAppLevel { rule_id, level } => {
                match self.handle_set_background_level(&rule_id, level) {
                    Ok(()) => Ok(CommandOutcome {
                        request_immediate_refresh: true,
                    }),
                    Err(err) => {
                        self.report_error("actualizar política de app secundaria", &err);
                        Ok(CommandOutcome::default())
                    }
                }
            }
        }
    }

    fn execute_extended_blocking(&self, action: ExtendedUiAction) -> AppResult<bool> {
        match action {
            ExtendedUiAction::PreviewHookDiff {
                tool,
                allow_repo_paths,
            } => {
                let preview = self.handle_preview_hook_diff(&tool, allow_repo_paths)?;
                self.ui_events
                    .send(UiUpdateEvent::HookDiffPreviewReady(preview));
                Ok(false)
            }
            ExtendedUiAction::InstallHook {
                tool,
                allow_repo_paths,
            } => {
                let msg = self.handle_install_hook(&tool, allow_repo_paths)?;
                self.ui_events.send_status(msg, false);
                Ok(true)
            }
            ExtendedUiAction::UninstallHook { tool } => {
                let msg = self.handle_uninstall_hook(&tool)?;
                self.ui_events.send_status(msg, false);
                Ok(true)
            }
            ExtendedUiAction::VerifyHooks => {
                let report = self.handle_verify_hooks()?;
                self.ui_events.send(UiUpdateEvent::HookVerifyReady(report));
                Ok(false)
            }
            ExtendedUiAction::ReloadRules => {
                let msg = self.handle_reload_rules()?;
                self.ui_events.send_status(msg, false);
                self.push_recent_audit_entries(50);
                Ok(true)
            }
            ExtendedUiAction::RefreshAuditLog { max_entries } => {
                self.push_recent_audit_entries(max_entries.clamp(1, 500));
                Ok(false)
            }
            ExtendedUiAction::UpdateAuditConfig(new_cfg) => {
                let normalized = normalize_audit_config(new_cfg);
                self.handle_update_audit_config(normalized)?;
                self.ui_events.send_status(
                    format!(
                        "Auditoría actualizada: retención {} días, rotación {} MB.",
                        normalized.retention_days,
                        normalized.max_file_bytes / (1024 * 1024)
                    ),
                    false,
                );
                Ok(false)
            }
            ExtendedUiAction::UpdateDesktopSecurity(settings) => {
                self.update_settings(|s| s.security = settings)?;
                self.ui_events
                    .send(UiUpdateEvent::DesktopSecurityLoaded(settings));
                self.ui_events
                    .send_status("Preferencias de seguridad guardadas.".to_string(), false);
                Ok(true)
            }
            ExtendedUiAction::RunLevel2SystemCachePurge => {
                self.require_process_actions()?;
                let msg = self.handle_level2_uac_purge()?;
                self.ui_events.send_status(msg, false);
                self.push_recent_audit_entries(50);
                Ok(true)
            }
            ExtendedUiAction::WindowVisibilityChanged { .. } | ExtendedUiAction::QuitRequested => {
                Ok(false)
            }
        }
    }

    fn update_settings<F>(&self, mutate: F) -> AppResult<()>
    where
        F: FnOnce(&mut crate::config::AppSettings),
    {
        let mut guard = self.lock_state()?;
        let mut settings = guard.settings.clone();
        mutate(&mut settings);
        settings.save(&guard.paths.config_path)?;
        guard.settings = settings;
        Ok(())
    }

    fn handle_preview_close(&self, identity: ProcessIdentity) -> AppResult<(ClosePlan, String)> {
        let tree = self.providers.process.build_process_tree(identity)?;
        let fallback_proc = if tree.is_none() {
            self.providers.process.get_process(identity)?
        } else {
            None
        };

        let guard = self.lock_state()?;
        let ports = guard.latest_ports.clone();
        let allowlist = guard.allowlist.clone();
        let live_processes = guard.latest_processes.clone();
        drop(guard);

        let fallback_name = tree
            .as_ref()
            .map(|n| n.name.clone())
            .or_else(|| fallback_proc.as_ref().map(|p| p.name.clone()))
            .unwrap_or_else(|| format!("pid-{}", identity.pid));
        let fallback_priv = tree
            .as_ref()
            .map(|n| n.memory.private_bytes)
            .or_else(|| fallback_proc.as_ref().map(|p| p.memory.private_bytes))
            .unwrap_or(0);

        let raw_plan = build_close_plan_from_tree(
            identity,
            tree.as_ref(),
            &ports,
            &fallback_name,
            fallback_priv,
        );
        let plan = apply_protection_guards_to_plan(
            raw_plan,
            tree.as_ref(),
            fallback_proc.as_ref(),
            &live_processes,
            &allowlist,
        );
        let label = format!("{} (PID {})", fallback_name, identity.pid);
        Ok((plan, label))
    }

    fn handle_close_process_tree(&self, plan: ClosePlan) -> AppResult<String> {
        self.require_process_actions()?;
        let (allowlist, audit_logger, live_processes, ports) = {
            let guard = self.lock_state()?;
            (
                guard.allowlist.clone(),
                guard.audit_logger.clone(),
                guard.latest_processes.clone(),
                guard.latest_ports.clone(),
            )
        };

        let guarded_plan =
            apply_protection_guards_to_plan(plan, None, None, &live_processes, &allowlist);
        let result = self
            .providers
            .process
            .execute_close_plan(&guarded_plan, &allowlist)?;

        let root_cmd = live_processes
            .iter()
            .find(|p| p.identity == guarded_plan.root)
            .and_then(|p| p.command_line.as_deref())
            .map(sanitize_command_line);
        let root_name = guarded_plan
            .items
            .first()
            .map(|i| i.name.clone())
            .unwrap_or_else(|| format!("pid-{}", guarded_plan.root.pid));
        let root_port = ports
            .iter()
            .find(|p| p.identity == guarded_plan.root)
            .map(|p| p.port);
        let now = self.providers.clock.now_utc();

        for step in &result.steps {
            if let CloseStepResult::SkippedProtected { reason } = &step.result {
                let blocked_process = live_processes
                    .iter()
                    .find(|process| process.identity == step.identity);
                let blocked_name = guarded_plan
                    .items
                    .iter()
                    .find(|item| item.identity == step.identity)
                    .map(|item| item.name.clone())
                    .or_else(|| blocked_process.map(|process| process.name.clone()))
                    .unwrap_or_else(|| format!("pid-{}", step.identity.pid));
                audit_logger.record(&AuditEntry {
                    timestamp: now,
                    session_id: None,
                    action: AuditAction::ProtectedProcessBlocked {
                        pid: step.identity.pid,
                        process_name: blocked_name,
                        reason: reason.clone(),
                    },
                    outcome: "blocked".to_string(),
                    detail: blocked_process
                        .and_then(|process| process.command_line.as_deref())
                        .map(sanitize_command_line),
                })?;
            }
        }

        if let Some(port) = root_port {
            audit_logger.record(&AuditEntry {
                timestamp: now,
                session_id: None,
                action: AuditAction::PortClosed {
                    identity: guarded_plan.root,
                    port: Some(port),
                    process_name: root_name.clone(),
                    outcome: format!(
                        "terminated={} already_exited={} skipped={} failed={}",
                        result.terminated_count,
                        result.already_exited_count,
                        result.skipped_count,
                        result.failed_count
                    ),
                },
                outcome: "port_tree_closed".to_string(),
                detail: root_cmd.clone(),
            })?;
        }

        audit_logger.record(&AuditEntry {
            timestamp: now,
            session_id: None,
            action: AuditAction::ProcessTreeClosed {
                root: result.root,
                terminated_count: result.terminated_count,
                attributed_private_bytes_before: result.attributed_private_bytes_before,
            },
            outcome: format!(
                "terminated={} already_exited={} skipped={} failed={}",
                result.terminated_count,
                result.already_exited_count,
                result.skipped_count,
                result.failed_count
            ),
            detail: root_cmd,
        })?;

        Ok(format!(
            "Cierre seguro {} — cerrados: {}, ya salidos: {}, protegidos omitidos: {}, fallidos: {}.",
            root_name,
            result.terminated_count,
            result.already_exited_count,
            result.skipped_count,
            result.failed_count
        ))
    }

    fn handle_end_session_cleanup(
        &self,
        plan: easy_core::PostSessionCleanupPlan,
    ) -> AppResult<easy_core::PostSessionCleanupReport> {
        self.require_process_actions()?;
        let (allowlist, audit_logger, ports, live_processes, sessions) = {
            let guard = self.lock_state()?;
            (
                guard.allowlist.clone(),
                guard.audit_logger.clone(),
                guard.latest_ports.clone(),
                guard.latest_processes.clone(),
                guard.latest_sessions.clone(),
            )
        };

        let idle_set = compute_idle_identity_set(&live_processes, &ports, &sessions);
        let recovery = MemoryRecoveryService::new(allowlist).with_audit_logger(audit_logger);
        let report = recovery.execute_post_session_plan_with_options(
            &plan,
            &*self.providers.process,
            &*self.providers.memory,
            &*self.providers.clock,
            &ports,
            &PostSessionExecuteOptions {
                verified_idle_identities: Some(idle_set),
            },
        )?;
        Ok(report)
    }

    fn handle_smart_trim(&self, targets: &[ProcessIdentity]) -> AppResult<String> {
        self.require_process_actions()?;
        if targets.is_empty() {
            return Err(AppError::InvalidActionInput {
                reason: "no Smart Trim target identities provided".to_string(),
            });
        }

        let (allowlist, audit_logger, ports, sessions) = {
            let guard = self.lock_state()?;
            (
                guard.allowlist.clone(),
                guard.audit_logger.clone(),
                guard.latest_ports.clone(),
                guard.latest_sessions.clone(),
            )
        };

        let active_busy_ids = busy_session_and_port_identities(&ports, &sessions);
        let mut trim_targets = Vec::with_capacity(targets.len());

        for &identity in targets {
            if let Some(raw) = self.providers.process.get_process(identity)? {
                let is_idle = !active_busy_ids.contains(&raw.identity);
                trim_targets.push(SmartTrimTarget::from_raw_process(&raw, is_idle, true));
            }
        }

        if trim_targets.is_empty() {
            return Ok("Smart Trim: los procesos seleccionados ya finalizaron.".to_string());
        }

        let recovery = MemoryRecoveryService::new(allowlist).with_audit_logger(audit_logger);
        let report = recovery.run_smart_trim(
            &trim_targets,
            &*self.providers.memory,
            &*self.providers.clock,
        )?;
        Ok(format!(
            "Smart Trim manual completado: {} recortados (delta WS: {} bytes). {}",
            report.trimmed_count, report.working_set_delta_bytes, report.explanation
        ))
    }

    fn handle_set_background_level(
        &self,
        rule_id: &str,
        level: easy_core::BackgroundAppLevel,
    ) -> AppResult<()> {
        let mut guard = self.lock_state()?;
        let result = guard.background_manager.set_level(rule_id, level);
        if let Err(MonitorError::ProtectedProcessBlocked { pid, name, reason }) = result {
            let entry = AuditEntry {
                timestamp: self.providers.clock.now_utc(),
                session_id: None,
                action: AuditAction::ProtectedProcessBlocked {
                    pid,
                    process_name: name.clone(),
                    reason: reason.clone(),
                },
                outcome: "blocked".to_string(),
                detail: Some(format!("background_rule={rule_id}")),
            };
            let _ = guard.audit_logger.record(&entry);
            return Err(AppError::Monitor(MonitorError::ProtectedProcessBlocked {
                pid,
                name,
                reason,
            }));
        }
        result?;
        Ok(())
    }

    fn handle_preview_hook_diff(
        &self,
        tool: &SessionTool,
        allow_repo_paths: bool,
    ) -> AppResult<HookDiffPreview> {
        let installer = {
            let guard = self.lock_state()?;
            guard.hook_installer.clone()
        };
        let preview = installer.preview_install(tool, None)?;
        let mut backup_note = if preview.already_installed {
            "El hook de EASY-LOCALHOST ya está presente en esta configuración.".to_string()
        } else if preview.target_path.exists() {
            "Se guardará backup automático con timestamp antes de editar este archivo.".to_string()
        } else {
            "Se creará archivo nuevo; Desinstalar / Restaurar lo eliminará limpiamente.".to_string()
        };
        if preview.requires_repo_authorization && !allow_repo_paths {
            backup_note.push_str(
                " BLOQUEO DE REPOSITORIO ACTIVO: marca la casilla de autorización explícita para escribir aquí.",
            );
        }

        Ok(HookDiffPreview {
            tool: preview.tool,
            target_path: preview.target_path,
            requires_repo_authorization: preview.requires_repo_authorization,
            backup_note,
            diff_lines: preview.unified_diff.lines().map(str::to_string).collect(),
        })
    }

    fn handle_install_hook(&self, tool: &SessionTool, allow_repo_paths: bool) -> AppResult<String> {
        let installer = {
            let guard = self.lock_state()?;
            guard.hook_installer.clone()
        };
        let preview = installer.preview_install(tool, None)?;
        let allow_project_dir = if allow_repo_paths {
            Some(preview.target_path.as_path())
        } else {
            None
        };
        let outcome = installer.install(tool, None, allow_project_dir, &*self.providers.clock)?;
        let label = session_tool_label(tool);
        if !outcome.modified {
            return Ok(format!(
                "Hook para {label} ya estaba instalado en '{}'.",
                outcome.preview.target_path.display()
            ));
        }
        let backup_info = outcome.backup_path.map_or_else(
            || "sin archivo previo (instalación limpia)".to_string(),
            |p| format!("backup en '{}'", p.display()),
        );
        Ok(format!(
            "Hook para {label} instalado en '{}' ({backup_info}).",
            outcome.preview.target_path.display()
        ))
    }

    fn handle_uninstall_hook(&self, tool: &SessionTool) -> AppResult<String> {
        let installer = {
            let guard = self.lock_state()?;
            guard.hook_installer.clone()
        };
        let outcome = installer.uninstall(tool, None)?;
        let label = session_tool_label(tool);
        if outcome.existed_before {
            Ok(format!(
                "Hook de {label} desinstalado y '{}' restaurado desde backup.",
                outcome.target_path.display()
            ))
        } else {
            Ok(format!(
                "Hook de {label} eliminado ('{}' no existía antes de instalar).",
                outcome.target_path.display()
            ))
        }
    }

    fn handle_verify_hooks(&self) -> AppResult<HookVerifyReport> {
        let (installer, verify_reg_path, matrix) = {
            let guard = self.lock_state()?;
            (
                guard.hook_installer.clone(),
                guard.paths.verify_registry_path.clone(),
                guard
                    .hook_installer
                    .inspect_hook_matrix(Some(&guard.registry)),
            )
        };

        let mut all_ok = true;
        let mut details = Vec::new();
        for tool in [SessionTool::ClaudeCode, SessionTool::CodexCli] {
            let label = session_tool_label(&tool);
            let disk_entry = matrix.iter().find(|h| h.tool == tool);
            let installed_path = disk_entry
                .filter(|h| h.installed)
                .and_then(|h| h.hook_path.as_deref());

            match installer.verify_hooks(
                &tool,
                installed_path,
                &verify_reg_path,
                &*self.providers.clock,
            ) {
                Ok(rep) => {
                    let cfg_tag = if rep.config_hook_present {
                        "hook instalado en disco + round-trip OK"
                    } else {
                        "round-trip start/stop OK (hook no instalado aún en disco)"
                    };
                    details.push(format!(
                        "{label}: {cfg_tag} · privacidad minimizada={} · {} ms",
                        rep.privacy_minimized, rep.elapsed_ms
                    ));
                }
                Err(err) => {
                    all_ok = false;
                    details.push(format!("{label}: ERROR — {err}"));
                }
            }
        }

        for passive in [
            SessionTool::Orca,
            SessionTool::Antigravity,
            SessionTool::VsCodeCursor,
        ] {
            let label = session_tool_label(&passive);
            details.push(format!(
                "{label}: Modo Wrap/Pasivo (Job Object + escáner pasivo; sin hook nativo asumido)"
            ));
        }

        let summary = if all_ok {
            "Autoverificación de hooks completada sin fugas de prompts ni errores.".to_string()
        } else {
            "Autoverificación detectó incidencias en hooks compatibles.".to_string()
        };

        Ok(HookVerifyReport {
            ok: all_ok,
            summary,
            details,
        })
    }

    fn handle_reload_rules(&self) -> AppResult<String> {
        let mut guard = self.lock_state()?;
        let bundle = guard.rule_loader.load_bundle()?;
        let ai_count = bundle.ai_signatures.signatures.len();
        let bg_count = bundle.background_apps.apps.len();
        let source_summary = bundle.source_summary();

        let engine = AiFingerprintEngine::from_config(bundle.ai_signatures)?;
        let reaper = OrphanReaper::new(ReaperConfig::default(), engine.clone());
        let bg_manager = BackgroundAppManager::with_overrides_path(
            bundle.background_apps,
            &guard.paths.background_overrides_path,
        )?;

        guard.allowlist = bundle.allowlist;
        guard.ai_engine = engine;
        guard.reaper = reaper;
        guard.background_manager = bg_manager;

        guard.audit_logger.record(&AuditEntry {
            timestamp: self.providers.clock.now_utc(),
            session_id: None,
            action: AuditAction::RuleReloaded {
                source: source_summary.clone(),
            },
            outcome: format!("ai_signatures={ai_count} background_apps={bg_count}"),
            detail: Some(source_summary.clone()),
        })?;

        Ok(format!(
            "Reglas recargadas ({ai_count} firmas IA, {bg_count} apps 2º plano) desde {source_summary}."
        ))
    }

    fn handle_update_audit_config(&self, cfg: easy_core::AuditConfig) -> AppResult<()> {
        let mut guard = self.lock_state()?;
        guard.settings.audit = cfg;
        let path = guard.paths.config_path.clone();
        guard.settings.save(&path)?;
        let log_path = guard.audit_logger.log_path().to_path_buf();
        guard.audit_logger = easy_core::AuditLogger::with_config(log_path, cfg);
        Ok(())
    }

    fn handle_level2_uac_purge(&self) -> AppResult<String> {
        let (allowlist, audit_logger, already_enabled) = {
            let guard = self.lock_state()?;
            (
                guard.allowlist.clone(),
                guard.audit_logger.clone(),
                guard.settings.level2_uac_enabled,
            )
        };

        let outcome = self.elevation.execute_level2_purge(&allowlist)?;
        let msg = if outcome.user_cancelled {
            "Elevación UAC Nivel 2 cancelada por el usuario.".to_string()
        } else if outcome.launched {
            format!(
                "Solicitud UAC puntual Nivel 2 ejecutada (exit_code={:?}, opt_in_saved={already_enabled}).",
                outcome.exit_code
            )
        } else {
            "Solicitud UAC Nivel 2 no lanzada.".to_string()
        };

        let before = self.providers.memory.system_memory_metrics()?;
        let _ = audit_logger.record(&AuditEntry {
            timestamp: self.providers.clock.now_utc(),
            session_id: None,
            action: AuditAction::CleanupExecuted {
                session_id: None,
                level: easy_core::MemoryCleanupLevel::OrphansTrimAndSelectedBackgroundApps,
                attributed_private_bytes_before: 0,
                system_available_delta_bytes: 0,
                system_commit_delta_bytes: 0,
            },
            outcome: if outcome.user_cancelled {
                "level2_uac_cancelled".to_string()
            } else {
                "level2_uac_dispatched".to_string()
            },
            detail: Some(sanitize_command_line(&format!(
                "{msg} avail_bytes={}",
                before.available_physical_bytes
            ))),
        });

        Ok(msg)
    }

    fn push_recent_audit_entries(&self, max_entries: usize) {
        let logger = match self.lock_state() {
            Ok(guard) => guard.audit_logger.clone(),
            Err(_) => return,
        };
        match logger.read_entries() {
            Ok(mut entries) => {
                if entries.len() > max_entries {
                    let drain_len = entries.len() - max_entries;
                    entries.drain(0..drain_len);
                }
                self.ui_events
                    .send(UiUpdateEvent::AuditEntriesLoaded(entries));
            }
            Err(err) => {
                self.report_error("leer log de auditoría", &err.into());
            }
        }
    }

    fn lock_state(&self) -> AppResult<std::sync::MutexGuard<'_, SharedEngineState>> {
        self.state.lock().map_err(|_| {
            AppError::Core(EasyError::Platform {
                operation: "shared_state_lock".to_string(),
                message: "backend state mutex poisoned".to_string(),
            })
        })
    }

    fn require_process_actions(&self) -> AppResult<()> {
        require_enabled(
            self.lock_state()?.settings.security.allow_process_actions,
            "Los cierres y ajustes de RAM están desactivados en Ajustes.",
        )
    }

    fn report_error(&self, context: &str, err: &AppError) {
        let msg = format_user_action_error(context, err);
        warn!(error = %err, context, "action execution failed");
        self.ui_events.send_status(msg, true);
    }
}

fn require_enabled(enabled: bool, message: &str) -> AppResult<()> {
    if enabled {
        Ok(())
    } else {
        Err(AppError::InvalidActionInput {
            reason: message.to_string(),
        })
    }
}

fn format_user_action_error(context: &str, err: &AppError) -> String {
    match err {
        AppError::Sessions(SessionsError::RepositoryProtectionBlocked { repo_root, .. }) => {
            format!(
                "Bloqueado por protección de repositorio ('{}'): autoriza explícitamente rutas de proyecto para instalar ahí.",
                repo_root.display()
            )
        }
        AppError::Sessions(SessionsError::UnsupportedNativeHook { tool, .. }) => {
            format!(
                "{} no soporta hooks nativos; utiliza `wrap` o detección pasiva.",
                session_tool_label(tool)
            )
        }
        _ => format!("No se pudo {context}: {err}"),
    }
}

/// Applies immutable OS/Session0/self/IDE protection guards to every item in a [`ClosePlan`].
pub fn apply_protection_guards_to_plan(
    plan: ClosePlan,
    tree: Option<&ProcessNode>,
    fallback_proc: Option<&RawProcessInfo>,
    live_processes: &[RawProcessInfo],
    allowlist: &ImmutableSystemAllowlist,
) -> ClosePlan {
    let mut meta_by_id: HashMap<ProcessIdentity, (Option<u32>, Option<PathBuf>, bool)> =
        HashMap::new();
    for raw in live_processes {
        meta_by_id.insert(
            raw.identity,
            (
                raw.windows_session_id,
                raw.exe_path.clone(),
                raw.is_accessible,
            ),
        );
    }
    if let Some(raw) = fallback_proc {
        meta_by_id.insert(
            raw.identity,
            (
                raw.windows_session_id,
                raw.exe_path.clone(),
                raw.is_accessible,
            ),
        );
    }
    if let Some(root_node) = tree {
        collect_tree_metadata(root_node, &mut meta_by_id);
    }

    let items = plan
        .items
        .into_iter()
        .map(|mut item| {
            let (session_id, exe_path, is_accessible) = meta_by_id
                .get(&item.identity)
                .cloned()
                .unwrap_or((None, None, true));
            let reason = if !item.identity.is_verified() {
                Some("Identidad (pid, creation_time) no verificable".to_string())
            } else if !is_accessible {
                Some("Proceso inaccesible (Access Denied)".to_string())
            } else if is_protected_self_executable(&item.name, exe_path.as_deref()) {
                Some("Autoprotección de EASY-LOCALHOST".to_string())
            } else if is_protected_ide_executable(&item.name, exe_path.as_deref()) {
                Some("Proceso IDE/editor protegido".to_string())
            } else {
                allowlist.is_protected(
                    item.identity.pid,
                    session_id,
                    &item.name,
                    exe_path.as_deref(),
                )
            };

            if let Some(reason) = reason {
                item.protected = true;
                item.graceful_method = GracefulCloseMethod::None;
                if item.protection_reason.is_none() {
                    item.protection_reason = Some(reason);
                }
            }
            item
        })
        .collect();

    ClosePlan {
        graceful_wait_ms: plan.graceful_wait_ms,
        second_survivor_pass: plan.second_survivor_pass,
        ..ClosePlan::new(plan.root, items)
    }
}

fn collect_tree_metadata(
    node: &ProcessNode,
    out: &mut HashMap<ProcessIdentity, (Option<u32>, Option<PathBuf>, bool)>,
) {
    out.entry(node.identity)
        .or_insert((node.windows_session_id, node.exe_path.clone(), true));
    for child in &node.children {
        collect_tree_metadata(child, out);
    }
}

fn busy_session_and_port_identities(
    ports: &[PortInfo],
    sessions: &[easy_core::AiSession],
) -> BTreeSet<ProcessIdentity> {
    let mut busy = BTreeSet::new();
    for session in sessions {
        if session.state == SessionLifecycleState::Active {
            if let Some(root) = session.root_identity {
                busy.insert(root);
            }
            for child in &session.tracked_children {
                busy.insert(*child);
            }
        }
    }
    for port in ports {
        if port.status == easy_core::PortStatus::Active {
            busy.insert(port.identity);
        }
    }
    busy
}

fn compute_idle_identity_set(
    live_processes: &[RawProcessInfo],
    ports: &[PortInfo],
    sessions: &[easy_core::AiSession],
) -> BTreeSet<ProcessIdentity> {
    let busy = busy_session_and_port_identities(ports, sessions);
    live_processes
        .iter()
        .map(|p| p.identity)
        .filter(|id| !busy.contains(id) && id.is_verified())
        .collect()
}

/// Bridges `SamplingCoordinator` [`UiCommandHandler`] calls into [`AppActionExecutor`].
pub struct AppCommandHandler {
    executor: AppActionExecutor,
}

impl AppCommandHandler {
    /// Creates a new coordinator command handler backed by `executor`.
    pub fn new(executor: AppActionExecutor) -> Self {
        Self { executor }
    }
}

impl UiCommandHandler for AppCommandHandler {
    fn handle_command<'a>(
        &'a self,
        command: UiCommand,
        _cancel: &'a CancellationToken,
    ) -> easy_monitor::BoxFuture<'a, MonitorResult<CommandOutcome>> {
        Box::pin(async move { self.executor.execute_ui_command(command).await })
    }
}
