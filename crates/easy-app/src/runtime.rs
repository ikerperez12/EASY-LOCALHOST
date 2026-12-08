use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use easy_core::{
    AiSession, AuditLogger, Clock, ClosePlan, DockerClient, EasyError, EasyResult,
    ImmutableSystemAllowlist, JobController, MemoryProvider, NetworkProvider, PortInfo,
    ProcessIdentity, ProcessNode, ProcessProvider, RawProcessInfo, SessionSource, SystemClock,
    SystemSnapshot, TreeCloseResult, UiCommand,
};
use easy_localhost::LocalhostPipeline;
use easy_monitor::{
    build_baseline_snapshot, BackgroundAppManager, BoxFuture, MetricsHistory, MonitorError,
    MonitorResult, SamplingConfig, SamplingCoordinator, SamplingCoordinatorHandle, SnapshotSampler,
    WindowVisibility,
};
use easy_sessions::{
    AiFingerprintEngine, HookInstaller, ManagedSessionLauncher, OrphanReaper, ReaperConfig,
    SessionRegistry,
};
use easy_ui::{ExtendedUiAction, UiCommandSink, UiUpdateEvent};
use easy_windows::{
    WindowsDockerClient, WindowsJobController, WindowsMemoryProvider, WindowsNetworkProvider,
    WindowsProcessProvider,
};
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::actions::{
    AppActionExecutor, AppCommandHandler, ElevationExecutor, ShellLauncher,
    WindowsElevationExecutor, WindowsShellLauncher,
};
use crate::config::{AppPaths, AppSettings, LayeredRuleLoader};
use crate::error::{AppError, AppResult};

const DEFAULT_SMOKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Dependency-injected platform provider bundle (`Windows*` in production, fakes in tests).
#[derive(Clone)]
pub struct BackendProviders {
    pub process: Arc<dyn ProcessProvider>,
    pub network: Arc<dyn NetworkProvider>,
    pub memory: Arc<dyn MemoryProvider>,
    pub docker: Option<Arc<dyn DockerClient>>,
    pub job_controller: Arc<dyn JobController>,
    pub clock: Arc<dyn Clock>,
}

impl BackendProviders {
    /// Instantiates all native Windows adapters from `easy-windows`.
    pub fn windows() -> Self {
        Self {
            process: Arc::new(WindowsProcessProvider::new()),
            network: Arc::new(WindowsNetworkProvider::new()),
            memory: Arc::new(WindowsMemoryProvider::new()),
            docker: Some(Arc::new(WindowsDockerClient::new())),
            job_controller: Arc::new(WindowsJobController::new()),
            clock: Arc::new(SystemClock::new()),
        }
    }
}

/// Non-blocking UI feedback sender that wakes `eframe` (`0 Hz` idle) whenever an event arrives.
#[derive(Clone)]
pub struct UiEventSender {
    updates_tx: mpsc::UnboundedSender<UiUpdateEvent>,
    repaint: Arc<OnceLock<Box<dyn Fn() + Send + Sync>>>,
}

impl UiEventSender {
    /// Wraps an unbounded [`UiUpdateEvent`] channel sender.
    pub fn new(updates_tx: mpsc::UnboundedSender<UiUpdateEvent>) -> Self {
        Self {
            updates_tx,
            repaint: Arc::new(OnceLock::new()),
        }
    }

    /// Attaches the window's repaint callback and renders any queued events.
    fn attach_repaint(&self, repaint: impl Fn() + Send + Sync + 'static) {
        let _ = self.repaint.set(Box::new(repaint));
        if let Some(repaint) = self.repaint.get() {
            repaint();
        }
    }

    /// Sends a [`UiUpdateEvent`] and wakes the UI thread if attached.
    pub fn send(&self, event: UiUpdateEvent) {
        let _ = self.updates_tx.send(event);
        if let Some(repaint) = self.repaint.get() {
            repaint();
        }
    }

    /// Convenience helper for emitting a footer status banner update.
    pub fn send_status(&self, message: impl Into<String>, is_error: bool) {
        self.send(UiUpdateEvent::StatusMessage {
            message: message.into(),
            is_error,
        });
    }
}

/// Mutable domain & persistence state shared across sampling ticks and UI action handlers.
///
/// Always accessed strictly synchronously inside `tokio::task::spawn_blocking`, never across `.await`.
pub(crate) struct SharedEngineState {
    pub paths: AppPaths,
    pub settings: AppSettings,
    pub rule_loader: LayeredRuleLoader,
    pub allowlist: ImmutableSystemAllowlist,
    pub ai_engine: AiFingerprintEngine,
    pub reaper: OrphanReaper,
    pub registry: SessionRegistry,
    pub hook_installer: HookInstaller,
    pub background_manager: BackgroundAppManager,
    pub audit_logger: AuditLogger,
    pub latest_ports: Vec<PortInfo>,
    pub latest_processes: Arc<Vec<RawProcessInfo>>,
    pub latest_sessions: Vec<AiSession>,
}

impl SharedEngineState {
    fn initialize(paths: AppPaths) -> AppResult<Self> {
        paths.ensure_directories()?;
        let settings = AppSettings::load_or_default(&paths.config_path);
        let rule_loader = paths.build_rule_loader();
        let bundle = rule_loader.load_bundle()?;
        let rule_sources = bundle.source_summary();

        let audit_logger = AuditLogger::with_config(&paths.audit_log_path, settings.audit);
        let registry = match SessionRegistry::open(&paths.sessions_registry_path) {
            Ok(reg) => reg,
            Err(err) => {
                warn!(
                    path = %paths.sessions_registry_path.display(),
                    error = %err,
                    "failed to open session registry; starting with empty state"
                );
                SessionRegistry::open(&paths.sessions_registry_path)
                    .unwrap_or_else(|_| SessionRegistry::in_memory())
            }
        };

        let hook_installer = build_hook_installer(&paths);
        let ai_engine = AiFingerprintEngine::from_config(bundle.ai_signatures)?;
        let reaper = OrphanReaper::new(ReaperConfig::default(), ai_engine.clone());
        let background_manager = BackgroundAppManager::with_overrides_path(
            bundle.background_apps,
            &paths.background_overrides_path,
        )?;

        info!(
            rules = %rule_sources,
            audit_log = %paths.audit_log_path.display(),
            logs_dir = %paths.logs_dir.display(),
            "initialized EASY-LOCALHOST backend engines"
        );

        Ok(Self {
            paths,
            settings,
            rule_loader,
            allowlist: bundle.allowlist,
            ai_engine,
            reaper,
            registry,
            hook_installer,
            background_manager,
            audit_logger,
            latest_ports: Vec::new(),
            latest_processes: Arc::default(),
            latest_sessions: Vec::new(),
        })
    }
}

fn build_hook_installer(paths: &AppPaths) -> HookInstaller {
    let mut installer = HookInstaller::new(&paths.hook_backups_dir);
    if let Some(home) = &paths.user_home_override {
        installer = installer.with_user_home(home);
    }
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(dir) = exe_path.parent() {
            let sibling_cli = dir.join("easy-localhost.exe");
            if sibling_cli.is_file() {
                installer = installer.with_hook_binary(sibling_cli.to_string_lossy().into_owned());
            }
        }
    }
    installer
}

/// Per-cycle cached `ProcessProvider` so socket scanning and session reconciliation share one
/// OS process snapshot instead of enumerating Win32 Toolhelp/PEB multiple times per tick.
struct SingleCycleProcessSnapshot {
    snapshot: Arc<Vec<RawProcessInfo>>,
    fallback: Arc<dyn ProcessProvider>,
}

impl SingleCycleProcessSnapshot {
    fn new(snapshot: Arc<Vec<RawProcessInfo>>, fallback: Arc<dyn ProcessProvider>) -> Self {
        Self { snapshot, fallback }
    }
}

impl ProcessProvider for SingleCycleProcessSnapshot {
    fn list_processes(&self) -> EasyResult<Vec<RawProcessInfo>> {
        Ok((*self.snapshot).clone())
    }

    fn get_process(&self, identity: ProcessIdentity) -> EasyResult<Option<RawProcessInfo>> {
        if let Some(found) = self.snapshot.iter().find(|p| {
            if identity.is_verified() {
                p.identity == identity
            } else {
                p.identity.pid == identity.pid
            }
        }) {
            return Ok(Some(found.clone()));
        }
        self.fallback.get_process(identity)
    }

    fn build_process_tree(&self, root: ProcessIdentity) -> EasyResult<Option<ProcessNode>> {
        self.fallback.build_process_tree(root)
    }

    fn execute_close_plan(
        &self,
        plan: &ClosePlan,
        allowlist: &ImmutableSystemAllowlist,
    ) -> EasyResult<TreeCloseResult> {
        self.fallback.execute_close_plan(plan, allowlist)
    }
}

/// Production [`SnapshotSampler`] orchestrating `LocalhostPipeline`, `SessionRegistry`,
/// `ManagedSessionLauncher`, `OrphanReaper`, `BackgroundAppManager`, `MetricsCollector`,
/// `HookInstaller`, and `WindowsMemoryProvider`.
pub struct LiveSnapshotSampler {
    state: Arc<Mutex<SharedEngineState>>,
    providers: BackendProviders,
    pipeline: Arc<LocalhostPipeline>,
}

impl LiveSnapshotSampler {
    /// Creates a live sampler backed by `state`, `providers`, and `pipeline`.
    pub fn new(
        state: Arc<Mutex<SharedEngineState>>,
        providers: BackendProviders,
        pipeline: Arc<LocalhostPipeline>,
    ) -> Self {
        Self {
            state,
            providers,
            pipeline,
        }
    }

    async fn run_cycle(
        &self,
        cancel: &tokio_util::sync::CancellationToken,
    ) -> MonitorResult<SystemSnapshot> {
        let started_ms = self.providers.clock.monotonic_ms();

        // Stage 1 + 2 (synchronous Win32 / Docker pipe / project disk markers) in `spawn_blocking`.
        let providers = self.providers.clone();
        let pipeline = Arc::clone(&self.pipeline);
        let state = Arc::clone(&self.state);
        let stage12 = tokio::task::spawn_blocking(move || {
            let security = state
                .lock()
                .map_err(|_| EasyError::Platform {
                    operation: "sample_security_settings".to_string(),
                    message: "shared engine state mutex poisoned".to_string(),
                })?
                .settings
                .security;
            let processes = providers.process.list_processes()?;
            let cached_processes = Arc::new(processes);
            let docker_ref = providers
                .docker
                .as_deref()
                .filter(|_| security.query_docker);
            let mut ports = pipeline
                .scanner()
                .scan_with_process_snapshot(
                    &*providers.process,
                    &cached_processes,
                    &*providers.network,
                    docker_ref,
                )
                .map_err(|e| EasyError::Platform {
                    operation: "localhost_scan".to_string(),
                    message: e.to_string(),
                })?;

            for port in &mut ports {
                let matched = pipeline.resolver().resolve_port(port, &*providers.clock);
                port.apply_project_match(matched);
            }

            let system_memory = providers.memory.system_memory_metrics()?;
            Ok::<_, EasyError>((
                cached_processes,
                ports,
                system_memory,
                security.probe_localhost,
            ))
        })
        .await
        .map_err(|err| {
            MonitorError::Core(EasyError::Platform {
                operation: "sample_stage12_join".to_string(),
                message: err.to_string(),
            })
        })??;

        let (cached_processes, mut ports, system_memory, probe_localhost) = stage12;

        // Stage 3 (async loopback 3-layer TCP/HTTP/App probing) respecting `CancellationToken`.
        if probe_localhost && !cancel.is_cancelled() {
            self.pipeline
                .health_checker()
                .check_ports_health(&mut ports, cancel)
                .await;
        }
        if cancel.is_cancelled() {
            return Err(MonitorError::CoordinatorStopped);
        }

        // Stage 4 (session lifecycle reconciliation, orphan reaper, background apps, metrics, hooks).
        let state_arc = Arc::clone(&self.state);
        let providers_stage4 = self.providers.clone();
        let snapshot = tokio::task::spawn_blocking(move || {
            reconcile_snapshot_state(
                &state_arc,
                &providers_stage4,
                cached_processes,
                ports,
                system_memory,
                started_ms,
            )
        })
        .await
        .map_err(|err| {
            MonitorError::Core(EasyError::Platform {
                operation: "sample_stage4_join".to_string(),
                message: err.to_string(),
            })
        })??;

        Ok(snapshot)
    }
}

impl SnapshotSampler for LiveSnapshotSampler {
    fn sample<'a>(
        &'a self,
        cancel: &'a tokio_util::sync::CancellationToken,
    ) -> BoxFuture<'a, MonitorResult<SystemSnapshot>> {
        Box::pin(async move { self.run_cycle(cancel).await })
    }
}

fn reconcile_snapshot_state(
    state_arc: &Arc<Mutex<SharedEngineState>>,
    providers: &BackendProviders,
    cached_processes: Arc<Vec<RawProcessInfo>>,
    ports: Vec<PortInfo>,
    system_memory: easy_core::SystemMemoryMetrics,
    started_ms: u64,
) -> MonitorResult<SystemSnapshot> {
    let mut guard = state_arc.lock().map_err(|_| {
        MonitorError::Core(EasyError::Platform {
            operation: "engine_state_lock".to_string(),
            message: "shared engine state mutex poisoned".to_string(),
        })
    })?;

    if let Err(err) = guard.registry.reload() {
        debug!(error = %err, "session registry reload degraded; keeping in-memory sessions");
    }

    let cycle_provider = SingleCycleProcessSnapshot::new(
        Arc::clone(&cached_processes),
        Arc::clone(&providers.process),
    );
    let launcher = ManagedSessionLauncher::new(
        &*providers.job_controller,
        &cycle_provider,
        &*providers.clock,
    );

    let active_wrap_ids: Vec<_> = guard
        .registry
        .active_sessions()
        .into_iter()
        .filter(|s| s.source == SessionSource::WrapJob)
        .map(|s| s.id.clone())
        .collect();
    for session_id in active_wrap_ids {
        if let Err(err) = launcher.reconcile_session(&mut guard.registry, &session_id) {
            debug!(session_id = %session_id, error = %err, "wrap session reconciliation skipped");
        }
    }

    if let Err(err) = OrphanReaper::reconcile_missing_active_roots(
        &mut guard.registry,
        &cached_processes,
        &*providers.clock,
    ) {
        debug!(error = %err, "failed to reconcile missing active session roots");
    }

    sync_session_associated_ports(
        &mut guard.registry,
        &ports,
        &cached_processes,
        &*providers.clock,
    );

    let state = &mut *guard;
    let orphans = state.reaper.tick(
        &cached_processes,
        &state.registry,
        &state.allowlist,
        &*providers.clock,
    );
    let background_apps = state
        .background_manager
        .classify_processes(&cached_processes);
    let hooks = state
        .hook_installer
        .inspect_hook_matrix(Some(&state.registry));
    let sessions: Vec<AiSession> = state.registry.sessions().cloned().collect();

    state.latest_ports = ports.clone();
    state.latest_processes = cached_processes;
    state.latest_sessions = sessions.clone();

    let elapsed_ms = providers.clock.monotonic_ms().saturating_sub(started_ms);

    Ok(SystemSnapshot {
        captured_at: providers.clock.now_utc(),
        ports,
        sessions,
        orphans,
        background_apps,
        system_memory,
        hooks,
        scan_elapsed_ms: elapsed_ms,
    })
}

fn sync_session_associated_ports(
    registry: &mut SessionRegistry,
    ports: &[PortInfo],
    processes: &[RawProcessInfo],
    clock: &dyn Clock,
) {
    let active_sessions = registry.active_sessions();
    if active_sessions.is_empty() {
        return;
    }
    let active_sessions: Vec<AiSession> = active_sessions.into_iter().cloned().collect();

    let mut parent_by_pid: HashMap<u32, (Option<u32>, u64)> =
        HashMap::with_capacity(processes.len());
    for proc_info in processes {
        parent_by_pid.insert(
            proc_info.identity.pid,
            (proc_info.parent_pid, proc_info.identity.creation_time),
        );
    }

    let now = clock.now_utc();
    let mut changed = false;

    for session in active_sessions {
        let mut owned_ports = BTreeSet::new();
        for port in ports {
            let direct = session.root_identity == Some(port.identity)
                || session.tracked_children.contains(&port.identity);
            let descendant = session
                .root_identity
                .is_some_and(|root| is_verified_descendant(port.identity, root, &parent_by_pid));
            if direct || descendant {
                owned_ports.insert(port.port);
            }
        }
        let next_ports: Vec<u16> = owned_ports.into_iter().collect();
        if next_ports != session.associated_ports
            && registry
                .update_associated_ports(&session.id, next_ports, now)
                .is_ok()
        {
            changed = true;
        }
    }

    if changed {
        let _ = registry.save();
    }
}

fn is_verified_descendant(
    candidate: ProcessIdentity,
    ancestor: ProcessIdentity,
    parent_by_pid: &HashMap<u32, (Option<u32>, u64)>,
) -> bool {
    let mut cur_pid = candidate.pid;
    let mut cur_ct = candidate.creation_time;
    for _ in 0..16 {
        let Some(&(Some(ppid), _)) = parent_by_pid.get(&cur_pid) else {
            return false;
        };
        if ppid == 0 || ppid == cur_pid {
            return false;
        }
        let Some(&(_, parent_ct)) = parent_by_pid.get(&ppid) else {
            return false;
        };
        if cur_ct > 0 && parent_ct > cur_ct {
            return false;
        }
        if ancestor.matches_live(ppid, parent_ct) {
            return true;
        }
        cur_pid = ppid;
        cur_ct = parent_ct;
    }
    false
}

/// Complete managed runtime owning the background Tokio runtime, [`SamplingCoordinator`],
/// UI channels, and clean `CancellationToken` shutdown lifecycle.
pub struct AppRuntime {
    runtime: Option<Runtime>,
    coord_handle: SamplingCoordinatorHandle,
    snapshot_rx: watch::Receiver<Arc<SystemSnapshot>>,
    updates_rx: Option<mpsc::UnboundedReceiver<UiUpdateEvent>>,
    ui_sink: UiCommandSink,
    ui_events: UiEventSender,
    coord_task: Option<JoinHandle<MonitorResult<MetricsHistory>>>,
    bridge_task: Option<JoinHandle<()>>,
    ext_task: Option<JoinHandle<()>>,
}

impl AppRuntime {
    /// Starts the background Tokio runtime and adaptive [`SamplingCoordinator`] using real Windows providers.
    pub fn start_windows(paths: AppPaths) -> AppResult<Self> {
        Self::start_with_providers(
            paths,
            BackendProviders::windows(),
            Arc::new(WindowsShellLauncher),
            Arc::new(WindowsElevationExecutor),
            SamplingConfig::default(),
        )
    }

    /// Starts the full application runtime with injected providers and sampling config.
    pub fn start_with_providers(
        paths: AppPaths,
        providers: BackendProviders,
        shell: Arc<dyn ShellLauncher>,
        elevation: Arc<dyn ElevationExecutor>,
        sampling_config: SamplingConfig,
    ) -> AppResult<Self> {
        let engine_state = SharedEngineState::initialize(paths)?;
        let initial_refresh_mode = engine_state.settings.refresh_mode;
        let initial_ui_mode = engine_state.settings.ui_mode;
        let initial_always_on_top = engine_state.settings.always_on_top;
        let initial_security = engine_state.settings.security;
        let initial_hooks = engine_state
            .hook_installer
            .inspect_hook_matrix(Some(&engine_state.registry));
        let initial_audit = engine_state.audit_logger.read_entries().unwrap_or_default();

        let state = Arc::new(Mutex::new(engine_state));
        let pipeline = Arc::new(LocalhostPipeline::new());

        let mut initial_snapshot = build_baseline_snapshot(&*providers.clock);
        initial_snapshot.hooks = initial_hooks;
        if let Ok(sys_mem) = providers.memory.system_memory_metrics() {
            initial_snapshot.system_memory = sys_mem;
        }

        let (ui_sink, mut ui_cmd_rx, mut ui_ext_rx) = UiCommandSink::channel_pair();
        let (updates_tx, updates_rx) = mpsc::unbounded_channel();
        let ui_events = UiEventSender::new(updates_tx);
        ui_events.send(UiUpdateEvent::DesktopPreferencesLoaded {
            refresh_mode: initial_refresh_mode,
            ui_mode: initial_ui_mode,
            always_on_top: initial_always_on_top,
        });
        ui_events.send(UiUpdateEvent::DesktopSecurityLoaded(initial_security));

        if !initial_audit.is_empty() {
            let tail_start = initial_audit.len().saturating_sub(50);
            ui_events.send(UiUpdateEvent::AuditEntriesLoaded(
                initial_audit[tail_start..].to_vec(),
            ));
        }

        let executor = AppActionExecutor::new(
            Arc::clone(&state),
            providers.clone(),
            shell,
            elevation,
            ui_events.clone(),
        );
        let cmd_handler = Arc::new(AppCommandHandler::new(executor.clone()));
        let sampler = Arc::new(LiveSnapshotSampler::new(
            Arc::clone(&state),
            providers,
            pipeline,
        ));

        let (coordinator, coord_handle) =
            SamplingCoordinator::channel(initial_snapshot, sampler, sampling_config)?;
        let coordinator = coordinator
            .with_command_handler(cmd_handler)
            .with_refresh_mode(initial_refresh_mode);

        let runtime = RuntimeBuilder::new_multi_thread()
            .worker_threads(4)
            .thread_name("easy-localhost-rt")
            .enable_all()
            .build()
            .map_err(|source| AppError::RuntimeInit { source })?;

        let snapshot_rx = coord_handle.subscribe();
        let cancel_token = coord_handle.cancellation_token().clone();

        let coord_task = runtime.spawn(coordinator.run());

        let bridge_handle = coord_handle.clone();
        let bridge_exec = executor.clone();
        let bridge_cancel = cancel_token.clone();
        let bridge_task = runtime.spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = bridge_cancel.cancelled() => break,
                    maybe_cmd = ui_cmd_rx.recv() => {
                        let Some(cmd) = maybe_cmd else {
                            break;
                        };
                        if let UiCommand::SetRefreshMode { .. } = &cmd {
                            let _ = bridge_exec.execute_ui_command(cmd.clone()).await;
                        }
                        if bridge_handle.send_command(cmd).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let ext_handle = coord_handle.clone();
        let ext_cancel = cancel_token;
        let ext_task = runtime.spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = ext_cancel.cancelled() => break,
                    maybe_action = ui_ext_rx.recv() => {
                        let Some(action) = maybe_action else {
                            break;
                        };
                        if let ExtendedUiAction::WindowVisibilityChanged { visible } = action {
                            let visibility = if visible {
                                WindowVisibility::Visible
                            } else {
                                WindowVisibility::MinimizedToTray
                            };
                            if ext_handle.set_visibility(visibility).is_err() {
                                break;
                            }
                            continue;
                        }
                        match executor.execute_extended_action(action, &ext_cancel).await {
                            Ok(true) => {
                                let _ = ext_handle.refresh_now().await;
                            }
                            Ok(false) => {}
                            Err(err) => {
                                warn!(error = %err, "extended UI action failed");
                                executor
                                    .ui_events
                                    .send_status(format!("Error: {err}"), true);
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            runtime: Some(runtime),
            coord_handle,
            snapshot_rx,
            updates_rx: Some(updates_rx),
            ui_sink,
            ui_events,
            coord_task: Some(coord_task),
            bridge_task: Some(bridge_task),
            ext_task: Some(ext_task),
        })
    }

    /// Waits for the next published [`Arc<SystemSnapshot>`] up to `timeout`.
    fn wait_for_next_snapshot(&mut self, timeout: Duration) -> AppResult<Arc<SystemSnapshot>> {
        let Some(rt) = &self.runtime else {
            return Err(AppError::Monitor(MonitorError::CoordinatorStopped));
        };
        let rx = &mut self.snapshot_rx;
        rt.block_on(async move {
            tokio::time::timeout(timeout, rx.changed())
                .await
                .map_err(|_| AppError::Timeout {
                    operation: "waiting for SystemSnapshot".to_string(),
                })?
                .map_err(|_| AppError::Monitor(MonitorError::CoordinatorStopped))?;
            Ok(rx.borrow_and_update().clone())
        })
    }

    /// Runs the native `eframe` Graphite/Lime desktop window on the main thread and cleanly shuts
    /// down all background Tokio tasks upon exit.
    pub fn run_gui(mut self) -> AppResult<()> {
        let updates_rx = self
            .updates_rx
            .take()
            .ok_or_else(|| AppError::InvalidActionInput {
                reason: "UI updates receiver already taken".to_string(),
            })?;
        let snapshot_rx = self.snapshot_rx.clone();
        let ui_sink = self.ui_sink.clone();
        let ui_events = self.ui_events.clone();
        let rt_handle = self
            .runtime
            .as_ref()
            .ok_or(AppError::Monitor(MonitorError::CoordinatorStopped))?
            .handle()
            .clone();

        let repaint_rx = snapshot_rx.clone();
        let ui_res = easy_ui::run_desktop_ui(
            snapshot_rx,
            updates_rx,
            ui_sink,
            Some(Box::new(move |ctx| {
                let repaint_ctx = ctx.clone();
                ui_events.attach_repaint(move || repaint_ctx.request_repaint());
                rt_handle.spawn(easy_ui::forward_snapshot_repaints(repaint_rx, ctx));
            })),
        );
        let _history = self.shutdown();
        ui_res?;
        Ok(())
    }

    /// Waits for the initial sample and verifies that a refresh publishes a new snapshot.
    pub fn run_headless_smoke(mut self) -> AppResult<Arc<SystemSnapshot>> {
        self.wait_for_next_snapshot(DEFAULT_SMOKE_TIMEOUT)?;
        self.ui_sink.send_command(UiCommand::RefreshNow)?;
        let refreshed = self.wait_for_next_snapshot(DEFAULT_SMOKE_TIMEOUT);
        let _history = self.shutdown();
        refreshed
    }

    /// Signals `CancellationToken` shutdown and awaits all background runtime tasks cleanly.
    pub fn shutdown(mut self) -> Option<MetricsHistory> {
        self.coord_handle.shutdown();
        let runtime = self.runtime.take();
        let coord_task = self.coord_task.take();
        let bridge_task = self.bridge_task.take();
        let ext_task = self.ext_task.take();

        let history = if let Some(rt) = runtime {
            let result = rt.block_on(async move {
                if let Some(t) = bridge_task {
                    let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
                }
                if let Some(t) = ext_task {
                    let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
                }
                if let Some(t) = coord_task {
                    match tokio::time::timeout(Duration::from_secs(3), t).await {
                        Ok(Ok(Ok(hist))) => Some(hist),
                        _ => None,
                    }
                } else {
                    None
                }
            });
            rt.shutdown_timeout(Duration::from_secs(2));
            result
        } else {
            None
        };

        history
    }
}

impl Drop for AppRuntime {
    fn drop(&mut self) {
        self.coord_handle.shutdown();
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_timeout(Duration::from_millis(500));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    use easy_core::{
        DesktopSecuritySettings, DockerPortMapping, PortHealthProbe, Protocol, RawListeningSocket,
        SocketAddressKind,
    };

    use super::*;

    struct FixtureSocket(u16);

    impl NetworkProvider for FixtureSocket {
        fn list_listening_sockets(&self) -> EasyResult<Vec<RawListeningSocket>> {
            Ok(vec![RawListeningSocket {
                protocol: Protocol::Tcp,
                local_ip: "127.0.0.1".to_string(),
                port: self.0,
                pid: std::process::id(),
                address_kind: SocketAddressKind::LoopbackV4,
            }])
        }

        fn probe_localhost_health(&self, _: u16, _: u64) -> EasyResult<PortHealthProbe> {
            panic!("the passive scan must not probe")
        }
    }

    struct RecordingDesktop(AtomicBool);

    impl DockerClient for RecordingDesktop {
        fn is_available(&self) -> bool {
            self.0.store(true, Ordering::Relaxed);
            false
        }

        fn list_port_mappings(&self) -> EasyResult<Vec<DockerPortMapping>> {
            unreachable!("unavailable Docker client")
        }
    }

    impl ShellLauncher for RecordingDesktop {
        fn open_loopback_url(&self, _: &str) -> AppResult<()> {
            self.0.store(true, Ordering::Relaxed);
            Ok(())
        }

        fn open_local_directory(&self, _: &Path) -> AppResult<()> {
            self.0.store(true, Ordering::Relaxed);
            Ok(())
        }
    }

    #[test]
    fn desktop_policy_keeps_dry_inspection_and_blocks_disabled_io_and_actions() {
        let fixture = tempfile::tempdir().unwrap();
        let paths = AppPaths::from_root(fixture.path())
            .with_user_home_override(Some(fixture.path().join("home")));
        std::fs::write(
            &paths.config_path,
            r#"{"version":1,"refresh_mode":"manual"}"#,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let docker = Arc::new(RecordingDesktop(AtomicBool::new(false)));
        let launcher = Arc::new(RecordingDesktop(AtomicBool::new(false)));
        let mut providers = BackendProviders::windows();
        providers.network = Arc::new(FixtureSocket(port));
        providers.docker = Some(docker.clone());

        let security = DesktopSecuritySettings {
            probe_localhost: false,
            query_docker: false,
            open_project_folders: false,
            allow_process_actions: false,
        };
        let legacy = AppSettings::load_or_default(&paths.config_path);
        assert_eq!(legacy.security, DesktopSecuritySettings::default());
        AppSettings { security, ..legacy }
            .save(&paths.config_path)
            .unwrap();

        let mut app = AppRuntime::start_with_providers(
            paths.clone(),
            providers,
            launcher.clone(),
            Arc::new(WindowsElevationExecutor),
            SamplingConfig::default(),
        )
        .unwrap();
        let snapshot = app.wait_for_next_snapshot(DEFAULT_SMOKE_TIMEOUT).unwrap();
        assert!(snapshot.ports.iter().any(|entry| entry.port == port));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert!(!docker.0.load(Ordering::Relaxed));

        app.ui_sink
            .send_command(UiCommand::OpenProjectFolder {
                path: fixture.path().to_path_buf(),
            })
            .unwrap();
        app.ui_sink
            .send_command(UiCommand::RunSmartTrim { targets: vec![] })
            .unwrap();
        let deadline = Instant::now() + DEFAULT_SMOKE_TIMEOUT;
        let mut blocked_folder = false;
        let mut blocked_process = false;
        let updates = app.updates_rx.as_mut().unwrap();
        while !(blocked_folder && blocked_process) && Instant::now() < deadline {
            if let Ok(UiUpdateEvent::StatusMessage {
                message,
                is_error: true,
            }) = updates.try_recv()
            {
                blocked_folder |= message.contains("apertura de carpetas está desactivada");
                blocked_process |= message.contains("cierres y ajustes de RAM están desactivados");
            } else {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert!(blocked_folder && blocked_process);
        assert!(!launcher.0.load(Ordering::Relaxed));

        let saved = DesktopSecuritySettings {
            open_project_folders: true,
            ..security
        };
        app.ui_sink
            .send_extended(ExtendedUiAction::UpdateDesktopSecurity(saved))
            .unwrap();
        let refreshed = app.wait_for_next_snapshot(DEFAULT_SMOKE_TIMEOUT).unwrap();
        assert!(refreshed.ports.iter().any(|entry| entry.port == port));
        assert_eq!(
            AppSettings::load_or_default(&paths.config_path).security,
            saved
        );
        let _ = app.shutdown();
    }
}
