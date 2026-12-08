use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use easy_core::{RefreshMode, SystemSnapshot, UiCommand};
use tokio::sync::{mpsc, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::error::{MonitorError, MonitorResult};
use crate::metrics::{MetricsHistory, DEFAULT_METRICS_HISTORY_CAPACITY};

/// Default Auto sampling interval when the desktop window is visible (`7s`).
pub const DEFAULT_VISIBLE_INTERVAL: Duration = Duration::from_millis(RefreshMode::AUTO_INTERVAL_MS);

/// Default sampling interval when the application is minimized to the system tray (`10s`).
pub const DEFAULT_TRAY_INTERVAL: Duration = Duration::from_secs(10);

/// Boxed `Send` future alias used by coordinator async traits without extra macro crates.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Window visibility state controlling adaptive background polling cadence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum WindowVisibility {
    #[default]
    Visible,
    MinimizedToTray,
}

/// Configuration for [`SamplingCoordinator`] adaptive intervals and channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SamplingConfig {
    pub visible_interval: Duration,
    pub tray_interval: Duration,
    pub sample_on_start: bool,
    pub command_channel_capacity: usize,
    pub history_capacity: usize,
}

impl Default for SamplingConfig {
    fn default() -> Self {
        Self {
            visible_interval: DEFAULT_VISIBLE_INTERVAL,
            tray_interval: DEFAULT_TRAY_INTERVAL,
            sample_on_start: true,
            command_channel_capacity: 64,
            history_capacity: DEFAULT_METRICS_HISTORY_CAPACITY,
        }
    }
}

impl SamplingConfig {
    /// Validates that configured sampling intervals are strictly positive.
    pub fn validate(&self) -> MonitorResult<()> {
        if self.visible_interval.is_zero() {
            return Err(MonitorError::InvalidSamplingInterval { interval_ms: 0 });
        }
        if self.tray_interval.is_zero() {
            return Err(MonitorError::InvalidSamplingInterval { interval_ms: 0 });
        }
        Ok(())
    }
}

/// Asynchronous snapshot sampling strategy invoked on each adaptive coordinator tick or `RefreshNow`.
pub trait SnapshotSampler: Send + Sync {
    fn sample<'a>(
        &'a self,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, MonitorResult<SystemSnapshot>>;
}

/// Helper adapter wrapping a synchronous sampling closure as a [`SnapshotSampler`].
pub struct SyncSnapshotSampler<F> {
    func: F,
}

impl<F> SyncSnapshotSampler<F>
where
    F: Fn(&CancellationToken) -> MonitorResult<SystemSnapshot> + Send + Sync,
{
    /// Wraps a synchronous sampling function for use by [`SamplingCoordinator`].
    pub fn new(func: F) -> Self {
        Self { func }
    }
}

impl<F> SnapshotSampler for SyncSnapshotSampler<F>
where
    F: Fn(&CancellationToken) -> MonitorResult<SystemSnapshot> + Send + Sync,
{
    fn sample<'a>(
        &'a self,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, MonitorResult<SystemSnapshot>> {
        let res = (self.func)(cancel);
        Box::pin(async move { res })
    }
}

/// Outcome returned by [`UiCommandHandler`] after processing a non-cadence [`UiCommand`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CommandOutcome {
    pub request_immediate_refresh: bool,
}

/// Extension point for executing UI/CLI commands dispatched to [`SamplingCoordinator`].
pub trait UiCommandHandler: Send + Sync {
    fn handle_command<'a>(
        &'a self,
        command: UiCommand,
        cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, MonitorResult<CommandOutcome>>;
}

/// Default no-op [`UiCommandHandler`] when coordinator only manages snapshot cadence.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopCommandHandler;

impl UiCommandHandler for NoopCommandHandler {
    fn handle_command<'a>(
        &'a self,
        _command: UiCommand,
        _cancel: &'a CancellationToken,
    ) -> BoxFuture<'a, MonitorResult<CommandOutcome>> {
        Box::pin(async { Ok(CommandOutcome::default()) })
    }
}

/// Client handle paired with [`SamplingCoordinator`] for subscribing to snapshots and sending commands.
#[derive(Debug, Clone)]
pub struct SamplingCoordinatorHandle {
    snapshot_rx: watch::Receiver<Arc<SystemSnapshot>>,
    command_tx: mpsc::Sender<UiCommand>,
    visibility_tx: watch::Sender<WindowVisibility>,
    cancel_token: CancellationToken,
}

impl SamplingCoordinatorHandle {
    /// Returns a watch receiver yielding the latest published [`Arc<SystemSnapshot>`].
    pub fn subscribe(&self) -> watch::Receiver<Arc<SystemSnapshot>> {
        self.snapshot_rx.clone()
    }

    /// Reads the latest published snapshot without blocking.
    pub fn latest_snapshot(&self) -> Arc<SystemSnapshot> {
        self.snapshot_rx.borrow().clone()
    }

    /// Returns a cloneable [`mpsc::Sender<UiCommand>`] for dispatching UI commands.
    pub fn command_sender(&self) -> mpsc::Sender<UiCommand> {
        self.command_tx.clone()
    }

    /// Dispatches a [`UiCommand`] to the running coordinator.
    pub async fn send_command(&self, command: UiCommand) -> MonitorResult<()> {
        self.command_tx
            .send(command)
            .await
            .map_err(|_| MonitorError::CoordinatorStopped)
    }

    /// Requests an immediate refresh outside the scheduled adaptive timer.
    pub async fn refresh_now(&self) -> MonitorResult<()> {
        self.send_command(UiCommand::RefreshNow).await
    }

    /// Updates Auto sampling cadence (`Visible` = 7s, `MinimizedToTray` = 10s by default).
    pub fn set_visibility(&self, visibility: WindowVisibility) -> MonitorResult<()> {
        self.visibility_tx
            .send(visibility)
            .map_err(|_| MonitorError::CoordinatorStopped)
    }

    /// Returns the currently configured window visibility.
    pub fn current_visibility(&self) -> WindowVisibility {
        *self.visibility_tx.borrow()
    }

    /// Returns the root [`CancellationToken`] controlling coordinator shutdown.
    pub fn cancellation_token(&self) -> &CancellationToken {
        &self.cancel_token
    }

    /// Cancels the coordinator loop and any in-flight sampling task.
    pub fn shutdown(&self) {
        self.cancel_token.cancel();
    }
}

/// Single background adaptive sampling coordinator publishing `Arc<SystemSnapshot>` over
/// `tokio::sync::watch`, receiving `UiCommand` via `tokio::sync::mpsc`, and honouring
/// `CancellationToken`.
///
/// Safety invariant: never executes automatic background Working Set or cache purges.
pub struct SamplingCoordinator {
    snapshot_tx: watch::Sender<Arc<SystemSnapshot>>,
    command_rx: mpsc::Receiver<UiCommand>,
    visibility_rx: watch::Receiver<WindowVisibility>,
    cancel_token: CancellationToken,
    config: SamplingConfig,
    refresh_mode: RefreshMode,
    sampler: Arc<dyn SnapshotSampler>,
    command_handler: Arc<dyn UiCommandHandler>,
    history: MetricsHistory,
}

impl SamplingCoordinator {
    /// Creates a coordinator from caller-provided `watch`, `mpsc`, and `CancellationToken` primitives,
    /// returning `(coordinator, visibility_sender)`.
    pub fn new(
        snapshot_tx: watch::Sender<Arc<SystemSnapshot>>,
        command_rx: mpsc::Receiver<UiCommand>,
        cancel_token: CancellationToken,
        sampler: Arc<dyn SnapshotSampler>,
        config: SamplingConfig,
    ) -> MonitorResult<(Self, watch::Sender<WindowVisibility>)> {
        config.validate()?;
        let (visibility_tx, visibility_rx) = watch::channel(WindowVisibility::Visible);
        let history = MetricsHistory::new(config.history_capacity);
        let coordinator = Self {
            snapshot_tx,
            command_rx,
            visibility_rx,
            cancel_token,
            config,
            refresh_mode: RefreshMode::Auto,
            sampler,
            command_handler: Arc::new(NoopCommandHandler),
            history,
        };
        Ok((coordinator, visibility_tx))
    }

    /// Creates a self-contained coordinator and [`SamplingCoordinatorHandle`] pair.
    pub fn channel(
        initial_snapshot: SystemSnapshot,
        sampler: Arc<dyn SnapshotSampler>,
        config: SamplingConfig,
    ) -> MonitorResult<(Self, SamplingCoordinatorHandle)> {
        config.validate()?;
        let capacity = config.command_channel_capacity.max(1);
        let (snapshot_tx, snapshot_rx) = watch::channel(Arc::new(initial_snapshot));
        let (command_tx, command_rx) = mpsc::channel(capacity);
        let cancel_token = CancellationToken::new();
        let (coordinator, visibility_tx) = Self::new(
            snapshot_tx,
            command_rx,
            cancel_token.clone(),
            sampler,
            config,
        )?;

        let handle = SamplingCoordinatorHandle {
            snapshot_rx,
            command_tx,
            visibility_tx,
            cancel_token,
        };
        Ok((coordinator, handle))
    }

    /// Attaches a custom [`UiCommandHandler`] for non-cadence [`UiCommand`] variants.
    pub fn with_command_handler(mut self, handler: Arc<dyn UiCommandHandler>) -> Self {
        self.command_handler = handler;
        self
    }

    /// Sets the initial [`RefreshMode`] (defaults to `RefreshMode::Auto`).
    pub fn with_refresh_mode(mut self, mode: RefreshMode) -> Self {
        self.refresh_mode = mode;
        self
    }

    /// Computes the active adaptive interval given window visibility and [`RefreshMode`].
    ///
    /// Returns `None` in [`RefreshMode::Manual`], where only `RefreshNow` triggers sampling.
    pub fn effective_interval(&self, visibility: WindowVisibility) -> Option<Duration> {
        match (self.refresh_mode, visibility) {
            (RefreshMode::Manual, _) => None,
            (RefreshMode::Auto, WindowVisibility::Visible) => Some(self.config.visible_interval),
            (RefreshMode::Auto, WindowVisibility::MinimizedToTray) => {
                Some(self.config.tray_interval)
            }
            (RefreshMode::Fixed5s, WindowVisibility::Visible) => Some(Duration::from_secs(5)),
            (RefreshMode::Fixed5s, WindowVisibility::MinimizedToTray) => {
                Some(self.config.tray_interval.max(Duration::from_secs(5)))
            }
            (RefreshMode::Fixed10s, _) => {
                Some(self.config.tray_interval.max(Duration::from_secs(10)))
            }
        }
    }

    /// Runs the adaptive coordinator loop until the [`CancellationToken`] is cancelled.
    pub async fn run(mut self) -> MonitorResult<MetricsHistory> {
        let mut visibility = *self.visibility_rx.borrow();
        let mut last_sample_at: Option<Instant> = None;
        let mut pending_immediate = self.config.sample_on_start;
        let mut commands_open = true;
        let mut visibility_open = true;

        loop {
            if self.cancel_token.is_cancelled() {
                break;
            }

            if pending_immediate {
                pending_immediate = false;
                let interrupted_by_refresh = self.execute_sample_cycle(&mut commands_open).await;
                last_sample_at = Some(Instant::now());
                if interrupted_by_refresh {
                    pending_immediate = true;
                }
                continue;
            }

            let next_deadline = self.compute_next_deadline(visibility, last_sample_at);

            tokio::select! {
                biased;

                _ = self.cancel_token.cancelled() => {
                    break;
                }

                cmd_opt = self.command_rx.recv(), if commands_open => {
                    match cmd_opt {
                        Some(cmd) => {
                            if self.handle_ui_command(cmd).await {
                                pending_immediate = true;
                            }
                        }
                        None => {
                            commands_open = false;
                        }
                    }
                }

                vis_res = self.visibility_rx.changed(), if visibility_open => {
                    match vis_res {
                        Ok(()) => {
                            visibility = *self.visibility_rx.borrow_and_update();
                            debug!(?visibility, "sampling coordinator visibility updated");
                        }
                        Err(_) => {
                            visibility_open = false;
                        }
                    }
                }

                _ = sleep_until_optional(next_deadline) => {
                    pending_immediate = true;
                }
            }
        }

        Ok(self.history)
    }

    fn compute_next_deadline(
        &self,
        visibility: WindowVisibility,
        last_sample_at: Option<Instant>,
    ) -> Option<Instant> {
        let interval = self.effective_interval(visibility)?;
        let anchor = last_sample_at.unwrap_or_else(Instant::now);
        Some(anchor + interval)
    }

    async fn handle_ui_command(&mut self, command: UiCommand) -> bool {
        match command {
            UiCommand::RefreshNow => {
                debug!("immediate refresh requested via UiCommand::RefreshNow");
                true
            }
            UiCommand::SetRefreshMode { mode } => {
                self.refresh_mode = mode;
                debug!(?mode, "sampling refresh mode updated");
                false
            }
            other => {
                match self
                    .command_handler
                    .handle_command(other, &self.cancel_token)
                    .await
                {
                    Ok(outcome) => outcome.request_immediate_refresh,
                    Err(err) => {
                        warn!(error = %err, "ui command handler returned error");
                        false
                    }
                }
            }
        }
    }

    /// Executes a single sample pass while allowing cancellation or superseding `RefreshNow`.
    /// Returns `true` if the sample was superseded by an urgent `RefreshNow`.
    async fn execute_sample_cycle(&mut self, commands_open: &mut bool) -> bool {
        let cycle_cancel = self.cancel_token.child_token();
        let mut sample_fut = self.sampler.sample(&cycle_cancel);
        let mut follow_up_refresh = false;

        loop {
            tokio::select! {
                biased;

                _ = self.cancel_token.cancelled() => {
                    cycle_cancel.cancel();
                    return false;
                }

                cmd_opt = self.command_rx.recv(), if *commands_open => {
                    match cmd_opt {
                        Some(UiCommand::RefreshNow) => {
                            cycle_cancel.cancel();
                            return true;
                        }
                        Some(UiCommand::SetRefreshMode { mode }) => {
                            self.refresh_mode = mode;
                        }
                        Some(other) => {
                            match self.command_handler.handle_command(other, &self.cancel_token).await {
                                Ok(outcome) if outcome.request_immediate_refresh => {
                                    follow_up_refresh = true;
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    warn!(error = %err, "ui command failed during sample cycle");
                                }
                            }
                        }
                        None => {
                            *commands_open = false;
                        }
                    }
                }

                result = &mut sample_fut => {
                    match result {
                        Ok(snapshot) => {
                            self.history.push(snapshot.system_memory);
                            let _ = self.snapshot_tx.send(Arc::new(snapshot));
                        }
                        Err(err) => {
                            warn!(error = %err, "snapshot sampler failed");
                        }
                    }
                    return follow_up_refresh;
                }
            }
        }
    }
}

async fn sleep_until_optional(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending::<()>().await,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use chrono::{DateTime, Utc};
    use easy_core::{Clock, SystemMemoryMetrics};

    use super::*;
    use crate::build_baseline_snapshot;

    struct StaticClock {
        now: DateTime<Utc>,
    }

    impl Clock for StaticClock {
        fn now_utc(&self) -> DateTime<Utc> {
            self.now
        }

        fn monotonic_ms(&self) -> u64 {
            0
        }
    }

    struct CountingSampler {
        samples_taken: AtomicUsize,
        purge_calls: AtomicUsize,
    }

    impl CountingSampler {
        fn new() -> Self {
            Self {
                samples_taken: AtomicUsize::new(0),
                purge_calls: AtomicUsize::new(0),
            }
        }
    }

    impl SnapshotSampler for CountingSampler {
        fn sample<'a>(
            &'a self,
            cancel: &'a CancellationToken,
        ) -> BoxFuture<'a, MonitorResult<SystemSnapshot>> {
            Box::pin(async move {
                if cancel.is_cancelled() {
                    return Err(MonitorError::CoordinatorStopped);
                }
                let seq = self.samples_taken.fetch_add(1, Ordering::SeqCst) + 1;
                let now = Utc::now();
                Ok(SystemSnapshot {
                    captured_at: now,
                    ports: Vec::new(),
                    sessions: Vec::new(),
                    orphans: Vec::new(),
                    background_apps: Vec::new(),
                    system_memory: SystemMemoryMetrics {
                        total_physical_bytes: 32_000_000_000,
                        available_physical_bytes: 16_000_000_000,
                        memory_load_percent: 50,
                        commit_total_bytes: 12_000_000_000,
                        commit_limit_bytes: 40_000_000_000,
                        pagefile_total_bytes: 8_000_000_000,
                        pagefile_available_bytes: 7_000_000_000,
                        captured_at: now,
                    },
                    hooks: Vec::new(),
                    scan_elapsed_ms: seq as u64,
                })
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn coordinator_uses_adaptive_7s_visible_10s_tray_and_immediate_refresh_now() {
        let clock = StaticClock { now: Utc::now() };
        let initial = build_baseline_snapshot(&clock);
        let sampler = Arc::new(CountingSampler::new());
        let (coordinator, handle) =
            SamplingCoordinator::channel(initial, sampler.clone(), SamplingConfig::default())
                .unwrap();

        let task = tokio::spawn(async move { coordinator.run().await });

        // Yield once for initial sample at t = 0s.
        tokio::task::yield_now().await;
        assert_eq!(sampler.samples_taken.load(Ordering::SeqCst), 1);
        assert_eq!(handle.latest_snapshot().scan_elapsed_ms, 1);

        tokio::time::advance(Duration::from_secs(6)).await;
        tokio::task::yield_now().await;
        assert_eq!(sampler.samples_taken.load(Ordering::SeqCst), 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(sampler.samples_taken.load(Ordering::SeqCst), 2);
        assert_eq!(handle.latest_snapshot().scan_elapsed_ms, 2);

        // Switch to MinimizedToTray -> cadence adapts to 10s.
        handle
            .set_visibility(WindowVisibility::MinimizedToTray)
            .unwrap();
        tokio::task::yield_now().await;

        // Five seconds after sample #2 is too early under 10s tray mode.
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        assert_eq!(sampler.samples_taken.load(Ordering::SeqCst), 2);

        // Advancing another 5s (10s total) triggers sample #3.
        tokio::time::advance(Duration::from_secs(5)).await;
        tokio::task::yield_now().await;
        assert_eq!(sampler.samples_taken.load(Ordering::SeqCst), 3);

        // RefreshNow triggers an immediate sample without waiting 10s.
        handle.refresh_now().await.unwrap();
        tokio::task::yield_now().await;
        assert_eq!(sampler.samples_taken.load(Ordering::SeqCst), 4);
        assert_eq!(handle.latest_snapshot().scan_elapsed_ms, 4);

        // Confirm zero periodic purge timers ever ran.
        assert_eq!(sampler.purge_calls.load(Ordering::SeqCst), 0);

        handle.shutdown();
        let history = task.await.unwrap().unwrap();
        assert_eq!(history.len(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn manual_mode_waits_for_refresh_now_and_cancels_cleanly() {
        let clock = StaticClock { now: Utc::now() };
        let initial = build_baseline_snapshot(&clock);
        let sampler = Arc::new(CountingSampler::new());
        let (coordinator, handle) =
            SamplingCoordinator::channel(initial, sampler.clone(), SamplingConfig::default())
                .unwrap();
        let coordinator = coordinator.with_refresh_mode(RefreshMode::Manual);

        let task = tokio::spawn(async move { coordinator.run().await });
        tokio::task::yield_now().await;
        assert_eq!(sampler.samples_taken.load(Ordering::SeqCst), 1);

        // Advancing 60 seconds in Manual mode must NOT trigger periodic polling.
        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
        assert_eq!(sampler.samples_taken.load(Ordering::SeqCst), 1);

        // RefreshNow triggers immediately.
        handle.refresh_now().await.unwrap();
        tokio::task::yield_now().await;
        assert_eq!(sampler.samples_taken.load(Ordering::SeqCst), 2);

        // Dropping command sender does NOT crash or spin, and cancellation exits cleanly.
        let mut rx = handle.subscribe();
        assert_eq!(rx.borrow_and_update().scan_elapsed_ms, 2);
        handle.shutdown();
        let history = task.await.unwrap().unwrap();
        assert_eq!(history.len(), 2);
    }

    struct SpyNoAutoPurgeHandler {
        trim_invocations: AtomicUsize,
    }

    impl UiCommandHandler for SpyNoAutoPurgeHandler {
        fn handle_command<'a>(
            &'a self,
            command: UiCommand,
            _cancel: &'a CancellationToken,
        ) -> BoxFuture<'a, MonitorResult<CommandOutcome>> {
            Box::pin(async move {
                if matches!(command, UiCommand::RunSmartTrim { .. }) {
                    self.trim_invocations.fetch_add(1, Ordering::SeqCst);
                    return Ok(CommandOutcome {
                        request_immediate_refresh: true,
                    });
                }
                Ok(CommandOutcome::default())
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn coordinator_never_runs_periodic_purge_timers_and_restores_7s_when_visible_again() {
        let clock = StaticClock { now: Utc::now() };
        let initial = build_baseline_snapshot(&clock);
        let sampler = Arc::new(CountingSampler::new());
        let handler = Arc::new(SpyNoAutoPurgeHandler {
            trim_invocations: AtomicUsize::new(0),
        });
        let (coordinator, handle) =
            SamplingCoordinator::channel(initial, sampler.clone(), SamplingConfig::default())
                .unwrap();
        let coordinator = coordinator.with_command_handler(handler.clone());

        let task = tokio::spawn(async move { coordinator.run().await });
        tokio::task::yield_now().await;
        assert_eq!(sampler.samples_taken.load(Ordering::SeqCst), 1);

        // Minimize to tray (10s), advance 10s -> sample #2, then restore Visible (7s).
        handle
            .set_visibility(WindowVisibility::MinimizedToTray)
            .unwrap();
        tokio::time::advance(Duration::from_secs(10)).await;
        tokio::task::yield_now().await;
        assert_eq!(sampler.samples_taken.load(Ordering::SeqCst), 2);

        handle.set_visibility(WindowVisibility::Visible).unwrap();
        tokio::time::advance(Duration::from_secs(7)).await;
        tokio::task::yield_now().await;
        assert_eq!(sampler.samples_taken.load(Ordering::SeqCst), 3);

        // Switch to Fixed5s while visible.
        handle
            .send_command(UiCommand::SetRefreshMode {
                mode: RefreshMode::Fixed5s,
            })
            .await
            .unwrap();
        tokio::time::advance(Duration::from_secs(3)).await;
        tokio::task::yield_now().await;
        assert_eq!(sampler.samples_taken.load(Ordering::SeqCst), 3);
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert_eq!(sampler.samples_taken.load(Ordering::SeqCst), 4);

        assert_eq!(handler.trim_invocations.load(Ordering::SeqCst), 0);

        handle.shutdown();
        let _ = task.await.unwrap().unwrap();
    }
}
