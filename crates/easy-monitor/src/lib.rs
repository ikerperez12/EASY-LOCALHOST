#![forbid(unsafe_code)]
#![deny(unused_must_use)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Unified orchestration layer combining localhost scanning, AI session tracking,
//! background application governance, adaptive sampling, and honest memory recovery.

pub mod background;
pub mod coordinator;
pub mod error;
pub mod metrics;
mod protection;
pub mod recovery;

pub use background::{
    BackgroundAppManager, BackgroundAppOverrides, BackgroundAppPlanPreview,
};
pub use coordinator::{
    BoxFuture, CommandOutcome, NoopCommandHandler, SamplingConfig, SamplingCoordinator,
    SamplingCoordinatorHandle, SnapshotSampler, SyncSnapshotSampler, UiCommandHandler,
    WindowVisibility, DEFAULT_TRAY_INTERVAL, DEFAULT_VISIBLE_INTERVAL,
};
pub use error::{MonitorError, MonitorResult};
pub use metrics::{
    CategoryMemoryAttribution, CategoryMemoryUsage, HonestMemoryReport, MetricsCollector,
    MetricsHistory, SystemMemoryDelta, SystemMemorySummary, DEFAULT_METRICS_HISTORY_CAPACITY,
};
pub use protection::{
    evaluate_process_protection, is_protected_ide_executable, is_protected_self_executable,
    PROTECTED_IDE_EXECUTABLES, PROTECTED_SELF_EXECUTABLES,
};
pub use recovery::{
    DisabledSystemCacheFlusher, Level2CacheFlushConfig, Level2CacheFlushReport,
    Level2Confirmation, MemoryRecoveryService, OrphanCleanupEligibility,
    PostSessionDryRunPreview, PostSessionExecuteOptions, PostSessionPlanRequest,
    SmartTrimReport, SmartTrimTarget, SmartTrimTargetReport, SystemCacheFlushResult,
    SystemCacheFlusher, LEVEL2_CACHE_FLUSH_WARNING, SMART_TRIM_HONEST_EXPLANATION,
};

use easy_core::{Clock, RawListeningSocket, SystemMemoryMetrics, SystemSnapshot};
use easy_localhost::filter_localhost_sockets;
use easy_sessions::default_hook_matrix;

/// Configuration for monitor refresh cadence and cleanup policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorConfig {
    pub health_probe_timeout_ms: u64,
    pub max_concurrent_probes: usize,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            health_probe_timeout_ms: 800,
            max_concurrent_probes: 16,
        }
    }
}

/// Builds an initial baseline `SystemSnapshot` before live platform sampling runs.
pub fn build_baseline_snapshot(clock: &dyn Clock) -> SystemSnapshot {
    let captured_at = clock.now_utc();
    SystemSnapshot {
        captured_at,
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
            captured_at,
        },
        hooks: default_hook_matrix(),
        scan_elapsed_ms: 0,
    }
}

/// Delegates localhost-scope socket filtering through `easy-localhost`.
pub fn select_localhost_sockets(sockets: &[RawListeningSocket]) -> Vec<&RawListeningSocket> {
    filter_localhost_sockets(sockets)
}

#[cfg(test)]
mod tests {
    use easy_core::SystemClock;

    use super::*;

    #[test]
    fn baseline_snapshot_initializes_hook_matrix() {
        let clock = SystemClock::new();
        let snap = build_baseline_snapshot(&clock);
        assert_eq!(snap.hooks.len(), 5);
        assert!(snap.ports.is_empty());
    }
}
