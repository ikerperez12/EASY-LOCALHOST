#![forbid(unsafe_code)]
#![deny(unused_must_use)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Unified orchestration layer combining localhost scanning, AI session tracking,
//! and post-session memory cleanup plans.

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
