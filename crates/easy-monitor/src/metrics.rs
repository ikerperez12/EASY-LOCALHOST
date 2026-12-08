use std::collections::{BTreeMap, BTreeSet, VecDeque};

use chrono::{DateTime, Utc};
use easy_core::{
    BackgroundAppEntry, BackgroundAppLevel, CleanupOutcome, MemoryProvider, OrphanCandidate,
    OrphanState, PortInfo, ProcessIdentity, ProcessMemoryMetrics, RawProcessInfo,
    SystemMemoryMetrics,
};
use serde::{Deserialize, Serialize};

use crate::error::MonitorResult;

/// Default maximum number of system memory samples retained in the ring buffer.
pub const DEFAULT_METRICS_HISTORY_CAPACITY: usize = 120;

/// Derived view of a [`SystemMemoryMetrics`] snapshot separating physical RAM, commit charge, and load.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SystemMemorySummary {
    pub total_physical_bytes: u64,
    pub used_physical_bytes: u64,
    pub available_physical_bytes: u64,
    pub commit_total_bytes: u64,
    pub commit_limit_bytes: u64,
    pub commit_ratio_percent: f64,
    pub memory_load_percent: u8,
    pub pagefile_total_bytes: u64,
    pub pagefile_available_bytes: u64,
    pub captured_at: DateTime<Utc>,
}

impl SystemMemorySummary {
    /// Derives an honest system memory summary from raw Windows memory counters.
    pub fn from_metrics(metrics: &SystemMemoryMetrics) -> Self {
        let used_physical_bytes = metrics
            .total_physical_bytes
            .saturating_sub(metrics.available_physical_bytes);
        let commit_ratio_percent = if metrics.commit_limit_bytes == 0 {
            0.0
        } else {
            (metrics.commit_total_bytes as f64 / metrics.commit_limit_bytes as f64) * 100.0
        };

        Self {
            total_physical_bytes: metrics.total_physical_bytes,
            used_physical_bytes,
            available_physical_bytes: metrics.available_physical_bytes,
            commit_total_bytes: metrics.commit_total_bytes,
            commit_limit_bytes: metrics.commit_limit_bytes,
            commit_ratio_percent,
            memory_load_percent: metrics.memory_load_percent,
            pagefile_total_bytes: metrics.pagefile_total_bytes,
            pagefile_available_bytes: metrics.pagefile_available_bytes,
            captured_at: metrics.captured_at,
        }
    }
}

/// Signed change between two [`SystemMemoryMetrics`] snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemMemoryDelta {
    pub available_delta_bytes: i64,
    pub used_delta_bytes: i64,
    pub commit_delta_bytes: i64,
    pub load_delta_percent: i16,
    pub elapsed_ms: i64,
}

impl SystemMemoryDelta {
    /// Computes signed deltas from `before` to `after` without collapsing counters.
    pub fn between(before: &SystemMemoryMetrics, after: &SystemMemoryMetrics) -> Self {
        let used_before = before
            .total_physical_bytes
            .saturating_sub(before.available_physical_bytes);
        let used_after = after
            .total_physical_bytes
            .saturating_sub(after.available_physical_bytes);

        Self {
            available_delta_bytes: saturating_diff_i64(
                after.available_physical_bytes,
                before.available_physical_bytes,
            ),
            used_delta_bytes: saturating_diff_i64(used_after, used_before),
            commit_delta_bytes: saturating_diff_i64(
                after.commit_total_bytes,
                before.commit_total_bytes,
            ),
            load_delta_percent: i16::from(after.memory_load_percent)
                - i16::from(before.memory_load_percent),
            elapsed_ms: after
                .captured_at
                .signed_duration_since(before.captured_at)
                .num_milliseconds(),
        }
    }
}

/// Honest per-category memory footprint separating `Private Bytes` from `Working Set`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CategoryMemoryUsage {
    pub process_count: usize,
    pub private_bytes: u64,
    pub working_set_bytes: u64,
}

/// Breakdown of attributed memory across AI remnants, localhost servers, and background apps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CategoryMemoryAttribution {
    pub ai_remnants: CategoryMemoryUsage,
    pub confirmed_ai_remnants: CategoryMemoryUsage,
    pub suspected_ai_remnants: CategoryMemoryUsage,
    pub localhost_servers: CategoryMemoryUsage,
    pub background_apps: CategoryMemoryUsage,
    pub selected_background_apps: CategoryMemoryUsage,
    /// Total unique `Private Bytes` across all three categories without double-counting shared PIDs.
    pub unique_total_private_bytes: u64,
    /// Total unique `Working Set` across all three categories without double-counting shared PIDs.
    pub unique_total_working_set_bytes: u64,
    /// Count of processes appearing in more than one category simultaneously.
    pub overlap_process_count: usize,
}

/// Honest 3-metric cleanup summary conforming to Binding Errata #10.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HonestMemoryReport {
    pub outcome: CleanupOutcome,
}

impl HonestMemoryReport {
    /// Builds an [`HonestMemoryReport`] from measured pre/post snapshots and attributed private bytes.
    pub fn from_snapshots(
        attributed_private_bytes_before: u64,
        before: &SystemMemoryMetrics,
        after: &SystemMemoryMetrics,
    ) -> Self {
        Self {
            outcome: CleanupOutcome::from_snapshots(attributed_private_bytes_before, before, after),
        }
    }

    /// Formats the 3 strictly separated metrics in clear Human Mode language.
    pub fn human_summary(&self) -> String {
        format!(
            "Closed processes private footprint: {} | System available RAM change: {} | System commit charge change: {}",
            format_unsigned_mb(self.outcome.attributed_private_bytes_before),
            format_signed_mb(self.outcome.system_available_delta_bytes),
            format_signed_mb(self.outcome.system_commit_delta_bytes),
        )
    }

    /// Formats the 3 strictly separated metrics with exact byte counters for Technical Mode.
    pub fn technical_summary(&self) -> String {
        format!(
            "attributed_private_bytes_before={} B | system_available_delta_bytes={:+} B | system_commit_delta_bytes={:+} B",
            self.outcome.attributed_private_bytes_before,
            self.outcome.system_available_delta_bytes,
            self.outcome.system_commit_delta_bytes,
        )
    }
}

/// Bounded ring buffer storing chronological [`SystemMemoryMetrics`] samples.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricsHistory {
    capacity: usize,
    samples: VecDeque<SystemMemoryMetrics>,
}

impl Default for MetricsHistory {
    fn default() -> Self {
        Self::new(DEFAULT_METRICS_HISTORY_CAPACITY)
    }
}

impl MetricsHistory {
    /// Creates a ring buffer storing up to `capacity` chronological snapshots.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            samples: VecDeque::with_capacity(capacity),
        }
    }

    /// Returns the configured maximum sample count.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the number of currently retained samples.
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    /// Returns `true` when no samples have been recorded yet.
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// Clears all retained memory samples.
    pub fn clear(&mut self) {
        self.samples.clear();
    }

    /// Appends a new sample, evicting the oldest entry if the ring buffer is full.
    pub fn push(&mut self, sample: SystemMemoryMetrics) {
        if self.capacity == 0 {
            return;
        }
        while self.samples.len() >= self.capacity {
            let _ = self.samples.pop_front();
        }
        self.samples.push_back(sample);
    }

    /// Returns the most recent sample, if any.
    pub fn latest(&self) -> Option<&SystemMemoryMetrics> {
        self.samples.back()
    }

    /// Returns the oldest retained sample, if any.
    pub fn oldest(&self) -> Option<&SystemMemoryMetrics> {
        self.samples.front()
    }

    /// Iterates chronologically from oldest to newest sample.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &SystemMemoryMetrics> {
        self.samples.iter()
    }

    /// Returns all retained samples in chronological order.
    pub fn samples(&self) -> Vec<&SystemMemoryMetrics> {
        self.samples.iter().collect()
    }

    /// Returns the derived [`SystemMemorySummary`] for the latest retained sample.
    pub fn latest_summary(&self) -> Option<SystemMemorySummary> {
        self.latest().map(SystemMemorySummary::from_metrics)
    }

    /// Computes physical RAM in use (`total - available`) for any sample.
    pub fn used_physical_bytes(metrics: &SystemMemoryMetrics) -> u64 {
        metrics
            .total_physical_bytes
            .saturating_sub(metrics.available_physical_bytes)
    }

    /// Computes the signed delta between the previous sample and the latest sample.
    pub fn delta_between_latest_and_previous(&self) -> Option<SystemMemoryDelta> {
        let len = self.samples.len();
        if len < 2 {
            return None;
        }
        let previous = self.samples.get(len - 2)?;
        let latest = self.samples.get(len - 1)?;
        Some(SystemMemoryDelta::between(previous, latest))
    }

    /// Computes the signed delta across the full retained window (`oldest` -> `latest`).
    pub fn history_delta(&self) -> Option<SystemMemoryDelta> {
        let oldest = self.oldest()?;
        let latest = self.latest()?;
        Some(SystemMemoryDelta::between(oldest, latest))
    }
}

/// Collects system RAM history and honest per-category memory attribution.
#[derive(Debug, Clone, Default)]
pub struct MetricsCollector {
    history: MetricsHistory,
}

impl MetricsCollector {
    /// Creates a collector retaining up to `history_capacity` samples.
    pub fn new(history_capacity: usize) -> Self {
        Self {
            history: MetricsHistory::new(history_capacity),
        }
    }

    /// Returns a read-only reference to the underlying [`MetricsHistory`] ring buffer.
    pub fn history(&self) -> &MetricsHistory {
        &self.history
    }

    /// Returns a mutable reference to the underlying [`MetricsHistory`] ring buffer.
    pub fn history_mut(&mut self) -> &mut MetricsHistory {
        &mut self.history
    }

    /// Records an already-captured [`SystemMemoryMetrics`] sample and returns its derived summary.
    pub fn record_system_metrics(&mut self, metrics: SystemMemoryMetrics) -> SystemMemorySummary {
        let summary = SystemMemorySummary::from_metrics(&metrics);
        self.history.push(metrics);
        summary
    }

    /// Queries [`MemoryProvider::system_memory_metrics`], appends it to history, and returns it.
    pub fn sample_system(
        &mut self,
        memory: &dyn MemoryProvider,
    ) -> MonitorResult<SystemMemoryMetrics> {
        let metrics = memory.system_memory_metrics()?;
        self.history.push(metrics);
        Ok(metrics)
    }

    /// Attributes RAM honestly across AI remnants, localhost servers, and background apps
    /// using an existing live process snapshot (`Private Bytes` and `Working Set` separated).
    pub fn attribute_categories(
        &self,
        processes: &[RawProcessInfo],
        orphans: &[OrphanCandidate],
        ports: &[PortInfo],
        background_apps: &[BackgroundAppEntry],
    ) -> CategoryMemoryAttribution {
        let process_mem = build_process_memory_index(processes);
        self.attribute_with_memory_index(&process_mem, orphans, ports, background_apps)
    }

    /// Attributes RAM across categories while querying [`MemoryProvider::process_memory_metrics`]
    /// for any tracked process identity absent from `processes`.
    pub fn attribute_snapshot_with_provider(
        &self,
        memory: &dyn MemoryProvider,
        processes: &[RawProcessInfo],
        orphans: &[OrphanCandidate],
        ports: &[PortInfo],
        background_apps: &[BackgroundAppEntry],
    ) -> MonitorResult<CategoryMemoryAttribution> {
        let mut process_mem = build_process_memory_index(processes);

        for orphan in orphans {
            if orphan.state != OrphanState::Protected
                && orphan.identity.is_verified()
                && !process_mem.contains_key(&orphan.identity)
            {
                if let Some(metrics) = memory.process_memory_metrics(orphan.identity)? {
                    process_mem.insert(orphan.identity, metrics);
                }
            }
        }
        for port in ports {
            if port.identity.is_verified() && !process_mem.contains_key(&port.identity) {
                if let Some(metrics) = memory.process_memory_metrics(port.identity)? {
                    process_mem.insert(port.identity, metrics);
                }
            }
        }
        for app in background_apps {
            for id in &app.processes {
                if id.is_verified() && !process_mem.contains_key(id) {
                    if let Some(metrics) = memory.process_memory_metrics(*id)? {
                        process_mem.insert(*id, metrics);
                    }
                }
            }
        }

        Ok(self.attribute_with_memory_index(&process_mem, orphans, ports, background_apps))
    }

    /// Builds an honest 3-metric cleanup report from pre/post snapshots and pre-close private bytes.
    pub fn honest_cleanup_report(
        attributed_private_bytes_before: u64,
        before: &SystemMemoryMetrics,
        after: &SystemMemoryMetrics,
    ) -> HonestMemoryReport {
        HonestMemoryReport::from_snapshots(attributed_private_bytes_before, before, after)
    }

    fn attribute_with_memory_index(
        &self,
        process_mem: &BTreeMap<ProcessIdentity, ProcessMemoryMetrics>,
        orphans: &[OrphanCandidate],
        ports: &[PortInfo],
        background_apps: &[BackgroundAppEntry],
    ) -> CategoryMemoryAttribution {
        let mut all_unique: BTreeMap<ProcessIdentity, (u64, u64)> = BTreeMap::new();
        let mut category_membership_count: BTreeMap<ProcessIdentity, usize> = BTreeMap::new();

        let (ai_ids, confirmed_ids, suspected_ids, ai_fallback) =
            collect_orphan_identities(orphans, process_mem);
        let ai_remnants = summarize_category(&ai_ids, &ai_fallback);
        let confirmed_ai_remnants = summarize_category(&confirmed_ids, &ai_fallback);
        let suspected_ai_remnants = summarize_category(&suspected_ids, &ai_fallback);
        record_category_membership(
            &ai_ids,
            &ai_fallback,
            &mut all_unique,
            &mut category_membership_count,
        );

        let port_ids: BTreeSet<ProcessIdentity> = ports.iter().map(|p| p.identity).collect();
        let mut port_mem = BTreeMap::new();
        for id in &port_ids {
            let mem = process_mem.get(id).copied().unwrap_or_default();
            port_mem.insert(*id, (mem.private_bytes, mem.working_set_bytes));
        }
        let localhost_servers = summarize_category(&port_ids, &port_mem);
        record_category_membership(
            &port_ids,
            &port_mem,
            &mut all_unique,
            &mut category_membership_count,
        );

        let (bg_ids, selected_bg_ids, bg_mem) =
            collect_background_app_identities(background_apps, process_mem);
        let background_apps_usage = summarize_category(&bg_ids, &bg_mem);
        let selected_background_apps = summarize_category(&selected_bg_ids, &bg_mem);
        record_category_membership(
            &bg_ids,
            &bg_mem,
            &mut all_unique,
            &mut category_membership_count,
        );

        let unique_total_private_bytes = all_unique
            .values()
            .map(|(priv_b, _)| *priv_b)
            .fold(0u64, u64::saturating_add);
        let unique_total_working_set_bytes = all_unique
            .values()
            .map(|(_, ws_b)| *ws_b)
            .fold(0u64, u64::saturating_add);
        let overlap_process_count = category_membership_count
            .values()
            .filter(|count| **count > 1)
            .count();

        CategoryMemoryAttribution {
            ai_remnants,
            confirmed_ai_remnants,
            suspected_ai_remnants,
            localhost_servers,
            background_apps: background_apps_usage,
            selected_background_apps,
            unique_total_private_bytes,
            unique_total_working_set_bytes,
            overlap_process_count,
        }
    }
}

fn build_process_memory_index(
    processes: &[RawProcessInfo],
) -> BTreeMap<ProcessIdentity, ProcessMemoryMetrics> {
    processes
        .iter()
        .map(|proc_info| (proc_info.identity, proc_info.memory))
        .collect()
}

type ProcessIdentities = BTreeSet<ProcessIdentity>;
type ProcessMemoryByIdentity = BTreeMap<ProcessIdentity, (u64, u64)>;

fn collect_orphan_identities(
    orphans: &[OrphanCandidate],
    process_mem: &BTreeMap<ProcessIdentity, ProcessMemoryMetrics>,
) -> (
    ProcessIdentities,
    ProcessIdentities,
    ProcessIdentities,
    ProcessMemoryByIdentity,
) {
    let mut all_remnants = BTreeSet::new();
    let mut confirmed = BTreeSet::new();
    let mut suspected = BTreeSet::new();
    let mut mem_by_id = BTreeMap::new();

    for orphan in orphans {
        if orphan.state == OrphanState::Protected {
            continue;
        }
        all_remnants.insert(orphan.identity);
        match orphan.state {
            OrphanState::ConfirmedOrphan => {
                confirmed.insert(orphan.identity);
            }
            OrphanState::SuspectedOrphan => {
                suspected.insert(orphan.identity);
            }
            OrphanState::Protected => {}
        }

        let pair = if let Some(live) = process_mem.get(&orphan.identity) {
            (live.private_bytes, live.working_set_bytes)
        } else {
            (orphan.ram_bytes, 0)
        };
        mem_by_id.entry(orphan.identity).or_insert(pair);
    }

    (all_remnants, confirmed, suspected, mem_by_id)
}

fn collect_background_app_identities(
    entries: &[BackgroundAppEntry],
    process_mem: &BTreeMap<ProcessIdentity, ProcessMemoryMetrics>,
) -> (
    ProcessIdentities,
    ProcessIdentities,
    ProcessMemoryByIdentity,
) {
    let mut all_ids = BTreeSet::new();
    let mut selected_ids = BTreeSet::new();
    let mut mem_by_id = BTreeMap::new();

    for entry in entries {
        let mut live_covered = true;
        for id in &entry.processes {
            all_ids.insert(*id);
            if entry.level == BackgroundAppLevel::Selected {
                selected_ids.insert(*id);
            }
            if let Some(live) = process_mem.get(id) {
                mem_by_id
                    .entry(*id)
                    .or_insert((live.private_bytes, live.working_set_bytes));
            } else {
                live_covered = false;
            }
        }

        // Fallback when caller did not provide live RawProcessInfo entries for this rule's processes:
        // attribute aggregate entry counters to the first process once without inflating multi-process entries.
        if !live_covered && !entry.processes.is_empty() {
            let unmapped: Vec<ProcessIdentity> = entry
                .processes
                .iter()
                .copied()
                .filter(|id| !mem_by_id.contains_key(id))
                .collect();
            if let Some(first) = unmapped.first().copied() {
                let mapped_priv: u64 = entry
                    .processes
                    .iter()
                    .filter_map(|id| mem_by_id.get(id).map(|(p, _)| *p))
                    .fold(0u64, u64::saturating_add);
                let mapped_ws: u64 = entry
                    .processes
                    .iter()
                    .filter_map(|id| mem_by_id.get(id).map(|(_, w)| *w))
                    .fold(0u64, u64::saturating_add);
                mem_by_id.insert(
                    first,
                    (
                        entry.total_private_bytes.saturating_sub(mapped_priv),
                        entry.total_working_set_bytes.saturating_sub(mapped_ws),
                    ),
                );
                for rest in unmapped.into_iter().skip(1) {
                    mem_by_id.insert(rest, (0, 0));
                }
            }
        }
    }

    (all_ids, selected_ids, mem_by_id)
}

fn summarize_category(
    ids: &BTreeSet<ProcessIdentity>,
    mem_by_id: &BTreeMap<ProcessIdentity, (u64, u64)>,
) -> CategoryMemoryUsage {
    let mut private_bytes = 0u64;
    let mut working_set_bytes = 0u64;
    for id in ids {
        if let Some((priv_b, ws_b)) = mem_by_id.get(id) {
            private_bytes = private_bytes.saturating_add(*priv_b);
            working_set_bytes = working_set_bytes.saturating_add(*ws_b);
        }
    }
    CategoryMemoryUsage {
        process_count: ids.len(),
        private_bytes,
        working_set_bytes,
    }
}

fn record_category_membership(
    ids: &BTreeSet<ProcessIdentity>,
    mem_by_id: &BTreeMap<ProcessIdentity, (u64, u64)>,
    all_unique: &mut BTreeMap<ProcessIdentity, (u64, u64)>,
    membership_count: &mut BTreeMap<ProcessIdentity, usize>,
) {
    for id in ids {
        *membership_count.entry(*id).or_insert(0) += 1;
        if let Some(pair) = mem_by_id.get(id) {
            all_unique
                .entry(*id)
                .and_modify(|existing| {
                    existing.0 = existing.0.max(pair.0);
                    existing.1 = existing.1.max(pair.1);
                })
                .or_insert(*pair);
        }
    }
}

fn saturating_diff_i64(after: u64, before: u64) -> i64 {
    let diff = (after as i128) - (before as i128);
    diff.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

fn format_unsigned_mb(bytes: u64) -> String {
    let mib = bytes as f64 / (1024.0 * 1024.0);
    format!("{mib:.1} MB")
}

fn format_signed_mb(bytes: i64) -> String {
    let sign = if bytes >= 0 { "+" } else { "-" };
    let abs_mib = (bytes as i128).abs() as f64 / (1024.0 * 1024.0);
    format!("{sign}{abs_mib:.1} MB")
}

#[cfg(test)]
mod tests {
    use chrono::Duration;
    use easy_core::{
        EasyResult, ImmutableSystemAllowlist, PortStatus, ProcessMemoryMetrics, SmartTrimOutcome,
    };

    use super::*;

    struct FakeMemoryProvider {
        system: SystemMemoryMetrics,
        per_process: BTreeMap<ProcessIdentity, ProcessMemoryMetrics>,
    }

    impl MemoryProvider for FakeMemoryProvider {
        fn system_memory_metrics(&self) -> EasyResult<SystemMemoryMetrics> {
            Ok(self.system)
        }

        fn process_memory_metrics(
            &self,
            identity: ProcessIdentity,
        ) -> EasyResult<Option<ProcessMemoryMetrics>> {
            Ok(self.per_process.get(&identity).copied())
        }

        fn trim_working_set(
            &self,
            _identity: ProcessIdentity,
            _allowlist: &ImmutableSystemAllowlist,
        ) -> EasyResult<SmartTrimOutcome> {
            Ok(SmartTrimOutcome::SkippedNotIdle)
        }
    }

    fn sample_system_metrics(
        avail: u64,
        commit: u64,
        load: u8,
        at: DateTime<Utc>,
    ) -> SystemMemoryMetrics {
        SystemMemoryMetrics {
            total_physical_bytes: 32_000_000_000,
            available_physical_bytes: avail,
            memory_load_percent: load,
            commit_total_bytes: commit,
            commit_limit_bytes: 40_000_000_000,
            pagefile_total_bytes: 8_000_000_000,
            pagefile_available_bytes: 6_000_000_000,
            captured_at: at,
        }
    }

    fn make_raw_proc(id: ProcessIdentity, name: &str, priv_b: u64, ws_b: u64) -> RawProcessInfo {
        RawProcessInfo {
            identity: id,
            parent_pid: Some(100),
            windows_session_id: Some(1),
            name: name.to_string(),
            exe_path: None,
            cwd: None,
            command_line: None,
            command_args: Vec::new(),
            env_vars: Vec::new(),
            peb_read_degraded: false,
            has_top_level_hwnd: false,
            in_own_process_group: false,
            in_session_job: false,
            memory: ProcessMemoryMetrics {
                private_bytes: priv_b,
                working_set_bytes: ws_b,
                peak_working_set_bytes: ws_b,
                pagefile_bytes: priv_b,
            },
            is_accessible: true,
        }
    }

    fn make_orphan(id: ProcessIdentity, state: OrphanState, ram_bytes: u64) -> OrphanCandidate {
        let now = Utc::now();
        OrphanCandidate {
            identity: id,
            process_name: "node.exe".to_string(),
            exe_path: None,
            command_line: None,
            state,
            reason: "session ended".to_string(),
            ram_bytes,
            confidence: 0.9,
            peb_read_degraded: false,
            cpu_percent: Some(0.0),
            evidence: vec!["session_end".to_string()],
            attribution: None,
            event_detected_at: now - Duration::seconds(150),
            grace_period_secs: 120,
        }
    }

    #[test]
    fn ring_buffer_history_evicts_oldest_and_computes_deltas() {
        let base = Utc::now();
        let mut history = MetricsHistory::new(3);
        assert!(history.is_empty());

        history.push(sample_system_metrics(
            12_000_000_000,
            20_000_000_000,
            62,
            base,
        ));
        history.push(sample_system_metrics(
            11_500_000_000,
            20_500_000_000,
            64,
            base + Duration::seconds(2),
        ));
        history.push(sample_system_metrics(
            11_000_000_000,
            21_000_000_000,
            66,
            base + Duration::seconds(4),
        ));
        history.push(sample_system_metrics(
            12_200_000_000,
            19_800_000_000,
            61,
            base + Duration::seconds(6),
        ));

        assert_eq!(history.len(), 3);
        assert_eq!(
            history.oldest().unwrap().available_physical_bytes,
            11_500_000_000
        );
        assert_eq!(
            history.latest().unwrap().available_physical_bytes,
            12_200_000_000
        );

        let summary = history.latest_summary().unwrap();
        assert_eq!(summary.used_physical_bytes, 19_800_000_000);
        assert_eq!(summary.memory_load_percent, 61);
        assert!((summary.commit_ratio_percent - 49.5).abs() < 0.01);

        let step_delta = history.delta_between_latest_and_previous().unwrap();
        assert_eq!(step_delta.available_delta_bytes, 1_200_000_000);
        assert_eq!(step_delta.used_delta_bytes, -1_200_000_000);
        assert_eq!(step_delta.commit_delta_bytes, -1_200_000_000);
        assert_eq!(step_delta.load_delta_percent, -5);
    }

    #[test]
    fn collector_attributes_categories_honestly_without_double_counting() {
        let id_orphan_and_port = ProcessIdentity::new(101, 1000).unwrap();
        let id_suspect = ProcessIdentity::new(102, 1001).unwrap();
        let id_protected_orphan = ProcessIdentity::new(103, 1002).unwrap();
        let id_bg_selected = ProcessIdentity::new(201, 2000).unwrap();
        let id_bg_identified = ProcessIdentity::new(202, 2001).unwrap();

        let processes = vec![
            make_raw_proc(id_orphan_and_port, "node.exe", 300_000_000, 350_000_000),
            make_raw_proc(id_suspect, "python.exe", 150_000_000, 180_000_000),
            make_raw_proc(id_protected_orphan, "lsass.exe", 999_000_000, 999_000_000),
            make_raw_proc(id_bg_selected, "discord.exe", 220_000_000, 290_000_000),
            make_raw_proc(id_bg_identified, "spotify.exe", 110_000_000, 140_000_000),
        ];

        let orphans = vec![
            make_orphan(
                id_orphan_and_port,
                OrphanState::ConfirmedOrphan,
                300_000_000,
            ),
            make_orphan(id_suspect, OrphanState::SuspectedOrphan, 150_000_000),
            make_orphan(id_protected_orphan, OrphanState::Protected, 999_000_000),
        ];

        // Same process id_orphan_and_port listens on two ports: must count once!
        let ports = vec![
            PortInfo::new(3000, id_orphan_and_port, "node.exe", PortStatus::Active),
            PortInfo::new(5173, id_orphan_and_port, "node.exe", PortStatus::Active),
        ];

        let bg_entries = vec![
            BackgroundAppEntry {
                rule_id: "discord".to_string(),
                display_name: "Discord".to_string(),
                category: "chat".to_string(),
                level: BackgroundAppLevel::Selected,
                processes: vec![id_bg_selected],
                total_private_bytes: 220_000_000,
                total_working_set_bytes: 290_000_000,
                warning_hint: "voice".to_string(),
                graceful_close: true,
            },
            BackgroundAppEntry {
                rule_id: "spotify".to_string(),
                display_name: "Spotify".to_string(),
                category: "media".to_string(),
                level: BackgroundAppLevel::Identified,
                processes: vec![id_bg_identified],
                total_private_bytes: 110_000_000,
                total_working_set_bytes: 140_000_000,
                warning_hint: "audio".to_string(),
                graceful_close: true,
            },
        ];

        let mut collector = MetricsCollector::new(10);
        let provider = FakeMemoryProvider {
            system: sample_system_metrics(10_000_000_000, 22_000_000_000, 68, Utc::now()),
            per_process: BTreeMap::new(),
        };
        let sampled = collector.sample_system(&provider).unwrap();
        assert_eq!(sampled.memory_load_percent, 68);
        assert_eq!(collector.history().len(), 1);

        let attr = collector.attribute_categories(&processes, &orphans, &ports, &bg_entries);
        // Protected orphan is excluded from AI remnants attribution.
        assert_eq!(attr.ai_remnants.process_count, 2);
        assert_eq!(attr.ai_remnants.private_bytes, 450_000_000);
        assert_eq!(attr.ai_remnants.working_set_bytes, 530_000_000);
        assert_eq!(attr.confirmed_ai_remnants.private_bytes, 300_000_000);
        assert_eq!(attr.suspected_ai_remnants.private_bytes, 150_000_000);

        // Two ports on the same PID count once.
        assert_eq!(attr.localhost_servers.process_count, 1);
        assert_eq!(attr.localhost_servers.private_bytes, 300_000_000);

        // Background apps split total vs selected.
        assert_eq!(attr.background_apps.process_count, 2);
        assert_eq!(attr.background_apps.private_bytes, 330_000_000);
        assert_eq!(attr.selected_background_apps.process_count, 1);
        assert_eq!(attr.selected_background_apps.private_bytes, 220_000_000);

        // Unique total deduplicates id_orphan_and_port across AI remnants + localhost servers!
        assert_eq!(attr.overlap_process_count, 1);
        assert_eq!(
            attr.unique_total_private_bytes,
            300_000_000 + 150_000_000 + 220_000_000 + 110_000_000
        );
        assert_eq!(
            attr.unique_total_working_set_bytes,
            350_000_000 + 180_000_000 + 290_000_000 + 140_000_000
        );
    }

    #[test]
    fn honest_report_preserves_negative_or_lagging_available_delta() {
        let now = Utc::now();
        let before = sample_system_metrics(10_000_000_000, 24_000_000_000, 68, now);
        let after = sample_system_metrics(9_900_000_000, 23_300_000_000, 69, now);
        let report = MetricsCollector::honest_cleanup_report(700 * 1024 * 1024, &before, &after);

        assert_eq!(
            report.outcome.attributed_private_bytes_before,
            700 * 1024 * 1024
        );
        assert_eq!(report.outcome.system_available_delta_bytes, -100_000_000);
        assert_eq!(report.outcome.system_commit_delta_bytes, -700_000_000);

        let human = report.human_summary();
        assert!(human.contains("700.0 MB"));
        assert!(human.contains("-"));
        assert!(!human.contains("RAM freed"));
    }

    #[test]
    fn zero_capacity_history_is_safe_and_provider_fallback_resolves_missing_process_metrics() {
        let mut zero_hist = MetricsHistory::new(0);
        zero_hist.push(sample_system_metrics(100, 50, 10, Utc::now()));
        assert!(zero_hist.is_empty());
        assert!(zero_hist.latest().is_none());

        let port_id = ProcessIdentity::new(555, 42).unwrap();
        let mut per_process = BTreeMap::new();
        per_process.insert(
            port_id,
            ProcessMemoryMetrics {
                private_bytes: 128_000_000,
                working_set_bytes: 192_000_000,
                peak_working_set_bytes: 200_000_000,
                pagefile_bytes: 128_000_000,
            },
        );
        let provider = FakeMemoryProvider {
            system: sample_system_metrics(10_000_000_000, 20_000_000_000, 50, Utc::now()),
            per_process,
        };
        let collector = MetricsCollector::default();
        let ports = vec![PortInfo::new(3000, port_id, "node.exe", PortStatus::Active)];

        let attr = collector
            .attribute_snapshot_with_provider(&provider, &[], &[], &ports, &[])
            .unwrap();
        assert_eq!(attr.localhost_servers.process_count, 1);
        assert_eq!(attr.localhost_servers.private_bytes, 128_000_000);
        assert_eq!(attr.localhost_servers.working_set_bytes, 192_000_000);
    }
}
