use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use easy_core::{
    immutable_system_allowlist, BackgroundAppEntry, BackgroundAppLevel, BackgroundAppRule,
    BackgroundAppsConfig, ClosePlan, ImmutableSystemAllowlist, PortInfo, ProcessIdentity,
    ProcessProvider, RawProcessInfo, RuleLoader,
};
use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::error::{MonitorError, MonitorResult};
use crate::protection::{
    build_accessibility_map, build_close_plan_from_tree, build_ports_by_identity,
    evaluate_process_protection, is_protected_ide_executable, is_protected_self_executable,
    normalized_exe_candidates, raw_process_to_node,
};

const OVERRIDES_SCHEMA_VERSION: u32 = 1;

/// Persistent user level overrides (`Identified` / `Selected` / `Protected`) keyed by rule ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackgroundAppOverrides {
    pub version: u32,
    #[serde(default)]
    pub levels: BTreeMap<String, BackgroundAppLevel>,
}

impl Default for BackgroundAppOverrides {
    fn default() -> Self {
        Self {
            version: OVERRIDES_SCHEMA_VERSION,
            levels: BTreeMap::new(),
        }
    }
}

/// Preview bundle pairing a classified background app entry, its warning hint, and tree close plans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackgroundAppPlanPreview {
    pub entry: BackgroundAppEntry,
    pub warning_hint: String,
    pub plans: Vec<ClosePlan>,
}

/// Classifies user-space background apps, manages persistent 3-level overrides,
/// enforces immutable OS/Session 0/Defender/IDE/EasyLocalhost protection, and
/// builds graceful-first [`ClosePlan`] previews.
#[derive(Debug, Clone)]
pub struct BackgroundAppManager {
    config: BackgroundAppsConfig,
    allowlist: ImmutableSystemAllowlist,
    overrides: BackgroundAppOverrides,
    overrides_path: Option<PathBuf>,
}

impl BackgroundAppManager {
    /// Creates an in-memory manager from a validated [`BackgroundAppsConfig`].
    pub fn new(config: BackgroundAppsConfig) -> Self {
        let allowlist = immutable_system_allowlist(&config);
        Self {
            config,
            allowlist,
            overrides: BackgroundAppOverrides::default(),
            overrides_path: None,
        }
    }

    /// Loads declarative background app rules and immutable allowlist via [`RuleLoader`].
    pub fn from_rule_loader(loader: &dyn RuleLoader) -> MonitorResult<Self> {
        let config = loader.load_background_apps()?;
        let allowlist = loader.immutable_allowlist()?;
        Ok(Self {
            config,
            allowlist,
            overrides: BackgroundAppOverrides::default(),
            overrides_path: None,
        })
    }

    /// Creates a manager backed by a JSON file for persistent user level overrides.
    pub fn with_overrides_path(
        config: BackgroundAppsConfig,
        overrides_path: impl Into<PathBuf>,
    ) -> MonitorResult<Self> {
        let mut manager = Self::new(config);
        manager.overrides_path = Some(overrides_path.into());
        manager.reload_overrides()?;
        Ok(manager)
    }

    /// Overrides the [`ImmutableSystemAllowlist`] (useful for deterministic self-PID tests).
    pub fn with_allowlist(mut self, allowlist: ImmutableSystemAllowlist) -> Self {
        self.allowlist = allowlist;
        self
    }

    /// Returns the active [`ImmutableSystemAllowlist`].
    pub fn allowlist(&self) -> &ImmutableSystemAllowlist {
        &self.allowlist
    }

    /// Returns the loaded [`BackgroundAppsConfig`].
    pub fn config(&self) -> &BackgroundAppsConfig {
        &self.config
    }

    /// Returns the optional persistence path for user selection overrides.
    pub fn overrides_path(&self) -> Option<&Path> {
        self.overrides_path.as_deref()
    }

    /// Returns the active user selection override map.
    pub fn overrides(&self) -> &BTreeMap<String, BackgroundAppLevel> {
        &self.overrides.levels
    }

    /// Reloads persisted selection overrides from disk if `overrides_path` is set and exists.
    pub fn reload_overrides(&mut self) -> MonitorResult<()> {
        let Some(path) = &self.overrides_path else {
            return Ok(());
        };
        if !path.exists() {
            self.overrides = BackgroundAppOverrides::default();
            return Ok(());
        }
        let raw = fs::read_to_string(path).map_err(|source| MonitorError::Io {
            context: "reading background app overrides".to_string(),
            path: path.clone(),
            source,
        })?;
        let parsed: BackgroundAppOverrides =
            serde_json::from_str(&raw).map_err(|source| MonitorError::Serialization {
                context: format!("parsing background app overrides at '{}'", path.display()),
                source,
            })?;
        self.overrides = parsed;
        Ok(())
    }

    /// Returns the effective level for `rule_id` (`Selected` / `Protected` / `Identified` default).
    pub fn effective_level(&self, rule_id: &str) -> BackgroundAppLevel {
        if let Some(level) = self.overrides.levels.get(rule_id) {
            return *level;
        }
        self.find_rule(rule_id)
            .map(|rule| rule.default_level)
            .unwrap_or(BackgroundAppLevel::Identified)
    }

    /// Returns the configured user-facing `warning_hint` for `rule_id`.
    pub fn warning_hint(&self, rule_id: &str) -> Option<&str> {
        self.find_rule(rule_id)
            .map(|rule| rule.warning_hint.as_str())
    }

    /// Sets and persists the user level override for `rule_id`.
    pub fn set_level(&mut self, rule_id: &str, level: BackgroundAppLevel) -> MonitorResult<()> {
        let rule = self
            .find_rule(rule_id)
            .ok_or_else(|| MonitorError::UnknownBackgroundAppRule {
                rule_id: rule_id.to_string(),
            })?
            .clone();

        if level == BackgroundAppLevel::Selected
            && rule_targets_only_protected_executables(&rule, &self.allowlist)
        {
            return Err(MonitorError::ProtectedProcessBlocked {
                pid: 0,
                name: rule.display_name,
                reason:
                    "rule executables belong exclusively to immutable system/IDE/self protection"
                        .to_string(),
            });
        }

        self.overrides.levels.insert(rule_id.to_string(), level);
        self.persist_overrides()
    }

    /// Removes any user override for `rule_id`, restoring the rule's `default_level`, and persists.
    pub fn reset_level(&mut self, rule_id: &str) -> MonitorResult<()> {
        if self.find_rule(rule_id).is_none() {
            return Err(MonitorError::UnknownBackgroundAppRule {
                rule_id: rule_id.to_string(),
            });
        }
        self.overrides.levels.remove(rule_id);
        self.persist_overrides()
    }

    /// Classifies live user-space processes into [`BackgroundAppEntry`] groups while strictly
    /// excluding all immutable OS, Session 0, Defender, IDE, self, and inaccessible processes.
    pub fn classify_processes(&self, processes: &[RawProcessInfo]) -> Vec<BackgroundAppEntry> {
        self.classify_processes_filtered(processes, false)
    }

    /// Classifies live user-space processes, optionally requiring `min_ram_mb` threshold.
    pub fn classify_processes_filtered(
        &self,
        processes: &[RawProcessInfo],
        enforce_min_ram: bool,
    ) -> Vec<BackgroundAppEntry> {
        let closable_procs: Vec<&RawProcessInfo> = processes
            .iter()
            .filter(|proc_info| {
                let blocked_reason = evaluate_process_protection(
                    proc_info.identity,
                    proc_info.windows_session_id,
                    &proc_info.name,
                    proc_info.exe_path.as_deref(),
                    proc_info.is_accessible,
                    &self.allowlist,
                    true,
                );
                if let Some(reason) = blocked_reason {
                    debug!(
                        pid = proc_info.identity.pid,
                        name = %proc_info.name,
                        reason = %reason,
                        "excluded protected process from background app classification"
                    );
                    false
                } else {
                    true
                }
            })
            .collect();

        let mut entries = Vec::new();

        for rule in &self.config.apps {
            let rule_exes: BTreeSet<String> = rule
                .executables
                .iter()
                .map(|exe| exe.trim().to_ascii_lowercase())
                .filter(|exe| !exe.is_empty())
                .collect();
            if rule_exes.is_empty() {
                continue;
            }

            let mut matched_ids = BTreeSet::new();
            let mut total_private_bytes = 0u64;
            let mut total_working_set_bytes = 0u64;

            for proc_info in &closable_procs {
                let proc_exes =
                    normalized_exe_candidates(&proc_info.name, proc_info.exe_path.as_deref());
                let is_match = proc_exes.iter().any(|cand| rule_exes.contains(cand));
                if is_match && matched_ids.insert(proc_info.identity) {
                    total_private_bytes =
                        total_private_bytes.saturating_add(proc_info.memory.private_bytes);
                    total_working_set_bytes =
                        total_working_set_bytes.saturating_add(proc_info.memory.working_set_bytes);
                }
            }

            if matched_ids.is_empty() {
                continue;
            }

            if enforce_min_ram && rule.min_ram_mb > 0 {
                let threshold_bytes = rule.min_ram_mb.saturating_mul(1024 * 1024);
                let footprint = total_private_bytes.max(total_working_set_bytes);
                if footprint < threshold_bytes {
                    continue;
                }
            }

            entries.push(BackgroundAppEntry {
                rule_id: rule.id.clone(),
                display_name: rule.display_name.clone(),
                category: rule.category.clone(),
                level: self.effective_level(&rule.id),
                processes: matched_ids.into_iter().collect(),
                total_private_bytes,
                total_working_set_bytes,
                warning_hint: rule.warning_hint.clone(),
                graceful_close: rule.graceful_close,
            });
        }

        entries
    }

    /// Filters entries by exact [`BackgroundAppLevel`].
    pub fn filter_by_level<'a>(
        &self,
        entries: &'a [BackgroundAppEntry],
        level: BackgroundAppLevel,
    ) -> Vec<&'a BackgroundAppEntry> {
        entries
            .iter()
            .filter(|entry| self.effective_level(&entry.rule_id) == level)
            .collect()
    }

    /// Returns only entries currently marked [`BackgroundAppLevel::Selected`].
    pub fn selected_entries<'a>(
        &self,
        entries: &'a [BackgroundAppEntry],
    ) -> Vec<&'a BackgroundAppEntry> {
        self.filter_by_level(entries, BackgroundAppLevel::Selected)
    }

    /// Builds graceful-first [`ClosePlan`] previews for a single [`BackgroundAppEntry`],
    /// blocking any [`BackgroundAppLevel::Protected`] app or protected process tree root.
    pub fn build_close_plan_preview(
        &self,
        entry: &BackgroundAppEntry,
        process_provider: &dyn ProcessProvider,
        ports: &[PortInfo],
    ) -> MonitorResult<BackgroundAppPlanPreview> {
        let current_level = self.effective_level(&entry.rule_id);
        if entry.level == BackgroundAppLevel::Protected
            || current_level == BackgroundAppLevel::Protected
        {
            return Err(MonitorError::ProtectedProcessBlocked {
                pid: entry.processes.first().map(|id| id.pid).unwrap_or(0),
                name: entry.display_name.clone(),
                reason: "background app is marked Protected by user policy".to_string(),
            });
        }

        let live_processes = process_provider.list_processes()?;
        let accessibility_map = build_accessibility_map(&live_processes);
        let ports_map = build_ports_by_identity(ports);
        let parent_map: BTreeMap<ProcessIdentity, Option<u32>> = live_processes
            .iter()
            .map(|p| (p.identity, p.parent_pid))
            .collect();
        let entry_pids: BTreeSet<u32> = entry.processes.iter().map(|id| id.pid).collect();

        // Order rootmost matched processes first so parent trees subsume child processes cleanly.
        let mut ordered_targets = entry.processes.clone();
        ordered_targets.sort_by_key(|id| {
            let parent_in_entry = parent_map
                .get(id)
                .and_then(|ppid| *ppid)
                .is_some_and(|ppid| entry_pids.contains(&ppid));
            (u8::from(parent_in_entry), *id)
        });

        let mut plans = Vec::new();
        let mut covered = BTreeSet::new();

        for target in ordered_targets {
            if covered.contains(&target) {
                continue;
            }
            target.validate_for_mutation()?;

            let tree_opt = process_provider.build_process_tree(target)?;
            let tree = match tree_opt {
                Some(tree) => tree,
                None => match process_provider.get_process(target)? {
                    Some(raw) => raw_process_to_node(&raw),
                    None => continue,
                },
            };

            let plan = build_close_plan_from_tree(
                &tree,
                &self.allowlist,
                true,
                entry.graceful_close,
                &accessibility_map,
                &ports_map,
                "Background application root",
                "Child / helper process",
            );

            if let Some(root_item) = plan.items.first() {
                if root_item.protected {
                    return Err(MonitorError::ProtectedProcessBlocked {
                        pid: root_item.identity.pid,
                        name: root_item.name.clone(),
                        reason: root_item
                            .protection_reason
                            .clone()
                            .unwrap_or_else(|| "root process is protected".to_string()),
                    });
                }
            }

            for item in &plan.items {
                covered.insert(item.identity);
            }

            if plan.items.iter().any(|item| !item.protected) {
                plans.push(plan);
            }
        }

        let warning_hint = self
            .warning_hint(&entry.rule_id)
            .filter(|hint| !hint.is_empty())
            .unwrap_or(&entry.warning_hint)
            .to_string();

        Ok(BackgroundAppPlanPreview {
            entry: entry.clone(),
            warning_hint,
            plans,
        })
    }

    /// Builds [`ClosePlan`] previews strictly for apps currently at [`BackgroundAppLevel::Selected`].
    pub fn build_close_plans_for_selected(
        &self,
        entries: &[BackgroundAppEntry],
        process_provider: &dyn ProcessProvider,
        ports: &[PortInfo],
    ) -> MonitorResult<Vec<BackgroundAppPlanPreview>> {
        let mut previews = Vec::new();
        for entry in self.selected_entries(entries) {
            previews.push(self.build_close_plan_preview(entry, process_provider, ports)?);
        }
        Ok(previews)
    }

    fn find_rule(&self, rule_id: &str) -> Option<&BackgroundAppRule> {
        self.config.apps.iter().find(|rule| rule.id == rule_id)
    }

    fn persist_overrides(&self) -> MonitorResult<()> {
        let Some(path) = &self.overrides_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|source| MonitorError::Io {
                    context: "creating background app overrides directory".to_string(),
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }

        let json = serde_json::to_string_pretty(&self.overrides).map_err(|source| {
            MonitorError::Serialization {
                context: "serializing background app overrides".to_string(),
                source,
            }
        })?;

        let tmp_name = format!(
            ".{}.{}.tmp",
            path.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("background-overrides"),
            std::process::id()
        );
        let tmp_path = match path.parent() {
            Some(parent) => parent.join(tmp_name),
            None => PathBuf::from(tmp_name),
        };

        fs::write(&tmp_path, json.as_bytes()).map_err(|source| MonitorError::Io {
            context: "writing temporary background app overrides".to_string(),
            path: tmp_path.clone(),
            source,
        })?;

        if let Err(rename_err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(MonitorError::Io {
                context: "committing background app overrides".to_string(),
                path: path.clone(),
                source: rename_err,
            });
        }

        Ok(())
    }
}

fn rule_targets_only_protected_executables(
    rule: &BackgroundAppRule,
    allowlist: &ImmutableSystemAllowlist,
) -> bool {
    if rule.executables.is_empty() {
        return true;
    }
    rule.executables.iter().all(|exe| {
        let trimmed = exe.trim();
        is_protected_self_executable(trimmed, None)
            || is_protected_ide_executable(trimmed, None)
            || allowlist
                .is_protected(1000, Some(1), trimmed, None)
                .is_some()
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use easy_core::{
        load_embedded_background_apps, ClosePlan, EasyResult, GracefulCloseMethod,
        ProcessMemoryMetrics, ProcessNode, SystemAllowlistConfig, TreeCloseResult,
    };
    use tempfile::TempDir;

    use super::*;

    struct FakeProcessProvider {
        processes: Vec<RawProcessInfo>,
        trees: BTreeMap<ProcessIdentity, ProcessNode>,
        executed_plans: Mutex<Vec<ClosePlan>>,
    }

    impl FakeProcessProvider {
        fn new(
            processes: Vec<RawProcessInfo>,
            trees: BTreeMap<ProcessIdentity, ProcessNode>,
        ) -> Self {
            Self {
                processes,
                trees,
                executed_plans: Mutex::new(Vec::new()),
            }
        }
    }

    impl ProcessProvider for FakeProcessProvider {
        fn list_processes(&self) -> EasyResult<Vec<RawProcessInfo>> {
            Ok(self.processes.clone())
        }

        fn get_process(&self, identity: ProcessIdentity) -> EasyResult<Option<RawProcessInfo>> {
            Ok(self
                .processes
                .iter()
                .find(|p| p.identity == identity)
                .cloned())
        }

        fn build_process_tree(&self, root: ProcessIdentity) -> EasyResult<Option<ProcessNode>> {
            Ok(self.trees.get(&root).cloned())
        }

        fn execute_close_plan(
            &self,
            plan: &ClosePlan,
            _allowlist: &ImmutableSystemAllowlist,
        ) -> EasyResult<TreeCloseResult> {
            self.executed_plans.lock().unwrap().push(plan.clone());
            Ok(TreeCloseResult {
                root: plan.root,
                steps: Vec::new(),
                revalidated_nodes: plan.items.len(),
                terminated_count: plan.items.iter().filter(|i| !i.protected).count(),
                already_exited_count: 0,
                skipped_count: plan.items.iter().filter(|i| i.protected).count(),
                failed_count: 0,
                survivor_pass_ran: false,
                attributed_private_bytes_before: plan.attributed_private_bytes_before,
            })
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_proc(
        pid: u32,
        creation_time: u64,
        parent_pid: Option<u32>,
        session_id: Option<u32>,
        name: &str,
        exe_path: Option<&str>,
        private_bytes: u64,
        has_hwnd: bool,
    ) -> RawProcessInfo {
        RawProcessInfo {
            identity: ProcessIdentity::new(pid, creation_time).unwrap(),
            parent_pid,
            windows_session_id: session_id,
            name: name.to_string(),
            exe_path: exe_path.map(PathBuf::from),
            cwd: None,
            command_line: Some(name.to_string()),
            command_args: vec![name.to_string()],
            env_vars: Vec::new(),
            peb_read_degraded: false,
            has_top_level_hwnd: has_hwnd,
            in_own_process_group: false,
            in_session_job: false,
            memory: ProcessMemoryMetrics {
                private_bytes,
                working_set_bytes: private_bytes + 10_000_000,
                peak_working_set_bytes: private_bytes + 20_000_000,
                pagefile_bytes: private_bytes,
            },
            is_accessible: true,
        }
    }

    #[test]
    fn immutable_allowlist_blocks_os_session0_defender_ide_and_self_processes() {
        let mut cfg = load_embedded_background_apps().unwrap();
        // Adversarial attempt in config to classify critical OS / Defender / IDE / self processes.
        cfg.system_allowlist = SystemAllowlistConfig::default();
        cfg.apps.push(BackgroundAppRule {
            id: "tampered-critical".to_string(),
            display_name: "Tampered Critical".to_string(),
            category: "tampered".to_string(),
            executables: vec![
                "lsass.exe".to_string(),
                "MsMpEng.exe".to_string(),
                "code.exe".to_string(),
                "EasyLocalhost.exe".to_string(),
                "easy-app.exe".to_string(),
                "svchost.exe".to_string(),
            ],
            default_level: BackgroundAppLevel::Selected,
            warning_hint: "should never appear".to_string(),
            min_ram_mb: 0,
            graceful_close: true,
        });

        let allowlist = immutable_system_allowlist(&cfg).with_self_pid(Some(9000));
        let mut manager = BackgroundAppManager::new(cfg).with_allowlist(allowlist);

        // Cannot set tampered critical rule to Selected.
        assert!(matches!(
            manager.set_level("tampered-critical", BackgroundAppLevel::Selected),
            Err(MonitorError::ProtectedProcessBlocked { .. })
        ));

        let steam_main = make_proc(
            3001,
            100,
            Some(1000),
            Some(1),
            "steam.exe",
            Some(r"C:\Program Files (x86)\Steam\steam.exe"),
            180_000_000,
            true,
        );
        let steam_service_session0 = make_proc(
            3002,
            101,
            Some(500),
            Some(0),
            "steamservice.exe",
            Some(r"C:\Program Files (x86)\Common Files\Steam\steamservice.exe"),
            40_000_000,
            false,
        );
        let lsass = make_proc(
            700,
            10,
            Some(600),
            Some(0),
            "lsass.exe",
            Some(r"C:\Windows\System32\lsass.exe"),
            50_000_000,
            false,
        );
        let defender = make_proc(
            800,
            11,
            Some(600),
            Some(0),
            "MsMpEng.exe",
            Some(r"C:\Program Files\Windows Defender\MsMpEng.exe"),
            300_000_000,
            false,
        );
        let vscode = make_proc(
            4000,
            12,
            Some(1000),
            Some(1),
            "Code.exe",
            Some(r"C:\Users\dev\AppData\Local\Programs\Microsoft VS Code\Code.exe"),
            500_000_000,
            true,
        );
        let self_app = make_proc(
            9000,
            13,
            Some(1000),
            Some(1),
            "easy-app.exe",
            Some(r"C:\Tools\easy-app.exe"),
            25_000_000,
            true,
        );
        let renamed_svchost = make_proc(
            5000,
            14,
            Some(600),
            Some(1),
            "discord.exe",
            Some(r"C:\Windows\System32\svchost.exe"),
            90_000_000,
            false,
        );

        let entries = manager.classify_processes(&[
            steam_main.clone(),
            steam_service_session0,
            lsass,
            defender,
            vscode,
            self_app,
            renamed_svchost,
        ]);

        // Only steam.exe in Session 1 is classified; Session 0 steamservice.exe, OS, Defender, IDE,
        // self-app, and System32-pathed processes are strictly excluded.
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].rule_id, "steam");
        assert_eq!(entries[0].processes, vec![steam_main.identity]);
        assert_eq!(entries[0].level, BackgroundAppLevel::Identified);
        assert!(!entries[0].warning_hint.is_empty());
    }

    #[test]
    fn persistent_three_level_overrides_and_graceful_wm_close_tree_preview() {
        let tmp = TempDir::new().unwrap();
        let overrides_path = tmp.path().join("prefs").join("background_levels.json");
        let cfg = load_embedded_background_apps().unwrap();

        {
            let mut manager =
                BackgroundAppManager::with_overrides_path(cfg.clone(), &overrides_path).unwrap();
            assert_eq!(
                manager.effective_level("steam"),
                BackgroundAppLevel::Identified
            );
            manager
                .set_level("steam", BackgroundAppLevel::Selected)
                .unwrap();
            manager
                .set_level("discord", BackgroundAppLevel::Protected)
                .unwrap();
        }

        // Reload from disk in a fresh manager instance.
        let reloaded = BackgroundAppManager::with_overrides_path(cfg, &overrides_path).unwrap();
        assert_eq!(
            reloaded.effective_level("steam"),
            BackgroundAppLevel::Selected
        );
        assert_eq!(
            reloaded.effective_level("discord"),
            BackgroundAppLevel::Protected
        );
        assert_eq!(
            reloaded.effective_level("spotify"),
            BackgroundAppLevel::Identified
        );

        let steam_root = make_proc(
            4100,
            500,
            Some(1000),
            Some(1),
            "steam.exe",
            Some(r"C:\Program Files (x86)\Steam\steam.exe"),
            150_000_000,
            true,
        );
        let steam_helper = make_proc(
            4101,
            501,
            Some(4100),
            Some(1),
            "steamwebhelper.exe",
            Some(r"C:\Program Files (x86)\Steam\bin\cef\steamwebhelper.exe"),
            240_000_000,
            false,
        );
        let discord = make_proc(
            4200,
            502,
            Some(1000),
            Some(1),
            "Discord.exe",
            Some(r"C:\Users\dev\AppData\Local\Discord\Discord.exe"),
            200_000_000,
            true,
        );
        let spotify = make_proc(
            4300,
            503,
            Some(1000),
            Some(1),
            "Spotify.exe",
            Some(r"C:\Users\dev\AppData\Roaming\Spotify\Spotify.exe"),
            120_000_000,
            true,
        );

        let entries = reloaded.classify_processes(&[
            steam_root.clone(),
            steam_helper.clone(),
            discord.clone(),
            spotify.clone(),
        ]);

        assert_eq!(entries.len(), 3);
        assert_eq!(reloaded.selected_entries(&entries).len(), 1);
        assert_eq!(reloaded.selected_entries(&entries)[0].rule_id, "steam");
        assert_eq!(
            reloaded
                .filter_by_level(&entries, BackgroundAppLevel::Protected)
                .len(),
            1
        );
        assert_eq!(
            reloaded
                .filter_by_level(&entries, BackgroundAppLevel::Identified)
                .len(),
            1
        );

        let mut helper_node = raw_process_to_node(&steam_helper);
        let session0_child = ProcessNode {
            identity: ProcessIdentity::new(4102, 504).unwrap(),
            parent_pid: Some(4100),
            windows_session_id: Some(0),
            name: "steamservice.exe".to_string(),
            exe_path: None,
            command_line: None,
            cwd: None,
            peb_read_degraded: false,
            has_top_level_hwnd: false,
            in_own_process_group: false,
            in_session_job: false,
            memory: ProcessMemoryMetrics {
                private_bytes: 30_000_000,
                working_set_bytes: 35_000_000,
                peak_working_set_bytes: 35_000_000,
                pagefile_bytes: 30_000_000,
            },
            children: Vec::new(),
        };
        let mut root_node = raw_process_to_node(&steam_root);
        helper_node.children = Vec::new();
        root_node.children = vec![helper_node, session0_child];

        let mut trees = BTreeMap::new();
        trees.insert(steam_root.identity, root_node);
        let provider = FakeProcessProvider::new(
            vec![steam_root.clone(), steam_helper.clone(), discord, spotify],
            trees,
        );

        let selected_previews = reloaded
            .build_close_plans_for_selected(&entries, &provider, &[])
            .unwrap();
        assert_eq!(selected_previews.len(), 1);
        let steam_preview = &selected_previews[0];
        assert!(steam_preview
            .warning_hint
            .contains("Closing Steam will stop active downloads"));
        assert_eq!(steam_preview.plans.len(), 1);
        let plan = &steam_preview.plans[0];
        assert_eq!(plan.items.len(), 3);
        assert_eq!(plan.items[0].graceful_method, GracefulCloseMethod::WmClose);
        assert!(!plan.items[0].protected);
        assert_eq!(plan.items[1].depth, 1);
        assert_eq!(plan.items[1].name, "steamwebhelper.exe");
        // Session 0 child is marked protected and excluded from attributed_private_bytes_before.
        assert!(plan.items[2].protected);
        assert_eq!(plan.items[2].graceful_method, GracefulCloseMethod::None);
        assert_eq!(
            plan.attributed_private_bytes_before,
            150_000_000 + 240_000_000
        );

        // Protected entry (discord) must be blocked from building a close plan.
        let discord_entry = entries.iter().find(|e| e.rule_id == "discord").unwrap();
        assert!(matches!(
            reloaded.build_close_plan_preview(discord_entry, &provider, &[]),
            Err(MonitorError::ProtectedProcessBlocked { .. })
        ));
    }

    #[test]
    fn min_ram_filtering_inaccessible_and_reset_level_persistence_work() {
        let tmp = TempDir::new().unwrap();
        let overrides_path = tmp.path().join("overrides.json");
        let cfg = load_embedded_background_apps().unwrap();
        let mut manager = BackgroundAppManager::with_overrides_path(cfg, &overrides_path).unwrap();

        manager
            .set_level("spotify", BackgroundAppLevel::Selected)
            .unwrap();
        assert_eq!(
            manager.effective_level("spotify"),
            BackgroundAppLevel::Selected
        );
        manager.reset_level("spotify").unwrap();
        assert_eq!(
            manager.effective_level("spotify"),
            BackgroundAppLevel::Identified
        );

        let small_spotify = make_proc(
            6100,
            10,
            Some(1000),
            Some(1),
            "spotify.exe",
            None,
            10 * 1024 * 1024, // 10 MB (< min_ram_mb 80)
            true,
        );
        let mut inaccessible_discord = make_proc(
            6101,
            11,
            Some(1000),
            Some(1),
            "discord.exe",
            None,
            300 * 1024 * 1024,
            true,
        );
        inaccessible_discord.is_accessible = false;
        let unverified_slack = RawProcessInfo {
            identity: ProcessIdentity::unverified_pid(6102).unwrap(),
            ..make_proc(
                6102,
                12,
                Some(1000),
                Some(1),
                "slack.exe",
                None,
                200 * 1024 * 1024,
                true,
            )
        };

        let all = manager.classify_processes(&[
            small_spotify.clone(),
            inaccessible_discord.clone(),
            unverified_slack.clone(),
        ]);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].rule_id, "spotify");

        let above_threshold = manager.classify_processes_filtered(
            &[small_spotify, inaccessible_discord, unverified_slack],
            true,
        );
        assert!(above_threshold.is_empty());
    }
}
