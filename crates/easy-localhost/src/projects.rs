use std::collections::{HashMap, HashSet};
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use easy_core::{
    Clock, ListenerOrigin, PortInfo, ProcessIdentity, ProjectConfidence, ProjectEvidence,
    ProjectMatch, SystemClock,
};

/// Case-insensitive path segments excluded for `command_args` and `exe_path` project resolution.
pub const IGNORED_PATH_SEGMENTS: &[&str] = &[
    "node_modules",
    ".venv",
    "venv",
    "site-packages",
    "dist",
    "build",
    "__pycache__",
    "target",
];

/// Primary project root markers checked during upward traversal.
pub const PROJECT_MARKERS: &[&str] = &[
    ".git",
    "package.json",
    "pnpm-workspace.yaml",
    "pyproject.toml",
    "setup.py",
    "Cargo.toml",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "docker-compose.yml",
    "Dockerfile",
];

/// Default TTL in milliseconds for cached `ProcessIdentity` project resolutions.
pub const DEFAULT_CACHE_TTL_MS: u64 = 30_000;

/// Default maximum cached `ProcessIdentity` entries.
pub const DEFAULT_MAX_CACHE_ENTRIES: usize = 512;

/// Default maximum upward directory traversal steps (matches v3.0.4 `max_depth = 12`).
pub const DEFAULT_MAX_TRAVERSAL_DEPTH: usize = 12;

/// Configuration for [`ProjectResolver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProjectResolverConfig {
    pub ttl_ms: u64,
    pub max_cache_entries: usize,
    pub max_traversal_depth: usize,
}

impl Default for ProjectResolverConfig {
    fn default() -> Self {
        Self {
            ttl_ms: DEFAULT_CACHE_TTL_MS,
            max_cache_entries: DEFAULT_MAX_CACHE_ENTRIES,
            max_traversal_depth: DEFAULT_MAX_TRAVERSAL_DEPTH,
        }
    }
}

/// Cache telemetry counters exposed for diagnostics and deterministic tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
}

#[derive(Debug, Clone)]
struct CachedProjectEntry {
    matched: ProjectMatch,
    inserted_at_ms: u64,
    input_fingerprint: u64,
}

#[derive(Debug, Default)]
struct CacheState {
    entries: HashMap<ProcessIdentity, CachedProjectEntry>,
    stats: CacheStats,
}

/// Evidence-based project and monorepo resolver with TTL caching keyed by [`ProcessIdentity`].
#[derive(Debug)]
pub struct ProjectResolver {
    config: ProjectResolverConfig,
    cache: Mutex<CacheState>,
}

impl Default for ProjectResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl ProjectResolver {
    /// Creates a [`ProjectResolver`] with default TTL (30s), capacity (512), and traversal depth (12).
    pub fn new() -> Self {
        Self::with_config(ProjectResolverConfig::default())
    }

    /// Creates a [`ProjectResolver`] with custom configuration.
    pub fn with_config(config: ProjectResolverConfig) -> Self {
        Self {
            config,
            cache: Mutex::new(CacheState::default()),
        }
    }

    /// Resolves project ownership for a [`PortInfo`] using an injected monotonic [`Clock`].
    pub fn resolve_port(&self, port: &PortInfo, clock: &dyn Clock) -> ProjectMatch {
        if port.is_forwarded() {
            let project_name = match &port.origin {
                ListenerOrigin::DockerContainer {
                    container_name,
                    compose_project,
                } => compose_project.as_deref().or(container_name.as_deref()),
                _ => None,
            };
            return ProjectMatch {
                project_name: project_name.unwrap_or("Unknown").to_string(),
                project_root: PathBuf::new(),
                monorepo_package: None,
                confidence: ProjectConfidence::None,
                evidence: Vec::new(),
            };
        }
        self.resolve_process(
            port.identity,
            &port.cwd,
            &port.command_args,
            &port.exe_path,
            port.peb_read_degraded,
            clock,
        )
    }

    /// Resolves project ownership for a process, hitting the `ProcessIdentity` TTL cache when valid.
    pub fn resolve_process(
        &self,
        identity: ProcessIdentity,
        cwd: &str,
        command_args: &[String],
        exe_path: &str,
        peb_read_degraded: bool,
        clock: &dyn Clock,
    ) -> ProjectMatch {
        let now_ms = clock.monotonic_ms();
        let fingerprint = compute_input_fingerprint(cwd, command_args, exe_path, peb_read_degraded);
        let cache_eligible =
            identity.is_verified() && self.config.ttl_ms > 0 && self.config.max_cache_entries > 0;

        if cache_eligible {
            let mut guard = self.lock_cache();
            let cached_hit = guard.entries.get(&identity).and_then(|entry| {
                let age = now_ms.saturating_sub(entry.inserted_at_ms);
                if age < self.config.ttl_ms && entry.input_fingerprint == fingerprint {
                    Some(entry.matched.clone())
                } else {
                    None
                }
            });
            if let Some(matched) = cached_hit {
                guard.stats.hits = guard.stats.hits.saturating_add(1);
                return matched;
            }
            guard.entries.remove(&identity);
            guard.stats.misses = guard.stats.misses.saturating_add(1);
        }

        let resolved = resolve_without_cache(
            cwd,
            command_args,
            exe_path,
            peb_read_degraded,
            self.config.max_traversal_depth,
        );

        if cache_eligible {
            let mut guard = self.lock_cache();
            self.evict_if_needed(&mut guard, now_ms);
            guard.entries.insert(
                identity,
                CachedProjectEntry {
                    matched: resolved.clone(),
                    inserted_at_ms: now_ms,
                    input_fingerprint: fingerprint,
                },
            );
        }

        resolved
    }

    /// Resolves project metadata without caching (parity helper with v3.0.4 `identify_project_from_process`).
    pub fn identify_project_from_process(
        &self,
        cwd: &str,
        command_args: &[String],
        exe_path: &str,
    ) -> ProjectMatch {
        resolve_without_cache(
            cwd,
            command_args,
            exe_path,
            false,
            self.config.max_traversal_depth,
        )
    }

    /// Convenience helper using [`SystemClock`] when no shared clock is supplied.
    pub fn resolve_port_with_system_clock(&self, port: &PortInfo) -> ProjectMatch {
        let clock = SystemClock::new();
        self.resolve_port(port, &clock)
    }

    /// Walks upward from `start_path` up to `max_traversal_depth` to find the nearest project root.
    pub fn find_project_root(&self, start_path: &Path) -> Option<PathBuf> {
        let start_dir = normalize_existing_dir(&start_path.to_string_lossy())?;
        let hits = scan_ancestors(&start_dir, self.config.max_traversal_depth);
        if let Some(first) = hits.first() {
            return Some(first.dir.clone());
        }
        Some(start_dir)
    }

    /// Clears all cached project entries and returns previous entry count.
    pub fn clear_cache(&self) -> usize {
        let mut guard = self.lock_cache();
        let prev = guard.entries.len();
        guard.entries.clear();
        prev
    }

    /// Returns the number of cached entries currently stored.
    pub fn cache_len(&self) -> usize {
        let guard = self.lock_cache();
        guard.entries.len()
    }

    /// Returns cache hit/miss/eviction statistics.
    pub fn cache_stats(&self) -> CacheStats {
        let guard = self.lock_cache();
        guard.stats
    }

    /// Evicts expired entries at `now_ms` and returns the count evicted.
    pub fn evict_expired(&self, clock: &dyn Clock) -> usize {
        let now_ms = clock.monotonic_ms();
        let mut guard = self.lock_cache();
        let before = guard.entries.len();
        let ttl_ms = self.config.ttl_ms;
        guard
            .entries
            .retain(|_, entry| now_ms.saturating_sub(entry.inserted_at_ms) < ttl_ms);
        let removed = before.saturating_sub(guard.entries.len());
        guard.stats.evictions = guard.stats.evictions.saturating_add(removed as u64);
        removed
    }

    fn lock_cache(&self) -> std::sync::MutexGuard<'_, CacheState> {
        match self.cache.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn evict_if_needed(&self, state: &mut CacheState, now_ms: u64) {
        let ttl_ms = self.config.ttl_ms;
        let before = state.entries.len();
        state
            .entries
            .retain(|_, entry| now_ms.saturating_sub(entry.inserted_at_ms) < ttl_ms);
        let expired = before.saturating_sub(state.entries.len());
        if expired > 0 {
            state.stats.evictions = state.stats.evictions.saturating_add(expired as u64);
        }

        while state.entries.len() >= self.config.max_cache_entries {
            let oldest_key = state
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.inserted_at_ms)
                .map(|(k, _)| *k);
            if let Some(key) = oldest_key {
                state.entries.remove(&key);
                state.stats.evictions = state.stats.evictions.saturating_add(1);
            } else {
                break;
            }
        }
    }
}

/// Returns `true` when any path segment matches [`IGNORED_PATH_SEGMENTS`] case-insensitively.
pub fn is_ignored_runtime_path(path: &Path) -> bool {
    path.to_string_lossy()
        .split(['/', '\\'])
        .filter(|segment| !segment.is_empty())
        .any(|segment| {
            let lower = segment.to_ascii_lowercase();
            IGNORED_PATH_SEGMENTS.contains(&lower.as_str())
        })
}

/// Extracts a repository name from a Git remote URL matching v3.0.4 semantics.
pub fn extract_git_origin_repo_name(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return None;
    }

    let mut value = trimmed.trim_end_matches('/');
    if let Some(stripped) = value.strip_suffix(".git") {
        value = stripped;
    }

    if let Some((_, tail)) = value.rsplit_once('/') {
        if !tail.is_empty() {
            return Some(tail.to_string());
        }
    }
    if let Some((_, tail)) = value.rsplit_once(':') {
        if !tail.is_empty() {
            return Some(tail.to_string());
        }
    }

    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateSource {
    CommandArg,
    Cwd,
    ExePath,
}

impl CandidateSource {
    fn as_str(self) -> &'static str {
        match self {
            Self::CommandArg => "command_args",
            Self::Cwd => "cwd",
            Self::ExePath => "exe_path",
        }
    }
}

#[derive(Debug, Clone)]
struct CandidatePath {
    source: CandidateSource,
    dir: PathBuf,
}

#[derive(Debug, Clone, Default)]
struct DirInspection {
    dir: PathBuf,
    depth: usize,
    has_git: bool,
    git_origin_name: Option<String>,
    package_json_name: Option<String>,
    package_json_workspaces: bool,
    has_pnpm_workspace: bool,
    cargo_package_name: Option<String>,
    cargo_workspace: bool,
    pyproject_name: Option<String>,
    go_module_tail: Option<String>,
    pom_artifact_id: Option<String>,
    csproj_name: Option<String>,
    has_sln: bool,
    has_setup_py: bool,
    has_gradle: bool,
    has_compose: bool,
    has_dockerfile: bool,
    markers: Vec<(String, PathBuf, Option<String>, String)>,
}

impl DirInspection {
    fn has_any_marker(&self) -> bool {
        !self.markers.is_empty()
    }

    fn is_workspace_root(&self) -> bool {
        self.package_json_workspaces || self.has_pnpm_workspace || self.cargo_workspace
    }

    fn has_strong_language_manifest(&self) -> bool {
        self.package_json_name.is_some()
            || self.package_json_workspaces
            || self.has_pnpm_workspace
            || self.cargo_package_name.is_some()
            || self.cargo_workspace
            || self.pyproject_name.is_some()
            || self.has_setup_py
            || self.go_module_tail.is_some()
            || self.pom_artifact_id.is_some()
            || self.has_gradle
            || self.csproj_name.is_some()
            || self.has_sln
    }

    fn subpackage_name(&self) -> Option<String> {
        self.package_json_name
            .clone()
            .or_else(|| self.cargo_package_name.clone())
            .or_else(|| self.pyproject_name.clone())
            .or_else(|| self.go_module_tail.clone())
            .or_else(|| self.pom_artifact_id.clone())
            .or_else(|| self.csproj_name.clone())
    }
}

fn resolve_without_cache(
    cwd: &str,
    command_args: &[String],
    exe_path: &str,
    peb_read_degraded: bool,
    max_depth: usize,
) -> ProjectMatch {
    let candidates = collect_candidates(cwd, command_args, exe_path);
    let mut fallback_roots: Vec<(CandidateSource, PathBuf)> = Vec::new();

    for candidate in &candidates {
        let hits = scan_ancestors(&candidate.dir, max_depth);
        if let Some(deepest) = hits.first() {
            return build_match_from_hits(
                candidate,
                deepest,
                &hits,
                &candidates,
                peb_read_degraded,
            );
        }
        if !fallback_roots.iter().any(|(_, p)| p == &candidate.dir) {
            fallback_roots.push((candidate.source, candidate.dir.clone()));
        }
    }

    if let Some((source, dir)) = fallback_roots.into_iter().next() {
        return build_fallback_match(source, dir, peb_read_degraded);
    }

    if let Some(dir) = normalize_existing_dir(cwd) {
        return build_fallback_match(CandidateSource::Cwd, dir, peb_read_degraded);
    }

    if let Some(dir) = normalize_existing_dir(exe_path) {
        return build_fallback_match(CandidateSource::ExePath, dir, peb_read_degraded);
    }

    ProjectMatch {
        project_name: "Unknown".to_string(),
        project_root: PathBuf::new(),
        monorepo_package: None,
        confidence: ProjectConfidence::None,
        evidence: Vec::new(),
    }
}

fn build_match_from_hits(
    winning_candidate: &CandidatePath,
    deepest: &DirInspection,
    hits: &[DirInspection],
    all_candidates: &[CandidatePath],
    peb_read_degraded: bool,
) -> ProjectMatch {
    let workspace_ancestor = hits
        .iter()
        .rfind(|hit| hit.depth > deepest.depth && hit.is_workspace_root());

    let (root_hit, monorepo_package, subpkg_hit) = if let Some(ws) = workspace_ancestor {
        let pkg = deepest
            .subpackage_name()
            .or_else(|| relative_subpackage_label(&ws.dir, &deepest.dir));
        (ws, pkg, Some(deepest))
    } else {
        (deepest, None, None)
    };

    let project_name = resolve_root_project_name(root_hit);
    let mut evidence = Vec::new();
    evidence.push(ProjectEvidence {
        source: winning_candidate.source.as_str().to_string(),
        matched_path: winning_candidate.dir.clone(),
        marker: None,
        detail: format!(
            "candidate directory resolved from {}",
            winning_candidate.source.as_str()
        ),
    });

    for (source, path, marker, detail) in &root_hit.markers {
        evidence.push(ProjectEvidence {
            source: source.clone(),
            matched_path: path.clone(),
            marker: marker.clone(),
            detail: detail.clone(),
        });
    }

    if let (Some(subpkg), Some(pkg_name)) = (subpkg_hit, &monorepo_package) {
        let subpkg_manifest = subpkg
            .markers
            .first()
            .map(|(_, path, _, _)| path.clone())
            .unwrap_or_else(|| subpkg.dir.clone());
        evidence.push(ProjectEvidence {
            source: subpkg
                .markers
                .first()
                .map(|(src, _, _, _)| src.clone())
                .unwrap_or_else(|| "monorepo".to_string()),
            matched_path: subpkg_manifest,
            marker: Some("monorepo_package".to_string()),
            detail: format!("matched workspace subpackage '{pkg_name}'"),
        });
    }

    let cwd_and_args_agree = candidates_agree_on_root(all_candidates, &root_hit.dir);
    let confidence = score_confidence(
        winning_candidate.source,
        root_hit,
        subpkg_hit.is_some(),
        cwd_and_args_agree,
        peb_read_degraded,
    );

    ProjectMatch {
        project_name,
        project_root: root_hit.dir.clone(),
        monorepo_package,
        confidence,
        evidence,
    }
}

fn build_fallback_match(
    source: CandidateSource,
    dir: PathBuf,
    peb_read_degraded: bool,
) -> ProjectMatch {
    let name = dir_basename(&dir).unwrap_or_else(|| "Unknown".to_string());
    let detail = if peb_read_degraded {
        format!(
            "fallback directory from {} (no project markers; PEB degraded)",
            source.as_str()
        )
    } else {
        format!(
            "fallback directory from {} (no project markers)",
            source.as_str()
        )
    };
    ProjectMatch {
        project_name: name,
        project_root: dir.clone(),
        monorepo_package: None,
        confidence: ProjectConfidence::Low,
        evidence: vec![ProjectEvidence {
            source: source.as_str().to_string(),
            matched_path: dir,
            marker: None,
            detail,
        }],
    }
}

fn score_confidence(
    origin: CandidateSource,
    root: &DirInspection,
    has_monorepo_package: bool,
    cwd_and_args_agree: bool,
    peb_read_degraded: bool,
) -> ProjectConfidence {
    let mut score: i32 = match origin {
        CandidateSource::CommandArg | CandidateSource::Cwd => 20,
        CandidateSource::ExePath => 5,
    };

    if root.has_git {
        score += if root.git_origin_name.is_some() {
            40
        } else {
            30
        };
    }
    if root.has_strong_language_manifest() {
        score += 35;
    } else if root.has_compose || root.has_dockerfile {
        score += 20;
    }

    if cwd_and_args_agree {
        score += 15;
    }
    if has_monorepo_package {
        score += 15;
    }
    if peb_read_degraded {
        score -= 10;
    }

    if score >= 60 {
        ProjectConfidence::High
    } else if score >= 30 {
        ProjectConfidence::Medium
    } else {
        ProjectConfidence::Low
    }
}

fn candidates_agree_on_root(candidates: &[CandidatePath], root: &Path) -> bool {
    let has_arg = candidates
        .iter()
        .any(|c| c.source == CandidateSource::CommandArg && path_is_inside(&c.dir, root));
    let has_cwd = candidates
        .iter()
        .any(|c| c.source == CandidateSource::Cwd && path_is_inside(&c.dir, root));
    has_arg && has_cwd
}

fn path_is_inside(child: &Path, parent: &Path) -> bool {
    let child_norm = child.to_string_lossy().to_ascii_lowercase();
    let parent_norm = parent.to_string_lossy().to_ascii_lowercase();
    if child_norm == parent_norm {
        return true;
    }
    child_norm
        .strip_prefix(&parent_norm)
        .is_some_and(|rest| rest.starts_with('\\') || rest.starts_with('/'))
}

fn resolve_root_project_name(root: &DirInspection) -> String {
    if root.has_git {
        if let Some(origin_name) = &root.git_origin_name {
            return origin_name.clone();
        }
        return dir_basename(&root.dir).unwrap_or_else(|| "Unknown".to_string());
    }

    if let Some(pkg_name) = &root.package_json_name {
        let stripped = pkg_name.rsplit('/').next().unwrap_or(pkg_name).trim();
        if !stripped.is_empty() {
            return stripped.to_string();
        }
    }

    dir_basename(&root.dir).unwrap_or_else(|| "Unknown".to_string())
}

fn relative_subpackage_label(workspace_root: &Path, subpkg_dir: &Path) -> Option<String> {
    let rel = subpkg_dir.strip_prefix(workspace_root).ok()?;
    let joined = rel
        .components()
        .filter_map(|comp| match comp {
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");
    if joined.is_empty() {
        dir_basename(subpkg_dir)
    } else {
        Some(joined)
    }
}

fn dir_basename(dir: &Path) -> Option<String> {
    dir.file_name()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn collect_candidates(cwd: &str, command_args: &[String], exe_path: &str) -> Vec<CandidatePath> {
    let mut candidates = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for raw_arg in command_args.iter().skip(1) {
        if raw_arg.is_empty() || raw_arg.starts_with('-') {
            continue;
        }
        if let Some(dir) = normalize_command_arg_dir(raw_arg, cwd) {
            if !is_ignored_runtime_path(&dir) {
                let key = dir.to_string_lossy().to_ascii_lowercase();
                if seen.insert(key) {
                    candidates.push(CandidatePath {
                        source: CandidateSource::CommandArg,
                        dir,
                    });
                }
            }
        }
    }

    // PAR-MAP-01: CWD is NOT filtered by IGNORED_PATH_SEGMENTS.
    if let Some(cwd_dir) = normalize_existing_dir(cwd) {
        let key = cwd_dir.to_string_lossy().to_ascii_lowercase();
        if seen.insert(key) {
            candidates.push(CandidatePath {
                source: CandidateSource::Cwd,
                dir: cwd_dir,
            });
        }
    }

    if let Some(exe_dir) = normalize_existing_dir(exe_path) {
        if !is_ignored_runtime_path(&exe_dir) {
            let key = exe_dir.to_string_lossy().to_ascii_lowercase();
            if seen.insert(key) {
                candidates.push(CandidatePath {
                    source: CandidateSource::ExePath,
                    dir: exe_dir,
                });
            }
        }
    }

    candidates
}

fn normalize_command_arg_dir(raw_arg: &str, cwd: &str) -> Option<PathBuf> {
    let cleaned = raw_arg.trim_matches('"').trim();
    if cleaned.is_empty() {
        return None;
    }

    let mut trials = vec![PathBuf::from(cleaned)];
    if !cwd.is_empty() && !Path::new(cleaned).is_absolute() {
        trials.push(Path::new(cwd).join(cleaned));
    }

    for trial in trials {
        if let Some(dir) = normalize_existing_dir(&trial.to_string_lossy()) {
            return Some(dir);
        }
        if let Some(parent) = trial.parent() {
            if !parent.as_os_str().is_empty() {
                if let Some(parent_dir) = normalize_existing_dir(&parent.to_string_lossy()) {
                    return Some(parent_dir);
                }
            }
        }
    }

    None
}

fn normalize_existing_dir(raw: &str) -> Option<PathBuf> {
    let cleaned = raw.trim().trim_matches('"');
    if cleaned.is_empty() {
        return None;
    }
    let path = normalize_lexical_path(Path::new(cleaned));
    if path.is_dir() {
        Some(path)
    } else if path.is_file() {
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(normalize_lexical_path)
    } else {
        None
    }
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !normalized.pop() {
                    normalized.push(component);
                }
            }
            _ => normalized.push(component),
        }
    }
    normalized
}

fn scan_ancestors(start_dir: &Path, max_depth: usize) -> Vec<DirInspection> {
    let mut hits = Vec::new();
    let mut current = start_dir.to_path_buf();

    for depth in 0..max_depth {
        let inspected = inspect_directory(&current, depth);
        if inspected.has_any_marker() {
            hits.push(inspected);
        }
        let Some(parent) = current.parent() else {
            break;
        };
        if parent == current {
            break;
        }
        current = parent.to_path_buf();
    }

    hits
}

fn inspect_directory(dir: &Path, depth: usize) -> DirInspection {
    let mut info = DirInspection {
        dir: dir.to_path_buf(),
        depth,
        ..Default::default()
    };

    // 1. .git (directory or gitfile worktree)
    let git_path = dir.join(".git");
    if git_path.exists() {
        info.has_git = true;
        info.git_origin_name = read_git_origin_name(dir, &git_path);
        let marker = info
            .git_origin_name
            .as_ref()
            .map(|_| "remote.origin".to_string());
        let detail = match &info.git_origin_name {
            Some(repo) => format!("git repository with origin '{repo}'"),
            None => "git repository root".to_string(),
        };
        info.markers
            .push((".git".to_string(), git_path, marker, detail));
    }

    // 2. package.json (name + workspaces)
    let pkg_path = dir.join("package.json");
    if pkg_path.is_file() {
        let (name, is_ws) = parse_package_json(&pkg_path);
        info.package_json_name = name;
        info.package_json_workspaces = is_ws;
        let marker = if is_ws {
            Some("workspaces".to_string())
        } else {
            Some("manifest".to_string())
        };
        let detail = if is_ws {
            "Node workspace root package.json".to_string()
        } else {
            "Node package.json manifest".to_string()
        };
        info.markers
            .push(("package.json".to_string(), pkg_path, marker, detail));
    }

    // 3. pnpm-workspace.yaml
    let pnpm_ws_path = dir.join("pnpm-workspace.yaml");
    if pnpm_ws_path.is_file() {
        info.has_pnpm_workspace = true;
        info.markers.push((
            "pnpm-workspace.yaml".to_string(),
            pnpm_ws_path,
            Some("workspaces".to_string()),
            "pnpm workspace root".to_string(),
        ));
    }

    // 4. Cargo.toml ([workspace] + [package].name)
    let cargo_path = dir.join("Cargo.toml");
    if cargo_path.is_file() {
        let (pkg_name, is_ws) = parse_cargo_toml(&cargo_path);
        info.cargo_package_name = pkg_name;
        info.cargo_workspace = is_ws;
        let marker = if is_ws {
            Some("workspace".to_string())
        } else {
            Some("manifest".to_string())
        };
        let detail = if is_ws {
            "Cargo workspace root".to_string()
        } else {
            "Cargo crate manifest".to_string()
        };
        info.markers
            .push(("Cargo.toml".to_string(), cargo_path, marker, detail));
    }

    // 5. pyproject.toml & setup.py
    let pyproject_path = dir.join("pyproject.toml");
    if pyproject_path.is_file() {
        info.pyproject_name = parse_pyproject_toml(&pyproject_path);
        info.markers.push((
            "pyproject.toml".to_string(),
            pyproject_path,
            Some("manifest".to_string()),
            "Python pyproject.toml manifest".to_string(),
        ));
    }
    let setup_py_path = dir.join("setup.py");
    if setup_py_path.is_file() {
        info.has_setup_py = true;
        info.markers.push((
            "setup.py".to_string(),
            setup_py_path,
            Some("manifest".to_string()),
            "Python setup.py manifest".to_string(),
        ));
    }

    // 6. go.mod
    let gomod_path = dir.join("go.mod");
    if gomod_path.is_file() {
        info.go_module_tail = parse_go_mod(&gomod_path);
        info.markers.push((
            "go.mod".to_string(),
            gomod_path,
            Some("manifest".to_string()),
            "Go module manifest".to_string(),
        ));
    }

    // 7. pom.xml & build.gradle(.kts)
    let pom_path = dir.join("pom.xml");
    if pom_path.is_file() {
        info.pom_artifact_id = parse_pom_artifact_id(&pom_path);
        info.markers.push((
            "pom.xml".to_string(),
            pom_path,
            Some("manifest".to_string()),
            "Maven pom.xml manifest".to_string(),
        ));
    }
    for gradle_file in ["build.gradle", "build.gradle.kts"] {
        let gradle_path = dir.join(gradle_file);
        if gradle_path.is_file() {
            info.has_gradle = true;
            info.markers.push((
                gradle_file.to_string(),
                gradle_path,
                Some("manifest".to_string()),
                "Gradle build script".to_string(),
            ));
            break;
        }
    }

    // 8. *.csproj and *.sln via shallow directory scan
    if let Ok(entries) = fs::read_dir(dir) {
        let mut found_csproj: Option<PathBuf> = None;
        let mut found_sln: Option<PathBuf> = None;
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
                continue;
            };
            if found_csproj.is_none() && ext.eq_ignore_ascii_case("csproj") && path.is_file() {
                found_csproj = Some(path);
            } else if found_sln.is_none() && ext.eq_ignore_ascii_case("sln") && path.is_file() {
                found_sln = Some(path);
            }
            if found_csproj.is_some() && found_sln.is_some() {
                break;
            }
        }
        if let Some(csproj_path) = found_csproj {
            info.csproj_name = csproj_path
                .file_stem()
                .and_then(|s| s.to_str())
                .map(str::to_string);
            info.markers.push((
                "*.csproj".to_string(),
                csproj_path,
                Some("manifest".to_string()),
                ".NET C# project file".to_string(),
            ));
        }
        if let Some(sln_path) = found_sln {
            info.has_sln = true;
            info.markers.push((
                "*.sln".to_string(),
                sln_path,
                Some("solution".to_string()),
                "Visual Studio solution file".to_string(),
            ));
        }
    }

    // 9. docker-compose.yml / compose.yml & Dockerfile
    for compose_file in [
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
    ] {
        let compose_path = dir.join(compose_file);
        if compose_path.is_file() {
            info.has_compose = true;
            info.markers.push((
                compose_file.to_string(),
                compose_path,
                Some("container".to_string()),
                "Docker Compose definition".to_string(),
            ));
            break;
        }
    }
    let dockerfile_path = dir.join("Dockerfile");
    if dockerfile_path.is_file() {
        info.has_dockerfile = true;
        info.markers.push((
            "Dockerfile".to_string(),
            dockerfile_path,
            Some("container".to_string()),
            "Container Dockerfile".to_string(),
        ));
    }

    info
}

fn read_git_origin_name(repo_dir: &Path, git_path: &Path) -> Option<String> {
    let config_path = if git_path.is_dir() {
        git_path.join("config")
    } else if git_path.is_file() {
        let content = fs::read_to_string(git_path).ok()?;
        let raw_gitdir = content
            .lines()
            .find_map(|line| line.trim().strip_prefix("gitdir:"))?
            .trim();
        let resolved = if Path::new(raw_gitdir).is_absolute() {
            PathBuf::from(raw_gitdir)
        } else {
            repo_dir.join(raw_gitdir)
        };
        let direct = resolved.join("config");
        if direct.is_file() {
            direct
        } else {
            let commondir = fs::read_to_string(resolved.join("commondir")).ok()?;
            let common = resolved.join(commondir.trim());
            common.join("config")
        }
    } else {
        return None;
    };

    if !config_path.is_file() {
        return None;
    }
    let text = fs::read_to_string(config_path).ok()?;
    let url = parse_git_config_origin_url(&text)?;
    extract_git_origin_repo_name(&url)
}

fn parse_git_config_origin_url(config_text: &str) -> Option<String> {
    let mut in_origin = false;
    for raw_line in config_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let section = line[1..line.len() - 1].trim();
            in_origin = is_remote_origin_section(section);
            continue;
        }
        if in_origin {
            if let Some((key, value)) = line.split_once('=') {
                if key.trim().eq_ignore_ascii_case("url") {
                    let cleaned = value.trim().trim_matches('"');
                    if !cleaned.is_empty() {
                        return Some(cleaned.to_string());
                    }
                }
            }
        }
    }
    None
}

fn is_remote_origin_section(section: &str) -> bool {
    let normalized: String = section.split_whitespace().collect::<Vec<_>>().join(" ");
    normalized.eq_ignore_ascii_case("remote \"origin\"")
}

fn parse_package_json(path: &Path) -> (Option<String>, bool) {
    let Ok(raw) = fs::read_to_string(path) else {
        return (None, false);
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return (None, false);
    };
    let name = val
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let is_workspace = val.get("workspaces").is_some_and(|w| match w {
        serde_json::Value::Array(arr) => !arr.is_empty(),
        serde_json::Value::Object(map) => !map.is_empty(),
        _ => false,
    });
    (name, is_workspace)
}

fn parse_cargo_toml(path: &Path) -> (Option<String>, bool) {
    let Ok(raw) = fs::read_to_string(path) else {
        return (None, false);
    };
    let Ok(val) = toml::from_str::<toml::Value>(&raw) else {
        return (None, false);
    };
    let is_workspace = val.get("workspace").and_then(|w| w.as_table()).is_some();
    let pkg_name = val
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(|n| n.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    (pkg_name, is_workspace)
}

fn parse_pyproject_toml(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let val = toml::from_str::<toml::Value>(&raw).ok()?;
    let project_name = val
        .get("project")
        .and_then(|p| p.get("name"))
        .and_then(|n| n.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if project_name.is_some() {
        return project_name;
    }
    val.get("tool")
        .and_then(|t| t.get("poetry"))
        .and_then(|p| p.get("name"))
        .and_then(|n| n.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn parse_go_mod(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("module ") {
            let module_path = rest.trim().trim_matches('"');
            if let Some(tail) = module_path.rsplit('/').next() {
                if !tail.is_empty() {
                    return Some(tail.to_string());
                }
            }
        }
    }
    None
}

fn parse_pom_artifact_id(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    // Strip <parent>...</parent> block if present so we pick the project's own artifactId.
    let without_parent = match (raw.find("<parent>"), raw.find("</parent>")) {
        (Some(start), Some(end)) if end > start => {
            format!("{}{}", &raw[..start], &raw[end + "</parent>".len()..])
        }
        _ => raw,
    };
    let start_tag = "<artifactId>";
    let end_tag = "</artifactId>";
    let start = without_parent.find(start_tag)? + start_tag.len();
    let end = without_parent[start..].find(end_tag)? + start;
    let id = without_parent[start..end].trim();
    if id.is_empty() {
        None
    } else {
        Some(id.to_string())
    }
}

fn compute_input_fingerprint(
    cwd: &str,
    command_args: &[String],
    exe_path: &str,
    peb_read_degraded: bool,
) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    cwd.hash(&mut hasher);
    command_args.hash(&mut hasher);
    exe_path.hash(&mut hasher);
    peb_read_degraded.hash(&mut hasher);
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use chrono::{DateTime, Utc};
    use tempfile::TempDir;

    use super::*;

    struct FakeClock {
        ms: AtomicU64,
        now: DateTime<Utc>,
    }

    impl FakeClock {
        fn new(initial_ms: u64) -> Self {
            Self {
                ms: AtomicU64::new(initial_ms),
                now: Utc::now(),
            }
        }

        fn advance_ms(&self, delta: u64) {
            self.ms.fetch_add(delta, Ordering::SeqCst);
        }
    }

    impl Clock for FakeClock {
        fn now_utc(&self) -> DateTime<Utc> {
            self.now
        }

        fn monotonic_ms(&self) -> u64 {
            self.ms.load(Ordering::SeqCst)
        }
    }

    #[test]
    fn extracts_git_origin_repo_names_for_https_and_ssh() {
        assert_eq!(
            extract_git_origin_repo_name("https://github.com/example/easy-localhost.git"),
            Some("easy-localhost".to_string())
        );
        assert_eq!(
            extract_git_origin_repo_name("https://github.com/example/easy-localhost/"),
            Some("easy-localhost".to_string())
        );
        assert_eq!(
            extract_git_origin_repo_name("git@github.com:example/my-service.git"),
            Some("my-service".to_string())
        );
        assert_eq!(
            extract_git_origin_repo_name("git@internal:bare-repo.git"),
            Some("bare-repo".to_string())
        );
        assert_eq!(extract_git_origin_repo_name(""), None);
    }

    #[test]
    fn v3_0_4_parity_git_origin_upward_walk_cwd_over_node_modules_and_command_file() {
        let resolver = ProjectResolver::new();

        // 1. Git origin name
        {
            let tmp = TempDir::new().unwrap();
            let git_dir = tmp.path().join(".git");
            fs::create_dir_all(&git_dir).unwrap();
            fs::write(
                git_dir.join("config"),
                "[remote \"origin\"]\n\turl = https://github.com/example/easy-localhost.git\n",
            )
            .unwrap();

            let matched =
                resolver.identify_project_from_process(&tmp.path().to_string_lossy(), &[], "");
            assert_eq!(matched.project_name, "easy-localhost");
            assert_eq!(matched.project_root, tmp.path());
            assert_eq!(matched.confidence, ProjectConfidence::High);
        }

        // 2. Walks up to package.json root
        {
            let tmp = TempDir::new().unwrap();
            let project_root = tmp.path().join("demo-app");
            let nested = project_root.join("src").join("pages");
            fs::create_dir_all(&nested).unwrap();
            fs::write(project_root.join("package.json"), r#"{"name": "demo-app"}"#).unwrap();

            assert_eq!(resolver.find_project_root(&nested), Some(project_root));
        }

        // 3. Prefers cwd over runtime node_modules (and target) paths
        {
            let tmp = TempDir::new().unwrap();
            let project_root = tmp.path().join("portfolio");
            let runtime_dir = project_root.join("node_modules").join("vite").join("bin");
            fs::create_dir_all(&runtime_dir).unwrap();
            fs::write(
                project_root.join("package.json"),
                r#"{"name": "@acme/portfolio-site"}"#,
            )
            .unwrap();
            let vite_script = runtime_dir.join("vite.js");
            fs::write(&vite_script, "console.log('vite');").unwrap();

            let matched = resolver.identify_project_from_process(
                &project_root.to_string_lossy(),
                &[
                    "node".to_string(),
                    vite_script.to_string_lossy().into_owned(),
                    "--host".to_string(),
                ],
                "",
            );
            assert_eq!(matched.project_name, "portfolio-site");
            assert_eq!(matched.project_root, project_root);
        }

        // 4. Uses command file project when CWD is too general
        {
            let tmp = TempDir::new().unwrap();
            let general_cwd = tmp.path().join("user-home");
            let project_root = general_cwd.join("portfolio");
            fs::create_dir_all(&project_root).unwrap();
            fs::write(
                project_root.join("package.json"),
                r#"{"name": "portfolio-site"}"#,
            )
            .unwrap();
            let server_file = project_root.join("server.py");
            fs::write(&server_file, "print('server')").unwrap();

            let matched = resolver.identify_project_from_process(
                &general_cwd.to_string_lossy(),
                &[
                    "python".to_string(),
                    server_file.to_string_lossy().into_owned(),
                ],
                "",
            );
            assert_eq!(matched.project_name, "portfolio-site");
            assert_eq!(matched.project_root, project_root);
        }
    }

    #[test]
    fn monorepo_distinguishes_workspace_root_and_multiple_microservices() {
        let tmp = TempDir::new().unwrap();
        let mono_root = tmp.path().join("acme-mono");
        fs::create_dir_all(mono_root.join(".git")).unwrap();
        fs::write(
            mono_root.join(".git").join("config"),
            "[remote \"origin\"]\nurl = git@github.com:acme/acme-platform.git\n",
        )
        .unwrap();
        fs::write(
            mono_root.join("package.json"),
            r#"{"name": "acme-root", "workspaces": ["apps/*"]}"#,
        )
        .unwrap();

        let services = ["auth", "billing", "gateway", "orders"];
        let mut resolved_packages = Vec::new();
        let resolver = ProjectResolver::new();
        let clock = FakeClock::new(100);

        for (idx, svc) in services.iter().enumerate() {
            let svc_dir = mono_root.join("apps").join(svc);
            let src_dir = svc_dir.join("src");
            fs::create_dir_all(&src_dir).unwrap();
            fs::write(
                svc_dir.join("package.json"),
                format!(r#"{{"name": "@acme/{svc}"}}"#),
            )
            .unwrap();
            let entry = src_dir.join("server.js");
            fs::write(&entry, "console.log('ok')").unwrap();

            let id = ProcessIdentity::new(500 + idx as u32, 9000 + idx as u64).unwrap();
            let matched = resolver.resolve_process(
                id,
                &mono_root.to_string_lossy(),
                &["node".to_string(), format!("apps/{svc}/src/server.js")],
                "",
                false,
                &clock,
            );

            assert_eq!(matched.project_name, "acme-platform");
            assert_eq!(matched.project_root, mono_root);
            assert_eq!(matched.confidence, ProjectConfidence::High);
            resolved_packages.push(matched.monorepo_package.unwrap());
        }

        assert_eq!(
            resolved_packages,
            vec![
                "@acme/auth",
                "@acme/billing",
                "@acme/gateway",
                "@acme/orders"
            ]
        );
    }

    #[test]
    fn monorepo_supports_pnpm_workspace_and_cargo_workspace() {
        let resolver = ProjectResolver::new();
        let clock = FakeClock::new(1);

        // pnpm-workspace.yaml + Python/Node subpackage
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("polyglot");
            let svc = ws.join("services").join("ml");
            fs::create_dir_all(&svc).unwrap();
            fs::write(
                ws.join("pnpm-workspace.yaml"),
                "packages:\n  - 'services/*'\n",
            )
            .unwrap();
            fs::write(
                svc.join("pyproject.toml"),
                "[project]\nname = \"ml-inference\"\n",
            )
            .unwrap();
            let entry = svc.join("app.py");
            fs::write(&entry, "pass").unwrap();

            let id = ProcessIdentity::new(701, 111).unwrap();
            let matched = resolver.resolve_process(
                id,
                &svc.to_string_lossy(),
                &["python".to_string(), "app.py".to_string()],
                "",
                false,
                &clock,
            );
            assert_eq!(matched.project_root, ws);
            assert_eq!(matched.project_name, "polyglot");
            assert_eq!(matched.monorepo_package.as_deref(), Some("ml-inference"));
        }

        // Cargo [workspace] + member crate
        {
            let tmp = TempDir::new().unwrap();
            let ws = tmp.path().join("rust-ws");
            let crate_src = ws.join("crates").join("api-core").join("src");
            fs::create_dir_all(&crate_src).unwrap();
            fs::write(
                ws.join("Cargo.toml"),
                "[workspace]\nmembers = [\"crates/*\"]\n",
            )
            .unwrap();
            fs::write(
                ws.join("crates").join("api-core").join("Cargo.toml"),
                "[package]\nname = \"api-core\"\nversion = \"0.1.0\"\n",
            )
            .unwrap();
            let main_rs = crate_src.join("main.rs");
            fs::write(&main_rs, "fn main() {}").unwrap();

            let id = ProcessIdentity::new(702, 222).unwrap();
            let matched = resolver.resolve_process(
                id,
                &ws.to_string_lossy(),
                &[
                    "cargo".to_string(),
                    "crates/api-core/src/main.rs".to_string(),
                ],
                "",
                false,
                &clock,
            );
            assert_eq!(matched.project_root, ws);
            assert_eq!(matched.monorepo_package.as_deref(), Some("api-core"));
        }
    }

    #[test]
    fn ttl_cache_hits_and_evicts_across_clock_advances_and_capacity_limits() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("cached-app");
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join("package.json"), r#"{"name": "first-name"}"#).unwrap();

        let clock = FakeClock::new(1_000);
        let resolver = ProjectResolver::with_config(ProjectResolverConfig {
            ttl_ms: 5_000,
            max_cache_entries: 2,
            max_traversal_depth: 12,
        });

        let id1 = ProcessIdentity::new(100, 50_000).unwrap();
        let cwd_str = proj.to_string_lossy().into_owned();

        let m1 = resolver.resolve_process(id1, &cwd_str, &[], "", false, &clock);
        assert_eq!(m1.project_name, "first-name");
        assert_eq!(resolver.cache_stats().misses, 1);
        assert_eq!(resolver.cache_stats().hits, 0);

        // Mutate disk manifest; within TTL it must serve cached value.
        fs::write(proj.join("package.json"), r#"{"name": "renamed-name"}"#).unwrap();
        clock.advance_ms(2_000);
        let m2 = resolver.resolve_process(id1, &cwd_str, &[], "", false, &clock);
        assert_eq!(m2.project_name, "first-name");
        assert_eq!(resolver.cache_stats().hits, 1);

        // Same PID with different creation_time (PID reuse) must NOT hit cache!
        let reused_id = ProcessIdentity::new(100, 99_999).unwrap();
        let m_reused = resolver.resolve_process(reused_id, &cwd_str, &[], "", false, &clock);
        assert_eq!(m_reused.project_name, "renamed-name");
        assert_eq!(resolver.cache_stats().misses, 2);

        // Advance past TTL -> id1 entry expires and re-reads disk.
        clock.advance_ms(4_000);
        let m3 = resolver.resolve_process(id1, &cwd_str, &[], "", false, &clock);
        assert_eq!(m3.project_name, "renamed-name");
        assert_eq!(resolver.cache_stats().misses, 3);

        // Capacity eviction check (max_cache_entries = 2): inserting 3rd verified entry evicts oldest.
        let id3 = ProcessIdentity::new(200, 77_777).unwrap();
        clock.advance_ms(100);
        let _ = resolver.resolve_process(id3, &cwd_str, &[], "", false, &clock);
        assert!(resolver.cache_len() <= 2);
        assert!(resolver.cache_stats().evictions >= 1);

        // Unverified identity must never be cached.
        let unverified = ProcessIdentity::unverified_pid(999).unwrap();
        let before_len = resolver.cache_len();
        let _ = resolver.resolve_process(unverified, &cwd_str, &[], "", true, &clock);
        assert_eq!(resolver.cache_len(), before_len);
    }

    #[test]
    fn ignores_target_and_other_runtime_segments_when_resolving_exe_or_args() {
        let tmp = TempDir::new().unwrap();
        let proj = tmp.path().join("rust-srv");
        let target_dir = proj.join("target").join("debug");
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(proj.join("Cargo.toml"), "[package]\nname = \"rust-srv\"\n").unwrap();
        let exe = target_dir.join("rust-srv.exe");
        fs::write(&exe, "").unwrap();

        assert!(is_ignored_runtime_path(&exe));
        assert!(!is_ignored_runtime_path(&proj.join("src").join("main.rs")));

        let resolver = ProjectResolver::new();
        let matched = resolver.identify_project_from_process(
            &proj.to_string_lossy(),
            &[],
            &exe.to_string_lossy(),
        );
        assert_eq!(matched.project_name, "rust-srv");
        assert_eq!(matched.project_root, proj);
    }

    #[test]
    fn recognizes_all_ecosystem_markers_and_all_ignored_segments() {
        for seg in IGNORED_PATH_SEGMENTS {
            let candidate = PathBuf::from(format!(r"C:\dev\proj\{seg}\sub\app.js"));
            assert!(
                is_ignored_runtime_path(&candidate),
                "expected '{seg}' to be ignored"
            );
        }

        let resolver = ProjectResolver::new();
        let clock = FakeClock::new(1);

        // Multi-ecosystem workspace & project markers
        let ecosystems = [
            ("go-svc", "go.mod", "module github.com/acme/go-svc\n\ngo 1.22\n"),
            (
                "java-svc",
                "pom.xml",
                "<project><parent><artifactId>parent</artifactId></parent><artifactId>java-svc</artifactId></project>",
            ),
            ("gradle-svc", "build.gradle", "plugins { id 'java' }\n"),
            ("dotnet-svc", "DotnetSvc.csproj", "<Project Sdk=\"Microsoft.NET.Sdk.Web\"></Project>"),
            ("sln-svc", "MyApp.sln", "Microsoft Visual Studio Solution File\n"),
            ("py-setup", "setup.py", "from setuptools import setup\n"),
            ("docker-svc", "docker-compose.yml", "services:\n  web:\n    build: .\n"),
            ("dockerfile-svc", "Dockerfile", "FROM alpine:3.20\n"),
        ];

        for (idx, (folder, marker_file, content)) in ecosystems.iter().enumerate() {
            let tmp = TempDir::new().unwrap();
            let dir = tmp.path().join(folder);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join(marker_file), content).unwrap();

            let id = ProcessIdentity::new(800 + idx as u32, 50 + idx as u64).unwrap();
            let matched =
                resolver.resolve_process(id, &dir.to_string_lossy(), &[], "", false, &clock);
            assert_eq!(matched.project_root, dir);
            assert_eq!(matched.project_name, *folder);
            assert!(!matched.evidence.is_empty());
            assert!(matched.confidence >= ProjectConfidence::Medium);
        }

        // Bare directory with no markers yields Low confidence; empty inputs yield None.
        let isolated = TempDir::new().unwrap();
        let bare = isolated.path().join("bare");
        fs::create_dir(&bare).unwrap();
        let isolated_resolver = ProjectResolver::with_config(ProjectResolverConfig {
            max_traversal_depth: 1,
            ..ProjectResolverConfig::default()
        });
        let bare_match =
            isolated_resolver.identify_project_from_process(&bare.to_string_lossy(), &[], "");
        assert_eq!(bare_match.confidence, ProjectConfidence::Low);

        let unknown = resolver.identify_project_from_process("", &[], "");
        assert_eq!(unknown.project_name, "Unknown");
        assert_eq!(unknown.confidence, ProjectConfidence::None);
    }
}
