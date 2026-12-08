use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use easy_core::{
    immutable_system_allowlist, load_embedded_ai_signatures, load_embedded_background_apps,
    parse_ai_signatures_toml, parse_background_apps_toml, AiSignaturesConfig, AuditConfig,
    BackgroundAppsConfig, DesktopSecuritySettings, EasyError, EasyResult, ImmutableSystemAllowlist,
    RefreshMode, RuleLoader, UiMode,
};
use serde::{Deserialize, Serialize};
use tracing::warn;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;

use crate::error::{AppError, AppResult};

const SETTINGS_SCHEMA_VERSION: u32 = 1;
const DEFAULT_LOG_RETENTION_DAYS: usize = 14;
const MIN_AUDIT_BYTES: u64 = 64 * 1024;
static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Resolved local application data paths (`%LOCALAPPDATA%\EasyLocalhost` on Windows).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    pub data_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub audit_log_path: PathBuf,
    pub sessions_registry_path: PathBuf,
    pub verify_registry_path: PathBuf,
    pub hook_backups_dir: PathBuf,
    pub background_overrides_path: PathBuf,
    pub config_path: PathBuf,
    pub app_data_rules_dir: PathBuf,
    pub explicit_rules_dir: Option<PathBuf>,
    pub user_home_override: Option<PathBuf>,
}

impl AppPaths {
    /// Resolves standard local Windows directories without touching any repository files.
    pub fn resolve() -> Self {
        let base = env::var_os("LOCALAPPDATA")
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                env::var_os("USERPROFILE")
                    .filter(|path| !path.is_empty())
                    .map(|home| PathBuf::from(home).join("AppData").join("Local"))
            })
            .unwrap_or_else(env::temp_dir);

        Self::from_root(base.join("EasyLocalhost"))
    }

    /// Constructs all application paths beneath `root` (ideal for isolated integration tests).
    pub fn from_root(root: impl Into<PathBuf>) -> Self {
        let data_dir = root.into();
        Self {
            logs_dir: data_dir.join("logs"),
            audit_log_path: data_dir.join("audit").join("audit.jsonl"),
            sessions_registry_path: data_dir.join("sessions").join("registry.json"),
            verify_registry_path: data_dir.join("sessions").join("hook-verify.json"),
            hook_backups_dir: data_dir.join("hook-backups"),
            background_overrides_path: data_dir.join("prefs").join("background-overrides.json"),
            config_path: data_dir.join("config.json"),
            app_data_rules_dir: data_dir.join("rules"),
            data_dir,
            explicit_rules_dir: None,
            user_home_override: None,
        }
    }

    /// Sets an optional explicit rules directory with highest precedence.
    pub fn with_explicit_rules_dir(mut self, dir: Option<PathBuf>) -> Self {
        self.explicit_rules_dir = dir;
        self
    }

    /// Sets an isolated user home override (used in integration tests for safe hook testing).
    #[cfg(test)]
    pub fn with_user_home_override(mut self, dir: Option<PathBuf>) -> Self {
        self.user_home_override = dir;
        self
    }

    /// Creates required local directories if they do not already exist.
    pub fn ensure_directories(&self) -> AppResult<()> {
        let dirs = [
            Some(self.data_dir.as_path()),
            Some(self.logs_dir.as_path()),
            self.audit_log_path.parent(),
            self.sessions_registry_path.parent(),
            Some(self.hook_backups_dir.as_path()),
            self.background_overrides_path.parent(),
        ];

        for dir in dirs.into_iter().flatten() {
            if !dir.as_os_str().is_empty() {
                fs::create_dir_all(dir).map_err(|source| AppError::Io {
                    context: format!("creating directory '{}'", dir.display()),
                    path: Some(dir.to_path_buf()),
                    source,
                })?;
            }
        }
        Ok(())
    }

    /// Builds a [`LayeredRuleLoader`] checking explicit, AppData, exe-adjacent, and cwd `rules/`.
    pub fn build_rule_loader(&self) -> LayeredRuleLoader {
        let mut search_dirs = Vec::new();
        if let Some(explicit) = &self.explicit_rules_dir {
            search_dirs.push(explicit.clone());
        }
        search_dirs.push(self.app_data_rules_dir.clone());

        if let Ok(exe_path) = env::current_exe() {
            if let Some(exe_dir) = exe_path.parent() {
                search_dirs.push(exe_dir.join("rules"));
            }
        }
        if let Ok(cwd) = env::current_dir() {
            search_dirs.push(cwd.join("rules"));
        }

        LayeredRuleLoader::new(search_dirs)
    }
}

/// Persisted user preferences and audit retention settings (`config.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSettings {
    pub version: u32,
    #[serde(default)]
    pub refresh_mode: RefreshMode,
    #[serde(default)]
    pub ui_mode: UiMode,
    #[serde(default = "default_true")]
    pub always_on_top: bool,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default = "default_log_retention_days")]
    pub log_retention_days: usize,
    #[serde(default)]
    pub level2_uac_enabled: bool,
    #[serde(default)]
    pub security: DesktopSecuritySettings,
}

fn default_true() -> bool {
    true
}

const fn default_log_retention_days() -> usize {
    DEFAULT_LOG_RETENTION_DAYS
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            version: SETTINGS_SCHEMA_VERSION,
            refresh_mode: RefreshMode::Auto,
            ui_mode: UiMode::Human,
            always_on_top: true,
            audit: AuditConfig::default(),
            log_retention_days: DEFAULT_LOG_RETENTION_DAYS,
            level2_uac_enabled: false,
            security: DesktopSecuritySettings::default(),
        }
    }
}

impl AppSettings {
    /// Clamps audit and logging bounds to safe minimums/maximums.
    pub fn normalized(mut self) -> Self {
        self.version = SETTINGS_SCHEMA_VERSION;
        self.audit = normalize_audit_config(self.audit);
        self.log_retention_days = self.log_retention_days.clamp(1, 365);
        self
    }

    /// Loads settings from `path`, falling back cleanly to defaults if missing or invalid.
    pub fn load_or_default(path: &Path) -> Self {
        if !path.is_file() {
            return Self::default();
        }
        let raw = match fs::read_to_string(path) {
            Ok(content) => content,
            Err(err) => {
                warn!(path = %path.display(), error = %err, "failed to read config.json; using defaults");
                return Self::default();
            }
        };
        if raw.trim().is_empty() {
            return Self::default();
        }
        match serde_json::from_str::<Self>(&raw) {
            Ok(parsed) => parsed.normalized(),
            Err(err) => {
                warn!(path = %path.display(), error = %err, "invalid config.json; using defaults");
                Self::default()
            }
        }
    }

    /// Atomically persists settings JSON to `path`.
    pub fn save(&self, path: &Path) -> AppResult<()> {
        let normalized = self.clone().normalized();
        let json =
            serde_json::to_vec_pretty(&normalized).map_err(|source| AppError::Serialization {
                context: format!("serializing settings for '{}'", path.display()),
                source,
            })?;
        atomic_write_file(path, &json)
    }
}

/// Normalizes [`AuditConfig`] bounds so rotation and retention remain well-defined.
pub fn normalize_audit_config(mut cfg: AuditConfig) -> AuditConfig {
    cfg.max_file_bytes = cfg.max_file_bytes.max(MIN_AUDIT_BYTES);
    cfg.max_rotated_files = cfg.max_rotated_files.clamp(1, 50);
    cfg.retention_days = cfg.retention_days.clamp(1, 365);
    cfg
}

fn atomic_write_file(target: &Path, bytes: &[u8]) -> AppResult<()> {
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| AppError::Io {
                context: format!("creating directory '{}'", parent.display()),
                path: Some(parent.to_path_buf()),
                source,
            })?;
        }
    }

    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config.json");
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{file_name}.tmp.{}.{seq}", std::process::id());
    let tmp_path = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    {
        let mut file = File::create(&tmp_path).map_err(|source| AppError::Io {
            context: format!("creating temp file '{}'", tmp_path.display()),
            path: Some(tmp_path.clone()),
            source,
        })?;
        file.write_all(bytes).map_err(|source| AppError::Io {
            context: format!("writing temp file '{}'", tmp_path.display()),
            path: Some(tmp_path.clone()),
            source,
        })?;
        file.flush().map_err(|source| AppError::Io {
            context: format!("flushing temp file '{}'", tmp_path.display()),
            path: Some(tmp_path.clone()),
            source,
        })?;
    }

    if let Err(source) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(AppError::Io {
            context: format!("renaming temp file to '{}'", target.display()),
            path: Some(target.to_path_buf()),
            source,
        });
    }

    Ok(())
}

/// Complete validated rule bundle loaded from TOML overrides or embedded clean-room defaults.
#[derive(Debug, Clone)]
pub struct LoadedRulesBundle {
    pub ai_signatures: AiSignaturesConfig,
    pub background_apps: BackgroundAppsConfig,
    pub allowlist: ImmutableSystemAllowlist,
    pub ai_source: String,
    pub background_source: String,
}

impl LoadedRulesBundle {
    /// Returns a compact source summary suitable for audit entries and UI notifications.
    pub fn source_summary(&self) -> String {
        format!(
            "ai={} | background={}",
            self.ai_source, self.background_source
        )
    }
}

/// Ordered multi-location TOML rule loader with safe embedded fallback.
#[derive(Debug, Clone, Default)]
pub struct LayeredRuleLoader {
    search_dirs: Vec<PathBuf>,
}

impl LayeredRuleLoader {
    /// Creates a loader scanning `search_dirs` in priority order before embedded defaults.
    pub fn new(search_dirs: Vec<PathBuf>) -> Self {
        let mut deduped = Vec::new();
        for dir in search_dirs {
            if !dir.as_os_str().is_empty() && !deduped.contains(&dir) {
                deduped.push(dir);
            }
        }
        Self {
            search_dirs: deduped,
        }
    }

    /// Returns the ordered rule override candidate directories.
    #[cfg(test)]
    pub fn search_dirs(&self) -> &[PathBuf] {
        &self.search_dirs
    }

    /// Loads `ai-signatures.toml` along with the resolved source path or embedded marker.
    pub fn load_ai_signatures_with_source(&self) -> EasyResult<(AiSignaturesConfig, String)> {
        if let Some((content, source)) = self.find_override_file("ai-signatures.toml")? {
            let cfg = parse_ai_signatures_toml(&content, &source)?;
            return Ok((cfg, source));
        }
        let cfg = load_embedded_ai_signatures()?;
        Ok((cfg, "embedded:rules/ai-signatures.toml".to_string()))
    }

    /// Loads `background-apps.toml` along with the resolved source path or embedded marker.
    pub fn load_background_apps_with_source(&self) -> EasyResult<(BackgroundAppsConfig, String)> {
        if let Some((content, source)) = self.find_override_file("background-apps.toml")? {
            let cfg = parse_background_apps_toml(&content, &source)?;
            return Ok((cfg, source));
        }
        let cfg = load_embedded_background_apps()?;
        Ok((cfg, "embedded:rules/background-apps.toml".to_string()))
    }

    /// Loads both rule files and derives the unbreakable [`ImmutableSystemAllowlist`].
    pub fn load_bundle(&self) -> EasyResult<LoadedRulesBundle> {
        let (ai_signatures, ai_source) = self.load_ai_signatures_with_source()?;
        let (background_apps, background_source) = self.load_background_apps_with_source()?;
        let allowlist = immutable_system_allowlist(&background_apps);
        Ok(LoadedRulesBundle {
            ai_signatures,
            background_apps,
            allowlist,
            ai_source,
            background_source,
        })
    }

    fn find_override_file(&self, filename: &str) -> EasyResult<Option<(String, String)>> {
        for dir in &self.search_dirs {
            let candidate = dir.join(filename);
            if candidate.is_file() {
                let content =
                    fs::read_to_string(&candidate).map_err(|source| EasyError::RuleIo {
                        path: candidate.clone(),
                        source,
                    })?;
                return Ok(Some((content, candidate.to_string_lossy().into_owned())));
            }
        }
        Ok(None)
    }
}

impl RuleLoader for LayeredRuleLoader {
    fn load_ai_signatures(&self) -> EasyResult<AiSignaturesConfig> {
        self.load_ai_signatures_with_source().map(|(cfg, _)| cfg)
    }

    fn load_background_apps(&self) -> EasyResult<BackgroundAppsConfig> {
        self.load_background_apps_with_source().map(|(cfg, _)| cfg)
    }

    fn immutable_allowlist(&self) -> EasyResult<ImmutableSystemAllowlist> {
        let cfg = self.load_background_apps()?;
        Ok(immutable_system_allowlist(&cfg))
    }
}

/// Guard keeping the non-blocking `tracing-appender` background flush thread alive.
pub struct LoggingHandle {
    _guard: WorkerGuard,
}

/// Initializes daily rotating local file logging (`tracing-appender`) and optional stderr output.
pub fn init_logging(
    logs_dir: &Path,
    retention_days: usize,
    also_stderr: bool,
) -> AppResult<LoggingHandle> {
    fs::create_dir_all(logs_dir).map_err(|source| AppError::Io {
        context: format!("creating logs directory '{}'", logs_dir.display()),
        path: Some(logs_dir.to_path_buf()),
        source,
    })?;

    let appender = RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix("easy-localhost")
        .filename_suffix("log")
        .max_log_files(retention_days.clamp(1, 365))
        .build(logs_dir)
        .map_err(|err| AppError::LoggingInit {
            reason: err.to_string(),
        })?;

    // The rolling diagnostic queue is separate from the structured audit log.
    let (non_blocking, guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
        .buffered_lines_limit(4096)
        .finish(appender);
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    let file_layer = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_writer(non_blocking);

    if also_stderr {
        let stderr_layer = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(std::io::stderr);
        let _ = tracing_subscriber::registry()
            .with(env_filter)
            .with(file_layer)
            .with(stderr_layer)
            .try_init();
    } else {
        let _ = tracing_subscriber::registry()
            .with(env_filter)
            .with(file_layer)
            .try_init();
    }

    Ok(LoggingHandle { _guard: guard })
}
