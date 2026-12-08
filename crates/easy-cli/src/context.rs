use std::env;
use std::path::PathBuf;
use std::time::Duration;

use easy_core::{
    AuditLogger, Clock, DefaultRuleLoader, DockerClient, JobController, MemoryProvider,
    NetworkProvider, ProcessProvider, RuleLoader, SystemClock,
};
use easy_monitor::SystemCacheFlusher;
use easy_sessions::HookInstaller;
use easy_windows::{
    WindowsDockerClient, WindowsJobController, WindowsMemoryProvider, WindowsNetworkProvider,
    WindowsProcessProvider,
};

use crate::error::CliResult;

/// Filesystem paths used by `easy-cli` for local state, backups, overrides, and audit logs.
#[derive(Debug, Clone)]
pub struct CliPaths {
    pub user_home: Option<PathBuf>,
    pub registry_path: PathBuf,
    pub hook_backup_dir: PathBuf,
    pub audit_log_path: PathBuf,
    pub background_overrides_path: PathBuf,
    pub rules_dir: Option<PathBuf>,
}

impl CliPaths {
    /// Resolves standard user-local paths under `%LOCALAPPDATA%\EasyLocalhost` (or `%USERPROFILE%`).
    pub fn from_env() -> Self {
        let user_home = env::var_os("USERPROFILE")
            .or_else(|| env::var_os("HOME"))
            .map(PathBuf::from);
        let local_app_data = env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .or_else(|| {
                user_home
                    .as_ref()
                    .map(|home| home.join("AppData").join("Local"))
            })
            .unwrap_or_else(env::temp_dir);

        let base = local_app_data.join("EasyLocalhost");
        let rules_dir = resolve_rules_dir();

        Self {
            user_home,
            registry_path: base.join("sessions").join("registry.json"),
            hook_backup_dir: base.join("hook-backups"),
            audit_log_path: base.join("audit").join("audit.jsonl"),
            background_overrides_path: base.join("prefs").join("background-overrides.json"),
            rules_dir,
        }
    }

    /// Creates isolated paths rooted inside `root` for unit and integration tests.
    pub fn in_root(root: &std::path::Path) -> Self {
        Self {
            user_home: Some(root.join("home")),
            registry_path: root.join("sessions").join("registry.json"),
            hook_backup_dir: root.join("hook-backups"),
            audit_log_path: root.join("audit").join("audit.jsonl"),
            background_overrides_path: root.join("prefs").join("background-overrides.json"),
            rules_dir: None,
        }
    }

    /// Builds a [`HookInstaller`] bound to `hook_backup_dir` and `user_home`.
    pub fn hook_installer(&self) -> HookInstaller {
        let mut installer = HookInstaller::new(&self.hook_backup_dir);
        if let Ok(exe) = env::current_exe() {
            if exe.file_stem().and_then(|name| name.to_str()) == Some("easy-localhost") {
                installer = installer.with_hook_binary(exe.to_string_lossy().into_owned());
            }
        }
        match &self.user_home {
            Some(home) => installer.with_user_home(home),
            None => installer,
        }
    }

    /// Builds an [`AuditLogger`] bound to `audit_log_path`.
    pub fn audit_logger(&self) -> AuditLogger {
        AuditLogger::new(&self.audit_log_path)
    }

    /// Builds a [`DefaultRuleLoader`] checking `rules_dir` overrides before embedded defaults.
    pub fn rule_loader(&self) -> DefaultRuleLoader {
        match &self.rules_dir {
            Some(dir) => DefaultRuleLoader::with_override_dir(dir),
            None => DefaultRuleLoader::embedded_only(),
        }
    }
}

fn resolve_rules_dir() -> Option<PathBuf> {
    if let Some(env_dir) = env::var_os("EASY_LOCALHOST_RULES_DIR") {
        let path = PathBuf::from(env_dir);
        if path.is_dir() {
            return Some(path);
        }
    }

    let cwd_rules = PathBuf::from("rules");
    if has_rule_toml(&cwd_rules) {
        return Some(cwd_rules);
    }

    if let Ok(exe) = env::current_exe() {
        if let Some(parent) = exe.parent() {
            let exe_rules = parent.join("rules");
            if has_rule_toml(&exe_rules) {
                return Some(exe_rules);
            }
        }
    }

    None
}

fn has_rule_toml(dir: &std::path::Path) -> bool {
    dir.join("ai-signatures.toml").is_file() || dir.join("background-apps.toml").is_file()
}

/// Hexagonal runtime dependency bundle injected into CLI command handlers.
pub struct CliEnvironment<'a> {
    pub processes: &'a dyn ProcessProvider,
    pub network: &'a dyn NetworkProvider,
    pub jobs: &'a dyn JobController,
    pub memory: &'a dyn MemoryProvider,
    pub docker: Option<&'a dyn DockerClient>,
    pub clock: &'a dyn Clock,
    pub rules: &'a dyn RuleLoader,
    pub cache_flusher: Option<&'a dyn SystemCacheFlusher>,
    pub paths: &'a CliPaths,
    pub multi_cycle_interval: Duration,
}

/// Owning production Windows adapter bundle.
pub struct ProductionAdapters {
    pub processes: WindowsProcessProvider,
    pub network: WindowsNetworkProvider,
    pub jobs: WindowsJobController,
    pub memory: WindowsMemoryProvider,
    pub docker: WindowsDockerClient,
    pub clock: SystemClock,
    pub rules: DefaultRuleLoader,
    pub paths: CliPaths,
}

impl ProductionAdapters {
    /// Initializes real Windows adapters and standard local-app-data paths.
    pub fn new(paths: CliPaths) -> Self {
        let rules = paths.rule_loader();
        Self {
            processes: WindowsProcessProvider::new(),
            network: WindowsNetworkProvider::new(),
            jobs: WindowsJobController::new(),
            memory: WindowsMemoryProvider::new(),
            docker: WindowsDockerClient::new(),
            clock: SystemClock::new(),
            rules,
            paths,
        }
    }

    /// Borrows this adapter bundle as a [`CliEnvironment`].
    pub fn as_env(&self) -> CliEnvironment<'_> {
        CliEnvironment {
            processes: &self.processes,
            network: &self.network,
            jobs: &self.jobs,
            memory: &self.memory,
            docker: Some(&self.docker),
            clock: &self.clock,
            rules: &self.rules,
            cache_flusher: None,
            paths: &self.paths,
            multi_cycle_interval: Duration::from_millis(50),
        }
    }
}

/// Structured result returned by CLI command execution prior to process exit mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliExit {
    pub output: String,
    pub exit_code: u32,
}

impl CliExit {
    /// Creates a successful exit carrying rendered text/JSON output.
    pub fn ok(output: impl Into<String>) -> CliResult<Self> {
        Ok(Self {
            output: output.into(),
            exit_code: 0,
        })
    }

    /// Creates an exit forwarding a child process exit code (`wrap`).
    pub fn with_code(output: impl Into<String>, exit_code: u32) -> Self {
        Self {
            output: output.into(),
            exit_code,
        }
    }
}
