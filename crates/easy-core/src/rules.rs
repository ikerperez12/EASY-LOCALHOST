use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::errors::{EasyError, EasyResult};
use crate::identity::SessionId;
use crate::models::{AiAttribution, BackgroundAppLevel};

/// Embedded clean-room default AI signatures TOML (`rules/ai-signatures.toml`).
pub const DEFAULT_AI_SIGNATURES_TOML: &str = include_str!("../../../rules/ai-signatures.toml");

/// Embedded clean-room default background apps TOML (`rules/background-apps.toml`).
pub const DEFAULT_BACKGROUND_APPS_TOML: &str = include_str!("../../../rules/background-apps.toml");

/// Generic runtime/shell executables that MUST NEVER classify an AI tool alone.
pub const GENERIC_RUNTIME_EXECUTABLES: &[&str] = &[
    "node.exe",
    "node",
    "cmd.exe",
    "cmd",
    "python.exe",
    "python",
    "pythonw.exe",
    "pythonw",
    "powershell.exe",
    "powershell",
    "pwsh.exe",
    "pwsh",
    "uv.exe",
    "uv",
    "bun.exe",
    "bun",
    "deno.exe",
    "deno",
];

/// Hardcoded immutable Windows critical OS, Session 0, Defender, and self executables.
pub const HARDCODED_SYSTEM_ALLOWLIST_EXES: &[&str] = &[
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
    "svchost.exe",
    "dwm.exe",
    "explorer.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "wudfhost.exe",
    "dashost.exe",
    "conhost.exe",
    "runtimebroker.exe",
    "searchindexer.exe",
    "easylocalhost.exe",
    "easy-localhost.exe",
];

/// Hardcoded immutable Windows OS & security installation path prefixes (normalized lowercase).
pub const HARDCODED_SYSTEM_ALLOWLIST_PATHS: &[&str] = &[
    "c:\\windows\\system32",
    "c:\\windows\\syswow64",
    "c:\\windows\\winsxs",
    "c:\\program files\\windows defender",
    "c:\\programdata\\microsoft\\windows defender",
];

/// Detects shared Windows listener owners whose lifetime is managed by Docker Desktop or WSL.
pub fn is_shared_listener_process(name: &str) -> bool {
    let name = name.trim();
    ["com.docker.backend.exe", "wslrelay.exe", "wslrelay"]
        .iter()
        .any(|candidate| name.eq_ignore_ascii_case(candidate))
}

fn default_true() -> bool {
    true
}

/// Top-level `rules/ai-signatures.toml` schema.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AiSignaturesConfig {
    pub version: u32,
    #[serde(rename = "signature", default)]
    pub signatures: Vec<AiSignatureRule>,
}

/// Single AI agent, IDE, MCP/LSP, or runtime signature entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AiSignatureRule {
    pub id: String,
    pub display_name: String,
    pub category: String,
    #[serde(default)]
    pub executables: Vec<String>,
    #[serde(default)]
    pub strong_path_patterns: Vec<String>,
    #[serde(default)]
    pub cmdline_any: Vec<String>,
    #[serde(default)]
    pub env_markers: Vec<String>,
    #[serde(default)]
    pub ancestor_patterns: Vec<String>,
    #[serde(default)]
    pub child_patterns: Vec<String>,
    #[serde(default = "default_true")]
    pub requires_combined_signals: bool,
    pub grace_period_secs: u64,
    pub confidence_weight: f32,
}

impl AiSignatureRule {
    /// Returns `true` if any listed executable is a generic runtime or shell name.
    pub fn contains_generic_executable(&self) -> bool {
        self.executables
            .iter()
            .any(|exe| is_generic_executable(exe))
    }

    /// Returns `true` if the rule declares at least one non-generic discriminator.
    pub fn has_non_generic_discriminator(&self) -> bool {
        !self.strong_path_patterns.is_empty()
            || !self.cmdline_any.is_empty()
            || !self.env_markers.is_empty()
            || !self.ancestor_patterns.is_empty()
    }
}

/// Returns `true` for generic runtime/shell binary names like `node.exe` or `python.exe`.
pub fn is_generic_executable(exe_name: &str) -> bool {
    let lower = exe_name.trim().to_ascii_lowercase();
    GENERIC_RUNTIME_EXECUTABLES.contains(&lower.as_str())
}

/// Process metadata context used to evaluate AI tool fingerprinting safely.
#[derive(Debug, Clone, Default)]
pub struct ProcessFingerprintContext {
    pub exe_name: String,
    pub exe_path: Option<String>,
    pub command_line: Option<String>,
    pub cwd: Option<String>,
    pub env_keys: Vec<String>,
    pub ancestor_names: Vec<String>,
    pub child_names: Vec<String>,
    pub tracked_session_id: Option<SessionId>,
    pub peb_read_degraded: bool,
}

/// Evaluates an [`AiSignatureRule`] against a process context while forbidding
/// classification from generic executable names alone.
pub fn evaluate_ai_signature_match(
    rule: &AiSignatureRule,
    ctx: &ProcessFingerprintContext,
) -> Option<AiAttribution> {
    let exe_lower = ctx.exe_name.trim().to_ascii_lowercase();
    let exe_matched = rule
        .executables
        .iter()
        .any(|candidate| candidate.trim().to_ascii_lowercase() == exe_lower);
    let exe_is_generic = is_generic_executable(&exe_lower);

    let mut reasons = Vec::new();
    let mut non_generic_signals = 0usize;

    if exe_matched && !exe_is_generic {
        reasons.push(format!("dedicated executable matched '{}'", ctx.exe_name));
        non_generic_signals += 1;
    } else if exe_matched {
        reasons.push(format!(
            "runtime executable '{}' requires corroborating signals",
            ctx.exe_name
        ));
    }

    if let Some(path) = &ctx.exe_path {
        let path_lower = path.to_ascii_lowercase();
        if let Some(matched) = rule
            .strong_path_patterns
            .iter()
            .find(|pat| path_lower.contains(&pat.to_ascii_lowercase()))
        {
            reasons.push(format!("path matched '{}'", matched));
            non_generic_signals += 1;
        }
    }

    if let Some(cmd) = &ctx.command_line {
        let cmd_lower = cmd.to_ascii_lowercase();
        if let Some(matched) = rule
            .cmdline_any
            .iter()
            .find(|pat| cmd_lower.contains(&pat.to_ascii_lowercase()))
        {
            reasons.push(format!("cmdline matched '{}'", matched));
            non_generic_signals += 1;
        }
    }

    if let Some(matched_env) = rule.env_markers.iter().find(|marker| {
        ctx.env_keys
            .iter()
            .any(|k| k.eq_ignore_ascii_case(marker.trim()))
    }) {
        reasons.push(format!("env marker '{}' present", matched_env));
        non_generic_signals += 1;
    }

    if let Some(matched_ancestor) = rule.ancestor_patterns.iter().find(|anc| {
        ctx.ancestor_names
            .iter()
            .any(|a| a.eq_ignore_ascii_case(anc.trim()))
    }) {
        reasons.push(format!("ancestor matched '{}'", matched_ancestor));
        non_generic_signals += 1;
    }

    if ctx.tracked_session_id.is_some() {
        reasons.push("linked to tracked AI session".to_string());
        non_generic_signals += 1;
    }

    if rule.requires_combined_signals && non_generic_signals == 0 {
        return None;
    }
    if exe_is_generic && non_generic_signals == 0 {
        return None;
    }
    if !exe_matched && non_generic_signals == 0 {
        return None;
    }

    let mut score = rule.confidence_weight;
    if non_generic_signals >= 2 {
        score = (score + 0.05).min(1.0);
    }
    if ctx.peb_read_degraded {
        score = (score - 0.15).max(0.10);
        reasons.push("PEB read degraded; confidence penalized".to_string());
    }

    Some(AiAttribution {
        tool_id: rule.id.clone(),
        display_name: rule.display_name.clone(),
        category: rule.category.clone(),
        confidence_score: score,
        reasons,
        session_id: ctx.tracked_session_id.clone(),
    })
}

/// Top-level `rules/background-apps.toml` schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackgroundAppsConfig {
    pub version: u32,
    #[serde(default)]
    pub system_allowlist: SystemAllowlistConfig,
    #[serde(rename = "app", default)]
    pub apps: Vec<BackgroundAppRule>,
}

/// Additive user-configurable system allowlist entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SystemAllowlistConfig {
    #[serde(default)]
    pub protected_executables: Vec<String>,
    #[serde(default)]
    pub protected_path_prefixes: Vec<String>,
}

/// Non-critical user-space background application rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackgroundAppRule {
    pub id: String,
    pub display_name: String,
    pub category: String,
    #[serde(default)]
    pub executables: Vec<String>,
    #[serde(default)]
    pub default_level: BackgroundAppLevel,
    #[serde(default)]
    pub warning_hint: String,
    #[serde(default)]
    pub min_ram_mb: u64,
    #[serde(default = "default_true")]
    pub graceful_close: bool,
}

/// Runtime-enforced immutable system protection allowlist.
///
/// Combines hardcoded critical Windows OS, Session 0, Windows Defender, and
/// EASY-LOCALHOST self-protection entries with additive entries from
/// `rules/background-apps.toml`. User edits can NEVER clear or weaken the core list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImmutableSystemAllowlist {
    protected_executables: BTreeSet<String>,
    protected_path_prefixes: BTreeSet<String>,
    self_pid: Option<u32>,
}

impl ImmutableSystemAllowlist {
    /// Constructs an immutable allowlist by merging hardcoded protections with additive config.
    pub fn from_config(config: &BackgroundAppsConfig) -> Self {
        let mut protected_executables = BTreeSet::new();
        for exe in HARDCODED_SYSTEM_ALLOWLIST_EXES {
            protected_executables.insert((*exe).to_string());
        }
        for exe in &config.system_allowlist.protected_executables {
            let normalized = exe.trim().to_ascii_lowercase();
            if !normalized.is_empty() {
                protected_executables.insert(normalized);
            }
        }

        let mut protected_path_prefixes = BTreeSet::new();
        for prefix in HARDCODED_SYSTEM_ALLOWLIST_PATHS {
            protected_path_prefixes.insert(normalize_prefix_for_match(prefix));
        }
        for prefix in &config.system_allowlist.protected_path_prefixes {
            let normalized = normalize_prefix_for_match(prefix);
            if !normalized.is_empty() {
                protected_path_prefixes.insert(normalized);
            }
        }

        Self {
            protected_executables,
            protected_path_prefixes,
            self_pid: Some(std::process::id()),
        }
    }

    /// Returns the immutable set of normalized protected executable names.
    pub fn protected_executables(&self) -> &BTreeSet<String> {
        &self.protected_executables
    }

    /// Returns the immutable set of normalized protected path prefixes.
    pub fn protected_path_prefixes(&self) -> &BTreeSet<String> {
        &self.protected_path_prefixes
    }

    /// Overrides the detected self PID (intended for deterministic unit testing).
    pub fn with_self_pid(mut self, pid: Option<u32>) -> Self {
        self.self_pid = pid;
        self
    }

    /// Checks whether a process is protected from termination or working-set trim.
    pub fn is_protected(
        &self,
        pid: u32,
        windows_session_id: Option<u32>,
        exe_name: &str,
        exe_path: Option<&Path>,
    ) -> Option<String> {
        if pid == 0 || pid == 4 {
            return Some(format!(
                "kernel/system PID {} is permanently protected",
                pid
            ));
        }
        if self.self_pid == Some(pid) {
            return Some("EASY-LOCALHOST cannot terminate or trim itself".to_string());
        }
        if windows_session_id == Some(0) {
            return Some("Windows Session 0 process is protected".to_string());
        }

        if is_shared_listener_process(exe_name)
            || exe_path
                .and_then(Path::file_name)
                .and_then(|name| name.to_str())
                .is_some_and(is_shared_listener_process)
        {
            return Some("Proceso compartido de Docker Desktop o WSL2".to_string());
        }

        let normalized_exe = exe_name.trim().to_ascii_lowercase();
        if self.protected_executables.contains(&normalized_exe) {
            return Some(format!(
                "executable '{}' is in the immutable system allowlist",
                exe_name
            ));
        }

        if let Some(path) = exe_path {
            let normalized_path = normalize_path_for_match(&path.to_string_lossy());
            for prefix in &self.protected_path_prefixes {
                if path_starts_with_dir_prefix(&normalized_path, prefix) {
                    return Some(format!(
                        "executable path '{}' falls under protected prefix '{}'",
                        path.display(),
                        prefix
                    ));
                }
            }
        }

        None
    }
}

/// Builds the unbreakable system allowlist from a `BackgroundAppsConfig`.
pub fn immutable_system_allowlist(config: &BackgroundAppsConfig) -> ImmutableSystemAllowlist {
    ImmutableSystemAllowlist::from_config(config)
}

fn normalize_path_for_match(raw: &str) -> String {
    raw.trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn normalize_prefix_for_match(raw: &str) -> String {
    normalize_path_for_match(raw)
}

fn path_starts_with_dir_prefix(normalized_path: &str, normalized_prefix: &str) -> bool {
    if normalized_prefix.is_empty() {
        return false;
    }
    if normalized_path == normalized_prefix {
        return true;
    }
    if let Some(rest) = normalized_path.strip_prefix(normalized_prefix) {
        rest.starts_with('\\')
    } else {
        false
    }
}

/// Parses and validates an `ai-signatures.toml` document.
pub fn parse_ai_signatures_toml(
    toml_str: &str,
    source_name: &str,
) -> EasyResult<AiSignaturesConfig> {
    let config: AiSignaturesConfig =
        toml::from_str(toml_str).map_err(|err| EasyError::RuleParse {
            source_name: source_name.to_string(),
            message: err.to_string(),
        })?;
    validate_ai_signatures(&config, source_name)?;
    Ok(config)
}

/// Validates schema version, confidence weights, grace windows, and generic-exe safety.
pub fn validate_ai_signatures(config: &AiSignaturesConfig, source_name: &str) -> EasyResult<()> {
    if config.version != 1 {
        return Err(EasyError::RuleValidation {
            source_name: source_name.to_string(),
            message: format!("unsupported ai-signatures version {}", config.version),
        });
    }

    let mut seen_ids = BTreeSet::new();
    for rule in &config.signatures {
        let trimmed_id = rule.id.trim();
        if trimmed_id.is_empty() {
            return Err(EasyError::RuleValidation {
                source_name: source_name.to_string(),
                message: "signature id cannot be empty".to_string(),
            });
        }
        if !seen_ids.insert(trimmed_id.to_string()) {
            return Err(EasyError::RuleValidation {
                source_name: source_name.to_string(),
                message: format!("duplicate signature id '{}'", trimmed_id),
            });
        }
        if !rule.confidence_weight.is_finite()
            || rule.confidence_weight <= 0.0
            || rule.confidence_weight > 1.0
        {
            return Err(EasyError::RuleValidation {
                source_name: source_name.to_string(),
                message: format!(
                    "signature '{}' has invalid confidence_weight {}",
                    trimmed_id, rule.confidence_weight
                ),
            });
        }
        if rule.grace_period_secs < 30 {
            return Err(EasyError::RuleValidation {
                source_name: source_name.to_string(),
                message: format!(
                    "signature '{}' grace_period_secs ({}) must be >= 30s",
                    trimmed_id, rule.grace_period_secs
                ),
            });
        }
        if rule.contains_generic_executable() {
            if !rule.requires_combined_signals {
                return Err(EasyError::RuleValidation {
                    source_name: source_name.to_string(),
                    message: format!(
                        "signature '{}' includes generic runtime executable and must enforce requires_combined_signals = true",
                        trimmed_id
                    ),
                });
            }
            if !rule.has_non_generic_discriminator() {
                return Err(EasyError::RuleValidation {
                    source_name: source_name.to_string(),
                    message: format!(
                        "signature '{}' includes generic runtime executable without any non-generic discriminator",
                        trimmed_id
                    ),
                });
            }
        }
    }

    Ok(())
}

/// Parses and validates a `background-apps.toml` document.
pub fn parse_background_apps_toml(
    toml_str: &str,
    source_name: &str,
) -> EasyResult<BackgroundAppsConfig> {
    let config: BackgroundAppsConfig =
        toml::from_str(toml_str).map_err(|err| EasyError::RuleParse {
            source_name: source_name.to_string(),
            message: err.to_string(),
        })?;
    validate_background_apps(&config, source_name)?;
    Ok(config)
}

/// Validates schema version and uniqueness of background app rules.
pub fn validate_background_apps(
    config: &BackgroundAppsConfig,
    source_name: &str,
) -> EasyResult<()> {
    if config.version != 1 {
        return Err(EasyError::RuleValidation {
            source_name: source_name.to_string(),
            message: format!("unsupported background-apps version {}", config.version),
        });
    }

    let mut seen_ids = BTreeSet::new();
    for app in &config.apps {
        let trimmed_id = app.id.trim();
        if trimmed_id.is_empty() {
            return Err(EasyError::RuleValidation {
                source_name: source_name.to_string(),
                message: "background app rule id cannot be empty".to_string(),
            });
        }
        if !seen_ids.insert(trimmed_id.to_string()) {
            return Err(EasyError::RuleValidation {
                source_name: source_name.to_string(),
                message: format!("duplicate background app id '{}'", trimmed_id),
            });
        }
        if app.executables.is_empty() {
            return Err(EasyError::RuleValidation {
                source_name: source_name.to_string(),
                message: format!(
                    "background app '{}' must specify at least one executable",
                    trimmed_id
                ),
            });
        }
    }

    Ok(())
}

/// Parses and validates the embedded default `rules/ai-signatures.toml`.
pub fn load_embedded_ai_signatures() -> EasyResult<AiSignaturesConfig> {
    parse_ai_signatures_toml(
        DEFAULT_AI_SIGNATURES_TOML,
        "embedded:rules/ai-signatures.toml",
    )
}

/// Parses and validates the embedded default `rules/background-apps.toml`.
pub fn load_embedded_background_apps() -> EasyResult<BackgroundAppsConfig> {
    parse_background_apps_toml(
        DEFAULT_BACKGROUND_APPS_TOML,
        "embedded:rules/background-apps.toml",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_ai_signatures_contain_all_required_rules() {
        let cfg = load_embedded_ai_signatures().unwrap();
        assert_eq!(cfg.version, 1);

        let expected_ids = [
            "claude-code",
            "codex-cli",
            "orca",
            "antigravity",
            "vscode-cursor",
            "mcp-server",
            "lsp-server",
            "node-runtime",
            "bun-runtime",
            "python-runtime",
            "cargo-runtime",
            "vite-esbuild",
        ];

        for expected in expected_ids {
            let found = cfg
                .signatures
                .iter()
                .find(|s| s.id == expected)
                .unwrap_or_else(|| panic!("missing signature {}", expected));
            assert!((90..=120).contains(&found.grace_period_secs));
        }
    }

    #[test]
    fn forbids_ai_classification_from_generic_executable_alone() {
        let cfg = load_embedded_ai_signatures().unwrap();
        let plain_node = ProcessFingerprintContext {
            exe_name: "node.exe".to_string(),
            exe_path: Some(r"C:\Program Files\nodejs\node.exe".to_string()),
            command_line: Some("node.exe server.js --port 3000".to_string()),
            ..Default::default()
        };

        for rule in &cfg.signatures {
            assert!(
                evaluate_ai_signature_match(rule, &plain_node).is_none(),
                "rule '{}' must not match plain node.exe without corroboration",
                rule.id
            );
        }

        // Corroborated claude-code signal matches cleanly and penalizes degraded PEB without blocking.
        let claude_rule = cfg
            .signatures
            .iter()
            .find(|s| s.id == "claude-code")
            .unwrap();
        let claude_ctx = ProcessFingerprintContext {
            exe_name: "node.exe".to_string(),
            exe_path: Some(r"C:\Program Files\nodejs\node.exe".to_string()),
            env_keys: vec!["CLAUDECODE".to_string()],
            peb_read_degraded: true,
            ..Default::default()
        };
        let attribution = evaluate_ai_signature_match(claude_rule, &claude_ctx).unwrap();
        assert_eq!(attribution.tool_id, "claude-code");
        assert!(attribution.confidence_score < claude_rule.confidence_weight);
    }

    #[test]
    fn validation_rejects_generic_rule_without_combined_signals() {
        let invalid_toml = r#"
version = 1
[[signature]]
id = "bad-generic"
display_name = "Bad"
category = "ai_agent"
executables = ["node.exe"]
requires_combined_signals = false
grace_period_secs = 90
confidence_weight = 0.9
"#;
        assert!(parse_ai_signatures_toml(invalid_toml, "test").is_err());
    }

    #[test]
    fn embedded_background_apps_and_immutable_system_allowlist() {
        let bg = load_embedded_background_apps().unwrap();
        assert_eq!(bg.version, 1);

        for required in [
            "steam",
            "epic-games",
            "discord",
            "slack",
            "teams",
            "spotify",
            "onedrive",
            "dropbox",
            "notion",
            "figma",
            "adobe-ipc",
            "widgets",
            "phone-link",
        ] {
            assert!(bg.apps.iter().any(|a| a.id == required));
        }

        // Even if an override clears [system_allowlist], hardcoded protection remains unbreakable.
        let emptied = BackgroundAppsConfig {
            version: 1,
            system_allowlist: SystemAllowlistConfig {
                protected_executables: vec!["my-custom-guard.exe".to_string()],
                protected_path_prefixes: vec![r"D:\ProtectedCustom".to_string()],
            },
            apps: Vec::new(),
        };
        let allowlist = immutable_system_allowlist(&emptied).with_self_pid(Some(9999));

        assert!(allowlist.is_protected(4, None, "System", None).is_some());
        assert!(allowlist
            .is_protected(512, Some(0), "custom-svc.exe", None)
            .is_some());
        assert!(allowlist
            .is_protected(800, Some(1), "lsass.exe", None)
            .is_some());
        assert!(allowlist
            .is_protected(801, Some(1), "EasyLocalhost.exe", None)
            .is_some());
        assert!(allowlist
            .is_protected(802, Some(1), "COM.DOCKER.BACKEND.EXE", None)
            .is_some());
        assert!(allowlist
            .is_protected(803, Some(1), "relay", Some(Path::new("wslrelay.exe")))
            .is_some());
        assert!(allowlist
            .is_protected(9999, Some(1), "other.exe", None)
            .is_some());
        assert!(allowlist
            .is_protected(
                1200,
                Some(1),
                "tool.exe",
                Some(Path::new(r"C:\Windows\System32\tool.exe"))
            )
            .is_some());
        // Additive custom entries are also enforced.
        assert!(allowlist
            .is_protected(1201, Some(1), "my-custom-guard.exe", None)
            .is_some());
        assert!(allowlist
            .is_protected(
                1202,
                Some(1),
                "tool.exe",
                Some(Path::new(r"D:\ProtectedCustom\bin\tool.exe"))
            )
            .is_some());
        // Normal user dev server in Session 1 is NOT protected.
        assert!(allowlist
            .is_protected(
                2222,
                Some(1),
                "node.exe",
                Some(Path::new(r"C:\Users\dev\app\node.exe"))
            )
            .is_none());
    }
}
