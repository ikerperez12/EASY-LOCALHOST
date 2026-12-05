use std::env;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::errors::{EasyError, EasyResult};
use crate::identity::{ProcessIdentity, SessionId};
use crate::models::{MemoryCleanupLevel, SessionLifecycleState, SessionSource, SessionTool};

/// Retention and rotation policy for local JSONL audit logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditConfig {
    pub max_file_bytes: u64,
    pub max_rotated_files: usize,
    pub retention_days: u32,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: 5 * 1024 * 1024,
            max_rotated_files: 5,
            retention_days: 14,
        }
    }
}

/// Structured audit event persisted for mutating or policy-blocked actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action_type", rename_all = "snake_case")]
pub enum AuditAction {
    PortClosed {
        identity: ProcessIdentity,
        port: Option<u16>,
        process_name: String,
        outcome: String,
    },
    ProcessTreeClosed {
        root: ProcessIdentity,
        terminated_count: usize,
        attributed_private_bytes_before: u64,
    },
    SessionStarted {
        session_id: SessionId,
        tool: SessionTool,
        source: SessionSource,
    },
    SessionEnded {
        session_id: SessionId,
        state: SessionLifecycleState,
    },
    CleanupExecuted {
        session_id: Option<SessionId>,
        level: MemoryCleanupLevel,
        attributed_private_bytes_before: u64,
        system_available_delta_bytes: i64,
        system_commit_delta_bytes: i64,
    },
    SmartTrimApplied {
        target_count: usize,
        trimmed_count: usize,
        working_set_delta_bytes: i64,
    },
    ProtectedProcessBlocked {
        pid: u32,
        process_name: String,
        reason: String,
    },
    RuleReloaded {
        source: String,
    },
}

/// Single JSONL audit log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: DateTime<Utc>,
    pub session_id: Option<SessionId>,
    pub action: AuditAction,
    pub outcome: String,
    pub detail: Option<String>,
}

impl AuditEntry {
    /// Returns a privacy-sanitized clone suitable for disk persistence.
    pub fn sanitized(&self) -> Self {
        Self {
            timestamp: self.timestamp,
            session_id: self.session_id.clone(),
            action: self.action.clone(),
            outcome: sanitize_command_line(&self.outcome),
            detail: self.detail.as_deref().map(sanitize_command_line),
        }
    }
}

/// JSONL audit logger supporting secret sanitization, size-based rotation, and age pruning.
#[derive(Debug, Clone)]
pub struct AuditLogger {
    log_path: PathBuf,
    config: AuditConfig,
}

impl AuditLogger {
    /// Creates an `AuditLogger` using default rotation and retention policy.
    pub fn new(log_path: impl Into<PathBuf>) -> Self {
        Self::with_config(log_path, AuditConfig::default())
    }

    /// Creates an `AuditLogger` with explicit rotation and retention settings.
    pub fn with_config(log_path: impl Into<PathBuf>, config: AuditConfig) -> Self {
        Self {
            log_path: log_path.into(),
            config,
        }
    }

    /// Resolves the default user-local JSONL audit file path under `%LOCALAPPDATA%`.
    pub fn default_local_app_data() -> EasyResult<Self> {
        let base_dir = env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .or_else(|| env::var_os("USERPROFILE").map(|p| PathBuf::from(p).join("AppData\\Local")))
            .unwrap_or_else(env::temp_dir);

        let log_path = base_dir
            .join("EasyLocalhost")
            .join("audit")
            .join("audit.jsonl");

        Ok(Self::new(log_path))
    }

    /// Returns the active audit log file path.
    pub fn log_path(&self) -> &Path {
        &self.log_path
    }

    /// Returns the configured retention and rotation settings.
    pub fn config(&self) -> AuditConfig {
        self.config
    }

    /// Sanitizes and appends an audit entry as a compact JSON line, rotating when needed.
    pub fn record(&self, entry: &AuditEntry) -> EasyResult<()> {
        if let Some(parent) = self.log_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|source| EasyError::AuditIo {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }

        self.prune_expired_rotated_files()?;

        let sanitized = entry.sanitized();
        let mut line = serde_json::to_string(&sanitized).map_err(|source| {
            EasyError::Serialization {
                context: "serializing AuditEntry".to_string(),
                source,
            }
        })?;
        line.push('\n');

        self.rotate_if_needed(line.len() as u64)?;

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)
            .map_err(|source| EasyError::AuditIo {
                path: self.log_path.clone(),
                source,
            })?;

        file.write_all(line.as_bytes())
            .map_err(|source| EasyError::AuditIo {
                path: self.log_path.clone(),
                source,
            })?;

        file.flush().map_err(|source| EasyError::AuditIo {
            path: self.log_path.clone(),
            source,
        })?;

        Ok(())
    }

    /// Reads all valid entries from the active JSONL file (`Vec::new()` if absent).
    pub fn read_entries(&self) -> EasyResult<Vec<AuditEntry>> {
        if !self.log_path.exists() {
            return Ok(Vec::new());
        }

        let file = OpenOptions::new()
            .read(true)
            .open(&self.log_path)
            .map_err(|source| EasyError::AuditIo {
                path: self.log_path.clone(),
                source,
            })?;

        let reader = BufReader::new(file);
        let mut entries = Vec::new();
        for line_result in reader.lines() {
            let line = line_result.map_err(|source| EasyError::AuditIo {
                path: self.log_path.clone(),
                source,
            })?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed: AuditEntry =
                serde_json::from_str(trimmed).map_err(|source| EasyError::Serialization {
                    context: format!("parsing AuditEntry from '{}'", self.log_path.display()),
                    source,
                })?;
            entries.push(parsed);
        }

        Ok(entries)
    }

    fn rotated_path(&self, index: usize) -> PathBuf {
        let file_name = self
            .log_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("audit");
        let ext = self
            .log_path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("jsonl");
        let rotated_name = format!("{}.{}.{}", file_name, index, ext);
        match self.log_path.parent() {
            Some(parent) => parent.join(rotated_name),
            None => PathBuf::from(rotated_name),
        }
    }

    fn rotate_if_needed(&self, incoming_bytes: u64) -> EasyResult<()> {
        if self.config.max_file_bytes == 0 || !self.log_path.exists() {
            return Ok(());
        }

        let current_len = fs::metadata(&self.log_path)
            .map_err(|source| EasyError::AuditIo {
                path: self.log_path.clone(),
                source,
            })?
            .len();

        if current_len.saturating_add(incoming_bytes) <= self.config.max_file_bytes {
            return Ok(());
        }

        if self.config.max_rotated_files == 0 {
            fs::remove_file(&self.log_path).map_err(|source| EasyError::AuditIo {
                path: self.log_path.clone(),
                source,
            })?;
            return Ok(());
        }

        let oldest = self.rotated_path(self.config.max_rotated_files);
        if oldest.exists() {
            fs::remove_file(&oldest).map_err(|source| EasyError::AuditIo {
                path: oldest,
                source,
            })?;
        }

        for idx in (1..self.config.max_rotated_files).rev() {
            let src = self.rotated_path(idx);
            let dst = self.rotated_path(idx + 1);
            if src.exists() {
                fs::rename(&src, &dst).map_err(|source| EasyError::AuditIo { path: src, source })?;
            }
        }

        let first_rotated = self.rotated_path(1);
        fs::rename(&self.log_path, &first_rotated).map_err(|source| EasyError::AuditIo {
            path: self.log_path.clone(),
            source,
        })?;

        Ok(())
    }

    fn prune_expired_rotated_files(&self) -> EasyResult<()> {
        if self.config.retention_days == 0 {
            return Ok(());
        }
        let max_age = Duration::from_secs(u64::from(self.config.retention_days) * 86_400);
        let now = SystemTime::now();

        for idx in 1..=self.config.max_rotated_files {
            let path = self.rotated_path(idx);
            if !path.exists() {
                continue;
            }
            let modified = fs::metadata(&path)
                .and_then(|meta| meta.modified())
                .map_err(|source| EasyError::AuditIo {
                    path: path.clone(),
                    source,
                })?;

            if let Ok(age) = now.duration_since(modified) {
                if age > max_age {
                    fs::remove_file(&path).map_err(|source| EasyError::AuditIo {
                        path,
                        source,
                    })?;
                }
            }
        }

        Ok(())
    }
}

const SECRET_CLI_FLAGS: &[&str] = &[
    "--api-key",
    "--apikey",
    "--api_key",
    "--token",
    "--access-token",
    "--access_token",
    "--refresh-token",
    "--refresh_token",
    "--auth-token",
    "--auth_token",
    "--id-token",
    "--secret",
    "--client-secret",
    "--client_secret",
    "--password",
    "--passwd",
    "--private-key",
    "--private_key",
    "--bearer",
    "--pat",
];

const SECRET_ENV_KEYWORDS: &[&str] = &[
    "API_KEY",
    "APIKEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "BEARER",
    "AUTH_HEADER",
];

/// Strips API keys, bearer tokens, secret CLI flags, secret env vars, and URL credentials
/// from a command line or log detail string before persistence.
pub fn sanitize_command_line(cmd: &str) -> String {
    let tokens = split_preserving_quotes(cmd);
    if tokens.is_empty() {
        return String::new();
    }

    let mut sanitized = Vec::with_capacity(tokens.len());
    let mut redact_next = false;
    let mut saw_bearer_prefix = false;

    for raw_token in tokens {
        if redact_next {
            sanitized.push("[REDACTED]".to_string());
            redact_next = false;
            saw_bearer_prefix = false;
            continue;
        }

        if saw_bearer_prefix {
            sanitized.push("[REDACTED]".to_string());
            saw_bearer_prefix = false;
            continue;
        }

        let unquoted = strip_outer_quotes(&raw_token);
        let lower = unquoted.to_ascii_lowercase();

        if lower == "bearer" {
            sanitized.push(raw_token);
            saw_bearer_prefix = true;
            continue;
        }

        if let Some((flag_part, _eq_val)) = unquoted.split_once('=') {
            let flag_lower = flag_part.to_ascii_lowercase();
            if is_secret_cli_flag(&flag_lower) || is_secret_env_key(flag_part) {
                sanitized.push(format!("{}=[REDACTED]", flag_part));
                continue;
            }
        }

        if is_secret_cli_flag(&lower) {
            sanitized.push(raw_token);
            redact_next = true;
            continue;
        }

        let candidate = redact_embedded_bearer(&redact_url_credentials(&raw_token));
        sanitized.push(candidate);
    }

    sanitized.join(" ")
}

fn redact_embedded_bearer(token: &str) -> String {
    let lower = token.to_ascii_lowercase();
    let Some(idx) = lower.find("bearer ") else {
        return token.to_string();
    };
    let secret_start = idx + "bearer ".len();
    let rest = &token[secret_start..];
    let secret_trimmed_start = rest.len() - rest.trim_start().len();
    let actual_start = secret_start + secret_trimmed_start;
    if actual_start >= token.len() {
        return token.to_string();
    }
    let tail = &token[actual_start..];
    let secret_end_rel = tail
        .find(|ch: char| ch.is_whitespace() || ch == '"' || ch == '\'')
        .unwrap_or(tail.len());
    if secret_end_rel == 0 {
        return token.to_string();
    }
    format!(
        "{}[REDACTED]{}",
        &token[..actual_start],
        &token[actual_start + secret_end_rel..]
    )
}

fn is_secret_cli_flag(flag_lower: &str) -> bool {
    SECRET_CLI_FLAGS.contains(&flag_lower)
}

fn is_secret_env_key(key: &str) -> bool {
    if key.starts_with('-') {
        return false;
    }
    let upper = key.trim().to_ascii_uppercase();
    SECRET_ENV_KEYWORDS.iter().any(|kw| upper.contains(kw))
}

fn strip_outer_quotes(token: &str) -> &str {
    if token.len() >= 2
        && ((token.starts_with('"') && token.ends_with('"'))
            || (token.starts_with('\'') && token.ends_with('\'')))
    {
        &token[1..token.len() - 1]
    } else {
        token
    }
}

fn split_preserving_quotes(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote_char: Option<char> = None;

    for ch in input.chars() {
        match quote_char {
            Some(q) => {
                current.push(ch);
                if ch == q {
                    quote_char = None;
                }
            }
            None => {
                if ch.is_whitespace() {
                    if !current.is_empty() {
                        tokens.push(std::mem::take(&mut current));
                    }
                } else {
                    if ch == '"' || ch == '\'' {
                        quote_char = Some(ch);
                    }
                    current.push(ch);
                }
            }
        }
    }

    if !current.is_empty() {
        tokens.push(current);
    }

    tokens
}

fn redact_url_credentials(token: &str) -> String {
    let Some(scheme_idx) = token.find("://") else {
        return token.to_string();
    };
    let authority_start = scheme_idx + 3;
    let rest = &token[authority_start..];
    let authority_end_rel = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end_rel];

    let Some(at_rel) = authority.rfind('@') else {
        return token.to_string();
    };

    let prefix = &token[..authority_start];
    let host_and_tail = &token[authority_start + at_rel + 1..];
    format!("{}[REDACTED]@{}", prefix, host_and_tail)
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn sanitize_command_line_strips_secrets_while_preserving_safe_flags() {
        let raw = r#"node.exe cli.js --port 3000 --api-key=sk-live-123 --token secret_abc -p 5173 OPENAI_API_KEY=sk-999 -H "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9" https://alice:s3cr3t@api.example.com/v1?x=1"#;
        let clean = sanitize_command_line(raw);

        assert!(!clean.contains("sk-live-123"));
        assert!(!clean.contains("secret_abc"));
        assert!(!clean.contains("sk-999"));
        assert!(!clean.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!clean.contains("alice:s3cr3t"));

        assert!(clean.contains("--port 3000"));
        assert!(clean.contains("-p 5173"));
        assert!(clean.contains("--api-key=[REDACTED]"));
        assert!(clean.contains("--token [REDACTED]"));
        assert!(clean.contains("OPENAI_API_KEY=[REDACTED]"));
        assert!(clean.contains("Bearer [REDACTED]"));
        assert!(clean.contains("https://[REDACTED]@api.example.com/v1?x=1"));
    }

    #[test]
    fn audit_logger_sanitizes_rotates_and_reads_jsonl() {
        let tmp = TempDir::new().unwrap();
        let log_path = tmp.path().join("audit.jsonl");
        let cfg = AuditConfig {
            max_file_bytes: 220,
            max_rotated_files: 2,
            retention_days: 7,
        };
        let logger = AuditLogger::with_config(&log_path, cfg);

        for idx in 0..4 {
            let entry = AuditEntry {
                timestamp: Utc::now(),
                session_id: Some(SessionId::parse("sess-01").unwrap()),
                action: AuditAction::PortClosed {
                    identity: ProcessIdentity::new(100 + idx, 5000).unwrap(),
                    port: Some(3000 + idx as u16),
                    process_name: "node.exe".to_string(),
                    outcome: "closed".to_string(),
                },
                outcome: "ok".to_string(),
                detail: Some("cmd --api-key supersecret".to_string()),
            };
            logger.record(&entry).unwrap();
        }

        let current_entries = logger.read_entries().unwrap();
        assert!(!current_entries.is_empty());
        for entry in current_entries {
            let detail = entry.detail.unwrap_or_default();
            assert!(!detail.contains("supersecret"));
            assert!(detail.contains("[REDACTED]"));
        }
        assert!(tmp.path().join("audit.1.jsonl").exists());
    }
}
