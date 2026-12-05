use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::errors::{EasyError, EasyResult};

/// Anti-PID-reuse process identifier combining OS PID and exact process creation time.
///
/// On Windows, `creation_time` represents the FILETIME 100-nanosecond tick count
/// from `GetProcessTimes`. Destructive actions MUST verify `is_verified()` and
/// revalidate `(pid, creation_time)` immediately prior to terminating a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub creation_time: u64,
}

impl ProcessIdentity {
    /// Creates a verified process identity requiring both a non-zero PID and creation timestamp.
    pub fn new(pid: u32, creation_time: u64) -> EasyResult<Self> {
        if pid == 0 {
            return Err(EasyError::InvalidIdentity {
                reason: "pid must be greater than 0".to_string(),
            });
        }
        if creation_time == 0 {
            return Err(EasyError::InvalidIdentity {
                reason: "creation_time must be non-zero to guard against PID reuse".to_string(),
            });
        }
        Ok(Self { pid, creation_time })
    }

    /// Creates a read-only fallback identity when creation time could not be queried (e.g., AccessDenied).
    pub fn unverified_pid(pid: u32) -> EasyResult<Self> {
        if pid == 0 {
            return Err(EasyError::InvalidIdentity {
                reason: "pid must be greater than 0".to_string(),
            });
        }
        Ok(Self {
            pid,
            creation_time: 0,
        })
    }

    /// Returns `true` when both PID and creation time are present.
    pub fn is_verified(&self) -> bool {
        self.pid > 0 && self.creation_time > 0
    }

    /// Ensures this identity is safe to use for process mutation or termination.
    pub fn validate_for_mutation(&self) -> EasyResult<()> {
        if self.pid == 0 {
            return Err(EasyError::InvalidIdentity {
                reason: "cannot mutate pid 0".to_string(),
            });
        }
        if self.creation_time == 0 {
            return Err(EasyError::InvalidIdentity {
                reason: "cannot mutate process without verified creation_time".to_string(),
            });
        }
        Ok(())
    }

    /// Verifies that a live `(pid, creation_time)` observation matches this exact instance.
    pub fn matches_live(&self, pid: u32, live_creation_time: u64) -> bool {
        self.is_verified() && self.pid == pid && self.creation_time == live_creation_time
    }
}

impl fmt::Display for ProcessIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "pid={}@{}", self.pid, self.creation_time)
    }
}

/// Validated AI session identifier safe for filenames, Job names, and audit logs.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SessionId(String);

impl SessionId {
    /// Generates a fresh random UUID v4 session identifier.
    pub fn new_v4() -> Self {
        Self(Uuid::new_v4().to_string())
    }

    /// Validates an existing session identifier string (`1..=128` ASCII `[A-Za-z0-9_-]`).
    pub fn parse(raw: impl AsRef<str>) -> EasyResult<Self> {
        let value = raw.as_ref();
        if value.is_empty() {
            return Err(EasyError::InvalidSessionId {
                value: String::new(),
                reason: "session id cannot be empty".to_string(),
            });
        }
        if value.len() > 128 {
            return Err(EasyError::InvalidSessionId {
                value: value.to_string(),
                reason: "session id exceeds 128 characters".to_string(),
            });
        }
        if !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        {
            return Err(EasyError::InvalidSessionId {
                value: value.to_string(),
                reason: "only ASCII alphanumeric, '-', and '_' characters are allowed".to_string(),
            });
        }
        Ok(Self(value.to_string()))
    }

    /// Returns the underlying validated string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<SessionId> for String {
    fn from(value: SessionId) -> Self {
        value.0
    }
}

impl TryFrom<String> for SessionId {
    type Error = EasyError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(value)
    }
}

impl FromStr for SessionId {
    type Err = EasyError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_identity_rejects_zero_pid_or_creation_time() {
        assert!(ProcessIdentity::new(0, 100).is_err());
        assert!(ProcessIdentity::new(42, 0).is_err());
        let valid = ProcessIdentity::new(42, 99_999).unwrap();
        assert!(valid.is_verified());
        assert!(valid.validate_for_mutation().is_ok());
    }

    #[test]
    fn unverified_identity_cannot_mutate_or_match_live() {
        assert!(ProcessIdentity::unverified_pid(0).is_err());
        let fallback = ProcessIdentity::unverified_pid(1234).unwrap();
        assert!(!fallback.is_verified());
        assert!(fallback.validate_for_mutation().is_err());
        assert!(!fallback.matches_live(1234, 0));
        assert!(!fallback.matches_live(1234, 555));
    }

    #[test]
    fn process_identity_detects_pid_reuse_via_creation_time() {
        let original = ProcessIdentity::new(5000, 1_000_000).unwrap();
        assert!(original.matches_live(5000, 1_000_000));
        assert!(!original.matches_live(5000, 2_000_000));
        assert!(!original.matches_live(5001, 1_000_000));
    }

    #[test]
    fn session_id_validation_rejects_path_traversal_and_whitespace() {
        assert!(SessionId::parse("").is_err());
        assert!(SessionId::parse("../escape").is_err());
        assert!(SessionId::parse("sess/123").is_err());
        assert!(SessionId::parse("sess 123").is_err());
        assert!(SessionId::parse(&"a".repeat(129)).is_err());

        let parsed = SessionId::parse("claude_session-01").unwrap();
        assert_eq!(parsed.as_str(), "claude_session-01");
        let generated = SessionId::new_v4();
        assert!(SessionId::parse(generated.as_str()).is_ok());
    }
}
