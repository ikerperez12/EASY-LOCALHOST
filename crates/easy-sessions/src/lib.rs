#![forbid(unsafe_code)]
#![deny(unused_must_use)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! AI coding session lifecycle tracking, hook registration, and orphan detection.

use easy_core::{HookStatus, SessionTool};

/// Builds the default hook compatibility status entries for supported AI coding tools.
pub fn default_hook_matrix() -> Vec<HookStatus> {
    let tools = [
        SessionTool::ClaudeCode,
        SessionTool::CodexCli,
        SessionTool::Orca,
        SessionTool::Antigravity,
        SessionTool::VsCodeCursor,
    ];

    tools
        .into_iter()
        .map(|tool| {
            let compatibility = tool.default_hook_compatibility();
            HookStatus {
                tool,
                compatibility,
                installed: false,
                hook_path: None,
                last_heartbeat: None,
                detail: "not configured".to_string(),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use easy_core::HookCompatibility;

    use super::*;

    #[test]
    fn hook_matrix_distinguishes_native_and_wrap_only_tools() {
        let matrix = default_hook_matrix();
        assert_eq!(matrix.len(), 5);
        assert_eq!(matrix[0].compatibility, HookCompatibility::NativeVerified);
        assert_eq!(matrix[2].compatibility, HookCompatibility::WrapOrPassiveOnly);
    }
}
