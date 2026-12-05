#![forbid(unsafe_code)]
#![deny(unused_must_use)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Framework-agnostic UI presentation state and summary adapters.
//!
//! Concrete desktop GUI toolkit bindings will be integrated once ADR-001
//! finalizes the rendering crate selection.

use easy_core::{summarize_port_chips, AppState, PortStatus, UiMode};

/// Framework-agnostic compact header/footer summary derived from [`AppState`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiViewSummary {
    pub active_port_count: usize,
    pub total_port_count: usize,
    pub refresh_button_label: &'static str,
    pub refresh_status_label: &'static str,
    pub mode: UiMode,
    pub top_chips: Vec<String>,
}

/// Computes a presentation summary without mutating or expanding collapsed user groups.
pub fn summarize_app_state(state: &AppState) -> UiViewSummary {
    let active_port_count = state
        .ports
        .iter()
        .filter(|p| p.status == PortStatus::Active)
        .count();

    UiViewSummary {
        active_port_count,
        total_port_count: state.ports.len(),
        refresh_button_label: state.refresh_button_text(),
        refresh_status_label: state.refresh_status_text(),
        mode: state.ui_mode,
        top_chips: summarize_port_chips(&state.ports, 3),
    }
}

#[cfg(test)]
mod tests {
    use easy_core::{PortInfo, ProcessIdentity};

    use super::*;

    #[test]
    fn summarize_app_state_counts_active_ports_and_limits_chips() {
        let mut state = AppState::default();
        let id = ProcessIdentity::new(12, 100).unwrap();
        state.ports = vec![
            PortInfo::new(3000, id, "node.exe", PortStatus::Active),
            PortInfo::new(5173, id, "node.exe", PortStatus::Active),
            PortInfo::new(5432, id, "postgres.exe", PortStatus::Listening),
            PortInfo::new(8000, id, "python.exe", PortStatus::Active),
        ];

        let summary = summarize_app_state(&state);
        assert_eq!(summary.active_port_count, 3);
        assert_eq!(summary.total_port_count, 4);
        assert_eq!(summary.top_chips, vec![":3000", ":5173", ":5432"]);
        assert_eq!(summary.refresh_button_label, "Refresh: Auto");
    }
}
