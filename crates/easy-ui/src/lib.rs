#![forbid(unsafe_code)]
#![deny(unused_must_use)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Native Graphite/Lime desktop GUI (`eframe` / `egui`), system tray controller,
//! and pure presentation state for EASY-LOCALHOST v4.
//!
//! Architecture invariant: this crate executes ZERO Win32 process scans, disk walks,
//! or network probing on the GUI thread. It consumes `Arc<SystemSnapshot>` via
//! non-blocking channels and emits typed [`easy_core::UiCommand`] / [`ExtendedUiAction`]
//! messages while keeping steady-state idle repaint at 0 Hz.

pub mod app;
pub mod error;
pub mod state;
pub mod theme;
pub mod tray;
pub mod views;

use easy_core::{summarize_port_chips, AppState, PortStatus, UiMode};

pub use app::{default_native_options, run_desktop_ui, EasyLocalhostUiApp};
pub use error::{UiError, UiResult};
pub use state::{
    background_level_badge, build_close_plan_from_tree, build_port_groups,
    build_post_session_cleanup_preview, derive_group_path, derive_group_title, format_bytes_binary,
    format_localhost_summary_bar, format_relative_age, format_signed_bytes_delta,
    format_three_metric_summary, forward_snapshot_repaints, graceful_method_label,
    hook_compatibility_badge, human_confidence_label, is_port_in_active_session,
    orphan_state_badge, port_health_badge, session_source_label, session_state_badge,
    session_tool_label, truncate_path, ActiveView, BadgeStyle, CleanupDryRunItem,
    CleanupDryRunPreview, CleanupWizardSelection, ClosePreviewModalState, ExtendedUiAction,
    HookDiffPreview, HookVerifyReport, PortGroupViewModel, PortRowViewModel, SnapshotReceiver,
    ThreeMetricMemorySummary, UiCommandSink, UiPresentationState, UiUpdateEvent, WindowLayoutMode,
};
pub use tray::{
    resolve_menu_action, resolve_tray_icon_action, TrayAction, TrayController, TrayMenuIds,
};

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
    use std::path::PathBuf;
    use std::sync::Arc;

    use chrono::{Duration, Utc};
    use easy_core::{
        AiAttribution, AiSession, AppHealthStatus, AuditAction, AuditEntry, BackgroundAppEntry,
        BackgroundAppLevel, CleanupOutcome, GracefulCloseMethod, HealthStatus, HookCompatibility,
        HookStatus, HttpProbeMethod, HttpResponseKind, ListenerOrigin, OrphanCandidate,
        OrphanState, PortHealthProbe, PortInfo, ProcessIdentity, ProcessMemoryMetrics, ProcessNode,
        ProjectConfidence, ProjectMatch, RefreshMode, SessionId, SessionLifecycleState,
        SessionSource, SessionTool, SystemMemoryMetrics, SystemSnapshot, UiCommand,
    };
    use tokio::sync::watch;
    use tray_icon::menu::MenuId;
    use tray_icon::{MouseButton, MouseButtonState, TrayIconEvent, TrayIconId};

    use super::*;

    fn sample_system_memory() -> SystemMemoryMetrics {
        SystemMemoryMetrics {
            total_physical_bytes: 32 * 1024 * 1024 * 1024,
            available_physical_bytes: 12 * 1024 * 1024 * 1024,
            memory_load_percent: 62,
            commit_total_bytes: 20 * 1024 * 1024 * 1024,
            commit_limit_bytes: 40 * 1024 * 1024 * 1024,
            pagefile_total_bytes: 8 * 1024 * 1024 * 1024,
            pagefile_available_bytes: 6 * 1024 * 1024 * 1024,
            captured_at: Utc::now(),
        }
    }

    fn empty_snapshot() -> SystemSnapshot {
        SystemSnapshot {
            captured_at: Utc::now(),
            ports: Vec::new(),
            sessions: Vec::new(),
            orphans: Vec::new(),
            background_apps: Vec::new(),
            system_memory: sample_system_memory(),
            hooks: Vec::new(),
            scan_elapsed_ms: 14,
        }
    }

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

    #[test]
    fn theme_tokens_and_embedded_icon_match_v3_specification() {
        assert_eq!(theme::CANVAS_HEX, "#000000");
        assert_eq!(theme::SURFACE_HEX, "#0C0F12");
        assert_eq!(theme::SURFACE_ELEVATED_HEX, "#13181E");
        assert_eq!(theme::SURFACE_CARD_HEX, "#171D24");
        assert_eq!(theme::SURFACE_ROW_HEX, "#1C232B");
        assert_eq!(theme::SURFACE_ROW_ALT_HEX, "#181F27");
        assert_eq!(theme::SURFACE_TINT_HEX, "#202833");
        assert_eq!(theme::BORDER_HEX, "#2A333D");
        assert_eq!(theme::BORDER_STRONG_HEX, "#3A4652");
        assert_eq!(theme::TEXT_HEX, "#F3F6F8");
        assert_eq!(theme::TEXT_SOFT_HEX, "#A6B1BC");
        assert_eq!(theme::TEXT_MUTED_HEX, "#7D8996");
        assert_eq!(theme::ACCENT_HEX, "#C7F36B");
        assert_eq!(theme::ACCENT_HOVER_HEX, "#D9FF90");
        assert_eq!(theme::ACCENT_DEEP_HEX, "#253116");
        assert_eq!(theme::WARNING_HEX, "#D6A85F");
        assert_eq!(theme::WARNING_DEEP_HEX, "#2C2417");
        assert_eq!(theme::DANGER_HEX, "#D96B5F");
        assert_eq!(theme::DANGER_DEEP_HEX, "#2C1918");
        assert_eq!(theme::UNKNOWN_HEX, "#5D6873");
        assert_eq!(theme::UNKNOWN_DEEP_HEX, "#161C22");

        let icon = theme::decode_embedded_icon().unwrap();
        assert!(icon.width > 0 && icon.height > 0);
        assert_eq!(icon.rgba.len(), (icon.width * icon.height * 4) as usize);

        let egui_icon = theme::embedded_egui_icon_data().unwrap();
        assert_eq!(egui_icon.width, icon.width);

        let dock = theme::compute_top_right_position(
            egui::Vec2::new(1920.0, 1080.0),
            theme::DEFAULT_COMPACT_SIZE,
        );
        assert_eq!(dock, egui::Pos2::new(1920.0 - 540.0 - 18.0, 18.0));
    }

    #[test]
    fn collapsed_by_default_and_three_chip_summarization_preserved_across_snapshots() {
        let id = ProcessIdentity::new(100, 1000).unwrap();
        let make_port = |port: u16, root: &str, name: &str, status: PortStatus| {
            let mut p = PortInfo::new(port, id, "node.exe", status);
            p.project_root = root.to_string();
            p.project_name = name.to_string();
            p
        };

        let mut snap1 = empty_snapshot();
        snap1.ports = vec![
            make_port(8765, r"C:\dev\alpha", "alpha", PortStatus::Listening),
            make_port(3000, r"C:\dev\alpha", "alpha", PortStatus::Active),
            make_port(5173, r"C:\dev\alpha", "alpha", PortStatus::Active),
            make_port(8000, r"C:\dev\alpha", "alpha", PortStatus::Active),
        ];

        let mut state = UiPresentationState::new(Arc::new(snap1));
        assert_eq!(state.port_groups.len(), 1);
        assert!(state.app_state.expanded_groups.is_empty());
        assert_eq!(state.port_groups[0].chips, vec![":3000", ":5173", ":8000"]);
        assert_eq!(state.port_groups[0].active_count, 3);
        assert_eq!(
            state.localhost_summary_text(),
            "1 folders | 4 localhost | 3 active | 14 ms"
        );

        let unchanged_groups = state.port_groups.as_ptr();
        let mut next_scan = (*state.snapshot).clone();
        next_scan.captured_at += chrono::Duration::seconds(7);
        let next_scan_time = next_scan.captured_at;
        state.ingest_snapshot(Arc::new(next_scan), true);
        assert_eq!(state.port_groups.as_ptr(), unchanged_groups);
        assert_eq!(state.app_state.last_scan_time, Some(next_scan_time));

        state.apply_update_event(UiUpdateEvent::DesktopPreferencesLoaded {
            refresh_mode: easy_core::RefreshMode::Manual,
            ui_mode: UiMode::Technical,
            always_on_top: false,
        });
        assert_eq!(state.app_state.refresh_mode, easy_core::RefreshMode::Manual);
        assert_eq!(state.app_state.ui_mode, UiMode::Technical);
        assert!(!state.app_state.always_on_top);

        let (sink, mut cmd_rx, _) = UiCommandSink::channel_pair();
        let alpha_key = state.port_groups[0].key.clone();
        state.toggle_group_expanded(&alpha_key, &sink);
        assert!(state.app_state.expanded_groups.contains(&alpha_key));
        assert!(matches!(
            cmd_rx.try_recv().unwrap(),
            UiCommand::ToggleGroupExpanded { expanded: true, .. }
        ));

        // New group discovered in next snapshot MUST remain collapsed while alpha stays expanded.
        let mut snap2 = empty_snapshot();
        snap2.ports = vec![
            make_port(3000, r"C:\dev\alpha", "alpha", PortStatus::Active),
            make_port(4000, r"C:\dev\beta", "beta", PortStatus::Active),
        ];
        state.ingest_snapshot(Arc::new(snap2), true);
        assert!(state.app_state.expanded_groups.contains(&alpha_key));
        assert!(!state.app_state.expanded_groups.contains(r"c:\dev\beta"));

        state.expand_all_groups(&sink);
        assert_eq!(state.app_state.expanded_groups.len(), 2);
        state.collapse_all_groups(&sink);
        assert!(state.app_state.expanded_groups.is_empty());
    }

    #[test]
    fn localhost_badges_origin_chips_monorepo_and_sanitized_human_technical_models() {
        let id = ProcessIdentity::new(501, 2000).unwrap();

        assert_eq!(
            port_health_badge(HealthStatus::HttpOk(200), PortStatus::Active).label,
            "HTTP OK"
        );
        assert_eq!(
            port_health_badge(HealthStatus::HttpError(500), PortStatus::Active).label,
            "HTTP Error"
        );
        assert_eq!(
            port_health_badge(HealthStatus::TcpOpenNonHttp, PortStatus::Listening).label,
            "TCP No-HTTP"
        );
        assert_eq!(
            port_health_badge(HealthStatus::NoResponseTimeout, PortStatus::Zombie).label,
            "Sin respuesta"
        );

        let mut wsl_port = PortInfo::new(3000, id, "wslrelay.exe", PortStatus::Active);
        wsl_port.origin = ListenerOrigin::Wsl2Relay;
        wsl_port.apply_health_probe(PortHealthProbe {
            tcp_available: true,
            http_response: HttpResponseKind::Success {
                status_code: 200,
                method: HttpProbeMethod::GetFallback,
            },
            app_status: AppHealthStatus::Healthy,
            fallback_used: true,
        });
        wsl_port.command_line =
            Some("node.exe cli.js --api-key=secret-key --token tok_123".to_string());

        let mut docker_port =
            PortInfo::new(5432, id, "com.docker.backend.exe", PortStatus::Listening);
        docker_port.origin = ListenerOrigin::DockerContainer {
            container_name: Some("pg-dev".to_string()),
            compose_project: Some("nexoip-stack".to_string()),
        };
        docker_port.apply_project_match(ProjectMatch {
            project_name: "nexoip".to_string(),
            project_root: PathBuf::from(r"C:\dev\nexoip"),
            monorepo_package: Some("@nexoip/api".to_string()),
            confidence: ProjectConfidence::High,
            evidence: Vec::new(),
        });

        let groups = build_port_groups(&[docker_port, wsl_port]);
        assert_eq!(groups.len(), 2);

        let nexoip_group = groups.iter().find(|g| g.title == "nexoip").unwrap();
        assert_eq!(nexoip_group.monorepo_packages, vec!["@nexoip/api"]);
        assert!(nexoip_group
            .origin_summary_chips
            .contains(&"Docker".to_string()));
        assert!(nexoip_group
            .origin_summary_chips
            .contains(&"Compose: nexoip-stack".to_string()));

        let wsl_group = groups.iter().find(|g| g.title == "wslrelay.exe").unwrap();
        let wsl_row = &wsl_group.rows[0];
        assert_eq!(wsl_row.origin_chips, vec!["WSL2"]);
        assert!(wsl_row.http_label.contains("GET fallback"));
        assert!(!wsl_row.sanitized_command.contains("secret-key"));
        assert!(!wsl_row.sanitized_command.contains("tok_123"));
        assert!(wsl_row.sanitized_command.contains("[REDACTED]"));
    }

    #[test]
    fn close_subtree_preview_captures_children_ports_and_protection_status() {
        let root_id = ProcessIdentity::new(100, 5000).unwrap();
        let child_id = ProcessIdentity::new(101, 5001).unwrap();
        let protected_id = ProcessIdentity::new(102, 5002).unwrap();

        let tree = ProcessNode {
            identity: root_id,
            parent_pid: Some(50),
            windows_session_id: Some(1),
            name: "node.exe".to_string(),
            exe_path: Some(PathBuf::from(r"C:\Program Files\nodejs\node.exe")),
            command_line: None,
            cwd: None,
            peb_read_degraded: false,
            has_top_level_hwnd: false,
            in_own_process_group: true,
            in_session_job: false,
            memory: ProcessMemoryMetrics {
                private_bytes: 120_000_000,
                ..Default::default()
            },
            children: vec![
                ProcessNode {
                    identity: child_id,
                    parent_pid: Some(100),
                    windows_session_id: Some(1),
                    name: "vite.exe".to_string(),
                    exe_path: None,
                    command_line: None,
                    cwd: None,
                    peb_read_degraded: false,
                    has_top_level_hwnd: true,
                    in_own_process_group: false,
                    in_session_job: false,
                    memory: ProcessMemoryMetrics {
                        private_bytes: 80_000_000,
                        ..Default::default()
                    },
                    children: Vec::new(),
                },
                ProcessNode {
                    identity: protected_id,
                    parent_pid: Some(100),
                    windows_session_id: Some(0),
                    name: "system-helper.exe".to_string(),
                    exe_path: None,
                    command_line: None,
                    cwd: None,
                    peb_read_degraded: false,
                    has_top_level_hwnd: false,
                    in_own_process_group: false,
                    in_session_job: false,
                    memory: ProcessMemoryMetrics {
                        private_bytes: 50_000_000,
                        ..Default::default()
                    },
                    children: Vec::new(),
                },
            ],
        };

        let ports = vec![PortInfo::new(
            5173,
            child_id,
            "vite.exe",
            PortStatus::Active,
        )];
        let plan = build_close_plan_from_tree(root_id, Some(&tree), &ports, "node.exe", 0);

        assert_eq!(plan.items.len(), 3);
        assert_eq!(
            plan.items[0].graceful_method,
            GracefulCloseMethod::CtrlBreakOwnGroup
        );
        assert_eq!(plan.items[1].depth, 1);
        assert_eq!(plan.items[1].ports, vec![5173]);
        assert_eq!(plan.items[1].graceful_method, GracefulCloseMethod::WmClose);
        assert!(plan.items[2].protected);
        // Protected process private bytes excluded from attributed total!
        assert_eq!(plan.attributed_private_bytes_before, 200_000_000);
    }

    #[test]
    fn post_session_cleanup_dry_run_enforces_conservative_defaults_and_protection() {
        let now = Utc::now();
        let confirmed_id = ProcessIdentity::new(201, 9001).unwrap();
        let suspected_id = ProcessIdentity::new(202, 9002).unwrap();
        let protected_id = ProcessIdentity::new(203, 9003).unwrap();
        let active_port_id = ProcessIdentity::new(204, 9004).unwrap();
        let forgotten_port_id = ProcessIdentity::new(205, 9005).unwrap();
        let bg_selected_id = ProcessIdentity::new(206, 9006).unwrap();
        let bg_identified_id = ProcessIdentity::new(207, 9007).unwrap();

        let active_session = AiSession {
            id: SessionId::parse("claude-live").unwrap(),
            tool: SessionTool::ClaudeCode,
            source: SessionSource::Hook,
            state: SessionLifecycleState::Active,
            root_identity: Some(active_port_id),
            job_object_name: None,
            workspace_root: Some(PathBuf::from(r"C:\dev\live")),
            started_at: now - Duration::minutes(10),
            ended_at: None,
            last_seen_at: now,
            tracked_children: Vec::new(),
            associated_ports: vec![3000],
        };

        let make_orphan = |id: ProcessIdentity, state: OrphanState, ram: u64| OrphanCandidate {
            identity: id,
            process_name: "node.exe".to_string(),
            exe_path: None,
            command_line: Some("node.exe worker.js".to_string()),
            state,
            reason: "session ended".to_string(),
            ram_bytes: ram,
            confidence: 0.92,
            peb_read_degraded: false,
            cpu_percent: Some(0.1),
            evidence: vec!["Hook Claude Code".to_string()],
            attribution: Some(AiAttribution {
                tool_id: "claude-code".to_string(),
                display_name: "Claude Code".to_string(),
                category: "ai_agent".to_string(),
                confidence_score: 0.92,
                reasons: vec!["Hook session end".to_string()],
                session_id: None,
            }),
            event_detected_at: now - Duration::minutes(3),
            grace_period_secs: 120,
        };

        let mut snap = empty_snapshot();
        snap.sessions = vec![active_session];
        snap.orphans = vec![
            make_orphan(confirmed_id, OrphanState::ConfirmedOrphan, 300_000_000),
            make_orphan(suspected_id, OrphanState::SuspectedOrphan, 150_000_000),
            make_orphan(protected_id, OrphanState::Protected, 500_000_000),
        ];
        snap.ports = vec![
            PortInfo::new(3000, active_port_id, "node.exe", PortStatus::Active),
            PortInfo::new(5173, forgotten_port_id, "vite.exe", PortStatus::Listening),
        ];
        snap.background_apps = vec![
            BackgroundAppEntry {
                rule_id: "discord".to_string(),
                display_name: "Discord".to_string(),
                category: "chat".to_string(),
                level: BackgroundAppLevel::Selected,
                processes: vec![bg_selected_id],
                total_private_bytes: 200_000_000,
                total_working_set_bytes: 250_000_000,
                warning_hint: "Voice disconnects".to_string(),
                graceful_close: true,
            },
            BackgroundAppEntry {
                rule_id: "spotify".to_string(),
                display_name: "Spotify".to_string(),
                category: "media".to_string(),
                level: BackgroundAppLevel::Identified,
                processes: vec![bg_identified_id],
                total_private_bytes: 100_000_000,
                total_working_set_bytes: 120_000_000,
                warning_hint: "Stops playback".to_string(),
                graceful_close: true,
            },
        ];

        let mut state = UiPresentationState::new(Arc::new(snap));
        assert!(!state.cleanup_selection.level2_experimental_enabled);
        assert_eq!(
            state
                .cleanup_selection
                .selected_orphans
                .get(&(confirmed_id.pid, confirmed_id.creation_time)),
            Some(&true)
        );
        assert_eq!(
            state
                .cleanup_selection
                .selected_orphans
                .get(&(suspected_id.pid, suspected_id.creation_time)),
            Some(&false)
        );
        assert_eq!(
            state
                .cleanup_selection
                .selected_orphans
                .get(&(protected_id.pid, protected_id.creation_time)),
            Some(&false)
        );
        assert_eq!(
            state.cleanup_selection.selected_bg_apps.get("discord"),
            Some(&true)
        );
        assert_eq!(
            state.cleanup_selection.selected_bg_apps.get("spotify"),
            Some(&false)
        );

        // User explicitly includes the forgotten port :5173, and attempts to force protected/active items.
        state.cleanup_selection.selected_ports.insert(
            (5173, forgotten_port_id.pid, forgotten_port_id.creation_time),
            true,
        );
        state.cleanup_selection.selected_ports.insert(
            (3000, active_port_id.pid, active_port_id.creation_time),
            true,
        );
        state
            .cleanup_selection
            .selected_orphans
            .insert((protected_id.pid, protected_id.creation_time), true);

        state.open_cleanup_dry_run_modal(now);
        let preview = state.cleanup_dry_run_modal.as_ref().unwrap();

        // Only confirmed orphan, forgotten port :5173, and selected Discord are executable (3 targets).
        assert_eq!(preview.executable_target_count, 3);
        // Protected orphan + active-session port are skipped and flagged.
        assert_eq!(preview.protected_skipped_count, 2);
        assert_eq!(preview.estimated_attributed_private_bytes, 500_000_000);

        let (sink, mut cmd_rx, _) = UiCommandSink::channel_pair();
        state.confirm_cleanup_execution(&sink);
        assert!(state.cleanup_dry_run_modal.is_none());
        match cmd_rx.try_recv().unwrap() {
            UiCommand::EndSessionCleanup { plan } => {
                assert_eq!(plan.orphans_block.candidates.len(), 2);
                assert_eq!(plan.background_apps_block.apps.len(), 1);
                assert_eq!(plan.background_apps_block.apps[0].rule_id, "discord");
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn three_metric_memory_summary_handles_negative_and_lagging_system_deltas_honestly() {
        let lagging = CleanupOutcome {
            attributed_private_bytes_before: 684 * 1024 * 1024,
            system_available_delta_bytes: -24 * 1024 * 1024,
            system_commit_delta_bytes: -720 * 1024 * 1024,
        };
        let summary = format_three_metric_summary(&lagging);
        assert_eq!(summary.attributed_private_value, "684.0 MB");
        assert_eq!(summary.available_ram_delta_value, "-24.0 MB");
        assert_eq!(summary.commit_charge_delta_value, "-720.0 MB");
        assert!(summary.system_note.contains("Commit Charge"));

        let positive = CleanupOutcome {
            attributed_private_bytes_before: 512 * 1024 * 1024,
            system_available_delta_bytes: 510 * 1024 * 1024,
            system_commit_delta_bytes: -600 * 1024 * 1024,
        };
        let pos_summary = format_three_metric_summary(&positive);
        assert_eq!(pos_summary.available_ram_delta_value, "+510.0 MB");
        assert_eq!(pos_summary.commit_charge_delta_value, "-600.0 MB");
        assert_eq!(format_signed_bytes_delta(0), "0 B");
    }

    #[test]
    fn ui_commands_watch_snapshot_receiver_audit_sanitization_and_tray_routing() {
        let mut snap = empty_snapshot();
        snap.hooks = vec![
            HookStatus {
                tool: SessionTool::ClaudeCode,
                compatibility: HookCompatibility::NativeVerified,
                installed: true,
                hook_path: None,
                last_heartbeat: None,
                detail: "verified".to_string(),
            },
            HookStatus {
                tool: SessionTool::Orca,
                compatibility: HookCompatibility::WrapOrPassiveOnly,
                installed: false,
                hook_path: None,
                last_heartbeat: None,
                detail: "wrap/passive".to_string(),
            },
        ];

        let (watch_tx, watch_rx) = watch::channel(Arc::new(snap));
        let mut receiver = SnapshotReceiver::new(watch_rx);
        assert!(receiver.take_if_changed().is_none());

        let mut next_snap = empty_snapshot();
        next_snap.scan_elapsed_ms = 22;
        watch_tx.send(Arc::new(next_snap)).unwrap();
        let arrived = receiver.take_if_changed().unwrap();
        assert_eq!(arrived.scan_elapsed_ms, 22);

        let mut state = UiPresentationState::new(arrived);
        let (sink, mut cmd_rx, mut ext_rx) = UiCommandSink::channel_pair();

        state.cycle_refresh_mode(&sink);
        assert_eq!(state.app_state.refresh_mode, RefreshMode::Fixed10s);
        assert!(matches!(
            cmd_rx.try_recv().unwrap(),
            UiCommand::SetRefreshMode {
                mode: RefreshMode::Fixed10s
            }
        ));

        state.toggle_ui_mode(&sink);
        assert_eq!(state.app_state.ui_mode, UiMode::Technical);
        assert!(matches!(
            cmd_rx.try_recv().unwrap(),
            UiCommand::SetUiMode {
                mode: UiMode::Technical
            }
        ));

        state.toggle_always_on_top(&sink);
        assert!(!state.app_state.always_on_top);
        assert!(matches!(
            cmd_rx.try_recv().unwrap(),
            UiCommand::ToggleAlwaysOnTop { enabled: false }
        ));

        state.dispatch_extended(&sink, ExtendedUiAction::ReloadRules);
        assert!(matches!(
            ext_rx.try_recv().unwrap(),
            ExtendedUiAction::ReloadRules
        ));

        // Audit log entries are sanitized on ingestion into UI state.
        state.apply_update_event(UiUpdateEvent::AuditEntriesLoaded(vec![AuditEntry {
            timestamp: Utc::now(),
            session_id: None,
            action: AuditAction::RuleReloaded {
                source: "rules".to_string(),
            },
            outcome: "ok".to_string(),
            detail: Some("node.exe --token super_secret_xyz".to_string()),
        }]));
        let stored_detail = state.audit_entries[0].detail.as_deref().unwrap();
        assert!(!stored_detail.contains("super_secret_xyz"));
        assert!(stored_detail.contains("[REDACTED]"));

        // Tray menu and icon event routing tests (no display required).
        let ids = TrayMenuIds {
            toggle_show_hide: MenuId::new("toggle"),
            refresh_now: MenuId::new("refresh"),
            open_cleanup: MenuId::new("cleanup"),
            quit: MenuId::new("quit"),
        };
        assert_eq!(
            resolve_menu_action(&ids, &ids.toggle_show_hide),
            Some(TrayAction::ToggleShowHide)
        );
        assert_eq!(
            resolve_menu_action(&ids, &ids.refresh_now),
            Some(TrayAction::RefreshNow)
        );
        assert_eq!(
            resolve_menu_action(&ids, &ids.open_cleanup),
            Some(TrayAction::OpenPostSessionCleanup)
        );
        assert_eq!(resolve_menu_action(&ids, &ids.quit), Some(TrayAction::Quit));
        assert_eq!(resolve_menu_action(&ids, &MenuId::new("unknown")), None);

        let left_click = TrayIconEvent::Click {
            id: TrayIconId::new("tray"),
            position: Default::default(),
            rect: Default::default(),
            button: MouseButton::Left,
            button_state: MouseButtonState::Up,
        };
        assert_eq!(
            resolve_tray_icon_action(&left_click),
            Some(TrayAction::ToggleShowHide)
        );

        let double_click = TrayIconEvent::DoubleClick {
            id: TrayIconId::new("tray"),
            position: Default::default(),
            rect: Default::default(),
            button: MouseButton::Left,
        };
        assert_eq!(
            resolve_tray_icon_action(&double_click),
            Some(TrayAction::ToggleShowHide)
        );

        // Disconnected sink reports error gracefully in footer status instead of panicking.
        let (closed_sink, rx, _) = UiCommandSink::channel_pair();
        drop(rx);
        state.request_refresh_now(&closed_sink);
        assert!(state.status_is_error);
        assert!(state.status_message.contains("channel closed"));
    }

    #[test]
    fn formatting_badges_and_close_preview_workflow_cover_human_and_technical_modes() {
        assert_eq!(
            truncate_path(r"C:\Users\dev\workspace\company\apps\web\src", 30),
            r"C:\Users\...\web\src"
        );
        assert_eq!(truncate_path(r"C:\dev\app", 40), r"C:\dev\app");

        assert_eq!(format_bytes_binary(512), "512 B");
        assert_eq!(format_bytes_binary(2048), "2 KB");
        assert_eq!(format_bytes_binary(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(format_bytes_binary(2 * 1024 * 1024 * 1024), "2.00 GB");

        assert_eq!(human_confidence_label(0.92), "Alta");
        assert_eq!(human_confidence_label(0.70), "Media");
        assert_eq!(human_confidence_label(0.40), "Baja");

        assert_eq!(
            session_state_badge(SessionLifecycleState::Active).label,
            "Activa"
        );
        assert_eq!(
            session_state_badge(SessionLifecycleState::ClosedCleanly).label,
            "Cerrada limpiamente"
        );
        assert_eq!(
            session_state_badge(SessionLifecycleState::UnconfirmedClose).label,
            "Cierre no confirmado"
        );
        assert_eq!(
            session_state_badge(SessionLifecycleState::HasPendingRemnants).label,
            "Con restos pendientes"
        );

        assert_eq!(
            orphan_state_badge(OrphanState::ConfirmedOrphan).label,
            "Cierre recomendado"
        );
        assert_eq!(
            orphan_state_badge(OrphanState::SuspectedOrphan).label,
            "Revisar"
        );
        assert_eq!(
            orphan_state_badge(OrphanState::Protected).label,
            "Protegido"
        );

        assert_eq!(
            hook_compatibility_badge(HookCompatibility::NativeVerified).label,
            "Nativo verificado"
        );
        assert_eq!(
            hook_compatibility_badge(HookCompatibility::WrapOrPassiveOnly).label,
            "Wrap / Pasivo"
        );
        assert_eq!(
            hook_compatibility_badge(HookCompatibility::CustomCliHook).label,
            "Hook CLI custom"
        );

        assert_eq!(
            background_level_badge(BackgroundAppLevel::Identified).label,
            "Identificada"
        );
        assert_eq!(
            background_level_badge(BackgroundAppLevel::Selected).label,
            "Seleccionada"
        );
        assert_eq!(
            background_level_badge(BackgroundAppLevel::Protected).label,
            "Protegida"
        );

        let now = Utc::now();
        assert_eq!(
            format_relative_age(now - Duration::seconds(25), now),
            "hace 25 s"
        );
        assert_eq!(
            format_relative_age(now - Duration::minutes(14), now),
            "hace 14 min"
        );
        assert_eq!(
            format_relative_age(now - Duration::hours(3), now),
            "hace 3 h"
        );

        // Close preview modal workflow: opens pending modal, updates from ClosePreviewReady, confirms CloseProcessTree.
        let target_id = ProcessIdentity::new(888, 7777).unwrap();
        let mut snap = empty_snapshot();
        snap.ports = vec![PortInfo::new(
            3000,
            target_id,
            "node.exe",
            PortStatus::Active,
        )];
        let mut state = UiPresentationState::new(Arc::new(snap));
        let (sink, mut cmd_rx, _) = UiCommandSink::channel_pair();

        state.open_close_preview_for_process(
            target_id,
            "node.exe",
            42_000_000,
            ":3000 — node.exe".to_string(),
            &sink,
        );
        assert!(
            state
                .close_preview_modal
                .as_ref()
                .unwrap()
                .awaiting_backend_tree
        );
        assert!(matches!(
            cmd_rx.try_recv().unwrap(),
            UiCommand::PreviewCloseProcess { identity } if identity == target_id
        ));

        let updated_plan = build_close_plan_from_tree(
            target_id,
            None,
            &state.snapshot.ports,
            "node.exe",
            64_000_000,
        );
        state.apply_update_event(UiUpdateEvent::ClosePreviewReady {
            plan: updated_plan,
            source_label: ":3000 — node.exe".to_string(),
        });
        assert!(
            !state
                .close_preview_modal
                .as_ref()
                .unwrap()
                .awaiting_backend_tree
        );

        state.confirm_close_preview(&sink);
        assert!(state.close_preview_modal.is_none());
        assert!(matches!(
            cmd_rx.try_recv().unwrap(),
            UiCommand::CloseProcessTree { plan } if plan.root == target_id && plan.attributed_private_bytes_before == 64_000_000
        ));
    }
}
