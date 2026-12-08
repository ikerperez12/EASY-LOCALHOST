use std::{path::Path, sync::Arc};

use easy_core::{PortInfo, PortStatus, ProcessIdentity, UiCommand};
use easy_ui::{views::localhost, UiCommandSink, UiPresentationState};
use egui::{vec2, OutputCommand};
use egui_kittest::Harness;
use kittest::{NodeT as _, Queryable as _};

#[test]
fn localhost_ui_preserves_legacy_navigation_and_emits_safe_actions() {
    let identity = ProcessIdentity::new(2468, 43210).unwrap();
    let mut port = PortInfo::new(5173, identity, "node.exe", PortStatus::Listening);
    port.project_root = r"C:\dev\fixture".into();
    port.project_name = "Demo fixture".into();

    let mut state = UiPresentationState::default();
    let mut snapshot = (*state.snapshot).clone();
    snapshot.ports.push(port);
    state.ingest_snapshot(Arc::new(snapshot), true);

    let (sink, mut commands, _extended) = UiCommandSink::channel_pair();
    let mut harness = Harness::builder()
        .with_size(vec2(540.0, 620.0))
        .build_ui_state(|ui, state| localhost::show(ui, state, &sink), state);

    assert!(harness.state().app_state.expanded_groups.is_empty());
    harness.get_by_label("Expand").click();
    harness.run();
    assert_eq!(harness.state().app_state.expanded_groups.len(), 1);
    assert!(matches!(
        commands.try_recv().unwrap(),
        UiCommand::ExpandAllGroups
    ));

    harness.get_by_label("Open").click();
    harness.run();
    assert!(matches!(
        commands.try_recv().unwrap(),
        UiCommand::OpenInBrowser { port: 5173 }
    ));

    harness.get_by_label("Copy").click();
    harness.step();
    assert!(harness
        .output()
        .platform_output
        .commands
        .iter()
        .any(|command| {
            matches!(command, OutputCommand::CopyText(text) if text == "http://localhost:5173")
        }));
    assert_eq!(
        harness.state().status_message,
        "Copied http://localhost:5173"
    );

    harness.get_by_label("Close").click();
    harness.run();
    assert!(
        matches!(commands.try_recv().unwrap(), UiCommand::PreviewCloseProcess { identity: actual } if actual == identity)
    );
    assert!(harness.state().close_preview_modal.is_some());
    assert!(commands.try_recv().is_err());

    harness.get_by_label("Collapse").click();
    harness.run();
    assert!(harness.state().app_state.expanded_groups.is_empty());
    assert!(matches!(
        commands.try_recv().unwrap(),
        UiCommand::CollapseAllGroups
    ));

    harness.get_by_label("Folder").click();
    harness.run();
    assert!(
        matches!(commands.try_recv().unwrap(), UiCommand::OpenProjectFolder { path } if path == Path::new(r"C:\dev\fixture"))
    );
}

#[test]
fn shared_port_owner_with_docker_lookup_disabled_cannot_be_closed_from_localhost() {
    let identity = ProcessIdentity::new(2468, 43210).unwrap();
    let mut port = PortInfo::new(
        5173,
        identity,
        "com.docker.backend.exe",
        PortStatus::Listening,
    );
    port.cwd = r"C:\dev\unrelated".into();

    let mut state = UiPresentationState::default();
    let mut snapshot = (*state.snapshot).clone();
    snapshot.ports.push(port);
    state.ingest_snapshot(Arc::new(snapshot), true);

    let (sink, mut commands, _extended) = UiCommandSink::channel_pair();
    let mut harness = Harness::builder()
        .with_size(vec2(540.0, 620.0))
        .build_ui_state(|ui, state| localhost::show(ui, state, &sink), state);

    assert!(harness.state().port_groups[0].path.is_empty());
    harness.get_by_label("Expand").click();
    harness.run();
    assert!(matches!(
        commands.try_recv().unwrap(),
        UiCommand::ExpandAllGroups
    ));

    let close = harness.get_by_label("Close");
    assert!(close.accesskit_node().is_disabled());
    close.click();
    harness.run();
    assert!(harness.state().close_preview_modal.is_none());
    assert!(commands.try_recv().is_err());
}

#[test]
fn narrow_group_keeps_port_chips_clear_of_folder_button() {
    let identity = ProcessIdentity::new(2468, 43210).unwrap();
    let mut state = UiPresentationState::default();
    let mut snapshot = (*state.snapshot).clone();
    for port_number in [49766, 49767, 49768] {
        let mut port = PortInfo::new(port_number, identity, "node.exe", PortStatus::Listening);
        port.project_root =
            r"C:\Users\developer\Documents\workspaces\fixture-project-with-a-long-name".into();
        port.project_name = "Long local workspace".into();
        snapshot.ports.push(port);
    }
    state.ingest_snapshot(Arc::new(snapshot), true);
    state.app_state.last_scan_time = Some(chrono::Utc::now());

    let (sink, _, _) = UiCommandSink::channel_pair();
    let harness = Harness::builder()
        .with_size(vec2(460.0, 575.0))
        .build_ui_state(|ui, state| localhost::show(ui, state, &sink), state);
    let folder = harness
        .get_by_label("Folder")
        .accesskit_node()
        .bounding_box()
        .unwrap();
    let summary_text = harness.state().localhost_summary_text();
    let summary = harness
        .get_by_label(summary_text.as_str())
        .accesskit_node()
        .bounding_box()
        .unwrap();
    let expand = harness
        .get_by_label("Expand")
        .accesskit_node()
        .bounding_box()
        .unwrap();
    assert!(summary.x1 <= expand.x0 || summary.y1 <= expand.y0);
    for chip in [":49766", ":49767", ":49768"] {
        let bounds = harness
            .get_by_label(chip)
            .accesskit_node()
            .bounding_box()
            .unwrap();
        assert!(
            bounds.x1 + 8.0 < folder.x0,
            "{chip} label {bounds:?} overlaps Folder {folder:?}"
        );
    }
}
