use std::fs;
use std::path::Path;

use chrono::{DateTime, Duration, TimeZone, Utc};
use tempfile::TempDir;

use easy_core::{
    Clock, ClosePhase, ClosePlan, ClosePreviewItem, CloseStepOutcome, CloseStepResult,
    DefaultRuleLoader, GracefulCloseMethod, ProcessIdentity, RuleLoader, TreeCloseResult,
};

struct FixedClock {
    now: DateTime<Utc>,
    tick: u64,
}

impl Clock for FixedClock {
    fn now_utc(&self) -> DateTime<Utc> {
        self.now
    }

    fn monotonic_ms(&self) -> u64 {
        self.tick
    }
}

#[test]
fn default_rule_loader_merges_disk_override_without_weakening_allowlist() {
    let dir = TempDir::new().unwrap();
    let custom_bg = r#"
version = 1

[system_allowlist]
protected_executables = ["custom-critical.exe"]
protected_path_prefixes = []

[[app]]
id = "custom-app"
display_name = "Custom App"
category = "utility"
executables = ["custom.exe"]
default_level = "identified"
warning_hint = "Test hint"
min_ram_mb = 25
graceful_close = true
"#;
    fs::write(dir.path().join("background-apps.toml"), custom_bg).unwrap();

    let loader = DefaultRuleLoader::with_override_dir(dir.path());
    let ai = loader.load_ai_signatures().unwrap();
    assert_eq!(ai.signatures.len(), 12);

    let bg = loader.load_background_apps().unwrap();
    assert_eq!(bg.apps.len(), 1);
    assert_eq!(bg.apps[0].id, "custom-app");

    let allowlist = loader.immutable_allowlist().unwrap();
    assert!(allowlist
        .is_protected(100, Some(1), "lsass.exe", None)
        .is_some());
    assert!(allowlist
        .is_protected(101, Some(1), "custom-critical.exe", None)
        .is_some());
    assert!(allowlist
        .is_protected(
            102,
            Some(1),
            "helper.exe",
            Some(Path::new(r"C:\Windows\System32\helper.exe"))
        )
        .is_some());
}

#[test]
fn close_plan_and_tree_close_result_model_non_recursive_termination() {
    let root = ProcessIdentity::new(1000, 50_000).unwrap();
    let child = ProcessIdentity::new(1001, 50_100).unwrap();
    let protected_child = ProcessIdentity::new(1002, 50_200).unwrap();

    let plan = ClosePlan::new(
        root,
        vec![
            ClosePreviewItem {
                identity: root,
                parent_pid: None,
                depth: 0,
                name: "claude.exe".to_string(),
                role: "session_root".to_string(),
                protected: false,
                protection_reason: None,
                graceful_method: GracefulCloseMethod::JobObjectTerminate,
                private_bytes: 120_000_000,
                ports: vec![],
            },
            ClosePreviewItem {
                identity: child,
                parent_pid: Some(1000),
                depth: 1,
                name: "node.exe".to_string(),
                role: "dev_server".to_string(),
                protected: false,
                protection_reason: None,
                graceful_method: GracefulCloseMethod::WmClose,
                private_bytes: 250_000_000,
                ports: vec![3000],
            },
            ClosePreviewItem {
                identity: protected_child,
                parent_pid: Some(1000),
                depth: 1,
                name: "conhost.exe".to_string(),
                role: "protected_console".to_string(),
                protected: true,
                protection_reason: Some("immutable system allowlist".to_string()),
                graceful_method: GracefulCloseMethod::None,
                private_bytes: 5_000_000,
                ports: vec![],
            },
        ],
    );

    assert_eq!(plan.graceful_wait_ms, 2_000);
    assert!(plan.second_survivor_pass);
    assert_eq!(plan.attributed_private_bytes_before, 370_000_000);

    let result = TreeCloseResult {
        root,
        steps: vec![
            CloseStepOutcome {
                identity: root,
                phase: ClosePhase::ForcedRootToChildPass,
                graceful_attempted: GracefulCloseMethod::JobObjectTerminate,
                result: CloseStepResult::ForceTerminated,
                win32_error: Some(0),
                exit_code: Some(1),
            },
            CloseStepOutcome {
                identity: child,
                phase: ClosePhase::SecondSurvivorPass,
                graceful_attempted: GracefulCloseMethod::WmClose,
                result: CloseStepResult::ForceTerminated,
                win32_error: Some(0),
                exit_code: Some(1),
            },
        ],
        revalidated_nodes: 2,
        terminated_count: 2,
        already_exited_count: 0,
        skipped_count: 1,
        failed_count: 0,
        survivor_pass_ran: true,
        attributed_private_bytes_before: plan.attributed_private_bytes_before,
    };
    assert_eq!(result.terminated_count, 2);
    assert!(result.survivor_pass_ran);
}

#[test]
fn fixed_clock_supports_deterministic_time_queries() {
    let base = Utc.with_ymd_and_hms(2026, 12, 5, 12, 0, 0).unwrap();
    let clock = FixedClock {
        now: base + Duration::seconds(45),
        tick: 45_000,
    };
    assert_eq!(clock.now_utc(), base + Duration::seconds(45));
    assert_eq!(clock.monotonic_ms(), 45_000);
}
