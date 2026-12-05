use easy_core::{
    DefaultRuleLoader, HookCompatibility, RuleLoader, SessionTool, SystemClock,
};
use easy_monitor::build_baseline_snapshot;
use easy_windows::platform_capability;

#[test]
fn workspace_crates_wire_cleanly_end_to_end() {
    let loader = DefaultRuleLoader::embedded_only();
    let ai = loader.load_ai_signatures().unwrap();
    let bg = loader.load_background_apps().unwrap();
    let allowlist = loader.immutable_allowlist().unwrap();

    assert_eq!(ai.signatures.len(), 12);
    assert_eq!(bg.apps.len(), 13);
    assert!(allowlist
        .is_protected(4, None, "System", None)
        .is_some());

    let clock = SystemClock::new();
    let snapshot = build_baseline_snapshot(&clock);
    assert!(snapshot
        .hooks
        .iter()
        .any(|h| h.tool == SessionTool::ClaudeCode
            && h.compatibility == HookCompatibility::NativeVerified));

    let cap = platform_capability();
    assert!(!cap.target_os.is_empty());
}
