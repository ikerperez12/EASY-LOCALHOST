use std::path::PathBuf;

use crate::actions::validate_loopback_browser_url;
use crate::config::{AppPaths, AppSettings};
use crate::{parse_cli_args, CliMode};

#[test]
fn parses_smoke_mode_and_explicit_rules_directory() {
    let options = parse_cli_args(
        [
            "EasyLocalhost",
            "--smoke-headless",
            "--rules-dir",
            "custom rules",
        ]
        .map(str::to_owned),
    )
    .unwrap();
    assert_eq!(options.mode, CliMode::SmokeHeadless);
    assert_eq!(options.rules_dir, Some(PathBuf::from("custom rules")));
}

#[test]
fn settings_round_trip_under_an_isolated_data_root() {
    let root = tempfile::tempdir().unwrap();
    let paths = AppPaths::from_root(root.path());
    paths.ensure_directories().unwrap();
    let settings = AppSettings {
        refresh_mode: easy_core::RefreshMode::Manual,
        ..AppSettings::default()
    };
    settings.save(&paths.config_path).unwrap();
    assert_eq!(
        AppSettings::load_or_default(&paths.config_path).refresh_mode,
        easy_core::RefreshMode::Manual
    );
}

#[test]
fn application_paths_prioritize_explicit_rules_and_allow_isolated_hook_tests() {
    let root = tempfile::tempdir().unwrap();
    let explicit = root.path().join("custom-rules");
    let home = root.path().join("home");
    let paths = AppPaths::from_root(root.path())
        .with_explicit_rules_dir(Some(explicit.clone()))
        .with_user_home_override(Some(home.clone()));
    assert_eq!(paths.user_home_override, Some(home));
    assert_eq!(
        paths.build_rule_loader().search_dirs()[..2],
        [explicit, paths.app_data_rules_dir]
    );
}

#[test]
fn browser_targets_use_loopback_and_require_a_nonzero_port() {
    assert_eq!(
        validate_loopback_browser_url(5173).unwrap(),
        "http://localhost:5173"
    );
    assert!(validate_loopback_browser_url(0).is_err());
}
