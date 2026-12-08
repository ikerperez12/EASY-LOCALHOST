use std::path::{Path, PathBuf};

use crate::actions::{find_chrome, validate_local_folder_target, validate_loopback_browser_url};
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

#[test]
fn browser_prefers_the_first_installed_chrome() {
    let root = tempfile::tempdir().unwrap();
    let system = root.path().join("Program Files");
    let system_x86 = root.path().join("Program Files (x86)");
    let user = root.path().join("LocalAppData");
    let roots = [system, system_x86.clone(), user.clone()];

    assert_eq!(find_chrome(roots.clone()), None);

    let chrome = |root: PathBuf| {
        let exe = root.join(r"Google\Chrome\Application\chrome.exe");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::File::create(&exe).unwrap();
        exe
    };
    let user_chrome = chrome(user);
    assert_eq!(
        std::fs::canonicalize(find_chrome(roots.clone()).unwrap()).unwrap(),
        std::fs::canonicalize(user_chrome).unwrap()
    );
    let system_chrome = chrome(system_x86);
    assert_eq!(
        std::fs::canonicalize(find_chrome(roots).unwrap()).unwrap(),
        std::fs::canonicalize(system_chrome).unwrap()
    );
}

#[test]
fn folder_action_accepts_local_files_and_rejects_special_path_syntax() {
    let fixture = tempfile::tempdir().unwrap();
    let folder = fixture.path().join("Proyecto ñ local");
    std::fs::create_dir(&folder).unwrap();
    let file = folder.join("index.html");
    std::fs::File::create(&file).unwrap();
    let expected = std::fs::canonicalize(&folder).unwrap();
    for path in [&file, &folder] {
        assert_eq!(
            std::fs::canonicalize(validate_local_folder_target(path).unwrap()).unwrap(),
            expected
        );
    }

    let alias = fixture.path().join("alias");
    match std::os::windows::fs::symlink_dir(&folder, &alias) {
        Ok(()) => assert!(validate_local_folder_target(&alias.join("index.html")).is_err()),
        Err(err) if err.raw_os_error() == Some(1314) => (),
        Err(err) => panic!("failed to create a directory-link fixture: {err}"),
    }

    for path in [
        r"proyecto\relativo",
        r"C:proyecto",
        r"\raiz-sin-unidad",
        r"\\example.invalid\share",
        r"\\?\UNC\example.invalid\share",
        r"\\?\C:\proyecto",
        r"\\.\pipe\example",
        r"C:\proyecto\..\otro",
        r"C:\proyecto\archivo:flujo",
        r"C:\proyecto\NUL.txt",
        r"C:\proyecto\COM¹.txt",
    ] {
        assert!(
            validate_local_folder_target(Path::new(path)).is_err(),
            "{path}"
        );
    }
}
