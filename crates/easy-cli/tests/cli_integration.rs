use std::fs;
use std::io::Write;
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Instant;

use tempfile::TempDir;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_easy-localhost")
}

fn run_cli_isolated(root: &Path, args: &[&str], stdin_data: Option<&str>) -> Output {
    let local_app_data = root.join("localappdata");
    let user_profile = root.join("home");
    fs::create_dir_all(&local_app_data).unwrap();
    fs::create_dir_all(&user_profile).unwrap();

    let mut cmd = Command::new(cli_bin());
    cmd.args(args)
        .env("LOCALAPPDATA", &local_app_data)
        .env("USERPROFILE", &user_profile)
        .env_remove("EASY_LOCALHOST_RULES_DIR")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd.spawn().expect("failed to spawn easy-localhost.exe");
    if let Some(input) = stdin_data {
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input.as_bytes()).unwrap();
        }
    }

    child.wait_with_output().expect("failed waiting for CLI")
}

#[test]
fn binary_version_rules_and_doctor_json() {
    let tmp = TempDir::new().unwrap();

    let ver = run_cli_isolated(tmp.path(), &["version"], None);
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).contains("easy-localhost 4."));

    let rules = run_cli_isolated(tmp.path(), &["rules"], None);
    assert!(rules.status.success());
    let rules_out = String::from_utf8_lossy(&rules.stdout);
    assert!(rules_out.contains("ai_signatures=12"));
    assert!(rules_out.contains("background_apps=13"));

    let doc = run_cli_isolated(tmp.path(), &["doctor", "--json"], None);
    assert!(
        doc.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&doc.stderr)
    );
    let doc_json: serde_json::Value = serde_json::from_slice(&doc.stdout).unwrap();
    assert_eq!(doc_json["healthy"], true);
    assert_eq!(doc_json["platform"]["win32_adapter_ready"], true);
    assert_eq!(doc_json["rules"]["ai_signatures_valid"], true);
    assert_eq!(doc_json["rules"]["background_apps_valid"], true);
    assert_eq!(doc_json["allowlist_integrity"]["intact"], true);
    assert_eq!(doc_json["hooks"]["matrix"].as_array().unwrap().len(), 5);
}

#[test]
fn binary_status_projects_scan_and_processes_tree_work_live() {
    let tmp = TempDir::new().unwrap();

    // Bind a real loopback listener in our test process so `projects scan` finds at least this port.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let local_port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 256];
                let _ = std::io::Read::read(&mut stream, &mut buf);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            }
        }
    });

    let scan = run_cli_isolated(tmp.path(), &["projects", "scan", "--json"], None);
    assert!(
        scan.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let scan_json: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
    let found = scan_json["ports"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["port"] == local_port)
        .expect("live test port must appear in `projects scan`");
    assert_eq!(found["probe"]["tcp_available"], true);
    assert_eq!(found["probe"]["app_status"], "healthy");

    let status = run_cli_isolated(tmp.path(), &["status", "--json"], None);
    assert!(status.status.success());
    let status_json: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert!(
        status_json["system_memory"]["total_physical_bytes"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(status_json.get("hooks").is_some());

    let tree = run_cli_isolated(
        tmp.path(),
        &["processes", "tree", "--orphans", "--json"],
        None,
    );
    assert!(tree.status.success());
    let tree_json: serde_json::Value = serde_json::from_slice(&tree.stdout).unwrap();
    assert_eq!(tree_json["orphans_only"], true);
    assert!(tree_json["total_processes"].as_u64().unwrap() > 0);

    let _ = TcpListener::bind("127.0.0.1:0");
    drop(server);
}

#[test]
fn binary_hook_start_stop_stdin_privacy_and_install_repo_guard() {
    let tmp = TempDir::new().unwrap();

    // 1. Fast hook start/stop via stdin JSON with secret prompt/transcript fields.
    let start_json = serde_json::json!({
        "hook_event_name": "SessionStart",
        "session_id": "cli-e2e-hook-01",
        "cwd": tmp.path(),
        "prompt": "SECRET_PROMPT_MUST_BE_IGNORED",
        "transcript_path": "C:\\nonexistent\\secret_transcript.jsonl",
        "messages": [{"role": "user", "content": "secret"}]
    })
    .to_string();

    let t0 = Instant::now();
    let start = run_cli_isolated(
        tmp.path(),
        &["hook", "start", "--tool", "claude", "--pid", "999999"],
        Some(&start_json),
    );
    let _spawn_elapsed = t0.elapsed();
    assert!(
        start.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&start.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&start.stdout).unwrap(),
        serde_json::json!({})
    );

    let inspect = run_cli_isolated(
        tmp.path(),
        &["sessions", "inspect", "cli-e2e-hook-01", "--json"],
        None,
    );
    assert!(inspect.status.success());
    let inspect_str = String::from_utf8_lossy(&inspect.stdout);
    assert!(inspect_str.contains("cli-e2e-hook-01"));
    assert!(!inspect_str.contains("SECRET_PROMPT_MUST_BE_IGNORED"));
    assert!(!inspect_str.contains("secret_transcript.jsonl"));

    let stop = run_cli_isolated(
        tmp.path(),
        &["hook", "stop", "--tool", "claude"],
        Some(r#"{"hook_event_name":"SessionEnd","session_id":"cli-e2e-hook-01"}"#),
    );
    assert!(stop.status.success());

    let list = run_cli_isolated(tmp.path(), &["sessions", "list", "--json"], None);
    assert!(list.status.success());
    let list_json: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_json["sessions"][0]["state"], "closed_cleanly");

    // 2. Hook install refuses Orca/Antigravity, enforces repo guard, and supports dry-run.
    let orca = run_cli_isolated(
        tmp.path(),
        &["hook", "install", "--tool", "orca", "--dry-run"],
        None,
    );
    assert!(!orca.status.success());

    let dry = run_cli_isolated(
        tmp.path(),
        &["hook", "install", "--tool", "claude", "--dry-run"],
        None,
    );
    assert!(dry.status.success());
    assert!(String::from_utf8_lossy(&dry.stdout).contains("SessionStart"));

    let repo = tmp.path().join("my-repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    let repo_settings = repo.join(".claude").join("settings.json");
    let blocked = run_cli_isolated(
        tmp.path(),
        &[
            "hook",
            "install",
            "--tool",
            "claude",
            "--target",
            &repo_settings.to_string_lossy(),
        ],
        None,
    );
    assert!(!blocked.status.success());
    assert!(!repo_settings.exists());

    let verify = run_cli_isolated(tmp.path(), &["hook", "verify", "--json"], None);
    assert!(verify.status.success());
    let verify_json: serde_json::Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(verify_json["all_ok"], true);
}

#[test]
fn binary_reap_reset_dry_run_safety_gates_and_wrap_execution() {
    let tmp = TempDir::new().unwrap();

    // Destructive commands without --yes MUST fail safely.
    let reap_refused = run_cli_isolated(tmp.path(), &["reap"], None);
    assert!(!reap_refused.status.success());

    let reset_refused = run_cli_isolated(tmp.path(), &["reset"], None);
    assert!(!reset_refused.status.success());

    // reset --dry-run --json MUST include all 3 Errata #10 metrics.
    let reset_dry = run_cli_isolated(
        tmp.path(),
        &[
            "reset",
            "--dry-run",
            "--include-apps",
            "--trim",
            "--level2-experimental",
            "--json",
        ],
        None,
    );
    assert!(
        reset_dry.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&reset_dry.stderr)
    );
    let reset_json: serde_json::Value = serde_json::from_slice(&reset_dry.stdout).unwrap();
    assert_eq!(reset_json["dry_run"], true);
    assert!(reset_json["memory_metrics"]
        .get("attributed_private_bytes_before")
        .is_some());
    assert!(reset_json["memory_metrics"]
        .get("system_available_delta_bytes")
        .is_some());
    assert!(reset_json["memory_metrics"]
        .get("system_commit_delta_bytes")
        .is_some());

    // Safe `wrap` execution on `cmd /c exit 0` and forwarding non-zero exit code `7`.
    let wrap_ok = run_cli_isolated(
        tmp.path(),
        &[
            "wrap",
            "--tool",
            "orca",
            "--session-id",
            "wrap-e2e-ok",
            "--",
            "cmd",
            "/c",
            "exit",
            "0",
        ],
        None,
    );
    assert!(
        wrap_ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&wrap_ok.stderr)
    );

    let inspect_wrap = run_cli_isolated(
        tmp.path(),
        &["sessions", "inspect", "wrap-e2e-ok", "--json"],
        None,
    );
    assert!(inspect_wrap.status.success());
    let wrap_json: serde_json::Value = serde_json::from_slice(&inspect_wrap.stdout).unwrap();
    assert_eq!(wrap_json["session"]["tool"], "orca");
    assert_eq!(wrap_json["session"]["source"], "wrap_job");
    assert_eq!(wrap_json["session"]["state"], "closed_cleanly");

    let wrap_rc = run_cli_isolated(
        tmp.path(),
        &[
            "wrap",
            "--tool",
            "custom",
            "--session-id",
            "wrap-e2e-rc7",
            "--",
            "cmd",
            "/c",
            "exit",
            "7",
        ],
        None,
    );
    assert_eq!(wrap_rc.status.code(), Some(7));
}
