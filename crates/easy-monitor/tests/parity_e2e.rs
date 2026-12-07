#![forbid(unsafe_code)]

//! Behavioral E2E parity suite validating Easy Localhost v4.0 against the v3.0.4
//! Python baseline (`docs/parity-checklist-v3.0.4.md`, Milestone M4.1 + Errata #14).

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use easy_core::{
    immutable_system_allowlist, load_embedded_background_apps, merge_group_visibility_state,
    summarize_port_chips, AppHealthStatus, AppState, ClosePlan, ClosePreviewItem, CloseStepResult,
    EasyError, EasyResult, GracefulCloseMethod, HttpProbeMethod, HttpResponseKind, NetworkProvider,
    PortHealthProbe, PortInfo, PortStatus, ProcessIdentity, ProcessMemoryMetrics, ProcessNode,
    ProcessProvider, Protocol, RawListeningSocket, RawProcessInfo, RefreshMode, SocketAddressKind,
    SystemClock, TreeCloseResult,
};
use easy_localhost::{
    infer_working_directory, loopback_ip_for_socket, AsyncHealthChecker, HealthCheckerConfig,
    LocalhostPipeline, LocalhostScanner, ProjectResolver, DEFAULT_MAX_CACHE_ENTRIES,
    DEFAULT_MAX_TRAVERSAL_DEPTH,
};
use easy_windows::{WindowsNetworkProvider, WindowsProcessProvider};
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn repo_src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("src")
}

/// Runs a short Python verification snippet against `src/` with `PYTHONDONTWRITEBYTECODE=1`
/// so `__pycache__` is never created on disk.
fn run_python_json(script: &str, payload: &Value) -> Value {
    let src_dir = repo_src_dir();
    let payload_str = serde_json::to_string(payload).expect("serialize python input");
    let output = Command::new("python")
        .arg("-c")
        .arg(script)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("PYTHONPATH", &src_dir)
        .env("EASY_VERIFY_PAYLOAD", payload_str)
        .output()
        .expect("spawn python baseline interpreter");

    assert!(
        output.status.success(),
        "python baseline script failed (status={}):\nstdout={}\nstderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        panic!(
            "failed parsing python JSON output ({err}): {}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

fn normalize_path_cmp(raw: &str) -> String {
    let trimmed = raw.trim().replace('/', "\\");
    let stripped = trimmed.strip_prefix(r"\\?\").unwrap_or(&trimmed);
    stripped.trim_end_matches('\\').to_ascii_lowercase()
}

struct ChildGuard {
    child: Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct ServerHandles {
    cancel: CancellationToken,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl ServerHandles {
    async fn shutdown(self) {
        self.cancel.cancel();
        for task in self.tasks {
            let _ = task.await;
        }
    }
}

async fn spawn_http_responder(
    status_line: &'static str,
    body: &'static str,
    cancel: CancellationToken,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral http listener");
    let port = listener.local_addr().expect("local_addr").port();

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = listener.accept() => {
                    let Ok((mut stream, _)) = res else { break; };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 512];
                        let _ = stream.read(&mut buf).await;
                        let resp = format!(
                            "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        let _ = stream.shutdown().await;
                    });
                }
            }
        }
    });

    (port, handle)
}

async fn spawn_non_http_responder(
    banner: &'static [u8],
    cancel: CancellationToken,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral non-http listener");
    let port = listener.local_addr().expect("local_addr").port();

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = listener.accept() => {
                    let Ok((mut stream, _)) = res else { break; };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 256];
                        let _ = stream.read(&mut buf).await;
                        let _ = stream.write_all(banner).await;
                        let _ = stream.shutdown().await;
                    });
                }
            }
        }
    });

    (port, handle)
}

async fn spawn_stalled_responder(
    hold: Duration,
    cancel: CancellationToken,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral stalled listener");
    let port = listener.local_addr().expect("local_addr").port();

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = listener.accept() => {
                    let Ok((stream, _)) = res else { break; };
                    let child_cancel = cancel.clone();
                    tokio::spawn(async move {
                        tokio::select! {
                            _ = child_cancel.cancelled() => {},
                            _ = tokio::time::sleep(hold) => {},
                        }
                        drop(stream);
                    });
                }
            }
        }
    });

    (port, handle)
}

#[test]
fn par_mod_models_and_refresh_modes_match_v304_and_snapshot() {
    let tmp = TempDir::new().expect("tempdir");
    let project_root = tmp.path().join("demo-mod");
    fs::create_dir_all(&project_root).expect("create project dir");
    let script_path = project_root.join("server.py");
    fs::write(&script_path, "print('ok')\n").expect("write script");

    let py_script = r#"
import json, os
from models import AppState, PortInfo, PortStatus, RefreshMode, next_refresh_mode, refresh_interval_for_mode

payload = json.loads(os.environ["EASY_VERIFY_PAYLOAD"])
mode = RefreshMode.AUTO
cycle = []
for _ in range(5):
    s = AppState(refresh_mode=mode)
    cycle.append({
        "mode": mode.value,
        "interval_ms": s.scan_interval_ms,
        "button_label": s.refresh_button_text,
        "status_label": s.refresh_status_text,
    })
    mode = next_refresh_mode(mode)

default_state = AppState()
p1 = PortInfo(
    port=5173,
    pid=4242,
    process_name="python.exe",
    exe_path="C:\\Python\\python.exe",
    cwd=payload["project_root"],
    project_name="demo-mod",
    status=PortStatus.ACTIVE,
    project_root=payload["project_root"],
    command_args=("python", "-u", "server.py", "--port", "5173"),
)
p2 = PortInfo(
    port=8000,
    pid=4243,
    process_name="node.exe",
    exe_path="C:\\Node\\node.exe",
    cwd="",
    project_name="Unknown",
    status=PortStatus.LISTENING,
    project_root="",
    command_args=("node",),
)

out = {
    "statuses": [s.value for s in PortStatus],
    "refresh_cycle": cycle,
    "default_state": {
        "always_on_top": default_state.always_on_top,
        "is_scanning": default_state.is_scanning,
        "total_scans": default_state.total_scans,
        "refresh_mode": default_state.refresh_mode.value,
        "ports_len": len(default_state.ports),
    },
    "port_with_script": {
        "url": p1.url,
        "display_name": p1.display_name,
        "launch_path": p1.launch_path,
        "command_file_path": p1.command_file_path,
        "source_display_path": p1.source_display_path,
        "command_preview": p1.command_preview,
    },
    "port_unknown_fallback": {
        "url": p2.url,
        "display_name": p2.display_name,
        "launch_path": p2.launch_path,
        "command_file_path": p2.command_file_path,
        "source_display_path": p2.source_display_path,
        "command_preview": p2.command_preview,
    },
}
print(json.dumps(out))
"#;

    let py_out = run_python_json(
        py_script,
        &serde_json::json!({ "project_root": project_root.to_string_lossy() }),
    );

    // Rust PAR-MOD-01..04
    let mut mode = RefreshMode::Auto;
    let mut rust_cycle = Vec::new();
    for _ in 0..5 {
        let s = AppState {
            refresh_mode: mode,
            ..AppState::default()
        };
        rust_cycle.push(serde_json::json!({
            "mode": match mode {
                RefreshMode::Auto => "auto",
                RefreshMode::Fixed10s => "10s",
                RefreshMode::Fixed5s => "5s",
                RefreshMode::Manual => "manual",
            },
            "interval_ms": s.scan_interval_ms(),
            "button_label": s.refresh_button_text(),
            "status_label": s.refresh_status_text(),
        }));
        mode = mode.next();
    }
    assert_eq!(rust_cycle, *py_out["refresh_cycle"].as_array().unwrap());

    // PAR-MOD-13
    let default_state = AppState::default();
    assert!(default_state.always_on_top);
    assert!(!default_state.is_scanning);
    assert_eq!(default_state.total_scans, 0);
    assert_eq!(default_state.refresh_mode, RefreshMode::Auto);
    assert!(default_state.ports.is_empty());
    assert!(default_state.last_scan_time.is_none());
    assert_eq!(py_out["default_state"]["always_on_top"], true);
    assert_eq!(py_out["default_state"]["total_scans"], 0);

    // PAR-MOD-05..12
    let mut p1 = PortInfo::new(
        5173,
        ProcessIdentity::new(4242, 9_001).unwrap(),
        "python.exe",
        PortStatus::Active,
    );
    p1.exe_path = r"C:\Python\python.exe".to_string();
    p1.cwd = project_root.to_string_lossy().into_owned();
    p1.project_root = project_root.to_string_lossy().into_owned();
    p1.project_name = "demo-mod".to_string();
    p1.command_args = vec![
        "python".to_string(),
        "-u".to_string(),
        "server.py".to_string(),
        "--port".to_string(),
        "5173".to_string(),
    ];

    assert_eq!(p1.url(), py_out["port_with_script"]["url"]);
    assert_eq!(
        p1.display_name(),
        py_out["port_with_script"]["display_name"]
    );
    assert_eq!(
        normalize_path_cmp(p1.launch_path()),
        normalize_path_cmp(py_out["port_with_script"]["launch_path"].as_str().unwrap())
    );
    assert_eq!(
        normalize_path_cmp(
            &p1.command_file_path()
                .expect("command file")
                .to_string_lossy()
        ),
        normalize_path_cmp(
            py_out["port_with_script"]["command_file_path"]
                .as_str()
                .unwrap()
        )
    );
    assert_eq!(
        normalize_path_cmp(&p1.source_display_path()),
        normalize_path_cmp(
            py_out["port_with_script"]["source_display_path"]
                .as_str()
                .unwrap()
        )
    );
    assert_eq!(
        p1.command_preview(),
        py_out["port_with_script"]["command_preview"]
    );

    let mut p2 = PortInfo::new(
        8000,
        ProcessIdentity::new(4243, 9_002).unwrap(),
        "node.exe",
        PortStatus::Listening,
    );
    p2.exe_path = r"C:\Node\node.exe".to_string();
    p2.project_name = "Unknown".to_string();
    p2.command_args = vec!["node".to_string()];

    assert_eq!(p2.url(), py_out["port_unknown_fallback"]["url"]);
    assert_eq!(
        p2.display_name(),
        py_out["port_unknown_fallback"]["display_name"]
    );
    assert_eq!(
        p2.launch_path(),
        py_out["port_unknown_fallback"]["launch_path"]
    );
    assert!(p2.command_file_path().is_none());
    assert_eq!(
        p2.source_display_path(),
        py_out["port_unknown_fallback"]["source_display_path"]
    );
    assert_eq!(
        p2.command_preview(),
        py_out["port_unknown_fallback"]["command_preview"]
    );

    let snapshot_payload = serde_json::json!({
        "statuses": [PortStatus::Active, PortStatus::Listening, PortStatus::Zombie, PortStatus::Unknown],
        "refresh_cycle": rust_cycle,
        "p1_url": p1.url(),
        "p1_display": p1.display_name(),
        "p1_preview": p1.command_preview(),
        "p2_display": p2.display_name(),
    });

    insta::assert_json_snapshot!(snapshot_payload, @r#"
    {
      "p1_display": "demo-mod",
      "p1_preview": "python -u server.py --port 5173",
      "p1_url": "http://localhost:5173",
      "p2_display": "node.exe",
      "refresh_cycle": [
        {
          "button_label": "Refresh: Auto",
          "interval_ms": 7000,
          "mode": "auto",
          "status_label": "Auto (7s)"
        },
        {
          "button_label": "Refresh: 10s",
          "interval_ms": 10000,
          "mode": "10s",
          "status_label": "10s"
        },
        {
          "button_label": "Refresh: 5s",
          "interval_ms": 5000,
          "mode": "5s",
          "status_label": "5s"
        },
        {
          "button_label": "Refresh: Manual",
          "interval_ms": null,
          "mode": "manual",
          "status_label": "Manual"
        },
        {
          "button_label": "Refresh: Auto",
          "interval_ms": 7000,
          "mode": "auto",
          "status_label": "Auto (7s)"
        }
      ],
      "statuses": [
        "active",
        "listening",
        "zombie",
        "unknown"
      ]
    }
    "#);
}

#[test]
fn par_map_project_mapper_side_by_side_with_v304_and_snapshot() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. Git remote HTTPS origin
    let git_https = tmp.path().join("git-https-folder");
    fs::create_dir_all(git_https.join(".git")).unwrap();
    fs::write(
        git_https.join(".git").join("config"),
        "[remote \"origin\"]\n\turl = https://github.com/acme/easy-portal.git/\n",
    )
    .unwrap();

    // 2. Git remote SSH origin
    let git_ssh = tmp.path().join("git-ssh-folder");
    fs::create_dir_all(git_ssh.join(".git")).unwrap();
    fs::write(
        git_ssh.join(".git").join("config"),
        "[remote \"origin\"]\n\turl = git@github.com:acme/ssh-worker.git\n",
    )
    .unwrap();

    // 3. Git without remote origin -> falls back to directory basename
    let git_bare = tmp.path().join("git-local-only");
    fs::create_dir_all(git_bare.join(".git")).unwrap();
    fs::write(
        git_bare.join(".git").join("config"),
        "[core]\n\tbare = false\n",
    )
    .unwrap();

    // 4. Scoped package.json + nested upward traversal
    let pkg_root = tmp.path().join("scoped-pkg-dir");
    let pkg_nested = pkg_root.join("src").join("routes").join("api");
    fs::create_dir_all(&pkg_nested).unwrap();
    fs::write(
        pkg_root.join("package.json"),
        r#"{"name": "@acme/web-portal"}"#,
    )
    .unwrap();

    // 5. Ignored runtime segments (node_modules, .venv) vs cwd preference
    let nm_project = tmp.path().join("portfolio");
    let nm_bin = nm_project.join("node_modules").join("vite").join("bin");
    let venv_bin = nm_project.join(".venv").join("Scripts");
    fs::create_dir_all(&nm_bin).unwrap();
    fs::create_dir_all(&venv_bin).unwrap();
    fs::write(
        nm_project.join("package.json"),
        r#"{"name": "portfolio-site"}"#,
    )
    .unwrap();
    let vite_js = nm_bin.join("vite.js");
    fs::write(&vite_js, "console.log('vite');").unwrap();
    let fake_exe = venv_bin.join("node.exe");
    fs::write(&fake_exe, "").unwrap();

    // 6. Command-file priority when CWD is broad parent directory
    let general_home = tmp.path().join("user-home");
    let sub_project = general_home.join("billing-api");
    fs::create_dir_all(&sub_project).unwrap();
    fs::write(
        sub_project.join("package.json"),
        r#"{"name": "billing-api"}"#,
    )
    .unwrap();
    let sub_server = sub_project.join("server.py");
    fs::write(&sub_server, "print('billing')").unwrap();

    // 7. Bare folder fallback (no markers; nested > 12 levels below temp root so user home markers cannot leak in)
    let bare_root = tmp.path().join("bare-isolation");
    let mut bare_cursor = bare_root.clone();
    for lvl in 1..=12 {
        bare_cursor = bare_cursor.join(format!("b{lvl}"));
    }
    let bare_dir = bare_cursor.join("plain-bare-folder");
    fs::create_dir_all(&bare_dir).unwrap();

    // 8. Ecosystem markers (Cargo.toml, pyproject.toml, go.mod, pom.xml, *.sln, docker-compose.yml)
    let cargo_dir = tmp.path().join("rust-daemon");
    fs::create_dir_all(&cargo_dir).unwrap();
    fs::write(
        cargo_dir.join("Cargo.toml"),
        "[package]\nname = \"rust-daemon\"\n",
    )
    .unwrap();

    let sln_dir = tmp.path().join("dotnet-suite");
    fs::create_dir_all(&sln_dir).unwrap();
    fs::write(
        sln_dir.join("Suite.sln"),
        "Microsoft Visual Studio Solution File\n",
    )
    .unwrap();

    // 9. Depth > 12 boundary check (marker at root, start at depth 13 -> exceeds max_depth=12)
    let depth_root = tmp.path().join("too-deep-root");
    let mut deep_cursor = depth_root.clone();
    for level in 1..=13 {
        deep_cursor = deep_cursor.join(format!("d{level}"));
    }
    fs::create_dir_all(&deep_cursor).unwrap();
    fs::write(
        depth_root.join("package.json"),
        r#"{"name": "too-deep-root"}"#,
    )
    .unwrap();

    let cases = serde_json::json!([
        {
            "label": "git_https_origin",
            "cwd": git_https.to_string_lossy(),
            "args": [],
            "exe": "",
            "expected_root": git_https.to_string_lossy()
        },
        {
            "label": "git_ssh_origin",
            "cwd": git_ssh.to_string_lossy(),
            "args": [],
            "exe": "",
            "expected_root": git_ssh.to_string_lossy()
        },
        {
            "label": "git_no_origin_basename",
            "cwd": git_bare.to_string_lossy(),
            "args": [],
            "exe": "",
            "expected_root": git_bare.to_string_lossy()
        },
        {
            "label": "scoped_package_upward_walk",
            "cwd": pkg_nested.to_string_lossy(),
            "args": [],
            "exe": "",
            "expected_root": pkg_root.to_string_lossy()
        },
        {
            "label": "cwd_wins_over_node_modules_and_venv",
            "cwd": nm_project.to_string_lossy(),
            "args": ["node", vite_js.to_string_lossy(), "--host", "127.0.0.1"],
            "exe": fake_exe.to_string_lossy(),
            "expected_root": nm_project.to_string_lossy()
        },
        {
            "label": "command_file_wins_over_general_cwd",
            "cwd": general_home.to_string_lossy(),
            "args": ["python", sub_server.to_string_lossy()],
            "exe": "",
            "expected_root": sub_project.to_string_lossy()
        },
        {
            "label": "bare_dir_fallback",
            "cwd": bare_dir.to_string_lossy(),
            "args": [],
            "exe": "",
            "expected_root": bare_dir.to_string_lossy()
        },
        {
            "label": "cargo_marker",
            "cwd": cargo_dir.to_string_lossy(),
            "args": [],
            "exe": "",
            "expected_root": cargo_dir.to_string_lossy()
        },
        {
            "label": "sln_marker",
            "cwd": sln_dir.to_string_lossy(),
            "args": [],
            "exe": "",
            "expected_root": sln_dir.to_string_lossy()
        },
        {
            "label": "empty_unknown_fallback",
            "cwd": "",
            "args": [],
            "exe": "",
            "expected_root": ""
        },
        {
            "label": "max_depth_12_limit",
            "cwd": deep_cursor.to_string_lossy(),
            "args": [],
            "exe": "",
            "expected_root": deep_cursor.to_string_lossy()
        }
    ]);

    let py_script = r#"
import json, os
from project_mapper import clear_cache, identify_project_from_process

cases = json.loads(os.environ["EASY_VERIFY_PAYLOAD"])
results = []
for c in cases:
    name, root = identify_project_from_process(c["cwd"], tuple(c["args"]), c["exe"])
    results.append({
        "label": c["label"],
        "project_name": name,
        "project_root": root,
    })
clear_cache()
print(json.dumps(results))
"#;

    let py_results = run_python_json(py_script, &cases);
    let py_arr = py_results.as_array().expect("python case array");

    let resolver = ProjectResolver::new();
    assert_eq!(DEFAULT_MAX_CACHE_ENTRIES, 512);
    assert_eq!(DEFAULT_MAX_TRAVERSAL_DEPTH, 12);

    let mut summary_rows = Vec::new();
    for (idx, case) in cases.as_array().unwrap().iter().enumerate() {
        let label = case["label"].as_str().unwrap();
        let cwd = case["cwd"].as_str().unwrap();
        let args: Vec<String> = case["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let exe = case["exe"].as_str().unwrap();
        let expected_root = case["expected_root"].as_str().unwrap();

        let matched = resolver.identify_project_from_process(cwd, &args, exe);
        let py_case = &py_arr[idx];

        assert_eq!(
            matched.project_name,
            py_case["project_name"].as_str().unwrap(),
            "project_name mismatch for case '{label}'"
        );
        assert_eq!(
            normalize_path_cmp(&matched.project_root.to_string_lossy()),
            normalize_path_cmp(py_case["project_root"].as_str().unwrap()),
            "project_root mismatch for case '{label}'"
        );
        assert_eq!(
            normalize_path_cmp(&matched.project_root.to_string_lossy()),
            normalize_path_cmp(expected_root),
            "expected_root mismatch for case '{label}'"
        );

        let root_basename = matched
            .project_root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();

        summary_rows.push(serde_json::json!({
            "label": label,
            "project_name": matched.project_name,
            "root_basename": root_basename,
        }));
    }

    // Verify PAR-MAP-07 cache population & clear_cache()
    let clock = SystemClock::new();
    let id = ProcessIdentity::new(901, 77_000).unwrap();
    let _ = resolver.resolve_process(id, &git_https.to_string_lossy(), &[], "", false, &clock);
    assert_eq!(resolver.cache_len(), 1);
    assert_eq!(resolver.clear_cache(), 1);
    assert_eq!(resolver.cache_len(), 0);

    insta::assert_json_snapshot!(summary_rows, @r#"
    [
      {
        "label": "git_https_origin",
        "project_name": "easy-portal",
        "root_basename": "git-https-folder"
      },
      {
        "label": "git_ssh_origin",
        "project_name": "ssh-worker",
        "root_basename": "git-ssh-folder"
      },
      {
        "label": "git_no_origin_basename",
        "project_name": "git-local-only",
        "root_basename": "git-local-only"
      },
      {
        "label": "scoped_package_upward_walk",
        "project_name": "web-portal",
        "root_basename": "scoped-pkg-dir"
      },
      {
        "label": "cwd_wins_over_node_modules_and_venv",
        "project_name": "portfolio-site",
        "root_basename": "portfolio"
      },
      {
        "label": "command_file_wins_over_general_cwd",
        "project_name": "billing-api",
        "root_basename": "billing-api"
      },
      {
        "label": "bare_dir_fallback",
        "project_name": "plain-bare-folder",
        "root_basename": "plain-bare-folder"
      },
      {
        "label": "cargo_marker",
        "project_name": "rust-daemon",
        "root_basename": "rust-daemon"
      },
      {
        "label": "sln_marker",
        "project_name": "dotnet-suite",
        "root_basename": "dotnet-suite"
      },
      {
        "label": "empty_unknown_fallback",
        "project_name": "Unknown",
        "root_basename": ""
      },
      {
        "label": "max_depth_12_limit",
        "project_name": "d13",
        "root_basename": "d13"
      }
    ]
    "#);
}

#[test]
fn par_scan_scanner_rules_and_cwd_inference_side_by_side() {
    let tmp = TempDir::new().expect("tempdir");
    let app_dir = tmp.path().join("worker-dir");
    fs::create_dir_all(&app_dir).unwrap();
    let script = app_dir.join("run.py");
    fs::write(&script, "pass\n").unwrap();
    let exe_dir = tmp.path().join("bin");
    fs::create_dir_all(&exe_dir).unwrap();
    let exe_file = exe_dir.join("tool.exe");
    fs::write(&exe_file, "").unwrap();

    let infer_cases = serde_json::json!([
        {
            "label": "dir_arg",
            "args": ["python", app_dir.to_string_lossy()],
            "exe": ""
        },
        {
            "label": "file_arg_parent",
            "args": ["python", "-u", format!("\"{}\"", script.to_string_lossy())],
            "exe": ""
        },
        {
            "label": "exe_parent_fallback",
            "args": ["tool.exe", "--headless"],
            "exe": exe_file.to_string_lossy()
        },
        {
            "label": "empty_fallback",
            "args": ["tool.exe", "--missing", "no_such_path"],
            "exe": ""
        }
    ]);

    let py_script = r#"
import json, os
from scanner import _infer_working_directory

cases = json.loads(os.environ["EASY_VERIFY_PAYLOAD"])
out = []
for c in cases:
    out.append({
        "label": c["label"],
        "cwd": _infer_working_directory(tuple(c["args"]), c["exe"]),
    })
print(json.dumps(out))
"#;
    let py_infer = run_python_json(py_script, &infer_cases);
    for (idx, case) in infer_cases.as_array().unwrap().iter().enumerate() {
        let args: Vec<String> = case["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let exe = case["exe"].as_str().unwrap();
        let rust_cwd = infer_working_directory(&args, exe);
        let py_cwd = py_infer[idx]["cwd"].as_str().unwrap();
        assert_eq!(
            normalize_path_cmp(&rust_cwd),
            normalize_path_cmp(py_cwd),
            "PAR-SCAN-08 mismatch on case {}",
            case["label"]
        );
    }

    // Behavioral checks for PAR-SCAN-02, 03, 04, 06, 07, 09
    struct StubProcesses {
        exe_file: PathBuf,
        app_dir: PathBuf,
    }
    impl ProcessProvider for StubProcesses {
        fn list_processes(&self) -> EasyResult<Vec<RawProcessInfo>> {
            Ok(vec![RawProcessInfo {
                identity: ProcessIdentity::new(101, 5000).unwrap(),
                parent_pid: Some(1),
                windows_session_id: Some(1),
                name: "node.exe".to_string(),
                exe_path: Some(self.exe_file.clone()),
                cwd: Some(self.app_dir.clone()),
                command_line: Some("node.exe app.js".to_string()),
                command_args: vec!["node.exe".to_string(), "app.js".to_string()],
                env_vars: Vec::new(),
                peb_read_degraded: false,
                has_top_level_hwnd: false,
                in_own_process_group: false,
                in_session_job: false,
                memory: ProcessMemoryMetrics::default(),
                is_accessible: true,
            }])
        }

        fn get_process(&self, identity: ProcessIdentity) -> EasyResult<Option<RawProcessInfo>> {
            match identity.pid {
                // PAR-SCAN-06: AccessDenied preserves port as "[Access Denied]" / Unknown
                202 => Err(EasyError::AccessDenied {
                    target: "pid=202".to_string(),
                }),
                // PAR-SCAN-07: NoSuchProcess skips cleanly
                303 => Err(EasyError::ProcessNotFound { identity }),
                _ => Ok(None),
            }
        }

        fn build_process_tree(&self, _root: ProcessIdentity) -> EasyResult<Option<ProcessNode>> {
            Ok(None)
        }

        fn execute_close_plan(
            &self,
            _plan: &ClosePlan,
            _allowlist: &easy_core::ImmutableSystemAllowlist,
        ) -> EasyResult<TreeCloseResult> {
            Err(EasyError::AccessDenied {
                target: "unused".to_string(),
            })
        }
    }

    struct StubNetwork(EasyResult<Vec<RawListeningSocket>>);
    impl NetworkProvider for StubNetwork {
        fn list_listening_sockets(&self) -> EasyResult<Vec<RawListeningSocket>> {
            match &self.0 {
                Ok(v) => Ok(v.clone()),
                Err(EasyError::AccessDenied { target }) => Err(EasyError::AccessDenied {
                    target: target.clone(),
                }),
                Err(e) => Err(EasyError::Platform {
                    operation: "stub".to_string(),
                    message: e.to_string(),
                }),
            }
        }

        fn probe_localhost_health(
            &self,
            _port: u16,
            _timeout_ms: u64,
        ) -> EasyResult<PortHealthProbe> {
            Ok(PortHealthProbe::default())
        }
    }

    let scanner = LocalhostScanner::new();
    let net = StubNetwork(Ok(vec![
        RawListeningSocket {
            protocol: Protocol::Tcp,
            local_ip: "::".to_string(),
            port: 8080,
            pid: 202,
            address_kind: SocketAddressKind::WildcardV6,
        },
        RawListeningSocket {
            protocol: Protocol::Tcp,
            local_ip: "::1".to_string(),
            port: 3000,
            pid: 101,
            address_kind: SocketAddressKind::LoopbackV6,
        },
        RawListeningSocket {
            protocol: Protocol::Tcp,
            local_ip: "127.0.0.1".to_string(),
            port: 3000,
            pid: 101,
            address_kind: SocketAddressKind::LoopbackV4,
        },
        // Non-loopback ignored (PAR-SCAN-02)
        RawListeningSocket {
            protocol: Protocol::Tcp,
            local_ip: "192.168.1.44".to_string(),
            port: 9090,
            pid: 101,
            address_kind: SocketAddressKind::Other,
        },
        // Zero PID ignored (PAR-SCAN-03)
        RawListeningSocket {
            protocol: Protocol::Tcp,
            local_ip: "127.0.0.1".to_string(),
            port: 4000,
            pid: 0,
            address_kind: SocketAddressKind::LoopbackV4,
        },
        // Race exited process skipped cleanly (PAR-SCAN-07)
        RawListeningSocket {
            protocol: Protocol::Tcp,
            local_ip: "127.0.0.1".to_string(),
            port: 5000,
            pid: 303,
            address_kind: SocketAddressKind::LoopbackV4,
        },
    ]));

    let stub_procs = StubProcesses {
        exe_file: exe_file.clone(),
        app_dir: app_dir.clone(),
    };
    let scanned = scanner.scan(&stub_procs, &net, None).unwrap();
    assert_eq!(scanned.len(), 2);
    assert_eq!(scanned[0].port, 3000);
    assert_eq!(scanned[0].pid(), 101);
    assert_eq!(scanned[0].status, PortStatus::Listening);
    assert_eq!(scanned[0].address_kind, SocketAddressKind::LoopbackV4);
    assert_eq!(scanned[1].port, 8080);
    assert_eq!(scanned[1].pid(), 202);
    assert_eq!(scanned[1].process_name, "[Access Denied]");
    assert_eq!(scanned[1].status, PortStatus::Unknown);

    // PAR-SCAN-09: AccessDenied on socket enumeration returns empty cleanly
    let denied_net = StubNetwork(Err(EasyError::AccessDenied {
        target: "tcp_table".to_string(),
    }));
    assert!(scanner
        .scan_lenient(&stub_procs, &denied_net, None)
        .unwrap()
        .is_empty());

    let snapshot = serde_json::json!(scanned
        .iter()
        .map(|p| serde_json::json!({
            "port": p.port,
            "pid": p.pid(),
            "process_name": p.process_name,
            "status": p.status,
            "address_kind": p.address_kind,
        }))
        .collect::<Vec<_>>());
    insta::assert_json_snapshot!(snapshot, @r#"
    [
      {
        "address_kind": "loopback_v4",
        "pid": 101,
        "port": 3000,
        "process_name": "node.exe",
        "status": "listening"
      },
      {
        "address_kind": "wildcard_v6",
        "pid": 202,
        "port": 8080,
        "process_name": "[Access Denied]",
        "status": "unknown"
      }
    ]
    "#);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn par_hlth_and_ctrl_live_loopback_side_by_side_with_v304() {
    // PAR-HLTH-01: Loopback-only target guarantee across all socket classifications
    assert_eq!(
        loopback_ip_for_socket(SocketAddressKind::LoopbackV4),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    assert_eq!(
        loopback_ip_for_socket(SocketAddressKind::WildcardV4),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    assert_eq!(
        loopback_ip_for_socket(SocketAddressKind::Other),
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    );
    assert_eq!(
        loopback_ip_for_socket(SocketAddressKind::LoopbackV6),
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    );
    assert_eq!(
        loopback_ip_for_socket(SocketAddressKind::WildcardV6),
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    );

    let cancel = CancellationToken::new();
    let (p_200, t_200) = spawn_http_responder("200 OK", "ok", cancel.clone()).await;
    let (p_404, t_404) = spawn_http_responder("404 Not Found", "missing", cancel.clone()).await;
    let (p_500, t_500) =
        spawn_http_responder("500 Internal Server Error", "err", cancel.clone()).await;
    let (p_tcp, t_tcp) = spawn_non_http_responder(b"+PONG\r\n", cancel.clone()).await;
    let (p_stall, t_stall) =
        spawn_stalled_responder(Duration::from_millis(900), cancel.clone()).await;

    let temp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p_closed = temp_listener.local_addr().unwrap().port();
    drop(temp_listener);

    let handles = ServerHandles {
        cancel: cancel.clone(),
        tasks: vec![t_200, t_404, t_500, t_tcp, t_stall],
    };

    // Python side-by-side health check on the exact same live listeners
    let py_health_script = r#"
import json, os
from models import PortInfo, PortStatus
from health_checker import check_ports_health

ports_in = json.loads(os.environ["EASY_VERIFY_PAYLOAD"])
models = [
    PortInfo(port=p["port"], pid=1000 + i, process_name="probe.exe", exe_path="", cwd="", project_name="", status=PortStatus.LISTENING)
    for i, p in enumerate(ports_in)
]
checked = check_ports_health(models)
checked_by_port = {p.port: p for p in checked}
out = []
for item in ports_in:
    res = checked_by_port[item["port"]]
    out.append({
        "label": item["label"],
        "status": res.status.value,
        "http_status_code": res.http_status_code,
    })
print(json.dumps(out))
"#;

    let probe_cases = serde_json::json!([
        { "label": "http_200", "port": p_200 },
        { "label": "http_404", "port": p_404 },
        { "label": "http_500", "port": p_500 },
        { "label": "non_http_tcp", "port": p_tcp },
        { "label": "stalled_timeout", "port": p_stall },
        { "label": "closed_refused", "port": p_closed },
    ]);

    let py_health = run_python_json(py_health_script, &probe_cases);

    // Rust health checker on the exact same live listeners (450ms timeout matching v3.0.4)
    let id = ProcessIdentity::new(777, 12345).unwrap();
    let mut rust_ports: Vec<PortInfo> = probe_cases
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            PortInfo::new(
                c["port"].as_u64().unwrap() as u16,
                id,
                "probe.exe",
                PortStatus::Listening,
            )
        })
        .collect();

    let checker = AsyncHealthChecker::with_config(HealthCheckerConfig::clamped(
        24,
        Duration::from_millis(450),
    ));
    checker
        .check_ports_health(&mut rust_ports, &CancellationToken::new())
        .await;

    let mut parity_health_rows = Vec::new();
    for (idx, item) in probe_cases.as_array().unwrap().iter().enumerate() {
        let label = item["label"].as_str().unwrap();
        let rp = &rust_ports[idx];
        let pp = &py_health[idx];

        let rust_status_str = match rp.status {
            PortStatus::Active => "active",
            PortStatus::Listening => "listening",
            PortStatus::Zombie => "zombie",
            PortStatus::Unknown => "unknown",
        };
        let py_status = pp["status"].as_str().unwrap();
        if label == "stalled_timeout" {
            // In v3.0.4 (PAR-HLTH-06), post-TCP HTTP timeout collapsed to LISTENING;
            // v4.x Errata #9 distinguishes open-TCP HTTP timeout (`NoResponseTimeout` -> `Zombie`).
            assert_eq!(py_status, "listening");
            assert_eq!(rp.status, PortStatus::Zombie);
            assert!(rp.probe.tcp_available);
        } else {
            assert_eq!(
                rust_status_str, py_status,
                "PAR-HLTH status mismatch on '{label}'"
            );
        }
        assert_eq!(
            rp.http_status_code.map(u64::from),
            pp["http_status_code"].as_u64(),
            "PAR-HLTH http_status_code mismatch on '{label}'"
        );

        parity_health_rows.push(serde_json::json!({
            "label": label,
            "status": rp.status,
            "http_status_code": rp.http_status_code,
            "tcp_available": rp.probe.tcp_available,
            "app_status": rp.probe.app_status,
        }));
    }

    // Errata #9 HEAD -> GET fallback check
    let head405_cancel = CancellationToken::new();
    let head405_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let head405_port = head405_listener.local_addr().unwrap().port();
    let c_clone = head405_cancel.clone();
    let head405_task = tokio::spawn(async move {
        for _ in 0..2 {
            tokio::select! {
                _ = c_clone.cancelled() => break,
                res = head405_listener.accept() => {
                    if let Ok((mut s, _)) = res {
                        let mut b = [0u8; 256];
                        let n = s.read(&mut b).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&b[..n]);
                        if req.starts_with("HEAD ") {
                            let _ = s.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n").await;
                        } else {
                            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
                        }
                        let _ = s.shutdown().await;
                    }
                }
            }
        }
    });
    let fallback_probe = AsyncHealthChecker::new()
        .probe_port(
            head405_port,
            SocketAddressKind::LoopbackV4,
            &CancellationToken::new(),
        )
        .await;
    head405_cancel.cancel();
    let _ = head405_task.await;
    assert!(fallback_probe.fallback_used);
    assert_eq!(fallback_probe.app_status, AppHealthStatus::Healthy);
    assert_eq!(
        fallback_probe.http_response,
        HttpResponseKind::Success {
            status_code: 200,
            method: HttpProbeMethod::GetFallback,
        }
    );

    handles.shutdown().await;

    // PAR-CTRL-01: Live OS 3-stage pipeline parity (Python LocalhostController vs Rust LocalhostPipeline)
    let tmp = TempDir::new().expect("tempdir for live server");
    let proj_dir = tmp.path().join("live-parity-workspace");
    fs::create_dir_all(proj_dir.join(".git")).unwrap();
    fs::write(
        proj_dir.join(".git").join("config"),
        "[remote \"origin\"]\n\turl = https://github.com/acme/live-parity-svc.git\n",
    )
    .unwrap();
    fs::write(
        proj_dir.join("package.json"),
        r#"{"name": "ignored-pkg-name"}"#,
    )
    .unwrap();

    let server_code = r#"
import http.server, socketserver
class Handler(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")
    def log_message(self, *args):
        pass
with socketserver.TCPServer(("127.0.0.1", 0), Handler) as httpd:
    print(httpd.server_address[1], flush=True)
    httpd.serve_forever()
"#;

    let mut child = Command::new("python")
        .args(["-u", "-c", server_code])
        .current_dir(&proj_dir)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn live python http server");

    let child_pid = child.id();
    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = BufReader::new(stdout);
    let mut port_line = String::new();
    reader.read_line(&mut port_line).expect("read server port");
    let live_port: u16 = port_line.trim().parse().expect("parse live server port");
    let _child_guard = ChildGuard { child };

    let py_ctrl_script = r#"
import json
from controller import LocalhostController
res = LocalhostController().refresh()
out = {
    "elapsed_ms": res.elapsed_ms,
    "ports": [
        {
            "port": p.port,
            "pid": p.pid,
            "process_name": p.process_name,
            "project_name": p.project_name,
            "project_root": p.project_root,
            "status": p.status.value,
            "http_status_code": p.http_status_code,
        }
        for p in res.ports
    ],
}
print(json.dumps(out))
"#;
    let py_ctrl = run_python_json(py_ctrl_script, &serde_json::json!({}));

    let win_procs = WindowsProcessProvider::new();
    let win_net = WindowsNetworkProvider::new();
    let pipeline = LocalhostPipeline::new();
    let clock = SystemClock::new();
    let rust_out = pipeline
        .run_async(
            &win_procs,
            &win_net,
            None,
            &clock,
            &CancellationToken::new(),
        )
        .await
        .expect("rust live LocalhostPipeline");

    let py_entry = py_ctrl["ports"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| {
            p["port"].as_u64() == Some(u64::from(live_port))
                && p["pid"].as_u64() == Some(u64::from(child_pid))
        })
        .expect("python LocalhostController must discover live child server");

    let rust_entry = rust_out
        .ports
        .iter()
        .find(|p| p.port == live_port && p.pid() == child_pid)
        .expect("rust LocalhostPipeline must discover live child server");

    assert_eq!(rust_entry.project_name, "live-parity-svc");
    assert_eq!(
        rust_entry.project_name,
        py_entry["project_name"].as_str().unwrap()
    );
    assert_eq!(
        normalize_path_cmp(&rust_entry.project_root),
        normalize_path_cmp(py_entry["project_root"].as_str().unwrap())
    );
    assert_eq!(rust_entry.status, PortStatus::Active);
    assert_eq!(py_entry["status"].as_str().unwrap(), "active");
    assert_eq!(rust_entry.http_status_code, Some(200));
    assert_eq!(py_entry["http_status_code"].as_u64(), Some(200));
    assert_eq!(
        rust_entry.process_name.to_ascii_lowercase(),
        py_entry["process_name"]
            .as_str()
            .unwrap()
            .to_ascii_lowercase()
    );

    // Confirm deterministic ascending (port, pid) ordering in Rust output
    let sorted_ok = rust_out
        .ports
        .windows(2)
        .all(|w| (w[0].port, w[0].pid()) <= (w[1].port, w[1].pid()));
    assert!(
        sorted_ok,
        "PAR-SCAN-04 deterministic ascending sort violated"
    );

    insta::assert_json_snapshot!(parity_health_rows, @r#"
    [
      {
        "app_status": "healthy",
        "http_status_code": 200,
        "label": "http_200",
        "status": "active",
        "tcp_available": true
      },
      {
        "app_status": "degraded",
        "http_status_code": 404,
        "label": "http_404",
        "status": "active",
        "tcp_available": true
      },
      {
        "app_status": "degraded",
        "http_status_code": 500,
        "label": "http_500",
        "status": "active",
        "tcp_available": true
      },
      {
        "app_status": "non_http_listener",
        "http_status_code": null,
        "label": "non_http_tcp",
        "status": "listening",
        "tcp_available": true
      },
      {
        "app_status": "unreachable",
        "http_status_code": null,
        "label": "stalled_timeout",
        "status": "zombie",
        "tcp_available": true
      },
      {
        "app_status": "unreachable",
        "http_status_code": null,
        "label": "closed_refused",
        "status": "zombie",
        "tcp_available": false
      }
    ]
    "#);
}

#[test]
fn par_pres_and_act_presentation_state_and_process_tree_close() {
    // PAR-PRES-01 & PAR-PRES-02 side-by-side with Python src/presentation_state.py
    let py_script = r#"
import json
from models import PortInfo, PortStatus
from presentation_state import merge_group_visibility_state, summarize_port_chips

expanded, known = merge_group_visibility_state(
    expanded_groups={"existing-app"},
    known_groups={"existing-app"},
    groups=[("existing-app", 2), ("new-active", 1), ("new-listening", 0)],
)
ports = [
    PortInfo(3000, 1, "node.exe", "", "", "demo", PortStatus.ACTIVE),
    PortInfo(5173, 2, "node.exe", "", "", "demo", PortStatus.ACTIVE),
    PortInfo(8000, 3, "python.exe", "", "", "demo", PortStatus.LISTENING),
    PortInfo(8765, 4, "dotnet.exe", "", "", "demo", PortStatus.LISTENING),
]
print(json.dumps({
    "expanded": sorted(expanded),
    "known": sorted(known),
    "chips": list(summarize_port_chips(ports, limit=3)),
}))
"#;

    let py_pres = run_python_json(py_script, &serde_json::json!({}));

    let mut expanded = BTreeSet::new();
    expanded.insert("existing-app".to_string());
    let mut known = BTreeSet::new();
    known.insert("existing-app".to_string());

    let (next_expanded, next_known) = merge_group_visibility_state(
        &expanded,
        &known,
        &[("existing-app", 2), ("new-active", 1), ("new-listening", 0)],
    );
    let id = ProcessIdentity::new(10, 100).unwrap();
    let rust_ports: Vec<PortInfo> = [3000u16, 5173, 8000, 8765]
        .into_iter()
        .map(|p| PortInfo::new(p, id, "node.exe", PortStatus::Active))
        .collect();
    let chips = summarize_port_chips(&rust_ports, 3);

    let rust_pres = serde_json::json!({
        "expanded": next_expanded.into_iter().collect::<Vec<_>>(),
        "known": next_known.into_iter().collect::<Vec<_>>(),
        "chips": chips,
    });
    assert_eq!(rust_pres, py_pres);

    insta::assert_json_snapshot!(rust_pres, @r#"
    {
      "chips": [
        ":3000",
        ":5173",
        ":8000"
      ],
      "expanded": [
        "existing-app"
      ],
      "known": [
        "existing-app",
        "new-active",
        "new-listening"
      ]
    }
    "#);

    // PAR-ACT-04: Safe process tree close on real temporary user-space process
    let mut helper = Command::new("python")
        .args(["-c", "import time; time.sleep(20)"])
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn temporary python process for tree close");

    let child_pid = helper.id();
    std::thread::sleep(Duration::from_millis(120));

    let provider = WindowsProcessProvider::new();
    let all = provider.list_processes().unwrap();
    let target = all
        .into_iter()
        .find(|p| p.identity.pid == child_pid)
        .expect("spawned helper must appear in WindowsProcessProvider");

    let bg_cfg = load_embedded_background_apps().unwrap();
    let allowlist = immutable_system_allowlist(&bg_cfg);
    let plan = ClosePlan::new(
        target.identity,
        vec![ClosePreviewItem {
            identity: target.identity,
            parent_pid: target.parent_pid,
            depth: 0,
            name: target.name.clone(),
            role: "test_server".to_string(),
            protected: false,
            protection_reason: None,
            graceful_method: GracefulCloseMethod::None,
            private_bytes: target.memory.private_bytes,
            ports: Vec::new(),
        }],
    );

    let close_res = provider.execute_close_plan(&plan, &allowlist).unwrap();
    assert_eq!(close_res.failed_count, 0);
    assert!(close_res.terminated_count >= 1);
    assert!(close_res
        .steps
        .iter()
        .any(|s| matches!(s.result, CloseStepResult::ForceTerminated)));
    let wait_status = helper.wait().expect("wait terminated child");
    assert!(!wait_status.success());
}

#[test]
fn par_meta_assets_actions_and_grouping_order_parity() {
    // PAR-META-01 & PAR-META-05: verify assets/icon.ico + assets/icon.png and Python utils constants
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    assert!(repo_root.join("assets").join("icon.ico").is_file());
    assert!(repo_root.join("assets").join("icon.png").is_file());

    let py_script = r#"
import json
import utils
from actions import open_in_browser, open_in_folder, kill_process_tree
from models import PortInfo, PortStatus
from app import EasyLocalhostApp

assert utils.APP_NAME == "Easy Localhost"
assert utils.APP_DISPLAY_NAME == "Easy Localhost"
assert utils.APP_EXE_NAME == "EasyLocalhost.exe"
assert utils.APP_AUTHOR == "Iker"
assert utils.DEFAULT_SCAN_INTERVAL == 7000
assert utils.HEALTH_CHECK_TIMEOUT == 0.45
assert utils.MAX_CONCURRENT_CHECKS == 24
assert open_in_browser(0).success is False
assert open_in_browser(65536).success is False
assert open_in_folder("").success is False
assert kill_process_tree(0).success is False

sample = [
    PortInfo(8000, 1, "python.exe", "", "C:\\dev\\beta", "beta", PortStatus.LISTENING, project_root="C:\\dev\\beta"),
    PortInfo(5173, 2, "node.exe", "", "C:\\dev\\alpha", "alpha", PortStatus.ACTIVE, project_root="C:\\dev\\alpha"),
    PortInfo(3000, 3, "node.exe", "", "C:\\dev\\alpha", "alpha", PortStatus.ACTIVE, project_root="C:\\dev\\alpha"),
    PortInfo(9000, 4, "stale.exe", "", "C:\\dev\\alpha", "alpha", PortStatus.ZOMBIE, project_root="C:\\dev\\alpha"),
    PortInfo(9001, 5, "[Access Denied]", "", "", "Unknown", PortStatus.UNKNOWN),
]
groups = EasyLocalhostApp._group_ports(None, sample)
print(json.dumps({
    "app_name": utils.APP_NAME,
    "groups": [[g.key, g.title, g.path, [p.port for p in g.ports]] for g in groups],
}))
"#;
    let py_meta = run_python_json(py_script, &serde_json::json!({}));
    assert_eq!(py_meta["app_name"], "Easy Localhost");

    let id = ProcessIdentity::new(1, 100).unwrap();
    let port = |number, process, status, root, name| {
        let mut info = PortInfo::new(number, id, process, status);
        info.project_root = String::from(root);
        info.project_name = String::from(name);
        info
    };
    let rust_sample = [
        port(
            8000,
            "python.exe",
            PortStatus::Listening,
            r"C:\dev\beta",
            "beta",
        ),
        port(
            5173,
            "node.exe",
            PortStatus::Active,
            r"C:\dev\alpha",
            "alpha",
        ),
        port(
            3000,
            "node.exe",
            PortStatus::Active,
            r"C:\dev\alpha",
            "alpha",
        ),
        port(
            9000,
            "stale.exe",
            PortStatus::Zombie,
            r"C:\dev\alpha",
            "alpha",
        ),
        PortInfo::new(9001, id, "[Access Denied]", PortStatus::Unknown),
    ];
    let groups: Vec<_> = easy_ui::build_port_groups(&rust_sample)
        .into_iter()
        .map(|group| {
            let ports: Vec<_> = group.rows.iter().map(|row| row.port.port).collect();
            serde_json::json!([group.key, group.title, group.path, ports])
        })
        .collect();
    assert_eq!(py_meta["groups"], Value::Array(groups));

    // PAR-ACT-01: port 0 rejected cleanly via EasyError::InvalidPort in WindowsNetworkProvider
    let net = WindowsNetworkProvider::new();
    assert!(matches!(
        net.probe_localhost_health(0, 100),
        Err(EasyError::InvalidPort { port: 0 })
    ));

    insta::assert_json_snapshot!(py_meta, @r#"
    {
      "app_name": "Easy Localhost",
      "groups": [
        [
          "c:\\dev\\alpha",
          "alpha",
          "C:\\dev\\alpha",
          [
            3000,
            5173,
            9000
          ]
        ],
        [
          "unresolved:[access denied]",
          "[Access Denied]",
          "",
          [
            9001
          ]
        ],
        [
          "c:\\dev\\beta",
          "beta",
          "C:\\dev\\beta",
          [
            8000
          ]
        ]
      ]
    }
    "#);
}
