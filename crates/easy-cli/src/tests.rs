use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration as StdDuration, Instant};

use chrono::{DateTime, Duration, TimeZone, Utc};
use clap::Parser;
use easy_core::{
    load_embedded_ai_signatures, load_embedded_background_apps, AiSession, BackgroundAppLevel,
    Clock, ClosePhase, ClosePlan, CloseStepOutcome, CloseStepResult, DefaultRuleLoader,
    DockerClient, DockerPortMapping, EasyResult, GracefulCloseMethod, ImmutableSystemAllowlist,
    JobController, MemoryProvider, NetworkProvider, PortHealthProbe, ProcessIdentity,
    ProcessMemoryMetrics, ProcessNode, ProcessProvider, Protocol, RawListeningSocket,
    RawProcessInfo, SessionId, SessionLifecycleState, SessionSource, SessionTool, SmartTrimOutcome,
    SocketAddressKind, SystemMemoryMetrics, TreeCloseResult,
};
use easy_monitor::{
    BackgroundAppManager, Level2CacheFlushReport, SystemCacheFlushResult, SystemCacheFlusher,
    LEVEL2_CACHE_FLUSH_WARNING, SMART_TRIM_HONEST_EXPLANATION,
};
use easy_sessions::{HookInstaller, SessionRegistry};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::cli::{
    Cli, Commands, HookCommands, ProcessesCommands, ProjectsCommands, SessionsCommands,
};
use crate::commands::hook::{run_hook_start_with_stdin, run_hook_stop_with_stdin};
use crate::commands::wrap::{infer_tool_from_command, resolve_wrapped_command};
use crate::context::{CliEnvironment, CliPaths};
use crate::dispatch_cli;
use crate::error::CliError;

#[derive(Debug, Clone)]
struct FakeClock {
    now: Arc<Mutex<DateTime<Utc>>>,
    mono_ms: Arc<Mutex<u64>>,
}

impl FakeClock {
    fn new(start: DateTime<Utc>) -> Self {
        Self {
            now: Arc::new(Mutex::new(start)),
            mono_ms: Arc::new(Mutex::new(1_000)),
        }
    }

    fn advance_secs(&self, secs: i64) {
        let mut guard = self.now.lock().unwrap();
        *guard += Duration::seconds(secs);
        let mut mono = self.mono_ms.lock().unwrap();
        *mono = mono.saturating_add((secs.max(0) as u64) * 1_000);
    }
}

impl Clock for FakeClock {
    fn now_utc(&self) -> DateTime<Utc> {
        *self.now.lock().unwrap()
    }

    fn monotonic_ms(&self) -> u64 {
        *self.mono_ms.lock().unwrap()
    }
}

#[derive(Debug, Default, Clone)]
struct FakeProcessProvider {
    processes: Arc<Mutex<Vec<RawProcessInfo>>>,
    closed_roots: Arc<Mutex<Vec<ProcessIdentity>>>,
    closed_items: Arc<Mutex<Vec<ProcessIdentity>>>,
}

impl FakeProcessProvider {
    fn new(processes: Vec<RawProcessInfo>) -> Self {
        Self {
            processes: Arc::new(Mutex::new(processes)),
            closed_roots: Arc::new(Mutex::new(Vec::new())),
            closed_items: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn closed_items(&self) -> Vec<ProcessIdentity> {
        self.closed_items.lock().unwrap().clone()
    }
}

impl ProcessProvider for FakeProcessProvider {
    fn list_processes(&self) -> EasyResult<Vec<RawProcessInfo>> {
        Ok(self.processes.lock().unwrap().clone())
    }

    fn get_process(&self, identity: ProcessIdentity) -> EasyResult<Option<RawProcessInfo>> {
        let guard = self.processes.lock().unwrap();
        Ok(guard
            .iter()
            .find(|p| {
                if identity.is_verified() {
                    p.identity == identity
                } else {
                    p.identity.pid == identity.pid
                }
            })
            .cloned())
    }

    fn build_process_tree(&self, root: ProcessIdentity) -> EasyResult<Option<ProcessNode>> {
        let list = self.list_processes()?;
        let Some(root_raw) = list.iter().find(|p| p.identity == root) else {
            return Ok(None);
        };
        let mut children = Vec::new();
        for p in &list {
            if p.parent_pid == Some(root_raw.identity.pid) && p.identity != root_raw.identity {
                children.push(ProcessNode {
                    identity: p.identity,
                    parent_pid: p.parent_pid,
                    windows_session_id: p.windows_session_id,
                    name: p.name.clone(),
                    exe_path: p.exe_path.clone(),
                    command_line: p.command_line.clone(),
                    cwd: p.cwd.clone(),
                    peb_read_degraded: p.peb_read_degraded,
                    has_top_level_hwnd: p.has_top_level_hwnd,
                    in_own_process_group: p.in_own_process_group,
                    in_session_job: p.in_session_job,
                    memory: p.memory,
                    children: Vec::new(),
                });
            }
        }
        Ok(Some(ProcessNode {
            identity: root_raw.identity,
            parent_pid: root_raw.parent_pid,
            windows_session_id: root_raw.windows_session_id,
            name: root_raw.name.clone(),
            exe_path: root_raw.exe_path.clone(),
            command_line: root_raw.command_line.clone(),
            cwd: root_raw.cwd.clone(),
            peb_read_degraded: root_raw.peb_read_degraded,
            has_top_level_hwnd: root_raw.has_top_level_hwnd,
            in_own_process_group: root_raw.in_own_process_group,
            in_session_job: root_raw.in_session_job,
            memory: root_raw.memory,
            children,
        }))
    }

    fn execute_close_plan(
        &self,
        plan: &ClosePlan,
        allowlist: &ImmutableSystemAllowlist,
    ) -> EasyResult<TreeCloseResult> {
        self.closed_roots.lock().unwrap().push(plan.root);
        let mut terminated = 0usize;
        let mut skipped = 0usize;
        let mut steps = Vec::new();
        let mut kill_set = Vec::new();

        for item in &plan.items {
            if item.protected
                || allowlist
                    .is_protected(item.identity.pid, None, &item.name, None)
                    .is_some()
            {
                skipped += 1;
                steps.push(CloseStepOutcome {
                    identity: item.identity,
                    phase: ClosePhase::PreValidation,
                    graceful_attempted: GracefulCloseMethod::None,
                    result: CloseStepResult::SkippedProtected {
                        reason: item
                            .protection_reason
                            .clone()
                            .unwrap_or_else(|| "protected".to_string()),
                    },
                    win32_error: None,
                    exit_code: None,
                });
            } else {
                terminated += 1;
                kill_set.push(item.identity);
                self.closed_items.lock().unwrap().push(item.identity);
                steps.push(CloseStepOutcome {
                    identity: item.identity,
                    phase: ClosePhase::ForcedRootToChildPass,
                    graceful_attempted: item.graceful_method,
                    result: CloseStepResult::ForceTerminated,
                    win32_error: None,
                    exit_code: Some(1),
                });
            }
        }

        self.processes
            .lock()
            .unwrap()
            .retain(|p| !kill_set.contains(&p.identity));

        Ok(TreeCloseResult {
            root: plan.root,
            steps,
            revalidated_nodes: plan.items.len(),
            terminated_count: terminated,
            already_exited_count: 0,
            skipped_count: skipped,
            failed_count: 0,
            survivor_pass_ran: true,
            attributed_private_bytes_before: plan.attributed_private_bytes_before,
        })
    }
}

#[derive(Debug, Default, Clone)]
struct FakeNetworkProvider {
    sockets: Vec<RawListeningSocket>,
}

impl NetworkProvider for FakeNetworkProvider {
    fn list_listening_sockets(&self) -> EasyResult<Vec<RawListeningSocket>> {
        Ok(self.sockets.clone())
    }

    fn probe_localhost_health(&self, _port: u16, _timeout_ms: u64) -> EasyResult<PortHealthProbe> {
        Ok(PortHealthProbe::default())
    }
}

#[derive(Debug, Default, Clone)]
struct FakeJobController {
    jobs: Arc<Mutex<BTreeMap<String, Vec<ProcessIdentity>>>>,
    terminated_jobs: Arc<Mutex<Vec<String>>>,
}

impl JobController for FakeJobController {
    fn assign_to_session_job(
        &self,
        session_id: &SessionId,
        identity: ProcessIdentity,
    ) -> EasyResult<String> {
        let name = format!("Local\\EasyLocalhost-{}", session_id.as_str());
        self.jobs
            .lock()
            .unwrap()
            .insert(name.clone(), vec![identity]);
        Ok(name)
    }

    fn list_job_processes(&self, job_name: &str) -> EasyResult<Vec<ProcessIdentity>> {
        Ok(self
            .jobs
            .lock()
            .unwrap()
            .get(job_name)
            .cloned()
            .unwrap_or_default())
    }

    fn terminate_session_job(&self, job_name: &str) -> EasyResult<usize> {
        self.terminated_jobs
            .lock()
            .unwrap()
            .push(job_name.to_string());
        let mut guard = self.jobs.lock().unwrap();
        let count = guard.get(job_name).map(|v| v.len()).unwrap_or(0);
        guard.insert(job_name.to_string(), Vec::new());
        Ok(count)
    }
}

#[derive(Debug, Clone)]
struct FakeMemoryProvider {
    before: SystemMemoryMetrics,
    after: SystemMemoryMetrics,
    process_provider: FakeProcessProvider,
    calls: Arc<Mutex<usize>>,
    trimmed: Arc<Mutex<Vec<ProcessIdentity>>>,
}

impl FakeMemoryProvider {
    fn new(
        before: SystemMemoryMetrics,
        after: SystemMemoryMetrics,
        process_provider: FakeProcessProvider,
    ) -> Self {
        Self {
            before,
            after,
            process_provider,
            calls: Arc::new(Mutex::new(0)),
            trimmed: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl MemoryProvider for FakeMemoryProvider {
    fn system_memory_metrics(&self) -> EasyResult<SystemMemoryMetrics> {
        let mut calls = self.calls.lock().unwrap();
        *calls += 1;
        if *calls == 1 {
            Ok(self.before)
        } else {
            Ok(self.after)
        }
    }

    fn process_memory_metrics(
        &self,
        identity: ProcessIdentity,
    ) -> EasyResult<Option<ProcessMemoryMetrics>> {
        Ok(self
            .process_provider
            .list_processes()?
            .into_iter()
            .find(|p| p.identity == identity)
            .map(|p| p.memory))
    }

    fn trim_working_set(
        &self,
        identity: ProcessIdentity,
        allowlist: &ImmutableSystemAllowlist,
    ) -> EasyResult<SmartTrimOutcome> {
        if let Some(reason) = allowlist.is_protected(identity.pid, Some(1), "", None) {
            return Ok(SmartTrimOutcome::SkippedProtected { reason });
        }
        self.trimmed.lock().unwrap().push(identity);
        Ok(SmartTrimOutcome::Trimmed {
            working_set_before: 120_000_000,
            working_set_after: 40_000_000,
        })
    }
}

#[derive(Debug, Default)]
struct FakeDockerClient {
    available: bool,
    mappings: Vec<DockerPortMapping>,
}

impl DockerClient for FakeDockerClient {
    fn is_available(&self) -> bool {
        self.available
    }

    fn list_port_mappings(&self) -> EasyResult<Vec<DockerPortMapping>> {
        Ok(self.mappings.clone())
    }
}

#[derive(Debug, Default)]
struct FakeCacheFlusher;

impl SystemCacheFlusher for FakeCacheFlusher {
    fn flush_standby_and_modified_lists(&self) -> EasyResult<SystemCacheFlushResult> {
        Ok(SystemCacheFlushResult {
            purged_low_priority_standby: true,
            flushed_modified_list: true,
            detail: "flushed in test".to_string(),
        })
    }
}

fn base_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 5, 12, 0, 0).unwrap()
}

fn mem_metrics(avail: u64, commit: u64, at: DateTime<Utc>) -> SystemMemoryMetrics {
    SystemMemoryMetrics {
        total_physical_bytes: 32_000_000_000,
        available_physical_bytes: avail,
        memory_load_percent: 60,
        commit_total_bytes: commit,
        commit_limit_bytes: 40_000_000_000,
        pagefile_total_bytes: 8_000_000_000,
        pagefile_available_bytes: 6_000_000_000,
        captured_at: at,
    }
}

fn make_proc(
    pid: u32,
    creation_time: u64,
    parent_pid: Option<u32>,
    name: &str,
    priv_bytes: u64,
) -> RawProcessInfo {
    RawProcessInfo {
        identity: ProcessIdentity::new(pid, creation_time).unwrap(),
        parent_pid,
        windows_session_id: Some(1),
        name: name.to_string(),
        exe_path: Some(PathBuf::from(format!(r"C:\DevTools\{name}"))),
        cwd: Some(PathBuf::from(r"C:\dev\workspace")),
        command_line: Some(name.to_string()),
        command_args: vec![name.to_string()],
        env_vars: Vec::new(),
        peb_read_degraded: false,
        has_top_level_hwnd: false,
        in_own_process_group: false,
        in_session_job: false,
        memory: ProcessMemoryMetrics {
            private_bytes: priv_bytes,
            working_set_bytes: priv_bytes + 20_000_000,
            peak_working_set_bytes: priv_bytes + 30_000_000,
            pagefile_bytes: priv_bytes,
        },
        is_accessible: true,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "test callers supply the providers they control"
)]
fn build_env<'a>(
    processes: &'a FakeProcessProvider,
    network: &'a FakeNetworkProvider,
    jobs: &'a FakeJobController,
    memory: &'a FakeMemoryProvider,
    docker: Option<&'a dyn DockerClient>,
    clock: &'a FakeClock,
    rules: &'a DefaultRuleLoader,
    paths: &'a CliPaths,
) -> CliEnvironment<'a> {
    CliEnvironment {
        processes,
        network,
        jobs,
        memory,
        docker,
        clock,
        rules,
        cache_flusher: None,
        paths,
        multi_cycle_interval: StdDuration::ZERO,
    }
}

#[test]
fn rules_and_version_commands_preserve_compatibility() {
    let tmp = TempDir::new().unwrap();
    let paths = CliPaths::in_root(tmp.path());
    let procs = FakeProcessProvider::default();
    let net = FakeNetworkProvider::default();
    let jobs = FakeJobController::default();
    let mem = FakeMemoryProvider::new(
        mem_metrics(10_000_000_000, 20_000_000_000, base_time()),
        mem_metrics(10_000_000_000, 20_000_000_000, base_time()),
        procs.clone(),
    );
    let clock = FakeClock::new(base_time());
    let rules = DefaultRuleLoader::embedded_only();
    let env = build_env(&procs, &net, &jobs, &mem, None, &clock, &rules, &paths);

    let rules_out = dispatch_cli(
        Cli {
            command: Some(Commands::Rules { json: false }),
        },
        &env,
    )
    .unwrap();
    assert!(rules_out.output.contains("ai_signatures=12"));
    assert!(rules_out.output.contains("background_apps=13"));

    let version_out = dispatch_cli(
        Cli {
            command: Some(Commands::Version),
        },
        &env,
    )
    .unwrap();
    assert!(version_out.output.contains("easy-localhost "));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn projects_scan_and_status_report_three_layer_probe_monorepo_docker_and_sanitized_cmd() {
    let tmp = TempDir::new().unwrap();
    let paths = CliPaths::in_root(tmp.path());

    // Set up a workspace monorepo directory on disk.
    let mono_root = tmp.path().join("acme-mono");
    let pkg_dir = mono_root.join("apps").join("api");
    fs::create_dir_all(mono_root.join(".git")).unwrap();
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        mono_root.join("package.json"),
        r#"{"name":"acme-mono","workspaces":["apps/*"]}"#,
    )
    .unwrap();
    fs::write(pkg_dir.join("package.json"), r#"{"name":"@acme/api"}"#).unwrap();

    // Real local server: HEAD -> 405, GET -> 200 (verifies 3-layer probe & fallback).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv = tokio::spawn(async move {
        for expected in ["HEAD", "GET"] {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.starts_with(expected));
            if expected == "HEAD" {
                sock.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            } else {
                sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await
                    .unwrap();
            }
        }
    });

    let mut api_proc = make_proc(2001, 50_000, Some(100), "node.exe", 200_000_000);
    api_proc.cwd = Some(pkg_dir.clone());
    api_proc.command_line = Some(
        "node.exe server.js --api-key sk-super-secret-value https://bob:pw123@db.local/app"
            .to_string(),
    );
    api_proc.command_args = vec![
        "node.exe".to_string(),
        "server.js".to_string(),
        "--api-key".to_string(),
        "sk-super-secret-value".to_string(),
    ];

    let wsl_proc = make_proc(2002, 50_001, Some(100), "wslrelay.exe", 32_000_000);
    let unused_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = unused_listener.local_addr().unwrap().port();
    drop(unused_listener);

    let procs = FakeProcessProvider::new(vec![api_proc, wsl_proc]);
    let net = FakeNetworkProvider {
        sockets: vec![
            RawListeningSocket {
                protocol: Protocol::Tcp,
                local_ip: "127.0.0.1".to_string(),
                port,
                pid: 2001,
                address_kind: SocketAddressKind::LoopbackV4,
            },
            RawListeningSocket {
                protocol: Protocol::Tcp,
                local_ip: "127.0.0.1".to_string(),
                port: closed_port,
                pid: 2002,
                address_kind: SocketAddressKind::LoopbackV4,
            },
        ],
    };
    let docker = FakeDockerClient {
        available: true,
        mappings: vec![DockerPortMapping {
            container_id: "cid-1".to_string(),
            container_name: "postgres-dev".to_string(),
            compose_project: Some("acme".to_string()),
            host_ip: "127.0.0.1".to_string(),
            host_port: closed_port,
            container_port: 5432,
            protocol: Protocol::Tcp,
        }],
    };
    let jobs = FakeJobController::default();
    let mem = FakeMemoryProvider::new(
        mem_metrics(12_000_000_000, 18_000_000_000, base_time()),
        mem_metrics(12_000_000_000, 18_000_000_000, base_time()),
        procs.clone(),
    );
    let clock = FakeClock::new(base_time());
    let rules = DefaultRuleLoader::embedded_only();
    let env = build_env(
        &procs,
        &net,
        &jobs,
        &mem,
        Some(&docker),
        &clock,
        &rules,
        &paths,
    );

    let scan_json = dispatch_cli(
        Cli {
            command: Some(Commands::Projects {
                command: ProjectsCommands::Scan { json: true },
            }),
        },
        &env,
    )
    .unwrap();
    tokio::time::timeout(StdDuration::from_secs(5), srv)
        .await
        .expect("loopback server must receive HEAD and GET")
        .unwrap();

    assert!(!scan_json.output.contains("sk-super-secret-value"));
    assert!(!scan_json.output.contains("bob:pw123"));
    assert!(scan_json.output.contains("[REDACTED]"));

    let parsed: serde_json::Value = serde_json::from_str(&scan_json.output).unwrap();
    let ports = parsed["ports"].as_array().unwrap();
    assert_eq!(ports.len(), 2);
    let api_entry = ports.iter().find(|p| p["port"] == port).unwrap();
    assert_eq!(api_entry["monorepo_package"], "@acme/api");
    assert_eq!(api_entry["probe"]["tcp_available"], true);
    assert_eq!(api_entry["probe"]["fallback_used"], true);
    assert_eq!(api_entry["probe"]["app_status"], "healthy");

    let status_json = dispatch_cli(
        Cli {
            command: Some(Commands::Status { json: true }),
        },
        &env,
    )
    .unwrap();
    let status_val: serde_json::Value = serde_json::from_str(&status_json.output).unwrap();
    assert!(status_val.get("hooks").is_some());
    assert!(status_val.get("memory_summary").is_some());
    assert!(status_val.get("category_attribution").is_some());
    assert_eq!(
        status_val["system_memory"]["available_physical_bytes"],
        12_000_000_000u64
    );
}

#[test]
fn processes_tree_and_orphans_enforce_conservative_classification_and_sanitization() {
    let tmp = TempDir::new().unwrap();
    let paths = CliPaths::in_root(tmp.path());
    let clock = FakeClock::new(base_time());

    let mut reg = SessionRegistry::open(&paths.registry_path).unwrap();
    let ended_sid = SessionId::parse("claude-ended-tree").unwrap();
    let claude_root_id = ProcessIdentity::new(3000, 1_000).unwrap();
    let confirmed_mcp_id = ProcessIdentity::new(3001, 1_100).unwrap();

    reg.upsert_session(AiSession {
        id: ended_sid.clone(),
        tool: SessionTool::ClaudeCode,
        source: SessionSource::Hook,
        state: SessionLifecycleState::HasPendingRemnants,
        root_identity: Some(claude_root_id),
        job_object_name: None,
        workspace_root: Some(PathBuf::from(r"C:\dev\workspace")),
        started_at: base_time() - Duration::seconds(300),
        ended_at: Some(base_time() - Duration::seconds(200)),
        last_seen_at: base_time() - Duration::seconds(200),
        tracked_children: vec![confirmed_mcp_id],
        associated_ports: Vec::new(),
    })
    .unwrap();
    reg.save().unwrap();

    let mut confirmed_mcp = make_proc(3001, 1_100, Some(3000), "node.exe", 250_000_000);
    confirmed_mcp.command_line = Some(
        "node.exe @modelcontextprotocol/server-fs --transport stdio --token secret_xyz".to_string(),
    );

    // Missing PPID alone -> SuspectedOrphan (never ConfirmedOrphan!).
    let mut suspect_mcp = make_proc(3002, 1_200, None, "node.exe", 90_000_000);
    suspect_mcp.command_line =
        Some("node.exe @modelcontextprotocol/server-git --transport stdio".to_string());

    // Protected OS/Session 0 & degraded PEB processes -> Protected.
    let mut lsass = make_proc(700, 10, Some(500), "lsass.exe", 50_000_000);
    lsass.windows_session_id = Some(0);
    lsass.exe_path = Some(PathBuf::from(r"C:\Windows\System32\lsass.exe"));

    let mut degraded = make_proc(3003, 1_300, Some(3000), "node.exe", 40_000_000);
    degraded.peb_read_degraded = true;
    degraded.is_accessible = false;
    degraded.command_line = None;

    let procs = FakeProcessProvider::new(vec![lsass, confirmed_mcp, suspect_mcp, degraded]);
    let net = FakeNetworkProvider::default();
    let jobs = FakeJobController::default();
    let mem = FakeMemoryProvider::new(
        mem_metrics(10_000_000_000, 20_000_000_000, base_time()),
        mem_metrics(10_000_000_000, 20_000_000_000, base_time()),
        procs.clone(),
    );
    let rules = DefaultRuleLoader::embedded_only();
    let env = build_env(&procs, &net, &jobs, &mem, None, &clock, &rules, &paths);

    let tree_json = dispatch_cli(
        Cli {
            command: Some(Commands::Processes {
                command: ProcessesCommands::Tree {
                    orphans: true,
                    json: true,
                },
            }),
        },
        &env,
    )
    .unwrap();

    assert!(!tree_json.output.contains("secret_xyz"));
    assert!(tree_json.output.contains("[REDACTED]"));

    let parsed: serde_json::Value = serde_json::from_str(&tree_json.output).unwrap();
    assert_eq!(parsed["confirmed_orphans"], 1);
    assert_eq!(parsed["suspected_orphans"], 1);
    let roots = parsed["roots"].as_array().unwrap();
    // lsass was NOT an orphan candidate, while degraded child linked to ended session is Protected.
    assert!(roots
        .iter()
        .any(|n| n["orphan_state"] == "confirmed_orphan"));
    assert!(roots
        .iter()
        .any(|n| n["orphan_state"] == "suspected_orphan"));
    assert!(roots.iter().any(|n| n["orphan_state"] == "protected"));
}

#[test]
fn hook_start_stop_fast_and_ignores_prompts_and_transcripts_errata_12() {
    let tmp = TempDir::new().unwrap();
    let paths = CliPaths::in_root(tmp.path());
    let procs = FakeProcessProvider::new(vec![make_proc(
        4100,
        777_000,
        Some(100),
        "claude.exe",
        100_000_000,
    )]);
    let net = FakeNetworkProvider::default();
    let jobs = FakeJobController::default();
    let mem = FakeMemoryProvider::new(
        mem_metrics(10_000_000_000, 20_000_000_000, base_time()),
        mem_metrics(10_000_000_000, 20_000_000_000, base_time()),
        procs.clone(),
    );
    let clock = FakeClock::new(base_time());
    let rules = DefaultRuleLoader::embedded_only();
    let env = build_env(&procs, &net, &jobs, &mem, None, &clock, &rules, &paths);

    let decoy_transcript = tmp.path().join("transcript.jsonl");
    fs::write(
        &decoy_transcript,
        "{\"prompt\":\"SECRET_TRANSCRIPT_TEXT\"}\n",
    )
    .unwrap();

    let start_payload = serde_json::json!({
        "hook_event_name": "SessionStart",
        "session_id": "claude-privacy-01",
        "cwd": "C:\\dev\\project-a",
        "transcript_path": decoy_transcript,
        "prompt": "TOP_SECRET_USER_PROMPT",
        "chat_history": ["confidential message"],
        "messages": [{"role": "user", "content": "secret"}]
    })
    .to_string();

    let t0 = Instant::now();
    let start_exit = run_hook_start_with_stdin(
        &env,
        "claude",
        None,
        Some(4100),
        None,
        Some(&start_payload),
        true,
    )
    .unwrap();
    let start_elapsed = t0.elapsed();
    assert!(
        start_elapsed < StdDuration::from_millis(50),
        "hook start took {:?}",
        start_elapsed
    );
    assert!(start_exit.output.contains("claude-privacy-01"));

    // Verify raw registry file on disk NEVER stored prompts/chats/transcripts.
    let raw_reg = fs::read_to_string(&paths.registry_path).unwrap();
    assert!(!raw_reg.contains("TOP_SECRET_USER_PROMPT"));
    assert!(!raw_reg.contains("SECRET_TRANSCRIPT_TEXT"));
    assert!(!raw_reg.contains("confidential message"));
    assert!(!raw_reg.contains("transcript_path"));

    clock.advance_secs(45);
    let stop_payload = serde_json::json!({
        "hook_event_name": "SessionEnd",
        "session_id": "claude-privacy-01",
        "timed_out": true
    })
    .to_string();
    let stop_exit = run_hook_stop_with_stdin(
        &env,
        "claude",
        None,
        None,
        None,
        false,
        Some(&stop_payload),
        true,
    )
    .unwrap();
    assert!(stop_exit.output.contains("unconfirmed_close"));
}

#[test]
fn hook_installer_dry_run_repo_guard_wrap_only_refusal_and_verify() {
    let tmp = TempDir::new().unwrap();
    let paths = CliPaths::in_root(tmp.path());
    let procs = FakeProcessProvider::default();
    let net = FakeNetworkProvider::default();
    let jobs = FakeJobController::default();
    let mem = FakeMemoryProvider::new(
        mem_metrics(10_000_000_000, 20_000_000_000, base_time()),
        mem_metrics(10_000_000_000, 20_000_000_000, base_time()),
        procs.clone(),
    );
    let clock = FakeClock::new(base_time());
    let rules = DefaultRuleLoader::embedded_only();
    let env = build_env(&procs, &net, &jobs, &mem, None, &clock, &rules, &paths);

    // 1. Orca and Antigravity MUST refuse native hook install (WrapOrPassiveOnly).
    for tool in ["orca", "antigravity", "vscode-cursor"] {
        let err = dispatch_cli(
            Cli {
                command: Some(Commands::Hook {
                    command: HookCommands::Install {
                        tool: tool.to_string(),
                        dry_run: true,
                        allow_project_dir: None,
                        target: None,
                        json: false,
                    },
                }),
            },
            &env,
        )
        .unwrap_err();
        assert!(matches!(err, CliError::Sessions(_)));
    }

    // 2. Repo guard blocks .claude/settings.json inside a repo without --allow-project-dir,
    //    while --dry-run previews diff without creating the file.
    let repo_dir = tmp.path().join("repos").join("app-one");
    fs::create_dir_all(repo_dir.join(".git")).unwrap();
    let repo_claude = repo_dir.join(".claude").join("settings.json");

    let preview = dispatch_cli(
        Cli {
            command: Some(Commands::Hook {
                command: HookCommands::Install {
                    tool: "claude".to_string(),
                    dry_run: true,
                    allow_project_dir: None,
                    target: Some(repo_claude.clone()),
                    json: false,
                },
            }),
        },
        &env,
    )
    .unwrap();
    assert!(preview.output.contains("SessionStart"));
    assert!(preview
        .output
        .contains("Requires Explicit Repo Authorization"));
    assert!(!repo_claude.exists());

    let blocked = dispatch_cli(
        Cli {
            command: Some(Commands::Hook {
                command: HookCommands::Install {
                    tool: "claude".to_string(),
                    dry_run: false,
                    allow_project_dir: None,
                    target: Some(repo_claude.clone()),
                    json: false,
                },
            }),
        },
        &env,
    )
    .unwrap_err();
    assert!(matches!(blocked, CliError::Sessions(_)));

    // 3. Explicit --allow-project-dir allows install, verify succeeds, uninstall restores.
    let installed = dispatch_cli(
        Cli {
            command: Some(Commands::Hook {
                command: HookCommands::Install {
                    tool: "claude".to_string(),
                    dry_run: false,
                    allow_project_dir: Some(repo_dir),
                    target: Some(repo_claude.clone()),
                    json: true,
                },
            }),
        },
        &env,
    )
    .unwrap();
    assert!(installed.output.contains("\"modified\": true"));
    assert!(repo_claude.is_file());

    let verified = dispatch_cli(
        Cli {
            command: Some(Commands::Hook {
                command: HookCommands::Verify {
                    tool: Some("claude".to_string()),
                    target: Some(repo_claude.clone()),
                    json: true,
                },
            }),
        },
        &env,
    )
    .unwrap();
    assert!(verified.output.contains("\"round_trip_ok\": true"));
    assert!(verified.output.contains("\"privacy_minimized\": true"));

    let uninstalled = dispatch_cli(
        Cli {
            command: Some(Commands::Hook {
                command: HookCommands::Uninstall {
                    tool: "claude".to_string(),
                    target: Some(repo_claude.clone()),
                    json: true,
                },
            }),
        },
        &env,
    )
    .unwrap();
    assert!(uninstalled.output.contains("\"existed_before\": false"));
    assert!(!repo_claude.exists());

    // Ensure HookInstaller default matrix still parses cleanly.
    let _ = HookInstaller::default_local_app_data();
}

#[test]
fn sessions_terminate_reap_and_reset_require_yes_and_report_all_three_errata_10_metrics() {
    let tmp = TempDir::new().unwrap();
    let paths = CliPaths::in_root(tmp.path());
    let clock = FakeClock::new(base_time());

    // Prepare background override selecting Discord ONLY; Spotify remains Identified.
    let bg_cfg = load_embedded_background_apps().unwrap();
    let mut bg_mgr =
        BackgroundAppManager::with_overrides_path(bg_cfg, &paths.background_overrides_path)
            .unwrap();
    bg_mgr
        .set_level("discord", BackgroundAppLevel::Selected)
        .unwrap();

    // Ended Claude session with a ConfirmedOrphan child past grace period.
    let sid = SessionId::parse("sess-cleanup-01").unwrap();
    let mcp_id = ProcessIdentity::new(5101, 2_000).unwrap();
    let mut reg = SessionRegistry::open(&paths.registry_path).unwrap();
    reg.upsert_session(AiSession {
        id: sid.clone(),
        tool: SessionTool::ClaudeCode,
        source: SessionSource::Hook,
        state: SessionLifecycleState::HasPendingRemnants,
        root_identity: Some(ProcessIdentity::new(5100, 1_500).unwrap()),
        job_object_name: None,
        workspace_root: Some(PathBuf::from(r"C:\dev\repo")),
        started_at: base_time() - Duration::seconds(400),
        ended_at: Some(base_time() - Duration::seconds(240)),
        last_seen_at: base_time() - Duration::seconds(240),
        tracked_children: vec![mcp_id],
        associated_ports: Vec::new(),
    })
    .unwrap();
    reg.save().unwrap();

    let mut mcp_proc = make_proc(5101, 2_000, Some(5100), "node.exe", 350_000_000);
    mcp_proc.command_line =
        Some("node.exe @modelcontextprotocol/server-fs --api-key sk-secret-abc".to_string());

    let mut suspect_proc = make_proc(5102, 2_100, None, "node.exe", 80_000_000);
    suspect_proc.command_line =
        Some("node.exe @modelcontextprotocol/server-git --transport stdio".to_string());

    let discord_proc = make_proc(5200, 2_200, Some(100), "Discord.exe", 220_000_000);
    let spotify_proc = make_proc(5201, 2_300, Some(100), "Spotify.exe", 110_000_000);
    let mut lsass = make_proc(700, 10, Some(500), "lsass.exe", 50_000_000);
    lsass.windows_session_id = Some(0);
    lsass.exe_path = Some(PathBuf::from(r"C:\Windows\System32\lsass.exe"));

    let procs = FakeProcessProvider::new(vec![
        mcp_proc,
        suspect_proc,
        discord_proc,
        spotify_proc,
        lsass,
    ]);
    let net = FakeNetworkProvider::default();
    let jobs = FakeJobController::default();
    let mem = FakeMemoryProvider::new(
        mem_metrics(10_000_000_000, 25_000_000_000, base_time()),
        mem_metrics(
            10_520_000_000,
            24_350_000_000,
            base_time() + Duration::seconds(1),
        ),
        procs.clone(),
    );
    let rules = DefaultRuleLoader::embedded_only();
    let flusher = FakeCacheFlusher;
    let mut env = build_env(&procs, &net, &jobs, &mem, None, &clock, &rules, &paths);
    env.cache_flusher = Some(&flusher);

    // 1. Without --yes or --dry-run, terminate / reap / reset MUST refuse and touch 0 processes!
    for cmd in [
        Commands::Sessions {
            command: SessionsCommands::Terminate {
                session_id: sid.to_string(),
                dry_run: false,
                yes: false,
                json: false,
            },
        },
        Commands::Reap {
            dry_run: false,
            yes: false,
            json: false,
        },
        Commands::Reset {
            dry_run: false,
            include_apps: true,
            trim: false,
            level2_experimental: false,
            yes: false,
            json: false,
        },
    ] {
        let err = dispatch_cli(Cli { command: Some(cmd) }, &env).unwrap_err();
        assert!(matches!(err, CliError::ConfirmationRequired(_)));
    }
    assert!(procs.closed_items().is_empty());

    // 2. reset --dry-run --include-apps --trim --level2-experimental prints all 3 blocks + 3 metrics!
    let reset_preview = dispatch_cli(
        Cli {
            command: Some(Commands::Reset {
                dry_run: true,
                include_apps: true,
                trim: true,
                level2_experimental: true,
                yes: false,
                json: false,
            }),
        },
        &env,
    )
    .unwrap();
    assert!(reset_preview.output.contains("DRY-RUN PREVIEW"));
    assert!(reset_preview.output.contains(SMART_TRIM_HONEST_EXPLANATION));
    assert!(reset_preview.output.contains(LEVEL2_CACHE_FLUSH_WARNING));
    assert!(reset_preview
        .output
        .contains("attributed_private_bytes_before"));
    assert!(reset_preview
        .output
        .contains("system_available_delta_bytes"));
    assert!(reset_preview.output.contains("system_commit_delta_bytes"));
    assert!(procs.closed_items().is_empty());

    // 3. reap --dry-run includes ONLY ConfirmedOrphan (5101), never SuspectedOrphan (5102) or lsass.
    let reap_preview = dispatch_cli(
        Cli {
            command: Some(Commands::Reap {
                dry_run: true,
                yes: false,
                json: true,
            }),
        },
        &env,
    )
    .unwrap();
    let reap_val: serde_json::Value = serde_json::from_str(&reap_preview.output).unwrap();
    assert_eq!(reap_val["confirmed_plans"].as_array().unwrap().len(), 1);
    assert_eq!(reap_val["confirmed_plans"][0]["root"]["pid"], 5101);
    assert_eq!(reap_val["excluded_suspected"].as_array().unwrap().len(), 1);

    // 4. reset --yes --include-apps --level2-experimental closes ONLY ConfirmedOrphan + Selected Discord,
    //    leaves Suspect (5102), Identified Spotify (5201), and lsass (700) untouched, and emits 3 metrics!
    let reset_exec = dispatch_cli(
        Cli {
            command: Some(Commands::Reset {
                dry_run: false,
                include_apps: true,
                trim: false,
                level2_experimental: true,
                yes: true,
                json: true,
            }),
        },
        &env,
    )
    .unwrap();
    let exec_val: serde_json::Value = serde_json::from_str(&reset_exec.output).unwrap();
    assert_eq!(
        exec_val["memory_metrics"]["attributed_private_bytes_before"],
        570_000_000u64
    );
    assert_eq!(
        exec_val["memory_metrics"]["system_available_delta_bytes"],
        520_000_000i64
    );
    assert_eq!(
        exec_val["memory_metrics"]["system_commit_delta_bytes"],
        -650_000_000i64
    );
    let _l2: Level2CacheFlushReport =
        serde_json::from_value(exec_val["level2_result"].clone()).unwrap();

    let closed = procs.closed_items();
    assert!(closed.iter().any(|id| id.pid == 5101));
    assert!(closed.iter().any(|id| id.pid == 5200));
    assert!(!closed.iter().any(|id| id.pid == 5102));
    assert!(!closed.iter().any(|id| id.pid == 5201));
    assert!(!closed.iter().any(|id| id.pid == 700));

    // Verify audit log sanitized secrets.
    let audit_raw = fs::read_to_string(&paths.audit_log_path).unwrap();
    assert!(!audit_raw.contains("sk-secret-abc"));
    assert!(audit_raw.contains("[REDACTED]"));
}

#[test]
fn sessions_terminate_dry_run_and_yes_reconcile_registry_and_audit() {
    let tmp = TempDir::new().unwrap();
    let paths = CliPaths::in_root(tmp.path());
    let clock = FakeClock::new(base_time());

    let sid = SessionId::parse("sess-term-01").unwrap();
    let root_id = ProcessIdentity::new(6100, 10_000).unwrap();
    let child_id = ProcessIdentity::new(6101, 10_100).unwrap();

    let mut reg = SessionRegistry::open(&paths.registry_path).unwrap();
    reg.upsert_session(AiSession {
        id: sid.clone(),
        tool: SessionTool::Orca,
        source: SessionSource::WrapJob,
        state: SessionLifecycleState::Active,
        root_identity: Some(root_id),
        job_object_name: Some("Local\\EasyLocalhost-sess-term-01".to_string()),
        workspace_root: Some(PathBuf::from(r"C:\dev\orca")),
        started_at: base_time(),
        ended_at: None,
        last_seen_at: base_time(),
        tracked_children: vec![child_id],
        associated_ports: Vec::new(),
    })
    .unwrap();
    reg.save().unwrap();

    let mut root_proc = make_proc(6100, 10_000, Some(100), "orca.exe", 100_000_000);
    root_proc.command_line = Some("orca.exe --api-key super_secret_99".to_string());
    let child_proc = make_proc(6101, 10_100, Some(6100), "python.exe", 80_000_000);

    let procs = FakeProcessProvider::new(vec![root_proc, child_proc]);
    let net = FakeNetworkProvider::default();
    let jobs = FakeJobController::default();
    jobs.assign_to_session_job(&sid, root_id).unwrap();
    let mem = FakeMemoryProvider::new(
        mem_metrics(10_000_000_000, 20_000_000_000, base_time()),
        mem_metrics(
            10_180_000_000,
            19_800_000_000,
            base_time() + Duration::seconds(1),
        ),
        procs.clone(),
    );
    let rules = DefaultRuleLoader::embedded_only();
    let env = build_env(&procs, &net, &jobs, &mem, None, &clock, &rules, &paths);

    // Dry-run does not terminate or modify registry.
    let preview = dispatch_cli(
        Cli {
            command: Some(Commands::Sessions {
                command: SessionsCommands::Terminate {
                    session_id: sid.to_string(),
                    dry_run: true,
                    yes: false,
                    json: true,
                },
            }),
        },
        &env,
    )
    .unwrap();
    assert!(preview.output.contains("\"dry_run\": true"));
    assert!(procs.closed_items().is_empty());

    // Confirmed termination closes tree, terminates job, reconciles registry, and sanitizes audit log.
    let exec = dispatch_cli(
        Cli {
            command: Some(Commands::Sessions {
                command: SessionsCommands::Terminate {
                    session_id: sid.to_string(),
                    dry_run: false,
                    yes: true,
                    json: true,
                },
            }),
        },
        &env,
    )
    .unwrap();
    let val: serde_json::Value = serde_json::from_str(&exec.output).unwrap();
    assert_eq!(val["updated_state"], "closed_cleanly");
    assert_eq!(
        val["memory_metrics"]["attributed_private_bytes_before"],
        180_000_000u64
    );

    let audit_raw = fs::read_to_string(&paths.audit_log_path).unwrap();
    assert!(!audit_raw.contains("super_secret_99"));
}

#[test]
fn doctor_and_wrap_helpers_validate_environment_and_command_resolution() {
    let tmp = TempDir::new().unwrap();
    let paths = CliPaths::in_root(tmp.path());
    let procs = FakeProcessProvider::new(vec![make_proc(
        std::process::id(),
        10_000,
        Some(1),
        "easy-cli.exe",
        40_000_000,
    )]);
    let net = FakeNetworkProvider::default();
    let jobs = FakeJobController::default();
    let mem = FakeMemoryProvider::new(
        mem_metrics(10_000_000_000, 20_000_000_000, base_time()),
        mem_metrics(10_000_000_000, 20_000_000_000, base_time()),
        procs.clone(),
    );
    let docker = FakeDockerClient::default();
    let clock = FakeClock::new(base_time());
    let rules = DefaultRuleLoader::embedded_only();
    let env = build_env(
        &procs,
        &net,
        &jobs,
        &mem,
        Some(&docker),
        &clock,
        &rules,
        &paths,
    );

    let doc = dispatch_cli(
        Cli {
            command: Some(Commands::Doctor { json: true }),
        },
        &env,
    )
    .unwrap();
    let doc_val: serde_json::Value = serde_json::from_str(&doc.output).unwrap();
    assert_eq!(doc_val["healthy"], true);
    assert_eq!(doc_val["rules"]["ai_signatures_count"], 12);
    assert_eq!(doc_val["rules"]["background_apps_count"], 13);
    assert_eq!(doc_val["allowlist_integrity"]["intact"], true);

    // Command resolution handles `cmd` and `.cmd` batch shims without failing CreateProcessW.
    let (resolved_cmd, resolved_args) = resolve_wrapped_command(&[
        "cmd".to_string(),
        "/c".to_string(),
        "exit".to_string(),
        "0".to_string(),
    ])
    .unwrap();
    assert!(resolved_cmd
        .file_name()
        .unwrap()
        .to_string_lossy()
        .eq_ignore_ascii_case("cmd.exe"));
    assert_eq!(resolved_args, vec!["/c", "exit", "0"]);

    let shim = tmp.path().join("my-tool.cmd");
    fs::write(&shim, "@echo off\r\n").unwrap();
    let (shim_prog, shim_args) =
        resolve_wrapped_command(&[shim.to_string_lossy().into_owned(), "--flag".to_string()])
            .unwrap();
    assert!(shim_prog
        .file_name()
        .unwrap()
        .to_string_lossy()
        .eq_ignore_ascii_case("cmd.exe"));
    assert_eq!(shim_args[0], "/c");
    assert_eq!(shim_args[2], "--flag");

    assert_eq!(
        infer_tool_from_command(&["orca".to_string()]),
        SessionTool::Orca
    );
    assert_eq!(
        infer_tool_from_command(&["antigravity".to_string()]),
        SessionTool::Antigravity
    );
    assert_eq!(
        infer_tool_from_command(&["claude".to_string()]),
        SessionTool::ClaudeCode
    );

    // Verify Clap parses all Section 8.3 commands cleanly.
    let parsed = Cli::try_parse_from([
        "easy-localhost",
        "wrap",
        "--tool",
        "orca",
        "--session-id",
        "w1",
        "--",
        "cmd",
        "/c",
        "exit",
        "0",
    ])
    .unwrap();
    assert!(matches!(parsed.command, Some(Commands::Wrap { .. })));

    let _ = load_embedded_ai_signatures().unwrap();
    let _ = Path::new("Cargo.toml");
    let _ = HashMap::<u32, u32>::new();
}
