#![forbid(unsafe_code)]

//! Criterion micro & pipeline benchmarks for `easy-localhost`, `easy-sessions`, and `easy-monitor`.
//!
//! Covers:
//! - `LocalhostScanner` + `ProjectResolver` (cold & cached) + live Win32 TCP table
//! - `AsyncHealthChecker` across 8 & 50 live loopback listeners
//! - `AiFingerprintEngine` 50-process sweep
//! - `OrphanReaper` 50-process sweep
//! - `MetricsCollector` multi-category memory attribution

use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use criterion::{criterion_group, criterion_main, BatchSize, Criterion};
use easy_core::{
    immutable_system_allowlist, load_embedded_background_apps, AiSession, BackgroundAppEntry,
    BackgroundAppLevel, ClosePlan, EasyError, EasyResult, ImmutableSystemAllowlist,
    NetworkProvider, OrphanCandidate, OrphanState, PortHealthProbe, PortInfo, PortStatus,
    ProcessIdentity, ProcessMemoryMetrics, ProcessNode, ProcessProvider, Protocol,
    RawListeningSocket, RawProcessInfo, SessionId, SessionLifecycleState, SessionSource,
    SessionTool, SocketAddressKind, SystemClock, TreeCloseResult,
};
use easy_localhost::{AsyncHealthChecker, HealthCheckerConfig, LocalhostScanner, ProjectResolver};
use easy_monitor::MetricsCollector;
use easy_sessions::{AiFingerprintEngine, OrphanReaper, ReaperConfig, SessionRegistry};
use easy_windows::WindowsNetworkProvider;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::runtime::Runtime;
use tokio_util::sync::CancellationToken;

struct BenchProcesses(Vec<RawProcessInfo>);

impl ProcessProvider for BenchProcesses {
    fn list_processes(&self) -> EasyResult<Vec<RawProcessInfo>> {
        Ok(self.0.clone())
    }

    fn get_process(&self, identity: ProcessIdentity) -> EasyResult<Option<RawProcessInfo>> {
        Ok(self
            .0
            .iter()
            .find(|p| p.identity.pid == identity.pid)
            .cloned())
    }

    fn build_process_tree(&self, _root: ProcessIdentity) -> EasyResult<Option<ProcessNode>> {
        Ok(None)
    }

    fn execute_close_plan(
        &self,
        _plan: &ClosePlan,
        _allowlist: &ImmutableSystemAllowlist,
    ) -> EasyResult<TreeCloseResult> {
        Err(EasyError::AccessDenied {
            target: "bench".to_string(),
        })
    }
}

struct BenchNetwork(Vec<RawListeningSocket>);

impl NetworkProvider for BenchNetwork {
    fn list_listening_sockets(&self) -> EasyResult<Vec<RawListeningSocket>> {
        Ok(self.0.clone())
    }

    fn probe_localhost_health(&self, _port: u16, _timeout_ms: u64) -> EasyResult<PortHealthProbe> {
        Ok(PortHealthProbe::default())
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "each benchmark fixture declares its process attributes"
)]
fn make_raw_proc(
    pid: u32,
    creation_time: u64,
    parent_pid: Option<u32>,
    name: &str,
    exe_path: Option<&str>,
    cwd: Option<&Path>,
    cmd: Option<&str>,
    env_keys: &[&str],
) -> RawProcessInfo {
    RawProcessInfo {
        identity: ProcessIdentity::new(pid, creation_time).expect("valid bench identity"),
        parent_pid,
        windows_session_id: Some(1),
        name: name.to_string(),
        exe_path: exe_path.map(PathBuf::from),
        cwd: cwd.map(PathBuf::from),
        command_line: cmd.map(str::to_string),
        command_args: cmd
            .map(|c| c.split_whitespace().map(str::to_string).collect())
            .unwrap_or_default(),
        env_vars: env_keys
            .iter()
            .map(|k| ((*k).to_string(), "1".to_string()))
            .collect(),
        peb_read_degraded: false,
        has_top_level_hwnd: false,
        in_own_process_group: false,
        in_session_job: false,
        memory: ProcessMemoryMetrics {
            private_bytes: 96 * 1024 * 1024,
            working_set_bytes: 120 * 1024 * 1024,
            peak_working_set_bytes: 140 * 1024 * 1024,
            pagefile_bytes: 96 * 1024 * 1024,
        },
        is_accessible: true,
    }
}

fn build_temp_project_fixture() -> (TempDir, Vec<PortInfo>) {
    let tmp = TempDir::new().expect("tempdir for bench repos");
    let mut ports = Vec::with_capacity(8);

    // 4 standalone projects (.git, package.json, Cargo.toml, pyproject.toml) + 4 monorepo subpackages
    let mono_root = tmp.path().join("acme-mono");
    let _ = fs::create_dir_all(mono_root.join(".git"));
    let _ = fs::write(
        mono_root.join(".git").join("config"),
        "[remote \"origin\"]\n\turl = https://github.com/acme/acme-mono.git\n",
    );
    let _ = fs::write(
        mono_root.join("package.json"),
        r#"{"name": "acme-mono", "workspaces": ["apps/*"]}"#,
    );

    for idx in 0..8usize {
        let id = ProcessIdentity::new(4000 + idx as u32, 90_000 + idx as u64).expect("id");
        let mut p = PortInfo::new(3000 + idx as u16, id, "node.exe", PortStatus::Listening);
        if idx < 4 {
            let repo = tmp.path().join(format!("svc-{idx}"));
            let _ = fs::create_dir_all(&repo);
            match idx {
                0 => {
                    let _ = fs::create_dir_all(repo.join(".git"));
                    let _ = fs::write(
                        repo.join(".git").join("config"),
                        "[remote \"origin\"]\n\turl = git@github.com:acme/alpha.git\n",
                    );
                }
                1 => {
                    let _ = fs::write(repo.join("package.json"), r#"{"name": "@acme/beta"}"#);
                }
                2 => {
                    let _ = fs::write(repo.join("Cargo.toml"), "[package]\nname = \"gamma\"\n");
                }
                _ => {
                    let _ = fs::write(repo.join("pyproject.toml"), "[project]\nname = \"delta\"\n");
                }
            }
            p.cwd = repo.to_string_lossy().into_owned();
        } else {
            let sub = mono_root.join("apps").join(format!("svc-{idx}"));
            let _ = fs::create_dir_all(&sub);
            let _ = fs::write(
                sub.join("package.json"),
                format!(r#"{{"name": "@acme/svc-{idx}"}}"#),
            );
            let entry = sub.join("server.js");
            let _ = fs::write(&entry, "console.log('ok');");
            p.cwd = mono_root.to_string_lossy().into_owned();
            p.command_args = vec!["node.exe".to_string(), format!("apps/svc-{idx}/server.js")];
        }
        ports.push(p);
    }

    (tmp, ports)
}

fn bench_scanner_and_resolver(c: &mut Criterion) {
    let mut group = c.benchmark_group("scanner_and_resolver");

    // 1. LocalhostScanner correlation across 50 sockets (including dual-stack + wslrelay)
    let mut procs = Vec::with_capacity(50);
    let mut sockets = Vec::with_capacity(60);
    for idx in 0..50u32 {
        let pid = 2000 + idx;
        let port = 5000 + idx as u16;
        let name = if idx % 10 == 0 {
            "wslrelay.exe"
        } else {
            "node.exe"
        };
        procs.push(make_raw_proc(
            pid,
            10_000 + u64::from(idx),
            Some(100),
            name,
            Some(r"C:\Program Files\nodejs\node.exe"),
            None,
            Some("node.exe server.js"),
            &[],
        ));
        sockets.push(RawListeningSocket {
            protocol: Protocol::Tcp,
            local_ip: "127.0.0.1".to_string(),
            port,
            pid,
            address_kind: SocketAddressKind::LoopbackV4,
        });
        if idx < 10 {
            sockets.push(RawListeningSocket {
                protocol: Protocol::Tcp,
                local_ip: "::1".to_string(),
                port,
                pid,
                address_kind: SocketAddressKind::LoopbackV6,
            });
        }
    }
    let proc_provider = BenchProcesses(procs);
    let net_provider = BenchNetwork(sockets);
    let scanner = LocalhostScanner::new();

    group.bench_function("scanner_correlate_50_ports", |b| {
        b.iter(|| {
            let out = scanner
                .scan(black_box(&proc_provider), black_box(&net_provider), None)
                .expect("scan");
            black_box(out)
        });
    });

    // 2. ProjectResolver cold vs cached across 8 real filesystem repositories
    let (_tmp, sample_ports) = build_temp_project_fixture();
    let clock = SystemClock::new();
    let cold_resolver = ProjectResolver::new();

    group.bench_function("project_resolver_cold_8_repos", |b| {
        b.iter_batched(
            || {
                let _ = cold_resolver.clear_cache();
            },
            |()| {
                for p in &sample_ports {
                    black_box(cold_resolver.resolve_port(p, &clock));
                }
            },
            BatchSize::SmallInput,
        );
    });

    let warm_resolver = ProjectResolver::new();
    for p in &sample_ports {
        let _ = warm_resolver.resolve_port(p, &clock);
    }

    group.bench_function("project_resolver_cached_8_ports", |b| {
        b.iter(|| {
            for p in &sample_ports {
                black_box(warm_resolver.resolve_port(p, &clock));
            }
        });
    });

    let mut fifty_ports = Vec::with_capacity(50);
    for idx in 0..50usize {
        let mut p = sample_ports[idx % sample_ports.len()].clone();
        p.port = 6000 + idx as u16;
        p.identity = ProcessIdentity::new(8000 + idx as u32, 77_000 + idx as u64).expect("id");
        let _ = warm_resolver.resolve_port(&p, &clock);
        fifty_ports.push(p);
    }
    group.bench_function("project_resolver_cached_50_ports", |b| {
        b.iter(|| {
            for p in &fifty_ports {
                black_box(warm_resolver.resolve_port(p, &clock));
            }
        });
    });

    // 3. Real Win32 GetExtendedTcpTable snapshot
    let win_net = WindowsNetworkProvider::new();
    group.bench_function("win32_get_extended_tcp_table_live", |b| {
        b.iter(|| black_box(win_net.list_listening_sockets().expect("live tcp table")));
    });

    group.finish();
}

async fn spawn_bench_listeners(
    http_count: usize,
    tcp_count: usize,
    cancel: CancellationToken,
) -> (Vec<PortInfo>, Vec<tokio::task::JoinHandle<()>>) {
    let total = http_count + tcp_count;
    let mut ports = Vec::with_capacity(total);
    let mut tasks = Vec::with_capacity(total);

    for idx in 0..total {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind bench listener");
        let port = listener.local_addr().expect("addr").port();
        let is_http = idx < http_count;
        let child_cancel = cancel.clone();

        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = child_cancel.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((mut stream, _)) = res else { break; };
                        tokio::spawn(async move {
                            let mut buf = [0u8; 256];
                            let _ = stream.read(&mut buf).await;
                            if is_http {
                                let _ = stream
                                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                                    .await;
                            } else {
                                let _ = stream.write_all(b"+PONG\r\n").await;
                            }
                            let _ = stream.shutdown().await;
                        });
                    }
                }
            }
        }));

        let id = ProcessIdentity::new(10_000 + idx as u32, 1_000).expect("id");
        ports.push(PortInfo::new(port, id, "bench.exe", PortStatus::Listening));
    }

    (ports, tasks)
}

fn bench_async_health_checker(c: &mut Criterion) {
    let rt = Runtime::new().expect("tokio runtime");
    let cancel_8 = CancellationToken::new();
    let cancel_50 = CancellationToken::new();

    let (base_ports_8, tasks_8) = rt.block_on(spawn_bench_listeners(6, 2, cancel_8.clone()));
    let (base_ports_50, tasks_50) = rt.block_on(spawn_bench_listeners(40, 10, cancel_50.clone()));

    let checker = AsyncHealthChecker::with_config(HealthCheckerConfig::clamped(
        24,
        Duration::from_millis(500),
    ));

    let mut group = c.benchmark_group("async_health_checker");
    group.sample_size(10);
    group.warm_up_time(Duration::from_millis(400));
    group.measurement_time(Duration::from_secs(2));

    group.bench_function("probe_8_local_listeners", |b| {
        b.iter_batched(
            || base_ports_8.clone(),
            |mut ports| {
                rt.block_on(checker.check_ports_health(&mut ports, &CancellationToken::new()));
                black_box(ports)
            },
            BatchSize::SmallInput,
        );
    });

    group.bench_function("probe_50_local_listeners", |b| {
        b.iter_batched(
            || base_ports_50.clone(),
            |mut ports| {
                rt.block_on(checker.check_ports_health(&mut ports, &CancellationToken::new()));
                black_box(ports)
            },
            BatchSize::SmallInput,
        );
    });

    group.finish();

    cancel_8.cancel();
    cancel_50.cancel();
    rt.block_on(async move {
        for t in tasks_8 {
            let _ = t.await;
        }
        for t in tasks_50 {
            let _ = t.await;
        }
    });
}

fn build_50_mixed_processes() -> Vec<RawProcessInfo> {
    let mut list = Vec::with_capacity(50);
    for idx in 0..50u32 {
        let pid = 3000 + idx;
        let ct = 40_000 + u64::from(idx);
        let proc_item = match idx % 6 {
            0 => make_raw_proc(
                pid,
                ct,
                Some(1),
                "node.exe",
                Some(r"C:\Users\dev\.claude\cli.js"),
                None,
                Some("node.exe @anthropic-ai/claude-code"),
                &["CLAUDECODE"],
            ),
            1 => make_raw_proc(
                pid,
                ct,
                Some(1),
                "node.exe",
                Some(r"C:\Users\dev\.codex\codex.js"),
                None,
                Some("node.exe @openai/codex exec"),
                &["CODEX_HOME"],
            ),
            2 => make_raw_proc(
                pid,
                ct,
                Some(1),
                "python.exe",
                Some(r"C:\Users\dev\.orca\worker.py"),
                None,
                Some("python.exe orca-worker"),
                &["ORCA_SESSION_ID"],
            ),
            3 => make_raw_proc(
                pid,
                ct,
                Some(1),
                "language_server_windows_x64.exe",
                Some(r"C:\Users\dev\.gemini\antigravity\bin\language_server_windows_x64.exe"),
                None,
                Some("language_server_windows_x64.exe --antigravity-server"),
                &["ANTIGRAVITY_AGENT"],
            ),
            4 => make_raw_proc(
                pid,
                ct,
                Some(3000),
                "node.exe",
                Some(r"C:\Users\dev\mcp-servers\fs\index.js"),
                None,
                Some("node.exe mcp-server --transport stdio"),
                &["MCP_SERVER_NAME"],
            ),
            _ => make_raw_proc(
                pid,
                ct,
                Some(100),
                "node.exe",
                Some(r"C:\Program Files\nodejs\node.exe"),
                None,
                Some("node.exe app.js --port 3000"),
                &[],
            ),
        };
        list.push(proc_item);
    }
    list
}

fn bench_ai_fingerprint_and_reaper_and_metrics(c: &mut Criterion) {
    let engine = AiFingerprintEngine::from_embedded().expect("embedded signatures");
    let processes = build_50_mixed_processes();
    let mut registry = SessionRegistry::in_memory();
    let now = Utc::now();

    for idx in 0..4u32 {
        let sid = SessionId::parse(format!("bench-sess-{idx}")).expect("sid");
        let pid = 3000 + idx;
        let id = ProcessIdentity::new(pid, 40_000 + u64::from(idx)).expect("id");
        let state = if idx % 2 == 0 {
            SessionLifecycleState::Active
        } else {
            SessionLifecycleState::HasPendingRemnants
        };
        let _ = registry.upsert_session(AiSession {
            id: sid,
            tool: SessionTool::ClaudeCode,
            source: SessionSource::Hook,
            state,
            root_identity: Some(id),
            job_object_name: None,
            workspace_root: None,
            started_at: now - ChronoDuration::minutes(10),
            ended_at: (state != SessionLifecycleState::Active)
                .then_some(now - ChronoDuration::seconds(180)),
            last_seen_at: now,
            tracked_children: vec![id],
            associated_ports: Vec::new(),
        });
    }

    c.bench_function("ai_fingerprint_50_process_sweep", |b| {
        b.iter(|| {
            let mut matched = 0usize;
            for proc_item in &processes {
                if engine
                    .attribute_process(proc_item, &processes, Some(&registry))
                    .is_some()
                {
                    matched += 1;
                }
            }
            black_box(matched)
        });
    });

    let bg_cfg = load_embedded_background_apps().expect("embedded bg apps");
    let allowlist = immutable_system_allowlist(&bg_cfg);
    let clock = SystemClock::new();
    let mut reaper = OrphanReaper::new(ReaperConfig::default(), engine);

    c.bench_function("orphan_reaper_50_process_sweep", |b| {
        b.iter(|| {
            let candidates = reaper.tick(
                black_box(&processes),
                black_box(&registry),
                black_box(&allowlist),
                &clock,
            );
            black_box(candidates)
        });
    });

    let orphans: Vec<OrphanCandidate> = processes
        .iter()
        .take(15)
        .map(|p| OrphanCandidate {
            identity: p.identity,
            process_name: p.name.clone(),
            exe_path: p.exe_path.clone(),
            command_line: p.command_line.clone(),
            state: OrphanState::ConfirmedOrphan,
            reason: "ended".to_string(),
            ram_bytes: p.memory.private_bytes,
            confidence: 0.9,
            peb_read_degraded: false,
            cpu_percent: Some(0.0),
            evidence: Vec::new(),
            attribution: None,
            event_detected_at: now - ChronoDuration::seconds(150),
            grace_period_secs: 120,
        })
        .collect();

    let ports: Vec<PortInfo> = processes
        .iter()
        .take(20)
        .enumerate()
        .map(|(i, p)| PortInfo::new(4000 + i as u16, p.identity, &p.name, PortStatus::Active))
        .collect();

    let bg_apps: Vec<BackgroundAppEntry> = (0..8)
        .map(|i| BackgroundAppEntry {
            rule_id: format!("app-{i}"),
            display_name: format!("App {i}"),
            category: "utility".to_string(),
            level: if i % 2 == 0 {
                BackgroundAppLevel::Selected
            } else {
                BackgroundAppLevel::Identified
            },
            processes: vec![processes[20 + i].identity],
            total_private_bytes: 96 * 1024 * 1024,
            total_working_set_bytes: 120 * 1024 * 1024,
            warning_hint: "bg".to_string(),
            graceful_close: true,
        })
        .collect();

    let collector = MetricsCollector::default();
    c.bench_function("metrics_collector_50_process_attribution", |b| {
        b.iter(|| {
            let attr = collector.attribute_categories(
                black_box(&processes),
                black_box(&orphans),
                black_box(&ports),
                black_box(&bg_apps),
            );
            black_box(attr)
        });
    });
}

criterion_group!(
    benches,
    bench_scanner_and_resolver,
    bench_async_health_checker,
    bench_ai_fingerprint_and_reaper_and_metrics
);
criterion_main!(benches);
