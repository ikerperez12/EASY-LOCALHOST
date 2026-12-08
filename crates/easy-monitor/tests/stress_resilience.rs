#![forbid(unsafe_code)]

//! Stress & resilience verification suite covering all 8 Milestone M6.1 + M6.2 scenarios:
//! 1. 50 simultaneous localhost TCP listeners scanned & probed
//! 2. Concurrent `node.exe` / `python.exe` multi-root & monorepo differentiation
//! 3. Ephemeral listeners / child processes dying mid-scan cleanly
//! 4. Protected / `AccessDenied` / Session 0 / self PID remaining `Protected`
//! 5. PID reuse simulation (`ProcessIdentity` creation_time mismatch aborts close/trim)
//! 6. Sleep/Wake clock gap without spurious `ConfirmedOrphan`
//! 7. Dual-stack IPv4+IPv6 deduplication, `wslrelay.exe`, and disconnected/stalled Docker pipe (<200ms)
//! 8. Sustained 200+ cycle continuous loop verifying bounded caches & stable memory

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use easy_core::{
    immutable_system_allowlist, load_embedded_background_apps, AiSession, Clock, ClosePlan,
    ClosePreviewItem, CloseStepResult, DockerClient, DockerPortMapping, EasyError, EasyResult,
    GracefulCloseMethod, ListenerOrigin, MemoryProvider, NetworkProvider, OrphanState,
    PortHealthProbe, PortInfo, PortStatus, ProcessIdentity, ProcessMemoryMetrics, ProcessNode,
    ProcessProvider, ProjectConfidence, Protocol, RawListeningSocket, RawProcessInfo, SessionId,
    SessionLifecycleState, SessionSource, SessionTool, SmartTrimOutcome, SocketAddressKind,
    SystemClock, TreeCloseResult,
};
use easy_localhost::{
    AsyncHealthChecker, HealthCheckerConfig, LocalhostPipeline, LocalhostScanner, ProjectResolver,
    ProjectResolverConfig,
};
use easy_monitor::{BackgroundAppManager, MemoryRecoveryService, MetricsCollector};
use easy_sessions::{
    AiFingerprintEngine, OrphanReaper, ReaperConfig, RegistryConfig, SessionRegistry,
};
use easy_windows::{
    WindowsDockerClient, WindowsMemoryProvider, WindowsNetworkProvider, WindowsProcessProvider,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

struct ChildGuard {
    child: Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct MutableClock {
    epoch_secs: AtomicU64,
    mono_ms: AtomicU64,
}

impl MutableClock {
    fn new(start: DateTime<Utc>, initial_mono_ms: u64) -> Self {
        Self {
            epoch_secs: AtomicU64::new(start.timestamp().max(0) as u64),
            mono_ms: AtomicU64::new(initial_mono_ms),
        }
    }

    fn advance_secs(&self, secs: u64) {
        self.epoch_secs.fetch_add(secs, Ordering::SeqCst);
        self.mono_ms
            .fetch_add(secs.saturating_mul(1_000), Ordering::SeqCst);
    }
}

impl Clock for MutableClock {
    fn now_utc(&self) -> DateTime<Utc> {
        let secs = self.epoch_secs.load(Ordering::SeqCst) as i64;
        DateTime::from_timestamp(secs, 0).unwrap_or_else(Utc::now)
    }

    fn monotonic_ms(&self) -> u64 {
        self.mono_ms.load(Ordering::SeqCst)
    }
}

struct ScopedSelfNetworkProvider {
    inner: WindowsNetworkProvider,
    self_pid: u32,
    allowed_ports: HashSet<u16>,
}

impl NetworkProvider for ScopedSelfNetworkProvider {
    fn list_listening_sockets(&self) -> EasyResult<Vec<RawListeningSocket>> {
        let live = self.inner.list_listening_sockets()?;
        Ok(live
            .into_iter()
            .filter(|s| s.pid == self.self_pid && self.allowed_ports.contains(&s.port))
            .collect())
    }

    fn probe_localhost_health(&self, port: u16, timeout_ms: u64) -> EasyResult<PortHealthProbe> {
        self.inner.probe_localhost_health(port, timeout_ms)
    }
}

struct MockProcesses(Vec<RawProcessInfo>);

impl ProcessProvider for MockProcesses {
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
        _allowlist: &easy_core::ImmutableSystemAllowlist,
    ) -> EasyResult<TreeCloseResult> {
        Err(EasyError::AccessDenied {
            target: "mock".to_string(),
        })
    }
}

struct MockNetwork(Vec<RawListeningSocket>);

impl NetworkProvider for MockNetwork {
    fn list_listening_sockets(&self) -> EasyResult<Vec<RawListeningSocket>> {
        Ok(self.0.clone())
    }

    fn probe_localhost_health(&self, _port: u16, _timeout_ms: u64) -> EasyResult<PortHealthProbe> {
        Ok(PortHealthProbe::default())
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "each fixture declares its process attributes"
)]
fn mk_proc(
    pid: u32,
    creation_time: u64,
    parent_pid: Option<u32>,
    session_id: Option<u32>,
    name: &str,
    exe_path: Option<&Path>,
    cwd: Option<&Path>,
    args: Vec<String>,
) -> RawProcessInfo {
    RawProcessInfo {
        identity: ProcessIdentity::new(pid, creation_time).unwrap(),
        parent_pid,
        windows_session_id: session_id,
        name: name.to_string(),
        exe_path: exe_path.map(Path::to_path_buf),
        cwd: cwd.map(Path::to_path_buf),
        command_line: (!args.is_empty()).then(|| args.join(" ")),
        command_args: args,
        env_vars: Vec::new(),
        peb_read_degraded: false,
        has_top_level_hwnd: false,
        in_own_process_group: false,
        in_session_job: false,
        memory: ProcessMemoryMetrics {
            private_bytes: 64 * 1024 * 1024,
            working_set_bytes: 80 * 1024 * 1024,
            peak_working_set_bytes: 90 * 1024 * 1024,
            pagefile_bytes: 64 * 1024 * 1024,
        },
        is_accessible: true,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scenario_1_fifty_simultaneous_localhost_listeners_scanned_and_probed() {
    let cancel = CancellationToken::new();
    let mut ports = Vec::with_capacity(50);
    let mut tasks = Vec::with_capacity(50);

    for idx in 0..50usize {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind one of 50 listeners");
        let port = listener.local_addr().unwrap().port();
        ports.push(port);
        let is_http = idx < 40;
        let child_cancel = cancel.clone();

        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = child_cancel.cancelled() => break,
                    res = listener.accept() => {
                        let Ok((mut sock, _)) = res else { break; };
                        tokio::spawn(async move {
                            let mut buf = [0u8; 256];
                            let _ = sock.read(&mut buf).await;
                            if is_http {
                                let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n").await;
                            } else {
                                let _ = sock.write_all(b"+PONG\r\n").await;
                            }
                            let _ = sock.shutdown().await;
                        });
                    }
                }
            }
        }));
    }

    let allowed_ports: HashSet<u16> = ports.iter().copied().collect();
    let win_net = WindowsNetworkProvider::new();
    let win_procs = WindowsProcessProvider::new();
    let self_pid = std::process::id();

    // Verify all 50 listeners appear in real Win32 GetExtendedTcpTable output
    let all_os_sockets = win_net.list_listening_sockets().expect("win32 tcp table");
    let found_self_ports: HashSet<u16> = all_os_sockets
        .iter()
        .filter(|s| s.pid == self_pid && allowed_ports.contains(&s.port))
        .map(|s| s.port)
        .collect();
    assert_eq!(found_self_ports.len(), 50);

    let scoped_net = ScopedSelfNetworkProvider {
        inner: win_net,
        self_pid,
        allowed_ports,
    };
    let pipeline = LocalhostPipeline::with_components(
        LocalhostScanner::new(),
        ProjectResolver::new(),
        AsyncHealthChecker::with_config(HealthCheckerConfig::clamped(
            24,
            Duration::from_millis(600),
        )),
    );
    let clock = SystemClock::new();

    let started = Instant::now();
    let output = pipeline
        .run_async(
            &win_procs,
            &scoped_net,
            None,
            &clock,
            &CancellationToken::new(),
        )
        .await
        .expect("50-port pipeline run");
    let elapsed = started.elapsed();

    cancel.cancel();
    for task in tasks {
        let _ = task.await;
    }

    assert_eq!(output.ports.len(), 50);
    let active_count = output
        .ports
        .iter()
        .filter(|p| p.status == PortStatus::Active)
        .count();
    let listening_count = output
        .ports
        .iter()
        .filter(|p| p.status == PortStatus::Listening)
        .count();
    assert_eq!(active_count, 40);
    assert_eq!(listening_count, 10);
    assert!(
        output
            .ports
            .windows(2)
            .all(|w| (w[0].port, w[0].pid()) <= (w[1].port, w[1].pid())),
        "ports must remain deterministically sorted"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "50-port pipeline took {elapsed:?}, expected < 5s"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scenario_2_concurrent_node_and_python_multi_root_and_monorepo_differentiation() {
    let tmp = TempDir::new().expect("tempdir");

    // Monorepo with 3 distinct microservices
    let mono_root = tmp.path().join("acme-mono");
    fs::create_dir_all(mono_root.join(".git")).unwrap();
    fs::write(
        mono_root.join(".git").join("config"),
        "[remote \"origin\"]\n\turl = https://github.com/acme/acme-platform.git\n",
    )
    .unwrap();
    fs::write(
        mono_root.join("package.json"),
        r#"{"name": "acme-root", "workspaces": ["apps/*", "packages/*"]}"#,
    )
    .unwrap();

    let mono_services = [
        ("apps", "web", "@acme/web"),
        ("apps", "api", "@acme/api"),
        ("packages", "worker", "@acme/worker"),
    ];
    let mut svc_entries = Vec::new();
    for (folder, name, pkg) in mono_services {
        let dir = mono_root.join(folder).join(name);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("package.json"), format!(r#"{{"name": "{pkg}"}}"#)).unwrap();
        let script = dir.join("src").join("index.js");
        fs::write(&script, "console.log('ok');").unwrap();
        svc_entries.push((dir, script, pkg));
    }

    // Standalone Python ML repo + Node admin repo + ignored node_modules distraction
    let py_repo = tmp.path().join("ml-inference");
    fs::create_dir_all(&py_repo).unwrap();
    fs::write(
        py_repo.join("pyproject.toml"),
        "[project]\nname = \"ml-inference\"\n",
    )
    .unwrap();
    let py_entry = py_repo.join("serve.py");
    fs::write(&py_entry, "pass\n").unwrap();

    let node_repo = tmp.path().join("admin-portal");
    let nm_bin = node_repo.join("node_modules").join("vite").join("bin");
    fs::create_dir_all(&nm_bin).unwrap();
    fs::write(
        node_repo.join("package.json"),
        r#"{"name": "admin-portal"}"#,
    )
    .unwrap();
    let vite_js = nm_bin.join("vite.js");
    fs::write(&vite_js, "").unwrap();

    let mut procs = Vec::new();
    let mut sockets = Vec::new();
    let mut next_port = 4100u16;

    for (idx, (_dir, script, _pkg)) in svc_entries.iter().enumerate() {
        let pid = 6000 + idx as u32;
        procs.push(mk_proc(
            pid,
            100_000 + idx as u64,
            Some(100),
            Some(1),
            "node.exe",
            Some(Path::new(r"C:\Program Files\nodejs\node.exe")),
            Some(&mono_root),
            vec![
                "node.exe".to_string(),
                script.to_string_lossy().into_owned(),
            ],
        ));
        sockets.push(RawListeningSocket {
            protocol: Protocol::Tcp,
            local_ip: "127.0.0.1".to_string(),
            port: next_port,
            pid,
            address_kind: SocketAddressKind::LoopbackV4,
        });
        next_port += 1;
    }

    // 2 concurrent Python processes in ml-inference + 1 Node process with ignored node_modules arg
    for offset in 0..2u32 {
        let pid = 6100 + offset;
        procs.push(mk_proc(
            pid,
            200_000 + u64::from(offset),
            Some(100),
            Some(1),
            "python.exe",
            Some(Path::new(r"C:\Python\python.exe")),
            Some(&py_repo),
            vec![
                "python.exe".to_string(),
                py_entry.to_string_lossy().into_owned(),
            ],
        ));
        sockets.push(RawListeningSocket {
            protocol: Protocol::Tcp,
            local_ip: "127.0.0.1".to_string(),
            port: next_port,
            pid,
            address_kind: SocketAddressKind::LoopbackV4,
        });
        next_port += 1;
    }

    procs.push(mk_proc(
        6200,
        300_000,
        Some(100),
        Some(1),
        "node.exe",
        Some(Path::new(r"C:\Program Files\nodejs\node.exe")),
        Some(&node_repo),
        vec![
            "node.exe".to_string(),
            vite_js.to_string_lossy().into_owned(),
        ],
    ));
    sockets.push(RawListeningSocket {
        protocol: Protocol::Tcp,
        local_ip: "127.0.0.1".to_string(),
        port: next_port,
        pid: 6200,
        address_kind: SocketAddressKind::LoopbackV4,
    });

    let pipeline = Arc::new(LocalhostPipeline::new());
    let procs_provider = Arc::new(MockProcesses(procs));
    let net_provider = Arc::new(MockNetwork(sockets));
    let clock = Arc::new(SystemClock::new());

    let mut handles = Vec::new();
    for _ in 0..4 {
        let p = Arc::clone(&pipeline);
        let pp = Arc::clone(&procs_provider);
        let np = Arc::clone(&net_provider);
        let clk = Arc::clone(&clock);
        handles.push(tokio::spawn(async move {
            p.run_async(
                pp.as_ref(),
                np.as_ref(),
                None,
                clk.as_ref(),
                &CancellationToken::new(),
            )
            .await
            .unwrap()
        }));
    }

    for h in handles {
        let res = h.await.unwrap();
        assert_eq!(res.ports.len(), 6);
        let by_pid: BTreeMap<u32, &PortInfo> = res.ports.iter().map(|p| (p.pid(), p)).collect();

        assert_eq!(by_pid[&6000].project_name, "acme-platform");
        assert_eq!(by_pid[&6000].monorepo_package.as_deref(), Some("@acme/web"));
        assert_eq!(by_pid[&6000].project_confidence, ProjectConfidence::High);

        assert_eq!(by_pid[&6001].project_name, "acme-platform");
        assert_eq!(by_pid[&6001].monorepo_package.as_deref(), Some("@acme/api"));

        assert_eq!(by_pid[&6002].project_name, "acme-platform");
        assert_eq!(
            by_pid[&6002].monorepo_package.as_deref(),
            Some("@acme/worker")
        );

        assert_eq!(by_pid[&6100].project_name, "ml-inference");
        assert_eq!(by_pid[&6100].monorepo_package, None);
        assert_eq!(by_pid[&6101].project_name, "ml-inference");

        assert_eq!(by_pid[&6200].project_name, "admin-portal");
        assert_eq!(PathBuf::from(&by_pid[&6200].project_root), node_repo);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scenario_3_ephemeral_listeners_and_children_dying_mid_scan_cleanly() {
    // Part A: Explicit mid-scan process disappearance race (ProcessNotFound between socket scan and inspect)
    struct DisappearingProcessProvider;
    impl ProcessProvider for DisappearingProcessProvider {
        fn list_processes(&self) -> EasyResult<Vec<RawProcessInfo>> {
            Ok(vec![mk_proc(
                7001,
                555,
                Some(1),
                Some(1),
                "survivor.exe",
                None,
                None,
                Vec::new(),
            )])
        }

        fn get_process(&self, identity: ProcessIdentity) -> EasyResult<Option<RawProcessInfo>> {
            Err(EasyError::ProcessNotFound { identity })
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

    let scanner = LocalhostScanner::new();
    let net = MockNetwork(vec![
        RawListeningSocket {
            protocol: Protocol::Tcp,
            local_ip: "127.0.0.1".to_string(),
            port: 3901,
            pid: 7001,
            address_kind: SocketAddressKind::LoopbackV4,
        },
        RawListeningSocket {
            protocol: Protocol::Tcp,
            local_ip: "127.0.0.1".to_string(),
            port: 3902,
            pid: 7002, // exited right after socket snapshot!
            address_kind: SocketAddressKind::LoopbackV4,
        },
    ]);
    let ports = scanner
        .scan(&DisappearingProcessProvider, &net, None)
        .unwrap();
    assert_eq!(ports.len(), 1);
    assert_eq!(ports[0].pid(), 7001);

    // Part B: Real live listener open/close churn + real short-lived processes dying mid-scan
    let stop = Arc::new(AtomicBool::new(false));
    let stop_churn = Arc::clone(&stop);
    let churn_task = tokio::spawn(async move {
        let mut cycles = 0usize;
        while !stop_churn.load(Ordering::Relaxed) {
            if let Ok(listener) = TcpListener::bind("127.0.0.1:0").await {
                let _ = listener.local_addr();
                tokio::time::sleep(Duration::from_millis(5)).await;
                drop(listener);
            }
            cycles += 1;
        }
        cycles
    });

    let stop_proc = Arc::clone(&stop);
    let proc_thread = std::thread::spawn(move || {
        while !stop_proc.load(Ordering::Relaxed) {
            if let Ok(mut child) = Command::new("cmd.exe")
                .args(["/c", "exit 0"])
                .creation_flags(CREATE_NO_WINDOW)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                let _ = child.wait();
            }
        }
    });

    let win_net = WindowsNetworkProvider::new();
    let win_procs = WindowsProcessProvider::new();
    for _ in 0..10 {
        let scanned = scanner
            .scan(&win_procs, &win_net, None)
            .expect("churn scan must succeed");
        let _ = scanned.len();
    }

    stop.store(true, Ordering::Relaxed);
    let churn_cycles = churn_task.await.unwrap();
    let _ = proc_thread.join();
    assert!(churn_cycles > 0);
}

#[test]
fn scenario_4_protected_access_denied_session0_and_self_pid_remain_protected() {
    let bg_cfg = load_embedded_background_apps().unwrap();
    let allowlist = immutable_system_allowlist(&bg_cfg);
    let self_pid = std::process::id();

    let win_procs = WindowsProcessProvider::new();
    let win_mem = WindowsMemoryProvider::new();

    let live_procs = win_procs.list_processes().expect("list real processes");
    let self_raw = live_procs
        .iter()
        .find(|p| p.identity.pid == self_pid)
        .expect("self process must be visible");

    // 1. Real WindowsMemoryProvider::trim_working_set refuses self PID
    let self_trim = win_mem
        .trim_working_set(self_raw.identity, &allowlist)
        .unwrap();
    assert!(matches!(
        self_trim,
        SmartTrimOutcome::SkippedProtected { .. }
    ));

    // 2. Real WindowsProcessProvider::execute_close_plan refuses self PID & lsass.exe
    let self_plan = ClosePlan::new(
        self_raw.identity,
        vec![ClosePreviewItem {
            identity: self_raw.identity,
            parent_pid: self_raw.parent_pid,
            depth: 0,
            name: self_raw.name.clone(),
            role: "self".to_string(),
            protected: false, // Even if caller forged protected=false!
            protection_reason: None,
            graceful_method: GracefulCloseMethod::None,
            private_bytes: self_raw.memory.private_bytes,
            ports: Vec::new(),
        }],
    );
    let close_self = win_procs
        .execute_close_plan(&self_plan, &allowlist)
        .unwrap();
    assert_eq!(close_self.terminated_count, 0);
    assert_eq!(close_self.skipped_count, 1);
    assert!(matches!(
        close_self.steps[0].result,
        CloseStepResult::SkippedProtected { .. }
    ));

    // 3. OrphanReaper, BackgroundAppManager, and MemoryRecoveryService protect OS / Session 0 / AccessDenied / IDE
    let mut access_denied = mk_proc(
        8801,
        500,
        Some(1),
        Some(1),
        "secret.exe",
        None,
        None,
        Vec::new(),
    );
    access_denied.is_accessible = false;
    access_denied.peb_read_degraded = true;
    access_denied.identity = ProcessIdentity::unverified_pid(8801).unwrap();

    let session0_svc = mk_proc(
        8802,
        500,
        Some(500),
        Some(0),
        "custom-svc.exe",
        Some(Path::new(r"C:\Program Files\Vendor\svc.exe")),
        None,
        Vec::new(),
    );
    let lsass = mk_proc(
        700,
        10,
        Some(600),
        Some(0),
        "lsass.exe",
        Some(Path::new(r"C:\Windows\System32\lsass.exe")),
        None,
        Vec::new(),
    );
    let defender = mk_proc(
        800,
        11,
        Some(600),
        Some(0),
        "MsMpEng.exe",
        Some(Path::new(r"C:\Program Files\Windows Defender\MsMpEng.exe")),
        None,
        Vec::new(),
    );
    let antigravity_ide = RawProcessInfo {
        has_top_level_hwnd: true,
        ..mk_proc(
            8803,
            600,
            Some(1000),
            Some(1),
            "antigravity.exe",
            Some(Path::new(
                r"C:\Users\dev\AppData\Local\Programs\Antigravity\antigravity.exe",
            )),
            None,
            Vec::new(),
        )
    };

    let snapshot = vec![
        self_raw.clone(),
        access_denied.clone(),
        session0_svc.clone(),
        lsass.clone(),
        defender.clone(),
        antigravity_ide.clone(),
    ];

    let manager = BackgroundAppManager::new(bg_cfg).with_allowlist(allowlist.clone());
    assert!(manager.classify_processes(&snapshot).is_empty());

    let clock = MutableClock::new(Utc::now(), 1_000);
    let registry = SessionRegistry::in_memory();
    let mut reaper = OrphanReaper::new(
        ReaperConfig::default(),
        AiFingerprintEngine::from_embedded().unwrap(),
    );
    let recovery = MemoryRecoveryService::new(allowlist.clone());

    for proc_item in [self_raw, &access_denied, &session0_svc, &lsass, &defender] {
        let cand = reaper.evaluate_process(
            proc_item,
            &snapshot,
            &registry,
            &allowlist,
            &clock,
            Some(0.0),
        );
        assert_eq!(
            cand.state,
            OrphanState::Protected,
            "process '{}' (pid={}) must remain Protected",
            proc_item.name,
            proc_item.identity.pid
        );
        let elig = recovery.classify_orphan_for_cleanup(&cand, Some(proc_item));
        assert!(
            matches!(elig, easy_monitor::OrphanCleanupEligibility::Blocked { .. }),
            "protected orphan '{}' must be blocked from cleanup",
            proc_item.name
        );
    }

    // Active IDE GUI window is never flagged as an orphan in tick() and is blocked by MemoryRecoveryService
    let ide_tick = reaper.tick(
        std::slice::from_ref(&antigravity_ide),
        &registry,
        &allowlist,
        &clock,
    );
    assert!(ide_tick.is_empty());
    let ide_cand = reaper.evaluate_process(
        &antigravity_ide,
        &snapshot,
        &registry,
        &allowlist,
        &clock,
        Some(0.0),
    );
    assert!(matches!(
        recovery.classify_orphan_for_cleanup(&ide_cand, Some(&antigravity_ide)),
        easy_monitor::OrphanCleanupEligibility::Blocked { .. }
    ));

    // Also confirm real OS snapshot contains Session 0 / inaccessible processes handled safely
    assert!(
        live_procs
            .iter()
            .any(|p| p.windows_session_id == Some(0) || !p.is_accessible),
        "live Windows process table should include Session 0 or inaccessible system entries"
    );
}

#[test]
fn scenario_5_pid_reuse_creation_time_mismatch_aborts_close_and_trim() {
    let child = Command::new("python")
        .args(["-c", "import time; time.sleep(20)"])
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn temporary python process");
    let pid = child.id();
    let mut guard = ChildGuard { child };
    std::thread::sleep(Duration::from_millis(120));

    let win_procs = WindowsProcessProvider::new();
    let win_mem = WindowsMemoryProvider::new();
    let bg_cfg = load_embedded_background_apps().unwrap();
    let allowlist = immutable_system_allowlist(&bg_cfg);

    let live = win_procs
        .list_processes()
        .unwrap()
        .into_iter()
        .find(|p| p.identity.pid == pid)
        .expect("child process visible");

    // Simulate stale ProcessIdentity from a prior process that held the same PID
    let stale_creation = live.identity.creation_time.saturating_sub(10_000).max(1);
    let stale_id = ProcessIdentity::new(pid, stale_creation).unwrap();
    assert!(!stale_id.matches_live(pid, live.identity.creation_time));

    let stale_plan = ClosePlan::new(
        stale_id,
        vec![ClosePreviewItem {
            identity: stale_id,
            parent_pid: live.parent_pid,
            depth: 0,
            name: live.name.clone(),
            role: "reused_pid_test".to_string(),
            protected: false,
            protection_reason: None,
            graceful_method: GracefulCloseMethod::None,
            private_bytes: live.memory.private_bytes,
            ports: Vec::new(),
        }],
    );

    let close_res = win_procs
        .execute_close_plan(&stale_plan, &allowlist)
        .unwrap();
    assert_eq!(close_res.terminated_count, 0);
    assert_eq!(close_res.skipped_count, 1);
    assert!(matches!(
        close_res.steps[0].result,
        CloseStepResult::IdentityMismatch { actual_creation_time }
            if actual_creation_time == live.identity.creation_time
    ));

    // Process MUST still be alive!
    assert!(
        guard.child.try_wait().unwrap().is_none(),
        "PID reuse guard failed: live process was terminated despite creation_time mismatch!"
    );

    // Memory trim MUST also reject stale identity
    let trim_res = win_mem.trim_working_set(stale_id, &allowlist);
    assert!(matches!(
        trim_res,
        Err(EasyError::ProcessIdentityMismatch { .. })
    ));

    // ProjectResolver cache MUST NOT serve stale entry across PID reuse
    let tmp = TempDir::new().unwrap();
    let dir_a = tmp.path().join("proj-a");
    fs::create_dir_all(&dir_a).unwrap();
    fs::write(dir_a.join("package.json"), r#"{"name": "proj-a"}"#).unwrap();
    let clock = SystemClock::new();
    let resolver = ProjectResolver::new();
    let m1 = resolver.resolve_process(stale_id, &dir_a.to_string_lossy(), &[], "", false, &clock);
    assert_eq!(m1.project_name, "proj-a");
    fs::write(dir_a.join("package.json"), r#"{"name": "proj-b"}"#).unwrap();
    let m2 = resolver.resolve_process(
        live.identity,
        &dir_a.to_string_lossy(),
        &[],
        "",
        false,
        &clock,
    );
    assert_eq!(m2.project_name, "proj-b");
    assert_eq!(resolver.cache_stats().misses, 2);

    drop(guard);
}

#[test]
fn scenario_6_sleep_wake_clock_gap_preserves_grace_window_and_multi_tick_safety() {
    let start = Utc::now() - ChronoDuration::hours(3);
    let clock = MutableClock::new(start, 1_000);
    let bg_cfg = load_embedded_background_apps().unwrap();
    let allowlist = immutable_system_allowlist(&bg_cfg);
    let engine = AiFingerprintEngine::from_embedded().unwrap();
    let mut reaper = OrphanReaper::new(ReaperConfig::default(), engine);

    let parent_id = ProcessIdentity::new(3000, 10).unwrap();
    let child_id = ProcessIdentity::new(3001, 20).unwrap();

    let explorer_proc = mk_proc(
        100,
        1,
        None,
        Some(1),
        "explorer.exe",
        Some(Path::new(r"C:\Windows\explorer.exe")),
        None,
        vec!["explorer.exe".to_string()],
    );
    let parent_proc = mk_proc(
        3000,
        10,
        Some(100),
        Some(1),
        "claude.exe",
        Some(Path::new(r"C:\Users\dev\.claude\claude.exe")),
        None,
        vec!["claude.exe".to_string()],
    );
    let mut child_proc = mk_proc(
        3001,
        20,
        Some(3000),
        Some(1),
        "node.exe",
        Some(Path::new(r"C:\Program Files\nodejs\node.exe")),
        None,
        vec![
            "node.exe".to_string(),
            "mcp-server".to_string(),
            "--transport stdio".to_string(),
        ],
    );
    child_proc
        .env_vars
        .push(("MCP_SERVER_NAME".to_string(), "docs".to_string()));

    let mut registry = SessionRegistry::in_memory();
    let sid = SessionId::parse("sleep-wake-sess").unwrap();
    registry
        .upsert_session(AiSession {
            id: sid.clone(),
            tool: SessionTool::ClaudeCode,
            source: SessionSource::Hook,
            state: SessionLifecycleState::Active,
            root_identity: Some(parent_id),
            job_object_name: None,
            workspace_root: None,
            started_at: start,
            ended_at: None,
            last_seen_at: start,
            tracked_children: vec![child_id],
            associated_ports: Vec::new(),
        })
        .unwrap();

    // Tick 1 before sleep: parent & explorer alive -> no orphan candidates
    let snap_alive = vec![explorer_proc, parent_proc, child_proc.clone()];
    assert!(reaper
        .tick(&snap_alive, &registry, &allowlist, &clock)
        .is_empty());

    // Simulate 2-hour Windows Sleep/Wake gap with active session still alive
    clock.advance_secs(7_200);
    assert!(reaper
        .tick(&snap_alive, &registry, &allowlist, &clock)
        .is_empty());

    // Now post-wake, parent exits and session ends (`event_detected_at = now_wake`, NOT 3h creation_time)
    let wake_now = clock.now_utc();
    registry
        .reconcile_closure(
            &sid,
            easy_sessions::CloseConfirmation::Confirmed,
            vec![child_id],
            wake_now,
        )
        .unwrap();
    let snap_after_end = vec![child_proc.clone()];

    // Tick 2 at wake_now: grace remaining must be ~120s, state SuspectedOrphan
    let c1 = reaper.tick(&snap_after_end, &registry, &allowlist, &clock);
    assert_eq!(c1.len(), 1);
    assert_eq!(c1[0].state, OrphanState::SuspectedOrphan);
    assert_eq!(c1[0].event_detected_at, wake_now);
    assert!(!c1[0].is_grace_elapsed(wake_now));

    // Even after 125s on tick 3 (2/3 consecutive cycles), MUST still be SuspectedOrphan until cycle 3!
    clock.advance_secs(125);
    let c2 = reaper.tick(&snap_after_end, &registry, &allowlist, &clock);
    assert_eq!(c2.len(), 1);
    assert!(c2[0].is_grace_elapsed(clock.now_utc()));
    assert_eq!(c2[0].state, OrphanState::SuspectedOrphan);

    // Tick 4 (3/3 consecutive cycles + post-event_detected_at grace elapsed) -> ConfirmedOrphan
    clock.advance_secs(5);
    let c3 = reaper.tick(&snap_after_end, &registry, &allowlist, &clock);
    assert_eq!(c3.len(), 1);
    assert_eq!(c3[0].state, OrphanState::ConfirmedOrphan);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scenario_7_dual_stack_wslrelay_and_disconnected_docker_pipe_under_200ms() {
    let win_net = WindowsNetworkProvider::new();
    let v4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let v4_port = v4.local_addr().unwrap().port();
    let v6_opt = TcpListener::bind("[::1]:0").await.ok();
    let v6_port = v6_opt.as_ref().map(|l| l.local_addr().unwrap().port());

    let sockets = win_net.list_listening_sockets().unwrap();
    let pid = std::process::id();
    assert!(sockets.iter().any(|s| s.pid == pid
        && s.port == v4_port
        && s.address_kind == SocketAddressKind::LoopbackV4));
    if let Some(p6) = v6_port {
        assert!(sockets.iter().any(|s| s.pid == pid
            && s.port == p6
            && s.address_kind == SocketAddressKind::LoopbackV6));
    }
    drop(v4);
    drop(v6_opt);

    // Dual-stack deduplication + wslrelay.exe + missing/disconnected Docker pipe < 200ms
    let missing_pipe = format!(
        r"\\.\pipe\easy-localhost-nonexistent-{}",
        std::process::id()
    );
    let docker_client = WindowsDockerClient::with_pipe_and_timeout(missing_pipe, 150);

    let procs = MockProcesses(vec![
        mk_proc(
            9101,
            100,
            Some(1),
            Some(1),
            "node.exe",
            None,
            None,
            Vec::new(),
        ),
        mk_proc(
            9102,
            101,
            Some(1),
            Some(1),
            "wslrelay.exe",
            None,
            None,
            Vec::new(),
        ),
    ]);
    let net = MockNetwork(vec![
        RawListeningSocket {
            protocol: Protocol::Tcp,
            local_ip: "::".to_string(),
            port: 3000,
            pid: 9101,
            address_kind: SocketAddressKind::WildcardV6,
        },
        RawListeningSocket {
            protocol: Protocol::Tcp,
            local_ip: "0.0.0.0".to_string(),
            port: 3000,
            pid: 9101,
            address_kind: SocketAddressKind::WildcardV4,
        },
        RawListeningSocket {
            protocol: Protocol::Tcp,
            local_ip: "::1".to_string(),
            port: 3000,
            pid: 9101,
            address_kind: SocketAddressKind::LoopbackV6,
        },
        RawListeningSocket {
            protocol: Protocol::Tcp,
            local_ip: "127.0.0.1".to_string(),
            port: 3000,
            pid: 9101,
            address_kind: SocketAddressKind::LoopbackV4,
        },
        RawListeningSocket {
            protocol: Protocol::Tcp,
            local_ip: "127.0.0.1".to_string(),
            port: 5173,
            pid: 9102,
            address_kind: SocketAddressKind::LoopbackV4,
        },
    ]);

    let scanner = LocalhostScanner::new();
    let t0 = Instant::now();
    let scanned = scanner.scan(&procs, &net, Some(&docker_client)).unwrap();
    let elapsed_real_missing = t0.elapsed();
    assert!(
        elapsed_real_missing < Duration::from_millis(200),
        "disconnected Docker pipe scan took {elapsed_real_missing:?}, expected < 200ms"
    );
    assert_eq!(scanned.len(), 2);
    assert_eq!(scanned[0].port, 3000);
    assert_eq!(scanned[0].address_kind, SocketAddressKind::LoopbackV4);
    assert_eq!(scanned[0].origin, ListenerOrigin::Native);
    assert_eq!(scanned[1].port, 5173);
    assert_eq!(scanned[1].origin, ListenerOrigin::Wsl2Relay);

    // Also test failing DockerClient mock returning error cleanly without failing scan
    struct FailingDocker;
    impl DockerClient for FailingDocker {
        fn is_available(&self) -> bool {
            true
        }

        fn list_port_mappings(&self) -> EasyResult<Vec<DockerPortMapping>> {
            Err(EasyError::Platform {
                operation: "docker_pipe".to_string(),
                message: "simulated stalled pipe".to_string(),
            })
        }
    }
    let t1 = Instant::now();
    let scanned_broken = scanner.scan(&procs, &net, Some(&FailingDocker)).unwrap();
    assert!(t1.elapsed() < Duration::from_millis(200));
    assert_eq!(scanned_broken.len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scenario_8_sustained_200_plus_cycle_loop_bounded_caches_and_stable_memory() {
    let tmp = TempDir::new().unwrap();
    let proj_dir = tmp.path().join("soak-app");
    fs::create_dir_all(&proj_dir).unwrap();
    fs::write(proj_dir.join("package.json"), r#"{"name": "soak-app"}"#).unwrap();

    let cancel = CancellationToken::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let srv_cancel = cancel.clone();
    let srv_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = srv_cancel.cancelled() => break,
                res = listener.accept() => {
                    let Ok((mut s, _)) = res else { break; };
                    tokio::spawn(async move {
                        let mut b = [0u8; 128];
                        let _ = s.read(&mut b).await;
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                        let _ = s.shutdown().await;
                    });
                }
            }
        }
    });

    let resolver = ProjectResolver::with_config(ProjectResolverConfig {
        ttl_ms: 30_000,
        max_cache_entries: 64,
        max_traversal_depth: 12,
    });
    let pipeline = LocalhostPipeline::with_components(
        LocalhostScanner::new(),
        resolver,
        AsyncHealthChecker::new(),
    );
    let mut collector = MetricsCollector::new(32);
    let mut reaper = OrphanReaper::new(
        ReaperConfig::default(),
        AiFingerprintEngine::from_embedded().unwrap(),
    );
    let bg_cfg = load_embedded_background_apps().unwrap();
    let allowlist = immutable_system_allowlist(&bg_cfg);
    let mut registry = SessionRegistry::open_with_config(
        tmp.path().join("registry.json"),
        RegistryConfig {
            max_minimal_records: 50,
            max_closed_sessions: 20,
        },
    )
    .unwrap();

    let win_procs = WindowsProcessProvider::new();
    let win_net = WindowsNetworkProvider::new();
    let win_mem = WindowsMemoryProvider::new();
    let self_pid = std::process::id();
    let self_id = win_procs
        .list_processes()
        .unwrap()
        .into_iter()
        .find(|p| p.identity.pid == self_pid)
        .expect("self identity")
        .identity;

    let clock = MutableClock::new(Utc::now(), 1_000);
    let mut mem_after_warmup: Option<ProcessMemoryMetrics> = None;

    for cycle in 0..240u32 {
        clock.advance_secs(1);

        // Rotate ProcessIdentity so ProjectResolver cache fills & evicts past max_cache_entries=64
        let proc_info = mk_proc(
            12_000 + (cycle % 100),
            50_000 + u64::from(cycle),
            Some(100),
            Some(1),
            "node.exe",
            Some(Path::new(r"C:\Program Files\nodejs\node.exe")),
            Some(&proj_dir),
            vec!["node.exe".to_string(), "server.js".to_string()],
        );
        let procs_mock = MockProcesses(vec![proc_info.clone()]);
        let net_mock = MockNetwork(vec![RawListeningSocket {
            protocol: Protocol::Tcp,
            local_ip: "127.0.0.1".to_string(),
            port,
            pid: proc_info.identity.pid,
            address_kind: SocketAddressKind::LoopbackV4,
        }]);

        let out = pipeline
            .run_async(
                &procs_mock,
                &net_mock,
                None,
                &clock,
                &CancellationToken::new(),
            )
            .await
            .unwrap();
        assert_eq!(out.ports.len(), 1);
        assert_eq!(out.ports[0].status, PortStatus::Active);

        let _ = reaper.tick(
            std::slice::from_ref(&proc_info),
            &registry,
            &allowlist,
            &clock,
        );
        let _ = collector.sample_system(&win_mem).unwrap();

        let sid = SessionId::parse(format!("soak-{cycle}")).unwrap();
        registry
            .upsert_session(AiSession {
                id: sid.clone(),
                tool: SessionTool::ClaudeCode,
                source: SessionSource::Hook,
                state: SessionLifecycleState::ClosedCleanly,
                root_identity: Some(proc_info.identity),
                job_object_name: None,
                workspace_root: Some(proj_dir.clone()),
                started_at: clock.now_utc(),
                ended_at: Some(clock.now_utc()),
                last_seen_at: clock.now_utc(),
                tracked_children: Vec::new(),
                associated_ports: Vec::new(),
            })
            .unwrap();
        registry
            .record_minimal(easy_core::MinimalSessionRecord {
                tool: SessionTool::ClaudeCode,
                session_id: sid,
                identity: proc_info.identity,
                cwd: Some(proj_dir.clone()),
                timestamp: clock.now_utc(),
            })
            .unwrap();

        if cycle % 40 == 0 {
            registry.save().unwrap();
            let _ = win_net.list_listening_sockets().unwrap();
        }
        if cycle == 20 {
            mem_after_warmup = win_mem.process_memory_metrics(self_id).unwrap();
        }
    }

    let mem_after_soak = win_mem
        .process_memory_metrics(self_id)
        .unwrap()
        .expect("self process metrics");
    let warmup = mem_after_warmup.expect("warmup metrics");

    cancel.cancel();
    let _ = srv_task.await;

    assert!(pipeline.resolver().cache_len() <= 64);
    assert!(pipeline.resolver().cache_stats().evictions > 0);
    assert_eq!(collector.history().len(), 32);
    assert!(registry.minimal_records().len() <= 50);
    assert!(registry.sessions().count() <= 20);

    let private_growth = mem_after_soak
        .private_bytes
        .saturating_sub(warmup.private_bytes);
    assert!(
        private_growth < 32 * 1024 * 1024,
        "unexpected private memory growth across 240 cycles: {} bytes",
        private_growth
    );
}
