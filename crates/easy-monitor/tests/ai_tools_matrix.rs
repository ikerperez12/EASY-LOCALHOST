#![forbid(unsafe_code)]

//! Independent 4-tool AI verification matrix + MCP stdio + v4.1.0 -> v4.2.0
//! 3-metric memory cleanup verification (Milestone M7 + Errata #15).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use easy_core::{
    immutable_system_allowlist, load_embedded_background_apps, sanitize_command_line, AuditConfig,
    AuditLogger, BackgroundAppEntry, CleanupOutcome, Clock, ClosePlan, EasyResult,
    HookCompatibility, ImmutableSystemAllowlist, JobController, MemoryCleanupLevel,
    OrphanCandidate, OrphanState, ProcessIdentity, ProcessMemoryMetrics, ProcessNode,
    ProcessProvider, RawProcessInfo, SessionId, SessionLifecycleState, SessionSource, SessionTool,
    SystemMemoryMetrics, TreeCloseResult,
};
use easy_monitor::{
    HonestMemoryReport, MemoryRecoveryService, PostSessionPlanRequest, SmartTrimTarget,
};
use easy_sessions::{
    default_hook_matrix, handle_hook_start, handle_hook_stop, parse_native_hook_payload,
    AiFingerprintEngine, HookInstaller, HookStartInput, HookStopInput, ManagedSessionLauncher,
    OrphanReaper, ReaperConfig, SessionRegistry, SessionsError,
};
use easy_windows::{
    WindowsJobController, WindowsMemoryProvider, WindowsProcessProvider, WrappedSpawnRequest,
};
use tempfile::TempDir;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

struct TestClock {
    epoch_secs: AtomicU64,
    mono_ms: AtomicU64,
}

impl TestClock {
    fn new(now: DateTime<Utc>) -> Self {
        Self {
            epoch_secs: AtomicU64::new(now.timestamp().max(0) as u64),
            mono_ms: AtomicU64::new(1_000),
        }
    }

    fn advance_secs(&self, secs: u64) {
        self.epoch_secs.fetch_add(secs, Ordering::SeqCst);
        self.mono_ms
            .fetch_add(secs.saturating_mul(1_000), Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now_utc(&self) -> DateTime<Utc> {
        let secs = self.epoch_secs.load(Ordering::SeqCst) as i64;
        DateTime::from_timestamp(secs, 0).unwrap_or_else(Utc::now)
    }

    fn monotonic_ms(&self) -> u64 {
        self.mono_ms.load(Ordering::SeqCst)
    }
}

struct MockProcessSnapshot {
    processes: Mutex<Vec<RawProcessInfo>>,
}

impl MockProcessSnapshot {
    fn new(processes: Vec<RawProcessInfo>) -> Self {
        Self {
            processes: Mutex::new(processes),
        }
    }

    fn set(&self, processes: Vec<RawProcessInfo>) {
        *self.processes.lock().unwrap() = processes;
    }
}

impl ProcessProvider for MockProcessSnapshot {
    fn list_processes(&self) -> EasyResult<Vec<RawProcessInfo>> {
        Ok(self.processes.lock().unwrap().clone())
    }

    fn get_process(&self, identity: ProcessIdentity) -> EasyResult<Option<RawProcessInfo>> {
        Ok(self
            .processes
            .lock()
            .unwrap()
            .iter()
            .find(|p| p.identity == identity)
            .cloned())
    }

    fn build_process_tree(&self, _root: ProcessIdentity) -> EasyResult<Option<ProcessNode>> {
        Ok(None)
    }

    fn execute_close_plan(
        &self,
        plan: &ClosePlan,
        _allowlist: &ImmutableSystemAllowlist,
    ) -> EasyResult<TreeCloseResult> {
        Ok(TreeCloseResult {
            root: plan.root,
            steps: Vec::new(),
            revalidated_nodes: plan.items.len(),
            terminated_count: plan.items.iter().filter(|i| !i.protected).count(),
            already_exited_count: 0,
            skipped_count: plan.items.iter().filter(|i| i.protected).count(),
            failed_count: 0,
            survivor_pass_ran: true,
            attributed_private_bytes_before: plan.attributed_private_bytes_before,
        })
    }
}

#[derive(Default)]
struct MockJobRegistry {
    jobs: Mutex<BTreeMap<String, Vec<ProcessIdentity>>>,
}

impl MockJobRegistry {
    fn insert_member(&self, job_name: &str, id: ProcessIdentity) {
        self.jobs
            .lock()
            .unwrap()
            .entry(job_name.to_string())
            .or_default()
            .push(id);
    }
}

impl JobController for MockJobRegistry {
    fn assign_to_session_job(
        &self,
        session_id: &SessionId,
        identity: ProcessIdentity,
    ) -> EasyResult<String> {
        let name = format!("MockJob-{}", session_id.as_str());
        self.insert_member(&name, identity);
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
        let count = self
            .jobs
            .lock()
            .unwrap()
            .remove(job_name)
            .map(|v| v.len())
            .unwrap_or(0);
        Ok(count)
    }
}

#[allow(clippy::too_many_arguments)]
fn make_proc(
    pid: u32,
    creation_time: u64,
    parent_pid: Option<u32>,
    name: &str,
    exe_path: Option<&str>,
    cmd: Option<&str>,
    cwd: Option<&Path>,
    env_keys: &[&str],
) -> RawProcessInfo {
    RawProcessInfo {
        identity: ProcessIdentity::new(pid, creation_time).unwrap(),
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
            private_bytes: 180 * 1024 * 1024,
            working_set_bytes: 220 * 1024 * 1024,
            peak_working_set_bytes: 240 * 1024 * 1024,
            pagefile_bytes: 180 * 1024 * 1024,
        },
        is_accessible: true,
    }
}

#[test]
fn matrix_1_hook_compatibility_enforcement_repo_guard_and_rollback() {
    let matrix = default_hook_matrix();
    let by_tool: HashMap<_, _> = matrix.iter().map(|h| (h.tool.clone(), h)).collect();
    assert_eq!(
        by_tool[&SessionTool::ClaudeCode].compatibility,
        HookCompatibility::NativeVerified
    );
    assert_eq!(
        by_tool[&SessionTool::CodexCli].compatibility,
        HookCompatibility::NativeVerified
    );
    assert_eq!(
        by_tool[&SessionTool::Orca].compatibility,
        HookCompatibility::WrapOrPassiveOnly
    );
    assert_eq!(
        by_tool[&SessionTool::Antigravity].compatibility,
        HookCompatibility::WrapOrPassiveOnly
    );

    let tmp = TempDir::new().unwrap();
    let user_home = tmp.path().join("home");
    let backup_dir = tmp.path().join("backups");
    let verify_reg = tmp.path().join("verify_registry.json");
    fs::create_dir_all(user_home.join(".claude")).unwrap();
    fs::create_dir_all(user_home.join(".codex")).unwrap();

    let claude_orig = "{\n  \"theme\": \"dark\"\n}\n";
    let claude_cfg = user_home.join(".claude").join("settings.json");
    fs::write(&claude_cfg, claude_orig).unwrap();

    let codex_orig = "model = \"gpt-5-codex\"\n";
    let codex_cfg = user_home.join(".codex").join("config.toml");
    fs::write(&codex_cfg, codex_orig).unwrap();

    let clock = TestClock::new(Utc::now());
    let installer = HookInstaller::new(&backup_dir).with_user_home(&user_home);

    // 1. NativeVerified tools: ClaudeCode & CodexCli support diff preview, backup, verify, and 1-click rollback
    for (tool, cfg_path, orig_content) in [
        (SessionTool::ClaudeCode, &claude_cfg, claude_orig),
        (SessionTool::CodexCli, &codex_cfg, codex_orig),
    ] {
        let preview = installer.preview_install(&tool, None).unwrap();
        assert!(!preview.already_installed);
        assert!(!preview.requires_repo_authorization);
        assert!(preview.unified_diff.contains("easy-localhost hook start"));
        assert!(preview.unified_diff.contains("easy-localhost hook stop"));

        let installed = installer.install(&tool, None, None, &clock).unwrap();
        assert!(installed.modified);
        assert!(installed.backup_path.is_some());

        let report = installer
            .verify_hooks(&tool, Some(cfg_path), &verify_reg, &clock)
            .unwrap();
        assert!(report.round_trip_ok);
        assert!(report.config_hook_present);
        assert!(report.privacy_minimized);

        let uninstalled = installer.uninstall(&tool, None).unwrap();
        assert!(uninstalled.existed_before);
        let restored = fs::read_to_string(cfg_path).unwrap();
        assert_eq!(restored, orig_content);
    }

    // 2. WrapOrPassiveOnly tools: Orca & Antigravity strictly refuse native hook install/preview/verify
    for unsupported in [SessionTool::Orca, SessionTool::Antigravity] {
        assert!(matches!(
            installer.default_target_path(&unsupported),
            Err(SessionsError::UnsupportedNativeHook {
                compatibility: HookCompatibility::WrapOrPassiveOnly,
                ..
            })
        ));
        assert!(matches!(
            installer.preview_install(&unsupported, None),
            Err(SessionsError::UnsupportedNativeHook { .. })
        ));
        assert!(matches!(
            installer.install(&unsupported, None, None, &clock),
            Err(SessionsError::UnsupportedNativeHook { .. })
        ));
        assert!(matches!(
            installer.verify_hooks(&unsupported, None, &verify_reg, &clock),
            Err(SessionsError::UnsupportedNativeHook { .. })
        ));
    }

    // 3. Repository protection guard blocks writing inside git/project repo unless explicitly authorized
    let repo_dir = tmp.path().join("my-repo");
    fs::create_dir_all(repo_dir.join(".git")).unwrap();
    fs::create_dir_all(repo_dir.join(".claude")).unwrap();
    let repo_hook_path = repo_dir.join(".claude").join("settings.json");

    let repo_preview = installer
        .preview_install(&SessionTool::ClaudeCode, Some(&repo_hook_path))
        .unwrap();
    assert!(repo_preview.requires_repo_authorization);
    assert!(matches!(
        installer.install(
            &SessionTool::ClaudeCode,
            Some(&repo_hook_path),
            None,
            &clock
        ),
        Err(SessionsError::RepositoryProtectionBlocked { .. })
    ));
    assert!(!repo_hook_path.exists());
}

#[test]
fn matrix_2_real_windows_job_wrap_containment_and_escape_recovery_across_all_4_tools() {
    let tools = [
        SessionTool::ClaudeCode,
        SessionTool::CodexCli,
        SessionTool::Orca,
        SessionTool::Antigravity,
    ];

    let tmp = TempDir::new().unwrap();
    let clock = TestClock::new(Utc::now());
    let win_procs = WindowsProcessProvider::new();
    let job_ctrl = WindowsJobController::new();
    let launcher = ManagedSessionLauncher::new(&job_ctrl, &win_procs, &clock);
    let mut registry = SessionRegistry::open(tmp.path().join("wrap_registry.json")).unwrap();

    // Real Windows Job Object wrap containment & cleanup across each of the 4 tool modes
    for (idx, tool) in tools.iter().enumerate() {
        let sid = SessionId::parse(format!("wrap-tool-{idx}")).unwrap();
        let req = WrappedSpawnRequest::new(
            sid.clone(),
            Path::new(r"C:\Windows\System32\cmd.exe"),
            vec!["/c".to_string(), "ping -n 20 127.0.0.1 >nul".to_string()],
        );
        let wrapped = job_ctrl.spawn_and_register(&req).unwrap();
        assert!(wrapped.identity.is_verified());
        assert!(wrapped.in_own_process_group);
        assert!(wrapped.passive_backup_required);
        assert!(wrapped.is_alive().unwrap());

        if wrapped.job_assigned {
            let session = launcher
                .start_wrapped_session(
                    &mut registry,
                    tool.clone(),
                    wrapped.identity,
                    Some(tmp.path().to_path_buf()),
                    Some(sid.clone()),
                )
                .unwrap();
            assert_eq!(session.source, SessionSource::WrapJob);
            assert_eq!(session.state, SessionLifecycleState::Active);

            std::thread::sleep(Duration::from_millis(120));
            let report = launcher.reconcile_session(&mut registry, &sid).unwrap();
            assert!(report.root_alive);
            assert_eq!(report.state, SessionLifecycleState::Active);

            let closed = launcher.close_session(&mut registry, &sid).unwrap();
            assert_eq!(closed.state, SessionLifecycleState::ClosedCleanly);
            assert!(closed.job_terminated_count >= 1);
            let exit = wrapped.wait(2_000).unwrap();
            assert!(exit.is_some());
        } else {
            let _ = wrapped.terminate();
            let _ = wrapped.wait(2_000);
        }
    }

    // Breakaway escape + unexpected root exit recovery via passive process snapshot
    let root_id = ProcessIdentity::new(4100, 100).unwrap();
    let in_job_child_id = ProcessIdentity::new(4101, 101).unwrap();
    let escaped_child_id = ProcessIdentity::new(4102, 102).unwrap();

    let root_proc = make_proc(
        4100,
        100,
        Some(1),
        "orca.exe",
        None,
        Some("orca.exe"),
        None,
        &[],
    );
    let in_job_proc = make_proc(4101, 101, Some(4100), "python.exe", None, None, None, &[]);
    let escaped_proc = make_proc(
        4102,
        102,
        Some(4100),
        "node.exe",
        None,
        Some("node.exe mcp-server --transport stdio"),
        None,
        &["MCP_SERVER_NAME"],
    );

    let mock_procs = MockProcessSnapshot::new(vec![root_proc, in_job_proc, escaped_proc.clone()]);
    let mock_jobs = MockJobRegistry::default();
    let mock_launcher = ManagedSessionLauncher::new(&mock_jobs, &mock_procs, &clock);
    let sid_escape = SessionId::parse("wrap-escape-check").unwrap();

    let session = mock_launcher
        .start_wrapped_session(
            &mut registry,
            SessionTool::Orca,
            root_id,
            None,
            Some(sid_escape.clone()),
        )
        .unwrap();
    let job_name = session.job_object_name.clone().unwrap();
    mock_jobs.insert_member(&job_name, in_job_child_id);

    let recon = mock_launcher
        .reconcile_session(&mut registry, &sid_escape)
        .unwrap();
    assert_eq!(recon.job_children, vec![in_job_child_id]);
    assert_eq!(recon.escaped_children, vec![escaped_child_id]);

    // Closing the Job kills in-job processes, leaving escaped_child_id alive -> HasPendingRemnants
    mock_procs.set(vec![escaped_proc]);
    let close_rep = mock_launcher
        .close_session(&mut registry, &sid_escape)
        .unwrap();
    assert_eq!(close_rep.state, SessionLifecycleState::HasPendingRemnants);
    assert_eq!(close_rep.escaped_children, vec![escaped_child_id]);

    // Unexpected root exit without explicit close -> UnconfirmedClose
    let sid_crash = SessionId::parse("wrap-unconfirmed-crash").unwrap();
    let root_crash_id = ProcessIdentity::new(4200, 200).unwrap();
    let _ = mock_launcher
        .start_wrapped_session(
            &mut registry,
            SessionTool::Antigravity,
            root_crash_id,
            None,
            Some(sid_crash.clone()),
        )
        .unwrap();
    mock_procs.set(Vec::new());
    let crash_rep = mock_launcher
        .reconcile_session(&mut registry, &sid_crash)
        .unwrap();
    assert!(!crash_rep.root_alive);
    assert_eq!(crash_rep.state, SessionLifecycleState::UnconfirmedClose);
}

#[test]
fn matrix_3_multi_signal_fingerprinting_forbids_generic_alone_across_4_tools_and_mcp_stdio() {
    let engine = AiFingerprintEngine::from_embedded().unwrap();

    // Generic runtimes alone OR only under VS Code / PowerShell MUST NEVER attribute as AI tools
    let vscode_ancestor = make_proc(
        100,
        10,
        Some(1),
        "code.exe",
        Some(r"C:\Program Files\Microsoft VS Code\Code.exe"),
        Some("code.exe"),
        None,
        &[],
    );
    let plain_node = make_proc(
        201,
        20,
        Some(100),
        "node.exe",
        Some(r"C:\Program Files\nodejs\node.exe"),
        Some("node.exe app.js --port 3000"),
        None,
        &[],
    );
    let plain_python = make_proc(
        202,
        21,
        Some(100),
        "python.exe",
        Some(r"C:\Python314\python.exe"),
        Some("python.exe manage.py"),
        None,
        &[],
    );

    let generic_snapshot = vec![vscode_ancestor, plain_node.clone(), plain_python.clone()];
    assert!(
        engine
            .attribute_process(&plain_node, &generic_snapshot, None)
            .is_none(),
        "plain node.exe under IDE ancestor must never match an AI tool"
    );
    assert!(
        engine
            .attribute_process(&plain_python, &generic_snapshot, None)
            .is_none(),
        "plain python.exe under IDE ancestor must never match an AI tool"
    );

    // Corroborated multi-signal matrix for Claude Code, Codex CLI, Orca, Antigravity, and MCP stdio
    let claude_proc = make_proc(
        301,
        30,
        Some(1),
        "node.exe",
        Some(r"C:\Users\dev\.claude\local\node_modules\@anthropic-ai\claude-code\cli.js"),
        Some("node.exe cli.js --claude-code"),
        None,
        &["CLAUDECODE"],
    );
    let codex_proc = make_proc(
        302,
        31,
        Some(1),
        "node.exe",
        Some(r"C:\Users\dev\.codex\bin\codex.js"),
        Some("node.exe codex.js exec"),
        None,
        &["CODEX_HOME"],
    );
    let orca_proc = make_proc(
        303,
        32,
        Some(1),
        "python.exe",
        Some(r"C:\Users\dev\.orca\agent.exe"),
        Some("python.exe -m orca-agent"),
        None,
        &["ORCA_SESSION_ID"],
    );
    let antigravity_proc = make_proc(
        304,
        33,
        Some(1),
        "language_server_windows_x64.exe",
        Some(r"C:\Users\dev\.gemini\antigravity\bin\language_server_windows_x64.exe"),
        Some("language_server_windows_x64.exe --antigravity-server"),
        None,
        &["ANTIGRAVITY_AGENT"],
    );
    let mcp_stdio_proc = make_proc(
        305,
        34,
        Some(301),
        "node.exe",
        Some(r"C:\Users\dev\mcp-servers\fs\index.js"),
        Some("node.exe @modelcontextprotocol/server-filesystem --transport stdio"),
        None,
        &["MCP_SERVER_NAME", "MCP_TRANSPORT"],
    );

    let matrix_snapshot = vec![
        claude_proc.clone(),
        codex_proc.clone(),
        orca_proc.clone(),
        antigravity_proc.clone(),
        mcp_stdio_proc.clone(),
    ];

    for (proc_item, expected_tool_id) in [
        (&claude_proc, "claude-code"),
        (&codex_proc, "codex-cli"),
        (&orca_proc, "orca"),
        (&antigravity_proc, "antigravity"),
        (&mcp_stdio_proc, "mcp-server"),
    ] {
        let attr = engine
            .attribute_process(proc_item, &matrix_snapshot, None)
            .unwrap_or_else(|| panic!("expected attribution '{expected_tool_id}'"));
        assert_eq!(attr.tool_id, expected_tool_id);
        let explanation = engine.format_human_explanation(&attr);
        assert!(explanation.contains(&attr.display_name));

        // Degraded PEB reduces confidence without false elevation
        let mut degraded = proc_item.clone();
        degraded.peb_read_degraded = true;
        if let Some(deg_attr) = engine.attribute_process(&degraded, &matrix_snapshot, None) {
            assert!(deg_attr.confidence_score < attr.confidence_score);
        }
    }
}

#[test]
fn matrix_4_conservative_grace_window_multi_tick_and_unconfirmed_close_per_tool() {
    let bg_cfg = load_embedded_background_apps().unwrap();
    let allowlist = immutable_system_allowlist(&bg_cfg);
    let engine = AiFingerprintEngine::from_embedded().unwrap();

    let matrix_cases = [
        (
            SessionTool::ClaudeCode,
            "node.exe",
            r"C:\Users\dev\.claude\claude.exe",
            "node.exe @anthropic-ai/claude-code",
            "CLAUDECODE",
            120u64,
        ),
        (
            SessionTool::CodexCli,
            "node.exe",
            r"C:\Users\dev\.codex\codex.js",
            "node.exe @openai/codex exec",
            "CODEX_HOME",
            120u64,
        ),
        (
            SessionTool::Orca,
            "python.exe",
            r"C:\Users\dev\.orca\worker.py",
            "python.exe orca-worker",
            "ORCA_SESSION_ID",
            120u64,
        ),
        (
            SessionTool::Antigravity,
            "node.exe",
            r"C:\Users\dev\.gemini\antigravity\worker.js",
            "node.exe antigravity-server",
            "ANTIGRAVITY_AGENT",
            120u64,
        ),
    ];

    for (idx, (tool, exe_name, exe_path, cmd, env_key, expected_grace)) in
        matrix_cases.iter().enumerate()
    {
        let base_time = Utc::now() - ChronoDuration::hours(4);
        let clock = TestClock::new(base_time);
        let mut registry = SessionRegistry::in_memory();
        let mut reaper = OrphanReaper::new(ReaperConfig::default(), engine.clone());

        let parent_pid = 9000 + idx as u32;
        let shell_parent = make_proc(
            parent_pid,
            10,
            None,
            "pwsh.exe",
            Some(r"C:\Program Files\PowerShell\7\pwsh.exe"),
            Some("pwsh.exe"),
            None,
            &[],
        );
        let child_id = ProcessIdentity::new(5000 + idx as u32, 100 + idx as u64).unwrap();
        let child_proc = make_proc(
            child_id.pid,
            child_id.creation_time,
            Some(parent_pid),
            exe_name,
            Some(exe_path),
            Some(cmd),
            None,
            &[env_key],
        );

        let sid = SessionId::parse(format!("grace-tool-{idx}")).unwrap();
        handle_hook_start(
            &mut registry,
            &clock,
            HookStartInput {
                tool: tool.clone(),
                session_id: sid.clone(),
                identity: child_id,
                cwd: None,
            },
        )
        .unwrap();

        // Advance 2 hours while session & parent are Active: zero orphan candidates
        clock.advance_secs(7_200);
        let active_cands = reaper.tick(
            &[shell_parent.clone(), child_proc.clone()],
            &registry,
            &allowlist,
            &clock,
        );
        assert!(active_cands.is_empty());
        // Even if evaluated directly during an active session without visible PPID, stays Protected
        let mut direct_reaper = reaper.clone();
        let direct_active = direct_reaper.evaluate_process(
            &child_proc,
            std::slice::from_ref(&child_proc),
            &registry,
            &allowlist,
            &clock,
            Some(0.0),
        );
        assert_eq!(direct_active.state, OrphanState::Protected);

        // Trigger confirmed SessionEnd -> stamps event_detected_at NOW (not creation_time 2h ago!)
        let end_outcome = handle_hook_stop(
            &mut registry,
            &clock,
            HookStopInput {
                tool: tool.clone(),
                session_id: sid.clone(),
                identity: Some(child_id),
                cwd: None,
                unconfirmed: false,
                live_descendants: vec![child_id],
            },
        )
        .unwrap();
        assert_eq!(
            end_outcome.session.state,
            SessionLifecycleState::HasPendingRemnants
        );

        // Tick 1 at t = event_detected_at: must be SuspectedOrphan
        let mut cpu = HashMap::new();
        cpu.insert(child_id, 0.0f32); // 0% CPU must never force ConfirmedOrphan
        let c1 = reaper.tick_with_cpu(
            std::slice::from_ref(&child_proc),
            &registry,
            &allowlist,
            &clock,
            Some(&cpu),
        );
        assert_eq!(c1.len(), 1);
        assert_eq!(c1[0].state, OrphanState::SuspectedOrphan);
        assert_eq!(c1[0].grace_period_secs, *expected_grace);
        assert_eq!(c1[0].event_detected_at, end_outcome.event_detected_at);

        // Tick 2 after grace elapsed (cycle 2 < required 3): STILL SuspectedOrphan
        clock.advance_secs(expected_grace + 5);
        let c2 = reaper.tick_with_cpu(
            std::slice::from_ref(&child_proc),
            &registry,
            &allowlist,
            &clock,
            Some(&cpu),
        );
        assert_eq!(c2[0].state, OrphanState::SuspectedOrphan);

        // Tick 3 (cycle 3/3 + grace elapsed): NOW ConfirmedOrphan
        clock.advance_secs(2);
        let c3 = reaper.tick_with_cpu(
            std::slice::from_ref(&child_proc),
            &registry,
            &allowlist,
            &clock,
            Some(&cpu),
        );
        assert_eq!(c3[0].state, OrphanState::ConfirmedOrphan);

        // UnconfirmedClose variant: stays SuspectedOrphan even after grace + 3 ticks!
        let sid_unconf = SessionId::parse(format!("unconf-tool-{idx}")).unwrap();
        let unconf_id = ProcessIdentity::new(5500 + idx as u32, 200 + idx as u64).unwrap();
        let unconf_proc = make_proc(
            unconf_id.pid,
            unconf_id.creation_time,
            None,
            exe_name,
            Some(exe_path),
            Some(cmd),
            None,
            &[env_key],
        );
        handle_hook_stop(
            &mut registry,
            &clock,
            HookStopInput {
                tool: tool.clone(),
                session_id: sid_unconf,
                identity: Some(unconf_id),
                cwd: None,
                unconfirmed: true,
                live_descendants: vec![unconf_id],
            },
        )
        .unwrap();
        let mut unconf_reaper = OrphanReaper::new(ReaperConfig::default(), engine.clone());
        for step in 0..4 {
            if step == 1 {
                clock.advance_secs(expected_grace + 30);
            } else {
                clock.advance_secs(2);
            }
            let list = unconf_reaper.tick(
                std::slice::from_ref(&unconf_proc),
                &registry,
                &allowlist,
                &clock,
            );
            assert_eq!(
                list[0].state,
                OrphanState::SuspectedOrphan,
                "UnconfirmedClose must stay conservative SuspectedOrphan for {:?}",
                tool
            );
        }
    }

    // MCP stdio server without session (missing PPID alone) stays SuspectedOrphan forever
    let mut mcp_reaper = OrphanReaper::new(ReaperConfig::default(), engine);
    let clock = TestClock::new(Utc::now());
    let empty_reg = SessionRegistry::in_memory();
    let mcp_orphan = make_proc(
        5999,
        999,
        Some(88888),
        "node.exe",
        Some(r"C:\Users\dev\mcp-servers\sql\index.js"),
        Some("node.exe mcp-server --transport stdio"),
        None,
        &["MCP_SERVER_NAME"],
    );
    for _ in 0..4 {
        clock.advance_secs(100);
        let out = mcp_reaper.tick(
            std::slice::from_ref(&mcp_orphan),
            &empty_reg,
            &allowlist,
            &clock,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].state, OrphanState::SuspectedOrphan);
    }
}

#[test]
fn matrix_5_hook_privacy_minimization_and_sanitize_command_line_secret_stripping() {
    let tmp = TempDir::new().unwrap();
    let reg_path = tmp.path().join("privacy_registry.json");
    let mut registry = SessionRegistry::open(&reg_path).unwrap();
    let clock = TestClock::new(Utc::now());

    let claude_payload = serde_json::json!({
        "hook_event_name": "SessionStart",
        "session_id": "claude-priv-01",
        "cwd": r"C:\work\secret-proj",
        "transcript_path": r"C:\Users\dev\.claude\projects\secret.jsonl",
        "prompt": "do not ever store my private prompt",
        "messages": [{"role": "user", "content": "sensitive api key sk-live-999"}],
        "chat_history": ["secret conversation"]
    })
    .to_string();

    let codex_payload = serde_json::json!({
        "type": "agent-turn-complete",
        "hook_event_name": "SessionEnd",
        "thread_id": "codex-priv-02",
        "cwd": r"C:\work\codex-proj",
        "prompt": "sensitive codex prompt",
        "transcript": "full chat transcript"
    })
    .to_string();

    let ev_claude =
        parse_native_hook_payload(SessionTool::ClaudeCode, &claude_payload, 4444, None).unwrap();
    handle_hook_start(
        &mut registry,
        &clock,
        HookStartInput {
            tool: ev_claude.tool,
            session_id: ev_claude.session_id,
            identity: ev_claude.identity,
            cwd: ev_claude.cwd,
        },
    )
    .unwrap();

    let ev_codex =
        parse_native_hook_payload(SessionTool::CodexCli, &codex_payload, 4445, None).unwrap();
    handle_hook_stop(
        &mut registry,
        &clock,
        HookStopInput {
            tool: ev_codex.tool,
            session_id: ev_codex.session_id,
            identity: Some(ev_codex.identity),
            cwd: ev_codex.cwd,
            unconfirmed: false,
            live_descendants: Vec::new(),
        },
    )
    .unwrap();

    let raw_disk_json = fs::read_to_string(&reg_path).unwrap();
    for forbidden in [
        "transcript_path",
        "do not ever store",
        "sk-live-999",
        "chat_history",
        "sensitive codex prompt",
        "full chat transcript",
        "messages",
    ] {
        assert!(
            !raw_disk_json.contains(forbidden),
            "privacy leak: '{forbidden}' appeared in persisted registry.json"
        );
    }

    // Command-line secret stripping across OrphanCandidate & AuditLogger
    let secret_cmd = r#"node.exe mcp-server --transport stdio --api-key=sk-ant-12345 --token tok_secret OPENAI_API_KEY=sk-openai-999 -H "Authorization: Bearer jwt_secret_token" https://alice:hunter2@db.internal:5432/app"#;
    let sanitized = sanitize_command_line(secret_cmd);
    for secret in [
        "sk-ant-12345",
        "tok_secret",
        "sk-openai-999",
        "jwt_secret_token",
        "alice:hunter2",
    ] {
        assert!(
            !sanitized.contains(secret),
            "secret '{secret}' leaked in sanitized cmd"
        );
    }
    assert!(sanitized.contains("--transport stdio"));
    assert!(sanitized.contains("[REDACTED]"));

    let bg_cfg = load_embedded_background_apps().unwrap();
    let allowlist = immutable_system_allowlist(&bg_cfg);
    let mut reaper = OrphanReaper::new(
        ReaperConfig::default(),
        AiFingerprintEngine::from_embedded().unwrap(),
    );
    let leaky_proc = make_proc(
        6100,
        700,
        Some(99999),
        "node.exe",
        Some(r"C:\Users\dev\mcp-servers\api\index.js"),
        Some(secret_cmd),
        None,
        &["MCP_SERVER_NAME"],
    );
    let candidates = reaper.tick(&[leaky_proc], &registry, &allowlist, &clock);
    assert_eq!(candidates.len(), 1);
    let cand_cmd = candidates[0].command_line.as_deref().unwrap();
    assert!(!cand_cmd.contains("sk-ant-12345"));
    assert!(!cand_cmd.contains("hunter2"));
}

#[test]
fn matrix_6_v410_to_v420_three_metric_memory_cleanup_and_real_process_close() {
    let tmp = TempDir::new().unwrap();
    let audit_path = tmp.path().join("cleanup_audit.jsonl");
    let logger = AuditLogger::with_config(&audit_path, AuditConfig::default());

    let bg_cfg = load_embedded_background_apps().unwrap();
    let allowlist = immutable_system_allowlist(&bg_cfg);
    let service = MemoryRecoveryService::new(allowlist.clone()).with_audit_logger(logger.clone());
    let clock = TestClock::new(Utc::now());

    // Part A: Honest 3-metric negative/lagging delta test + precedence rules
    let before = SystemMemoryMetrics {
        total_physical_bytes: 16_000_000_000,
        available_physical_bytes: 6_000_000_000,
        memory_load_percent: 62,
        commit_total_bytes: 12_000_000_000,
        commit_limit_bytes: 24_000_000_000,
        pagefile_total_bytes: 8_000_000_000,
        pagefile_available_bytes: 6_000_000_000,
        captured_at: clock.now_utc(),
    };
    let after = SystemMemoryMetrics {
        // Available physical RAM lags slightly (-16 MiB) while commit drops by -420 MiB
        available_physical_bytes: 6_000_000_000 - 16 * 1024 * 1024,
        commit_total_bytes: 12_000_000_000 - 420 * 1024 * 1024,
        ..before
    };
    let report = HonestMemoryReport::from_snapshots(380 * 1024 * 1024, &before, &after);
    assert_eq!(
        report.outcome.attributed_private_bytes_before,
        380 * 1024 * 1024
    );
    assert_eq!(
        report.outcome.system_available_delta_bytes,
        -(16 * 1024 * 1024)
    );
    assert_eq!(
        report.outcome.system_commit_delta_bytes,
        -(420 * 1024 * 1024)
    );
    assert!(report
        .technical_summary()
        .contains("attributed_private_bytes_before=398458880 B"));
    assert!(report.human_summary().contains("380.0 MB"));

    // Part B: End-to-end real Windows child termination through MemoryRecoveryService::execute_post_session_plan
    let mut real_child = Command::new("python")
        .args([
            "-c",
            "import time; buf = bytearray(8 * 1024 * 1024); time.sleep(20)",
        ])
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn temporary python memory target");

    let target_pid = real_child.id();
    std::thread::sleep(Duration::from_millis(200));

    let win_procs = WindowsProcessProvider::new();
    let win_mem = WindowsMemoryProvider::new();
    let live_raw = win_procs
        .list_processes()
        .unwrap()
        .into_iter()
        .find(|p| p.identity.pid == target_pid)
        .expect("real child visible");

    let confirmed_orphan = OrphanCandidate {
        identity: live_raw.identity,
        process_name: live_raw.name.clone(),
        exe_path: live_raw.exe_path.clone(),
        command_line: Some("python.exe --api-key=secret-demo".to_string()),
        state: OrphanState::ConfirmedOrphan,
        reason: "session ended".to_string(),
        ram_bytes: live_raw.memory.private_bytes,
        confidence: 0.95,
        peb_read_degraded: false,
        cpu_percent: Some(0.0),
        evidence: vec!["session_end".to_string()],
        attribution: None,
        event_detected_at: clock.now_utc() - ChronoDuration::seconds(180),
        grace_period_secs: 120,
    };
    let suspected_id = ProcessIdentity::new(99_001, 555).unwrap();
    let suspected_orphan = OrphanCandidate {
        identity: suspected_id,
        process_name: "node.exe".to_string(),
        exe_path: None,
        command_line: None,
        state: OrphanState::SuspectedOrphan,
        reason: "review needed".to_string(),
        ram_bytes: 50_000_000,
        confidence: 0.50,
        peb_read_degraded: false,
        cpu_percent: Some(0.0),
        evidence: vec![],
        attribution: None,
        event_detected_at: clock.now_utc(),
        grace_period_secs: 120,
    };

    let bg_entries: Vec<BackgroundAppEntry> = Vec::new();
    let trim_targets: Vec<SmartTrimTarget> = Vec::new();
    let preview = service
        .build_post_session_preview(
            PostSessionPlanRequest {
                session_id: Some(SessionId::parse("cleanup-e2e").unwrap()),
                level: MemoryCleanupLevel::OrphansTrimAndSelectedBackgroundApps,
                orphans: &[confirmed_orphan, suspected_orphan],
                approved_suspects: &[],
                trim_candidates: &trim_targets,
                background_apps: &bg_entries,
            },
            &win_procs,
            &[],
            &clock,
        )
        .unwrap();

    // Precedence check: ConfirmedOrphan selected, SuspectedOrphan review-only!
    assert_eq!(preview.plan.orphans_block.candidates.len(), 1);
    assert_eq!(preview.review_only_suspects.len(), 1);

    let exec_report = service
        .execute_post_session_plan(&preview.plan, &win_procs, &win_mem, &clock, &[])
        .unwrap();

    let wait_res = real_child.wait().expect("wait terminated python target");
    assert!(!wait_res.success());

    // All 3 honest metrics populated cleanly from real Win32 measurements
    assert!(exec_report.outcome.attributed_private_bytes_before > 0);
    let _avail_delta: i64 = exec_report.outcome.system_available_delta_bytes;
    let _commit_delta: i64 = exec_report.outcome.system_commit_delta_bytes;
    let exact_rebuilt = CleanupOutcome::from_snapshots(
        exec_report.outcome.attributed_private_bytes_before,
        &exec_report.system_before,
        &exec_report.system_after,
    );
    assert_eq!(exec_report.outcome, exact_rebuilt);

    // Audit log recorded sanitized CleanupExecuted & ProcessTreeClosed entries
    let audit_entries = logger.read_entries().unwrap();
    assert!(!audit_entries.is_empty());
    let raw_audit = fs::read_to_string(&audit_path).unwrap();
    assert!(!raw_audit.contains("secret-demo"));
}
