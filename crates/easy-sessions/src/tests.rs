use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, TimeZone, Utc};
use easy_core::{
    immutable_system_allowlist, load_embedded_background_apps, AiSession, Clock, ClosePlan,
    EasyError, EasyResult, HookCompatibility, ImmutableSystemAllowlist, JobController, OrphanState,
    ProcessIdentity, ProcessMemoryMetrics, ProcessNode, ProcessProvider, RawListeningSocket,
    RawProcessInfo, SessionId, SessionLifecycleState, SessionSource, SessionTool,
    SocketAddressKind, TreeCloseResult,
};
use tempfile::TempDir;

use super::*;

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
    fail_list: Arc<Mutex<bool>>,
}

impl FakeProcessProvider {
    fn new(processes: Vec<RawProcessInfo>) -> Self {
        Self {
            processes: Arc::new(Mutex::new(processes)),
            fail_list: Arc::new(Mutex::new(false)),
        }
    }

    fn set_processes(&self, processes: Vec<RawProcessInfo>) {
        *self.processes.lock().unwrap() = processes;
    }

    fn set_fail_list(&self, fail: bool) {
        *self.fail_list.lock().unwrap() = fail;
    }
}

impl ProcessProvider for FakeProcessProvider {
    fn list_processes(&self) -> EasyResult<Vec<RawProcessInfo>> {
        if *self.fail_list.lock().unwrap() {
            return Err(EasyError::Platform {
                operation: "list_processes".to_string(),
                message: "simulated process snapshot failure".to_string(),
            });
        }
        Ok(self.processes.lock().unwrap().clone())
    }

    fn get_process(&self, identity: ProcessIdentity) -> EasyResult<Option<RawProcessInfo>> {
        let list = self.list_processes()?;
        Ok(list.into_iter().find(|p| p.identity == identity))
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
            revalidated_nodes: 0,
            terminated_count: 0,
            already_exited_count: 0,
            skipped_count: 0,
            failed_count: 0,
            survivor_pass_ran: false,
            attributed_private_bytes_before: plan.attributed_private_bytes_before,
        })
    }
}

#[derive(Debug, Default, Clone)]
struct FakeJobController {
    jobs: Arc<Mutex<BTreeMap<String, Vec<ProcessIdentity>>>>,
}

impl FakeJobController {
    fn add_process_to_job(&self, job_name: &str, identity: ProcessIdentity) {
        let mut guard = self.jobs.lock().unwrap();
        guard
            .entry(job_name.to_string())
            .or_default()
            .push(identity);
    }

    fn remove_process_from_job(&self, job_name: &str, identity: ProcessIdentity) {
        let mut guard = self.jobs.lock().unwrap();
        if let Some(members) = guard.get_mut(job_name) {
            members.retain(|m| *m != identity);
        }
    }
}

impl JobController for FakeJobController {
    fn assign_to_session_job(
        &self,
        session_id: &SessionId,
        identity: ProcessIdentity,
    ) -> EasyResult<String> {
        let job_name = format!("EasyLocalhost-Job-{}", session_id.as_str());
        let mut guard = self.jobs.lock().unwrap();
        guard.insert(job_name.clone(), vec![identity]);
        Ok(job_name)
    }

    fn list_job_processes(&self, job_name: &str) -> EasyResult<Vec<ProcessIdentity>> {
        let guard = self.jobs.lock().unwrap();
        Ok(guard.get(job_name).cloned().unwrap_or_default())
    }

    fn terminate_session_job(&self, job_name: &str) -> EasyResult<usize> {
        let mut guard = self.jobs.lock().unwrap();
        let count = guard.get(job_name).map(|v| v.len()).unwrap_or(0);
        guard.insert(job_name.to_string(), Vec::new());
        Ok(count)
    }
}

fn base_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 5, 10, 12, 0, 0).unwrap()
}

fn make_proc(pid: u32, creation_time: u64, parent_pid: Option<u32>, name: &str) -> RawProcessInfo {
    RawProcessInfo {
        identity: ProcessIdentity::new(pid, creation_time).unwrap(),
        parent_pid,
        windows_session_id: Some(1),
        name: name.to_string(),
        exe_path: Some(PathBuf::from(format!(r"C:\Apps\{name}"))),
        cwd: Some(PathBuf::from(r"C:\dev\project")),
        command_line: None,
        command_args: Vec::new(),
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

fn default_allowlist() -> ImmutableSystemAllowlist {
    let bg = load_embedded_background_apps().unwrap();
    immutable_system_allowlist(&bg).with_self_pid(Some(999_999))
}

#[test]
fn hook_matrix_distinguishes_native_and_wrap_only_tools() {
    let matrix = default_hook_matrix();
    assert_eq!(matrix.len(), 5);
    assert_eq!(matrix[0].tool, SessionTool::ClaudeCode);
    assert_eq!(matrix[0].compatibility, HookCompatibility::NativeVerified);
    assert_eq!(matrix[1].tool, SessionTool::CodexCli);
    assert_eq!(matrix[1].compatibility, HookCompatibility::NativeVerified);
    assert_eq!(matrix[2].tool, SessionTool::Orca);
    assert_eq!(
        matrix[2].compatibility,
        HookCompatibility::WrapOrPassiveOnly
    );
    assert_eq!(matrix[3].tool, SessionTool::Antigravity);
    assert_eq!(
        matrix[3].compatibility,
        HookCompatibility::WrapOrPassiveOnly
    );
    assert_eq!(matrix[4].tool, SessionTool::VsCodeCursor);
    assert_eq!(
        matrix[4].compatibility,
        HookCompatibility::WrapOrPassiveOnly
    );
    assert_eq!(
        SessionTool::Custom("my-shell".to_string()).default_hook_compatibility(),
        HookCompatibility::CustomCliHook
    );
}

#[test]
fn registry_enforces_privacy_minimization_and_lifecycle_transitions() {
    let tmp = TempDir::new().unwrap();
    let reg_path = tmp.path().join("sessions").join("registry.json");
    let clock = FakeClock::new(base_time());
    let mut registry = SessionRegistry::open(&reg_path).unwrap();

    let sid = SessionId::parse("claude-sess-01").unwrap();
    let id = ProcessIdentity::new(4100, 100_000).unwrap();

    handle_hook_start(
        &mut registry,
        &clock,
        HookStartInput {
            tool: SessionTool::ClaudeCode,
            session_id: sid.clone(),
            identity: id,
            cwd: Some(PathBuf::from(r"C:\dev\repo")),
        },
    )
    .unwrap();

    // Verify raw persisted JSON contains strictly minimal fields and zero transcript/prompt keys.
    let raw_json = fs::read_to_string(&reg_path).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
    let records = parsed["minimal_records"].as_array().unwrap();
    assert_eq!(records.len(), 1);
    let rec_obj = records[0].as_object().unwrap();
    let keys: Vec<&str> = rec_obj.keys().map(String::as_str).collect();
    assert_eq!(keys.len(), 5);
    for expected_key in ["tool", "session_id", "identity", "cwd", "timestamp"] {
        assert!(keys.contains(&expected_key), "missing key {expected_key}");
    }
    assert!(!raw_json.contains("prompt"));
    assert!(!raw_json.contains("transcript"));
    assert!(!raw_json.contains("chat_history"));

    // Transition Active -> HasPendingRemnants -> ClosedCleanly
    clock.advance_secs(30);
    let child = ProcessIdentity::new(4101, 100_050).unwrap();
    let outcome = handle_hook_stop(
        &mut registry,
        &clock,
        HookStopInput {
            tool: SessionTool::ClaudeCode,
            session_id: sid.clone(),
            identity: Some(id),
            cwd: None,
            unconfirmed: false,
            live_descendants: vec![child],
        },
    )
    .unwrap();
    assert_eq!(
        outcome.session.state,
        SessionLifecycleState::HasPendingRemnants
    );
    assert_eq!(outcome.session.tracked_children, vec![child]);

    clock.advance_secs(10);
    let state = registry
        .reconcile_closure(
            &sid,
            CloseConfirmation::Confirmed,
            Vec::new(),
            clock.now_utc(),
        )
        .unwrap();
    assert_eq!(state, SessionLifecycleState::ClosedCleanly);
    registry.save().unwrap();

    // Reload from disk and verify ClosedCleanly -> Active transition is rejected.
    let mut reloaded = SessionRegistry::open(&reg_path).unwrap();
    assert_eq!(
        reloaded.get(&sid).unwrap().state,
        SessionLifecycleState::ClosedCleanly
    );
    let invalid = reloaded.transition_state(&sid, SessionLifecycleState::Active, clock.now_utc());
    assert!(matches!(
        invalid,
        Err(SessionsError::InvalidLifecycleTransition { .. })
    ));
}

#[test]
fn native_hook_payload_parser_ignores_transcript_path_and_prompts() {
    let tmp = TempDir::new().unwrap();
    let decoy_transcript = tmp.path().join("chat_transcript.jsonl");
    fs::write(&decoy_transcript, "{\"prompt\":\"TOP SECRET PROMPT\"}\n").unwrap();

    let payload = serde_json::json!({
        "hook_event_name": "SessionStart",
        "session_id": "claude_abc_123",
        "cwd": "C:\\dev\\my-app",
        "transcript_path": decoy_transcript,
        "prompt": "do not store me",
        "messages": [{"role": "user", "content": "secret"}]
    })
    .to_string();

    let processes =
        FakeProcessProvider::new(vec![make_proc(5200, 777_000, Some(100), "claude.exe")]);
    let event =
        parse_native_hook_payload(SessionTool::ClaudeCode, &payload, 5200, Some(&processes))
            .unwrap();

    assert_eq!(event.kind, NativeHookEventKind::Start);
    assert_eq!(event.session_id.as_str(), "claude_abc_123");
    assert_eq!(event.identity, ProcessIdentity::new(5200, 777_000).unwrap());
    assert_eq!(event.cwd, Some(PathBuf::from("C:\\dev\\my-app")));

    // Codex CLI SessionEnd timeout maps to UnconfirmedStop.
    let codex_timeout = serde_json::json!({
        "event": "SessionEnd",
        "thread_id": "codex-thread-99",
        "timed_out": true
    })
    .to_string();
    let codex_event =
        parse_native_hook_payload(SessionTool::CodexCli, &codex_timeout, 5300, None).unwrap();
    assert_eq!(codex_event.kind, NativeHookEventKind::UnconfirmedStop);
    assert_eq!(codex_event.session_id.as_str(), "codex-thread-99");
}

#[test]
fn hook_installer_provides_diff_backup_repo_guard_restore_and_verify() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let backup_dir = tmp.path().join("backups");
    let clock = FakeClock::new(base_time());
    let installer = HookInstaller::new(&backup_dir).with_user_home(&home);

    // 1. WrapOrPassiveOnly tools refuse native hook install.
    for passive_tool in [
        SessionTool::Orca,
        SessionTool::Antigravity,
        SessionTool::VsCodeCursor,
    ] {
        let err = installer
            .install(&passive_tool, None, None, &clock)
            .unwrap_err();
        assert!(matches!(err, SessionsError::UnsupportedNativeHook { .. }));
    }

    // 2. Claude Code user settings.json: diff preview + timestamped backup + 1-click byte-exact restore.
    let claude_cfg = home.join(".claude").join("settings.json");
    fs::create_dir_all(claude_cfg.parent().unwrap()).unwrap();
    let original_claude = "{\r\n  \"theme\": \"dark\",\r\n  \"customFlag\": true\r\n}\r\n";
    fs::write(&claude_cfg, original_claude).unwrap();

    let preview = installer
        .preview_install(&SessionTool::ClaudeCode, Some(&claude_cfg))
        .unwrap();
    assert!(!preview.already_installed);
    assert!(!preview.requires_repo_authorization);
    assert!(preview.unified_diff.contains("SessionStart"));
    assert!(preview.unified_diff.contains("SessionEnd"));
    assert!(preview.after_snippet.contains("\"theme\": \"dark\""));

    let installed = installer
        .install(&SessionTool::ClaudeCode, Some(&claude_cfg), None, &clock)
        .unwrap();
    assert!(installed.modified);
    let backup_path = installed.backup_path.unwrap();
    assert!(backup_path.is_file());
    assert_eq!(fs::read_to_string(&backup_path).unwrap(), original_claude);

    // Idempotent second install makes no further edits.
    let second = installer
        .install(&SessionTool::ClaudeCode, Some(&claude_cfg), None, &clock)
        .unwrap();
    assert!(!second.modified);
    assert!(second.preview.already_installed);

    // Active verify_hooks self-test succeeds and leaves verification registry clean.
    let verify_reg = tmp.path().join("verify-reg.json");
    let report = installer
        .verify_hooks(
            &SessionTool::ClaudeCode,
            Some(&claude_cfg),
            &verify_reg,
            &clock,
        )
        .unwrap();
    assert!(report.round_trip_ok);
    assert!(report.persisted_start_verified);
    assert!(report.persisted_stop_verified);
    assert!(report.privacy_minimized);
    assert!(report.config_hook_present);
    let verify_after = SessionRegistry::open(&verify_reg).unwrap();
    assert_eq!(verify_after.sessions().count(), 0);

    // 1-click uninstall restores byte-for-byte original content.
    let uninstall = installer
        .uninstall(&SessionTool::ClaudeCode, Some(&claude_cfg))
        .unwrap();
    assert!(uninstall.existed_before);
    assert_eq!(fs::read_to_string(&claude_cfg).unwrap(), original_claude);

    // 3. Codex CLI config.toml install + uninstall (when file did not exist beforehand).
    let codex_cfg = home.join(".codex").join("config.toml");
    let codex_preview = installer
        .preview_install(&SessionTool::CodexCli, Some(&codex_cfg))
        .unwrap();
    assert!(codex_preview
        .unified_diff
        .contains("[[hooks.SessionStart.hooks]]"));
    assert!(codex_preview
        .unified_diff
        .contains("[[hooks.SessionEnd.hooks]]"));

    let codex_install = installer
        .install(&SessionTool::CodexCli, Some(&codex_cfg), None, &clock)
        .unwrap();
    assert!(codex_install.modified);
    assert!(codex_cfg.is_file());

    let codex_uninstall = installer
        .uninstall(&SessionTool::CodexCli, Some(&codex_cfg))
        .unwrap();
    assert!(!codex_uninstall.existed_before);
    assert!(!codex_cfg.exists());

    // 4. Custom CLI PowerShell profile install + uninstall preserving existing lines.
    let ps_profile = home
        .join("Documents")
        .join("PowerShell")
        .join("Microsoft.PowerShell_profile.ps1");
    fs::create_dir_all(ps_profile.parent().unwrap()).unwrap();
    let orig_ps = "Set-PSReadLineOption -EditMode Windows\n";
    fs::write(&ps_profile, orig_ps).unwrap();
    let custom = SessionTool::Custom("my-agent".to_string());
    let ps_out = installer
        .install(&custom, Some(&ps_profile), None, &clock)
        .unwrap();
    assert!(ps_out.modified);
    let updated_ps = fs::read_to_string(&ps_profile).unwrap();
    assert!(updated_ps.contains("Set-PSReadLineOption -EditMode Windows"));
    assert!(updated_ps.contains("Invoke-EasyLocalhostHookStart"));
    installer.uninstall(&custom, Some(&ps_profile)).unwrap();
    assert_eq!(fs::read_to_string(&ps_profile).unwrap(), orig_ps);

    // 5. Strict repository protection guard refuses .claude/, .vscode/, .codex/ inside a repo.
    let repo_dir = tmp.path().join("work").join("my-repo");
    fs::create_dir_all(repo_dir.join(".git")).unwrap();
    for rel in [
        Path::new(".claude").join("settings.json"),
        Path::new(".vscode").join("settings.json"),
        Path::new(".codex").join("config.toml"),
    ] {
        let repo_target = repo_dir.join(&rel);
        let tool_for_test = if rel.starts_with(".codex") {
            SessionTool::CodexCli
        } else {
            SessionTool::ClaudeCode
        };
        let blocked = installer.install(&tool_for_test, Some(&repo_target), None, &clock);
        assert!(
            matches!(
                blocked,
                Err(SessionsError::RepositoryProtectionBlocked { .. })
            ),
            "expected repo guard refusal for {}",
            repo_target.display()
        );
        assert!(!repo_target.exists());

        // Broad parent directory (work/) MUST ALSO be refused!
        let broad_blocked = installer.install(
            &tool_for_test,
            Some(&repo_target),
            Some(&tmp.path().join("work")),
            &clock,
        );
        assert!(matches!(
            broad_blocked,
            Err(SessionsError::RepositoryProtectionBlocked { .. })
        ));
    }

    // Explicit exact project authorization allows modification cleanly.
    let repo_claude = repo_dir.join(".claude").join("settings.json");
    let authorized = installer
        .install(
            &SessionTool::ClaudeCode,
            Some(&repo_claude),
            Some(&repo_dir),
            &clock,
        )
        .unwrap();
    assert!(authorized.preview.requires_repo_authorization);
    assert!(repo_claude.is_file());
}

#[test]
fn managed_session_launcher_handles_clean_close_escapes_and_unconfirmed_root_loss() {
    let tmp = TempDir::new().unwrap();
    let reg_path = tmp.path().join("managed.json");
    let mut registry = SessionRegistry::open(&reg_path).unwrap();
    let clock = FakeClock::new(base_time());
    let jobs = FakeJobController::default();
    let processes = FakeProcessProvider::default();

    let launcher = ManagedSessionLauncher::new(&jobs, &processes, &clock);

    // Scenario 1: Orca wrap session exits cleanly -> ClosedCleanly
    let orca_root = ProcessIdentity::new(7000, 1_000).unwrap();
    let orca_child = ProcessIdentity::new(7001, 1_100).unwrap();
    processes.set_processes(vec![
        make_proc(7000, 1_000, Some(100), "orca.exe"),
        make_proc(7001, 1_100, Some(7000), "python.exe"),
    ]);

    let s1 = launcher
        .start_wrapped_session(
            &mut registry,
            SessionTool::Orca,
            orca_root,
            Some(PathBuf::from(r"C:\dev\orca-proj")),
            Some(SessionId::parse("orca-wrap-1").unwrap()),
        )
        .unwrap();
    assert_eq!(s1.source, SessionSource::WrapJob);
    assert_eq!(s1.state, SessionLifecycleState::Active);

    jobs.add_process_to_job(s1.job_object_name.as_deref().unwrap(), orca_child);
    let rec1 = launcher.reconcile_session(&mut registry, &s1.id).unwrap();
    assert!(rec1.root_alive);
    assert_eq!(rec1.job_children, vec![orca_child]);
    assert!(rec1.escaped_children.is_empty());

    let sockets = vec![RawListeningSocket {
        protocol: easy_core::Protocol::Tcp,
        local_ip: "127.0.0.1".to_string(),
        port: 8765,
        pid: 7001,
        address_kind: SocketAddressKind::LoopbackV4,
    }];
    let ports = launcher
        .attach_listening_ports(&mut registry, &s1.id, &sockets)
        .unwrap();
    assert_eq!(ports, vec![8765]);

    clock.advance_secs(5);
    processes.set_processes(Vec::new());
    let closed1 = launcher.close_session(&mut registry, &s1.id).unwrap();
    assert_eq!(closed1.state, SessionLifecycleState::ClosedCleanly);
    assert!(closed1.escaped_children.is_empty());

    // Scenario 2: Escaped child breaks away from Job Object -> HasPendingRemnants
    let anti_root = ProcessIdentity::new(8000, 2_000).unwrap();
    let escaped_ls = ProcessIdentity::new(8001, 2_100).unwrap();
    processes.set_processes(vec![
        make_proc(8000, 2_000, Some(100), "antigravity.exe"),
        make_proc(8001, 2_100, Some(8000), "language_server_windows_x64.exe"),
    ]);
    let s2 = launcher
        .start_wrapped_session(
            &mut registry,
            SessionTool::Antigravity,
            anti_root,
            Some(PathBuf::from(r"C:\dev\anti-proj")),
            Some(SessionId::parse("anti-wrap-2").unwrap()),
        )
        .unwrap();
    // Simulate breakaway: escaped_ls is NOT in Job Object, and survives root exit & job close.
    jobs.remove_process_from_job(s2.job_object_name.as_deref().unwrap(), escaped_ls);
    processes.set_processes(vec![make_proc(
        8001,
        2_100,
        Some(8000),
        "language_server_windows_x64.exe",
    )]);
    let closed2 = launcher.close_session(&mut registry, &s2.id).unwrap();
    assert_eq!(closed2.state, SessionLifecycleState::HasPendingRemnants);
    assert_eq!(closed2.escaped_children, vec![escaped_ls]);
    assert_eq!(
        registry.get(&s2.id).unwrap().tracked_children,
        vec![escaped_ls]
    );

    // Scenario 3: Root vanishes without close_session during reconcile -> UnconfirmedClose
    let codex_root = ProcessIdentity::new(9000, 3_000).unwrap();
    let codex_sub = ProcessIdentity::new(9001, 3_100).unwrap();
    processes.set_processes(vec![make_proc(9000, 3_000, Some(100), "codex.exe")]);
    let s3 = launcher
        .start_wrapped_session(
            &mut registry,
            SessionTool::CodexCli,
            codex_root,
            None,
            Some(SessionId::parse("codex-wrap-3").unwrap()),
        )
        .unwrap();
    processes.set_processes(vec![make_proc(9001, 3_100, Some(9000), "pwsh.exe")]);
    let rec3 = launcher.reconcile_session(&mut registry, &s3.id).unwrap();
    assert!(!rec3.root_alive);
    assert_eq!(rec3.state, SessionLifecycleState::UnconfirmedClose);
    assert_eq!(rec3.escaped_children, vec![codex_sub]);

    // Scenario 4: Degraded process snapshot during close_session -> UnconfirmedClose
    let claude_root = ProcessIdentity::new(9500, 4_000).unwrap();
    processes.set_processes(vec![make_proc(9500, 4_000, Some(100), "claude.exe")]);
    let s4 = launcher
        .start_wrapped_session(
            &mut registry,
            SessionTool::ClaudeCode,
            claude_root,
            None,
            Some(SessionId::parse("claude-wrap-degraded").unwrap()),
        )
        .unwrap();
    processes.set_fail_list(true);
    let closed4 = launcher.close_session(&mut registry, &s4.id).unwrap();
    assert!(closed4.verification_degraded);
    assert_eq!(closed4.state, SessionLifecycleState::UnconfirmedClose);
}

#[test]
fn fingerprint_engine_enforces_errata_7_and_attributes_all_tools_and_degraded_peb() {
    let engine = AiFingerprintEngine::from_embedded().unwrap();

    // 1. Generic executables alone MUST NEVER classify as AI.
    for (name, cmd) in [
        ("node.exe", "node.exe server.js --port 3000"),
        ("cmd.exe", "cmd.exe /c echo hello"),
        ("python.exe", "python.exe app.py"),
        ("powershell.exe", "powershell.exe -NoLogo"),
    ] {
        let generic = RawProcessInfo {
            command_line: Some(cmd.to_string()),
            exe_path: Some(PathBuf::from(format!(r"C:\Runtime\{name}"))),
            ..make_proc(1100, 500, Some(50), name)
        };
        assert!(
            engine
                .attribute_process(&generic, std::slice::from_ref(&generic), None)
                .is_none(),
            "generic {name} alone must never classify as AI"
        );
    }

    // Even plain `node.exe server.js` spawned inside VS Code must NOT be misclassified as Claude/Codex!
    let vscode = make_proc(1200, 100, Some(50), "code.exe");
    let plain_node_in_vscode = RawProcessInfo {
        command_line: Some("node.exe backend\\server.js --port 4000".to_string()),
        ..make_proc(1201, 200, Some(1200), "node.exe")
    };
    let snap = vec![vscode.clone(), plain_node_in_vscode.clone()];
    assert!(engine
        .attribute_process(&plain_node_in_vscode, &snap, None)
        .is_none());

    // 2. Claude Code multi-signal attribution + explanation + secret sanitization.
    let claude_proc = RawProcessInfo {
        command_line: Some(
            "node.exe C:\\npm\\@anthropic-ai\\claude-code\\cli.js --api-key sk-secret-123"
                .to_string(),
        ),
        env_vars: vec![("CLAUDECODE".to_string(), "1".to_string())],
        ..make_proc(2100, 300, Some(1200), "node.exe")
    };
    let claude_attr = engine
        .attribute_process(&claude_proc, &[vscode.clone(), claude_proc.clone()], None)
        .unwrap();
    assert_eq!(claude_attr.tool_id, "claude-code");
    assert!(claude_attr.confidence_score >= 0.95);
    let human = engine.format_human_explanation(&claude_attr);
    assert!(human.contains("Claude Code"));
    assert!(!human.contains("sk-secret-123"));

    // 3. Codex CLI attribution.
    let codex_proc = RawProcessInfo {
        command_line: Some("node.exe @openai/codex exec".to_string()),
        env_vars: vec![("CODEX_THREAD_ID".to_string(), "thr-1".to_string())],
        ..make_proc(2200, 300, Some(100), "node.exe")
    };
    let codex_attr = engine
        .attribute_process(&codex_proc, std::slice::from_ref(&codex_proc), None)
        .unwrap();
    assert_eq!(codex_attr.tool_id, "codex-cli");

    // 4. Orca attribution.
    let orca_proc = RawProcessInfo {
        command_line: Some("orca-agent --workspace C:\\dev\\repo".to_string()),
        env_vars: vec![("ORCA_SESSION_ID".to_string(), "s1".to_string())],
        ..make_proc(2300, 300, Some(100), "python.exe")
    };
    let orca_attr = engine
        .attribute_process(&orca_proc, std::slice::from_ref(&orca_proc), None)
        .unwrap();
    assert_eq!(orca_attr.tool_id, "orca");

    // 5. Antigravity attribution.
    let anti_proc = RawProcessInfo {
        exe_path: Some(PathBuf::from(
            r"C:\Users\dev\.gemini\antigravity\bin\language_server_windows_x64.exe",
        )),
        command_line: Some("language_server_windows_x64.exe --antigravity-server".to_string()),
        ..make_proc(2400, 300, Some(100), "language_server_windows_x64.exe")
    };
    let anti_attr = engine
        .attribute_process(&anti_proc, std::slice::from_ref(&anti_proc), None)
        .unwrap();
    assert_eq!(anti_attr.tool_id, "antigravity");

    // 6. MCP stdio spawned by Claude Code attributes to `mcp-server` with Claude session link!
    let mut reg = SessionRegistry::in_memory();
    let claude_sid = SessionId::parse("claude-mcp-parent").unwrap();
    reg.upsert_session(AiSession {
        id: claude_sid.clone(),
        tool: SessionTool::ClaudeCode,
        source: SessionSource::Hook,
        state: SessionLifecycleState::Active,
        root_identity: Some(ProcessIdentity::new(2500, 200).unwrap()),
        job_object_name: None,
        workspace_root: Some(PathBuf::from(r"C:\dev\project")),
        started_at: base_time(),
        ended_at: None,
        last_seen_at: base_time(),
        tracked_children: Vec::new(),
        associated_ports: Vec::new(),
    })
    .unwrap();
    let claude_parent = make_proc(2500, 200, Some(100), "claude.exe");
    let mcp_child = RawProcessInfo {
        command_line: Some(
            "node.exe C:\\mcp\\@modelcontextprotocol\\server-filesystem --transport stdio"
                .to_string(),
        ),
        ..make_proc(2501, 250, Some(2500), "node.exe")
    };
    let mcp_attr = engine
        .attribute_process(&mcp_child, &[claude_parent, mcp_child.clone()], Some(&reg))
        .unwrap();
    assert_eq!(mcp_attr.tool_id, "mcp-server");
    assert_eq!(mcp_attr.session_id.as_ref(), Some(&claude_sid));

    // 7. Degraded PEB handling: generic node.exe without non-PEB corroboration -> None;
    //    dedicated antigravity.exe with degraded PEB -> penalized confidence + explicit reason.
    let degraded_node = RawProcessInfo {
        peb_read_degraded: true,
        command_line: None,
        cwd: None,
        ..make_proc(2600, 300, Some(100), "node.exe")
    };
    assert!(engine
        .attribute_process(&degraded_node, std::slice::from_ref(&degraded_node), None)
        .is_none());

    let degraded_anti = RawProcessInfo {
        peb_read_degraded: true,
        command_line: None,
        cwd: None,
        ..make_proc(2601, 300, Some(100), "antigravity.exe")
    };
    let degraded_attr = engine
        .attribute_process(&degraded_anti, std::slice::from_ref(&degraded_anti), None)
        .unwrap();
    assert_eq!(degraded_attr.tool_id, "antigravity");
    assert!(degraded_attr.confidence_score < 0.95);
    assert!(degraded_attr
        .reasons
        .iter()
        .any(|r| r.contains("PEB read degraded")));
}

#[test]
fn reaper_enforces_grace_window_from_event_detected_at_and_multi_tick_confirmation() {
    let clock = FakeClock::new(base_time());
    let allowlist = default_allowlist();
    let mut reaper = OrphanReaper::with_defaults().unwrap();

    // Process created 5 hours before base_time, parent antigravity.exe alive under explorer.exe at tick 0.
    let old_creation_time = 10_000u64;
    let explorer = make_proc(100, 100, None, "explorer.exe");
    let anti_parent = RawProcessInfo {
        has_top_level_hwnd: true,
        ..make_proc(3000, 5_000, Some(100), "antigravity.exe")
    };
    let anti_ls = RawProcessInfo {
        exe_path: Some(PathBuf::from(
            r"C:\Users\dev\.gemini\antigravity\bin\language_server_windows_x64.exe",
        )),
        command_line: Some("language_server_windows_x64.exe --antigravity-server".to_string()),
        ..make_proc(
            3001,
            old_creation_time,
            Some(3000),
            "language_server_windows_x64.exe",
        )
    };
    let reg = SessionRegistry::in_memory();

    // Tick 0: parent is alive -> 0 orphan candidates (parent recorded in history).
    let t0_candidates = reaper.tick(
        &[explorer.clone(), anti_parent, anti_ls.clone()],
        &reg,
        &allowlist,
        &clock,
    );
    assert!(t0_candidates.is_empty());

    // Parent disappears at base_time + 10s -> event_detected_at MUST be base_time + 10s!
    clock.advance_secs(10);
    let expected_event_time = clock.now_utc();
    let mut cpu = HashMap::new();
    cpu.insert(anti_ls.identity, 0.0);

    // Cycle 1 -> SuspectedOrphan (even though creation_time is hours old!).
    let c1 = reaper.tick_with_cpu(
        &[explorer.clone(), anti_ls.clone()],
        &reg,
        &allowlist,
        &clock,
        Some(&cpu),
    );
    assert_eq!(c1.len(), 1);
    assert_eq!(c1[0].state, OrphanState::SuspectedOrphan);
    assert_eq!(c1[0].event_detected_at, expected_event_time);
    assert_eq!(c1[0].grace_remaining_secs_at(clock.now_utc()), 120);
    assert_eq!(c1[0].cpu_percent, Some(0.0));

    // Cycle 2 at +60s -> still SuspectedOrphan (60s < 120s grace & 2 < 3 cycles).
    clock.advance_secs(60);
    let c2 = reaper.tick_with_cpu(
        &[explorer.clone(), anti_ls.clone()],
        &reg,
        &allowlist,
        &clock,
        Some(&cpu),
    );
    assert_eq!(c2[0].state, OrphanState::SuspectedOrphan);
    assert_eq!(c2[0].grace_remaining_secs_at(clock.now_utc()), 60);

    // Cycle 3 at +65s (total +125s >= 120s grace AND 3 consecutive cycles) -> ConfirmedOrphan!
    clock.advance_secs(65);
    let c3 = reaper.tick_with_cpu(&[explorer, anti_ls], &reg, &allowlist, &clock, Some(&cpu));
    assert_eq!(c3[0].state, OrphanState::ConfirmedOrphan);
    assert!(c3[0].is_grace_elapsed(clock.now_utc()));
    assert!(c3[0].reason.contains("Resto confirmado"));
    assert!(c3[0]
        .evidence
        .iter()
        .any(|e| e.contains("consecutive_cycles=3/3")));
    assert!(c3[0]
        .evidence
        .iter()
        .any(|e| e.contains("cpu_percent=0.0% (informational context only")));
}

#[test]
fn reaper_handles_missing_ppid_alone_pid_reuse_and_unconfirmed_close_conservatively() {
    let clock = FakeClock::new(base_time());
    let allowlist = default_allowlist();
    let mut reaper = OrphanReaper::new(
        ReaperConfig::default().with_required_cycles(2),
        AiFingerprintEngine::from_embedded().unwrap(),
    );

    // 1. Missing PPID alone (never observed alive, no ended session) NEVER yields ConfirmedOrphan,
    //    even after 3 cycles, 300s elapsed, and 0.0% CPU!
    let orphan_like_mcp = RawProcessInfo {
        command_line: Some(
            "node.exe @modelcontextprotocol/server-git --transport stdio".to_string(),
        ),
        ..make_proc(4001, 500, None, "node.exe")
    };
    let mut cpu = HashMap::new();
    cpu.insert(orphan_like_mcp.identity, 0.0);

    let mut reg = SessionRegistry::in_memory();
    for _ in 0..3 {
        let out = reaper.tick_with_cpu(
            std::slice::from_ref(&orphan_like_mcp),
            &reg,
            &allowlist,
            &clock,
            Some(&cpu),
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].state, OrphanState::SuspectedOrphan);
        clock.advance_secs(150);
    }

    // 2. Codex CLI session in UnconfirmedClose stays SuspectedOrphan even after grace & cycles.
    let codex_sid = SessionId::parse("codex-unconfirmed").unwrap();
    handle_hook_start(
        &mut reg,
        &clock,
        HookStartInput {
            tool: SessionTool::CodexCli,
            session_id: codex_sid.clone(),
            identity: ProcessIdentity::new(4100, 1_000).unwrap(),
            cwd: Some(PathBuf::from(r"C:\dev\repo")),
        },
    )
    .unwrap();
    let codex_mcp = RawProcessInfo {
        command_line: Some(
            "node.exe @modelcontextprotocol/server-fetch --transport stdio".to_string(),
        ),
        ..make_proc(4101, 1_100, Some(4100), "node.exe")
    };
    handle_hook_stop(
        &mut reg,
        &clock,
        HookStopInput {
            tool: SessionTool::CodexCli,
            session_id: codex_sid.clone(),
            identity: Some(ProcessIdentity::new(4100, 1_000).unwrap()),
            cwd: None,
            unconfirmed: true,
            live_descendants: vec![codex_mcp.identity],
        },
    )
    .unwrap();

    for _ in 0..3 {
        let out = reaper.tick(std::slice::from_ref(&codex_mcp), &reg, &allowlist, &clock);
        let entry = out
            .iter()
            .find(|c| c.identity == codex_mcp.identity)
            .unwrap();
        assert_eq!(entry.state, OrphanState::SuspectedOrphan);
        assert!(entry.reason.contains("cierre de sesión no confirmado"));
        clock.advance_secs(130);
    }

    // 3. Parent PID reuse: PID 4200 now has creation_time (5_000) > child creation_time (2_000)!
    //    Reaper verifies parent disappearance via full ProcessIdentity and confirms after 2 cycles + grace.
    let reused_parent = make_proc(4200, 5_000, Some(100), "pwsh.exe");
    let orca_child = RawProcessInfo {
        command_line: Some("orca-worker --stdio".to_string()),
        env_vars: vec![("ORCA_SESSION_ID".to_string(), "orca-9".to_string())],
        ..make_proc(4201, 2_000, Some(4200), "python.exe")
    };
    let r1 = reaper.tick(
        &[reused_parent.clone(), orca_child.clone()],
        &reg,
        &allowlist,
        &clock,
    );
    let r1_item = r1
        .iter()
        .find(|c| c.identity == orca_child.identity)
        .unwrap();
    assert_eq!(r1_item.state, OrphanState::SuspectedOrphan);
    assert!(r1_item
        .evidence
        .iter()
        .any(|e| e.contains("pid_reused=true")));

    clock.advance_secs(125);
    let r2 = reaper.tick(
        &[reused_parent, orca_child.clone()],
        &reg,
        &allowlist,
        &clock,
    );
    let r2_item = r2
        .iter()
        .find(|c| c.identity == orca_child.identity)
        .unwrap();
    assert_eq!(r2_item.state, OrphanState::ConfirmedOrphan);
}

#[test]
fn reaper_protects_allowlist_session0_active_shared_and_access_denied() {
    let clock = FakeClock::new(base_time());
    let allowlist = default_allowlist();
    let mut reaper = OrphanReaper::new(
        ReaperConfig::default().with_required_cycles(2),
        AiFingerprintEngine::from_embedded().unwrap(),
    );

    let mut reg = SessionRegistry::in_memory();
    let ended_claude = SessionId::parse("claude-ended").unwrap();
    let active_codex = SessionId::parse("codex-active").unwrap();

    let shared_mcp_id = ProcessIdentity::new(6001, 1_500).unwrap();
    let claude_orphan_id = ProcessIdentity::new(6002, 1_600).unwrap();

    // Ended Claude session
    reg.upsert_session(AiSession {
        id: ended_claude,
        tool: SessionTool::ClaudeCode,
        source: SessionSource::Hook,
        state: SessionLifecycleState::HasPendingRemnants,
        root_identity: Some(ProcessIdentity::new(6000, 1_000).unwrap()),
        job_object_name: None,
        workspace_root: Some(PathBuf::from(r"C:\dev\repo")),
        started_at: base_time(),
        ended_at: Some(base_time()),
        last_seen_at: base_time(),
        tracked_children: vec![shared_mcp_id, claude_orphan_id],
        associated_ports: Vec::new(),
    })
    .unwrap();

    // Active Codex session sharing `shared_mcp_id`
    reg.upsert_session(AiSession {
        id: active_codex,
        tool: SessionTool::CodexCli,
        source: SessionSource::Hook,
        state: SessionLifecycleState::Active,
        root_identity: Some(ProcessIdentity::new(6100, 1_200).unwrap()),
        job_object_name: None,
        workspace_root: Some(PathBuf::from(r"C:\dev\repo")),
        started_at: base_time(),
        ended_at: None,
        last_seen_at: base_time(),
        tracked_children: vec![shared_mcp_id],
        associated_ports: Vec::new(),
    })
    .unwrap();

    let wininit = RawProcessInfo {
        windows_session_id: Some(0),
        ..make_proc(500, 5, Some(4), "wininit.exe")
    };
    let lsass = RawProcessInfo {
        windows_session_id: Some(0),
        exe_path: Some(PathBuf::from(r"C:\Windows\System32\lsass.exe")),
        ..make_proc(600, 10, Some(500), "lsass.exe")
    };
    let session0_svc = RawProcessInfo {
        windows_session_id: Some(0),
        ..make_proc(601, 20, Some(500), "custom-svc.exe")
    };
    let shared_mcp = RawProcessInfo {
        command_line: Some(
            "node.exe @modelcontextprotocol/server-memory --transport stdio".to_string(),
        ),
        ..make_proc(6001, 1_500, Some(6000), "node.exe")
    };
    let access_denied_proc = RawProcessInfo {
        is_accessible: false,
        peb_read_degraded: true,
        command_line: None,
        ..make_proc(6003, 1_700, Some(6000), "node.exe")
    };
    let claude_orphan = RawProcessInfo {
        command_line: Some(
            "node.exe @modelcontextprotocol/server-fs --transport stdio".to_string(),
        ),
        ..make_proc(6002, 1_600, Some(6000), "node.exe")
    };

    // Baseline tick records parent 500 for lsass/session0_svc; then parent 500 disappears.
    let tick0_snap = vec![
        wininit,
        lsass.clone(),
        session0_svc.clone(),
        shared_mcp.clone(),
        access_denied_proc.clone(),
        claude_orphan.clone(),
    ];
    let _ = reaper.tick(&tick0_snap, &reg, &allowlist, &clock);

    let snapshot = vec![
        lsass.clone(),
        session0_svc.clone(),
        shared_mcp.clone(),
        access_denied_proc.clone(),
        claude_orphan.clone(),
    ];

    let _ = reaper.tick(&snapshot, &reg, &allowlist, &clock);
    clock.advance_secs(130);
    let out = reaper.tick(&snapshot, &reg, &allowlist, &clock);

    let state_of = |id: ProcessIdentity| {
        out.iter()
            .find(|c| c.identity == id)
            .map(|c| c.state)
            .unwrap()
    };

    assert_eq!(state_of(lsass.identity), OrphanState::Protected);
    assert_eq!(state_of(session0_svc.identity), OrphanState::Protected);
    assert_eq!(state_of(shared_mcp.identity), OrphanState::Protected);
    assert_eq!(
        state_of(access_denied_proc.identity),
        OrphanState::Protected
    );
    // Only the non-shared, non-protected Claude remnant becomes ConfirmedOrphan.
    assert_eq!(
        state_of(claude_orphan.identity),
        OrphanState::ConfirmedOrphan
    );

    // Direct evaluate_process also enforces Protected even with zero prior history (e.g. System PID 4).
    let sys_proc = make_proc(4, 1, None, "System");
    let sys_eval = reaper.evaluate_process(&sys_proc, &snapshot, &reg, &allowlist, &clock, None);
    assert_eq!(sys_eval.state, OrphanState::Protected);

    // Reconcile missing active root transitions Active -> UnconfirmedClose.
    let transitioned =
        OrphanReaper::reconcile_missing_active_roots(&mut reg, &snapshot, &clock).unwrap();
    assert_eq!(transitioned.len(), 1);
    assert_eq!(
        reg.get(&SessionId::parse("codex-active").unwrap())
            .unwrap()
            .state,
        SessionLifecycleState::UnconfirmedClose
    );
}

#[test]
fn end_to_end_claude_hook_mcp_stdio_and_child_pid_reuse_reset() {
    let tmp = TempDir::new().unwrap();
    let reg_path = tmp.path().join("e2e-reg.json");
    let mut reg = SessionRegistry::open(&reg_path).unwrap();
    let clock = FakeClock::new(base_time());
    let allowlist = default_allowlist();
    let mut reaper = OrphanReaper::with_defaults().unwrap();

    // 1. Claude Code starts via hook with an MCP stdio child.
    let claude_id = ProcessIdentity::new(7100, 1_000).unwrap();
    let mcp_id = ProcessIdentity::new(7101, 1_050).unwrap();
    let claude_proc = make_proc(7100, 1_000, Some(100), "claude.exe");
    let mcp_proc = RawProcessInfo {
        command_line: Some(
            "node.exe C:\\mcp\\@modelcontextprotocol\\server-everything --transport stdio"
                .to_string(),
        ),
        ..make_proc(7101, 1_050, Some(7100), "node.exe")
    };
    let processes = FakeProcessProvider::new(vec![claude_proc, mcp_proc.clone()]);

    let sid = SessionId::parse("claude-e2e-mcp").unwrap();
    handle_hook_start(
        &mut reg,
        &clock,
        HookStartInput {
            tool: SessionTool::ClaudeCode,
            session_id: sid.clone(),
            identity: claude_id,
            cwd: Some(PathBuf::from(r"C:\dev\workspace")),
        },
    )
    .unwrap();

    // Claude exits while MCP stdio server remains alive -> HasPendingRemnants.
    clock.advance_secs(20);
    let stop_time = clock.now_utc();
    processes.set_processes(vec![mcp_proc.clone()]);
    let stop_out = handle_hook_stop_with_processes(
        &mut reg,
        &clock,
        &processes,
        HookStopInput {
            tool: SessionTool::ClaudeCode,
            session_id: sid.clone(),
            identity: Some(claude_id),
            cwd: None,
            unconfirmed: false,
            live_descendants: Vec::new(),
        },
    )
    .unwrap();
    assert_eq!(
        stop_out.session.state,
        SessionLifecycleState::HasPendingRemnants
    );
    assert_eq!(stop_out.session.tracked_children, vec![mcp_id]);

    // Cycle 1 & 2 -> SuspectedOrphan; Cycle 3 + >=90s grace (mcp-server grace = 90s) -> ConfirmedOrphan!
    let c1 = reaper.tick(std::slice::from_ref(&mcp_proc), &reg, &allowlist, &clock);
    assert_eq!(c1[0].state, OrphanState::SuspectedOrphan);
    assert_eq!(c1[0].event_detected_at, stop_time);

    clock.advance_secs(50);
    let c2 = reaper.tick(std::slice::from_ref(&mcp_proc), &reg, &allowlist, &clock);
    assert_eq!(c2[0].state, OrphanState::SuspectedOrphan);

    clock.advance_secs(45);
    let c3 = reaper.tick(&[mcp_proc], &reg, &allowlist, &clock);
    assert_eq!(c3[0].state, OrphanState::ConfirmedOrphan);
    assert_eq!(c3[0].attribution.as_ref().unwrap().tool_id, "mcp-server");

    // 2. Child PID reuse: PID 7101 exits and a NEW process reuses PID 7101 with newer creation_time!
    clock.advance_secs(10);
    let reused_time = clock.now_utc();
    let reused_mcp = RawProcessInfo {
        command_line: Some(
            "node.exe C:\\mcp\\@modelcontextprotocol\\server-postgres --transport stdio"
                .to_string(),
        ),
        ..make_proc(7101, 9_999, Some(7100), "node.exe")
    };
    let reused_out = reaper.tick(std::slice::from_ref(&reused_mcp), &reg, &allowlist, &clock);
    assert_eq!(reused_out[0].identity, reused_mcp.identity);
    assert_eq!(reused_out[0].state, OrphanState::SuspectedOrphan);
    assert_eq!(reused_out[0].event_detected_at, reused_time);
    assert!(reused_out[0]
        .evidence
        .iter()
        .any(|e| e.contains("consecutive_cycles=1/3")));

    // 3. Atomic save leaves no leftover `.tmp.` files and pruning removes stale closed sessions.
    let closed_old = SessionId::parse("closed-old-01").unwrap();
    reg.upsert_session(AiSession {
        id: closed_old.clone(),
        tool: SessionTool::CodexCli,
        source: SessionSource::Hook,
        state: SessionLifecycleState::ClosedCleanly,
        root_identity: None,
        job_object_name: None,
        workspace_root: None,
        started_at: base_time(),
        ended_at: Some(base_time()),
        last_seen_at: base_time(),
        tracked_children: Vec::new(),
        associated_ports: Vec::new(),
    })
    .unwrap();
    let pruned = reg.prune_closed_older_than(base_time() + Duration::seconds(60));
    assert_eq!(pruned, 1);
    assert!(reg.get(&closed_old).is_none());
    reg.save().unwrap();

    let tmp_leftovers: Vec<_> = fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(tmp_leftovers.is_empty());
}
