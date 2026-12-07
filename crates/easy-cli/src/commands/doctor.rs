use std::path::Path;

use easy_core::{
    immutable_system_allowlist, BackgroundAppsConfig, HookStatus, SystemAllowlistConfig,
    HARDCODED_SYSTEM_ALLOWLIST_EXES, HARDCODED_SYSTEM_ALLOWLIST_PATHS,
};
use easy_windows::{
    is_current_process_elevated, is_wslrelay_process_name, platform_capability, DEFAULT_DOCKER_PIPE,
};
use serde::Serialize;

use crate::commands::common::load_registry;
use crate::context::{CliEnvironment, CliExit};
use crate::error::CliResult;
use crate::format::{format_hook_compat, format_tool, to_json_pretty};

#[derive(Debug, Serialize)]
struct DoctorReport {
    healthy: bool,
    platform: PlatformCheck,
    elevation: ElevationCheck,
    peb_access: PebAccessCheck,
    hooks: HooksHealthCheck,
    docker: DockerCheck,
    wsl2: Wsl2Check,
    rules: RulesValidationCheck,
    allowlist_integrity: AllowlistIntegrityCheck,
}

#[derive(Debug, Serialize)]
struct PlatformCheck {
    target_os: &'static str,
    win32_adapter_ready: bool,
}

#[derive(Debug, Serialize)]
struct ElevationCheck {
    elevated: bool,
    privilege_mode: String,
    as_invoker_compliant: bool,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct PebAccessCheck {
    total_processes: usize,
    accessible_processes: usize,
    peb_degraded_processes: usize,
    self_peb_readable: bool,
}

#[derive(Debug, Serialize)]
struct HooksHealthCheck {
    matrix: Vec<HookStatus>,
    registry_path: String,
    registry_exists: bool,
    hook_backup_dir: String,
    audit_log_path: String,
}

#[derive(Debug, Serialize)]
struct DockerCheck {
    pipe_path: &'static str,
    available: bool,
    container_port_mappings: usize,
}

#[derive(Debug, Serialize)]
struct Wsl2Check {
    wsl_exe_present: bool,
    active_wslrelay_processes: usize,
    active_wslrelay_ports: usize,
    detected: bool,
}

#[derive(Debug, Serialize)]
struct RulesValidationCheck {
    ai_signatures_valid: bool,
    ai_signatures_count: usize,
    background_apps_valid: bool,
    background_apps_count: usize,
    override_dir: Option<String>,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct AllowlistIntegrityCheck {
    intact: bool,
    protected_executables_count: usize,
    protected_path_prefixes_count: usize,
    blocks_self_pid: bool,
    blocks_session_zero: bool,
    blocks_lsass_even_on_empty_override: bool,
    blocks_system32_path: bool,
}

/// Runs `easy-localhost doctor [--json]`.
pub fn run(env: &CliEnvironment<'_>, json: bool) -> CliResult<CliExit> {
    let cap = platform_capability();
    let platform = PlatformCheck {
        target_os: cap.target_os,
        win32_adapter_ready: cap.win32_adapter_ready,
    };

    let elevation = match is_current_process_elevated() {
        Ok(elevated) => ElevationCheck {
            elevated,
            privilege_mode: if elevated {
                "elevated (Administrator)".to_string()
            } else {
                "asInvoker (standard user)".to_string()
            },
            as_invoker_compliant: !elevated,
            error: None,
        },
        Err(err) => ElevationCheck {
            elevated: false,
            privilege_mode: "unknown".to_string(),
            as_invoker_compliant: false,
            error: Some(err.to_string()),
        },
    };

    let live_processes = env.processes.list_processes().unwrap_or_default();
    let self_pid = std::process::id();
    let peb_access = PebAccessCheck {
        total_processes: live_processes.len(),
        accessible_processes: live_processes.iter().filter(|p| p.is_accessible).count(),
        peb_degraded_processes: live_processes
            .iter()
            .filter(|p| p.peb_read_degraded)
            .count(),
        self_peb_readable: live_processes
            .iter()
            .find(|p| p.identity.pid == self_pid)
            .is_some_and(|p| !p.peb_read_degraded),
    };

    let registry = load_registry(env.paths).ok();
    let installer = env.paths.hook_installer();
    let matrix = installer.inspect_hook_matrix(registry.as_ref());
    let hooks = HooksHealthCheck {
        matrix,
        registry_path: env.paths.registry_path.display().to_string(),
        registry_exists: env.paths.registry_path.is_file(),
        hook_backup_dir: env.paths.hook_backup_dir.display().to_string(),
        audit_log_path: env.paths.audit_log_path.display().to_string(),
    };

    let docker = match env.docker {
        Some(client) if client.is_available() => {
            let count = client.list_port_mappings().map(|m| m.len()).unwrap_or(0);
            DockerCheck {
                pipe_path: DEFAULT_DOCKER_PIPE,
                available: true,
                container_port_mappings: count,
            }
        }
        _ => DockerCheck {
            pipe_path: DEFAULT_DOCKER_PIPE,
            available: false,
            container_port_mappings: 0,
        },
    };

    let sockets = env.network.list_listening_sockets().unwrap_or_default();
    let wslrelay_pids: Vec<u32> = live_processes
        .iter()
        .filter(|p| is_wslrelay_process_name(&p.name))
        .map(|p| p.identity.pid)
        .collect();
    let active_wslrelay_ports = sockets
        .iter()
        .filter(|s| wslrelay_pids.contains(&s.pid))
        .count();
    let wsl_exe_present = Path::new(r"C:\Windows\System32\wsl.exe").is_file();
    let wsl2 = Wsl2Check {
        wsl_exe_present,
        active_wslrelay_processes: wslrelay_pids.len(),
        active_wslrelay_ports,
        detected: wsl_exe_present || !wslrelay_pids.is_empty(),
    };

    let (rules, allowlist_integrity) = evaluate_rules_and_allowlist(env);
    let healthy = platform.win32_adapter_ready
        && rules.ai_signatures_valid
        && rules.background_apps_valid
        && allowlist_integrity.intact;

    let report = DoctorReport {
        healthy,
        platform,
        elevation,
        peb_access,
        hooks,
        docker,
        wsl2,
        rules,
        allowlist_integrity,
    };

    if json {
        return CliExit::ok(to_json_pretty(&report, "serializing doctor report")?);
    }

    CliExit::ok(render_human_doctor(&report))
}

fn evaluate_rules_and_allowlist(
    env: &CliEnvironment<'_>,
) -> (RulesValidationCheck, AllowlistIntegrityCheck) {
    let mut err_msgs = Vec::new();

    let (ai_ok, ai_count) = match env.rules.load_ai_signatures() {
        Ok(cfg) => (true, cfg.signatures.len()),
        Err(err) => {
            err_msgs.push(err.to_string());
            (false, 0)
        }
    };
    let (bg_ok, bg_count) = match env.rules.load_background_apps() {
        Ok(cfg) => (true, cfg.apps.len()),
        Err(err) => {
            err_msgs.push(err.to_string());
            (false, 0)
        }
    };

    let allowlist = env.rules.immutable_allowlist().unwrap_or_else(|_| {
        immutable_system_allowlist(&BackgroundAppsConfig {
            version: 1,
            system_allowlist: SystemAllowlistConfig::default(),
            apps: Vec::new(),
        })
    });

    // Adversarial check: an empty user override cannot disable hardcoded protections.
    let emptied = immutable_system_allowlist(&BackgroundAppsConfig {
        version: 1,
        system_allowlist: SystemAllowlistConfig::default(),
        apps: Vec::new(),
    });
    let self_pid = std::process::id();
    let blocks_self_pid = allowlist
        .is_protected(self_pid, Some(1), "self.exe", None)
        .is_some();
    let blocks_session_zero = allowlist
        .is_protected(999_001, Some(0), "custom-svc.exe", None)
        .is_some();
    let blocks_lsass = emptied
        .is_protected(700, Some(1), "lsass.exe", None)
        .is_some();
    let blocks_system32 = emptied
        .is_protected(
            1200,
            Some(1),
            "tool.exe",
            Some(Path::new(r"C:\Windows\System32\tool.exe")),
        )
        .is_some();
    let contains_all_hardcoded = HARDCODED_SYSTEM_ALLOWLIST_EXES
        .iter()
        .all(|exe| allowlist.protected_executables().contains(*exe))
        && HARDCODED_SYSTEM_ALLOWLIST_PATHS
            .iter()
            .all(|pfx| allowlist.protected_path_prefixes().contains(*pfx));

    let intact = blocks_self_pid
        && blocks_session_zero
        && blocks_lsass
        && blocks_system32
        && contains_all_hardcoded;

    (
        RulesValidationCheck {
            ai_signatures_valid: ai_ok,
            ai_signatures_count: ai_count,
            background_apps_valid: bg_ok,
            background_apps_count: bg_count,
            override_dir: env
                .paths
                .rules_dir
                .as_ref()
                .map(|p| p.display().to_string()),
            error: (!err_msgs.is_empty()).then(|| err_msgs.join("; ")),
        },
        AllowlistIntegrityCheck {
            intact,
            protected_executables_count: allowlist.protected_executables().len(),
            protected_path_prefixes_count: allowlist.protected_path_prefixes().len(),
            blocks_self_pid,
            blocks_session_zero,
            blocks_lsass_even_on_empty_override: blocks_lsass,
            blocks_system32_path: blocks_system32,
        },
    )
}

fn render_human_doctor(report: &DoctorReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "EASY-LOCALHOST Doctor — overall_healthy={}",
        report.healthy
    ));
    lines.push(format!(
        "  Platform: os={} win32_ready={}",
        report.platform.target_os, report.platform.win32_adapter_ready
    ));
    lines.push(format!(
        "  Elevation: {} (elevated={}, asInvoker_compliant={})",
        report.elevation.privilege_mode,
        report.elevation.elevated,
        report.elevation.as_invoker_compliant
    ));
    lines.push(format!(
        "  PEB / WOW64 Access: total={} accessible={} peb_degraded={} self_peb_readable={}",
        report.peb_access.total_processes,
        report.peb_access.accessible_processes,
        report.peb_access.peb_degraded_processes,
        report.peb_access.self_peb_readable
    ));
    lines.push(format!(
        "  Docker Pipe: {} (available={}, mappings={})",
        report.docker.pipe_path, report.docker.available, report.docker.container_port_mappings
    ));
    lines.push(format!(
        "  WSL2: detected={} (wsl.exe={}, wslrelay_procs={}, wslrelay_ports={})",
        report.wsl2.detected,
        report.wsl2.wsl_exe_present,
        report.wsl2.active_wslrelay_processes,
        report.wsl2.active_wslrelay_ports
    ));
    lines.push(format!(
        "  Rules TOML: ai_signatures={} (valid={}), background_apps={} (valid={})",
        report.rules.ai_signatures_count,
        report.rules.ai_signatures_valid,
        report.rules.background_apps_count,
        report.rules.background_apps_valid
    ));
    if let Some(err) = &report.rules.error {
        lines.push(format!("    Rule Error: {err}"));
    }
    lines.push(format!(
        "  Immutable Allowlist Integrity: intact={} (exes={}, paths={}, self_pid={}, session0={}, lsass_guard={}, system32_guard={})",
        report.allowlist_integrity.intact,
        report.allowlist_integrity.protected_executables_count,
        report.allowlist_integrity.protected_path_prefixes_count,
        report.allowlist_integrity.blocks_self_pid,
        report.allowlist_integrity.blocks_session_zero,
        report.allowlist_integrity.blocks_lsass_even_on_empty_override,
        report.allowlist_integrity.blocks_system32_path
    ));
    lines.push("  Hooks Matrix:".to_string());
    for h in &report.hooks.matrix {
        lines.push(format!(
            "    - {:<16} [{}] installed={} — {}",
            format_tool(&h.tool),
            format_hook_compat(h.compatibility),
            h.installed,
            h.detail
        ));
    }
    lines.join("\n")
}
