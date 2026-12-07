use std::collections::{BTreeMap, BTreeSet};

use easy_core::{PortInfo, PortStatus};
use easy_localhost::LocalhostPipeline;
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::cli::ProjectsCommands;
use crate::context::{CliEnvironment, CliExit};
use crate::error::CliResult;
use crate::format::{format_origin, format_probe_layers, sanitize_port_info, to_json_pretty};

#[derive(Debug, Serialize)]
struct ProjectsScanReport {
    elapsed_ms: u64,
    group_count: usize,
    port_count: usize,
    active_count: usize,
    ports: Vec<PortInfo>,
}

/// Dispatches `easy-localhost projects ...` subcommands.
pub fn run(command: ProjectsCommands, env: &CliEnvironment<'_>) -> CliResult<CliExit> {
    match command {
        ProjectsCommands::Scan { json } => run_scan(env, json),
    }
}

fn run_scan(env: &CliEnvironment<'_>, json: bool) -> CliResult<CliExit> {
    let cancel = CancellationToken::new();
    let pipeline = LocalhostPipeline::new();
    let output =
        pipeline.run_blocking(env.processes, env.network, env.docker, env.clock, &cancel)?;

    let ports: Vec<PortInfo> = output.ports.into_iter().map(sanitize_port_info).collect();
    let active_count = ports
        .iter()
        .filter(|p| p.status == PortStatus::Active)
        .count();
    let groups: BTreeSet<String> = ports
        .iter()
        .map(|p| {
            let path = p.launch_path();
            if path.is_empty() {
                format!("proc:{}", p.process_name)
            } else {
                path.to_ascii_lowercase()
            }
        })
        .collect();

    let report = ProjectsScanReport {
        elapsed_ms: output.elapsed_ms,
        group_count: groups.len(),
        port_count: ports.len(),
        active_count,
        ports,
    };

    if json {
        return CliExit::ok(to_json_pretty(&report, "serializing projects scan report")?);
    }

    CliExit::ok(render_human_scan(&report))
}

fn render_human_scan(report: &ProjectsScanReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "{} folders | {} localhost | {} active | {} ms",
        report.group_count, report.port_count, report.active_count, report.elapsed_ms
    ));

    if report.ports.is_empty() {
        lines.push("No listening localhost ports detected.".to_string());
        return lines.join("\n");
    }

    let mut by_group: BTreeMap<String, Vec<&PortInfo>> = BTreeMap::new();
    for port in &report.ports {
        let key = if !port.project_root.is_empty() {
            format!("{} ({})", port.display_name(), port.project_root)
        } else if !port.cwd.is_empty() {
            format!("{} ({})", port.display_name(), port.cwd)
        } else {
            port.display_name().to_string()
        };
        by_group.entry(key).or_default().push(port);
    }

    for (group_label, group_ports) in by_group {
        lines.push(String::new());
        lines.push(format!("Project: {group_label}"));
        for port in group_ports {
            let (tcp, http, app) = format_probe_layers(&port.probe, port.status);
            let origin = format_origin(&port.origin);
            let monorepo = port
                .monorepo_package
                .as_deref()
                .map(|pkg| format!(" | package={pkg}"))
                .unwrap_or_default();
            let degraded = if port.peb_read_degraded {
                " | peb_degraded=true"
            } else {
                ""
            };
            lines.push(format!(
                "  :{} {:?} ({:?}) | {} | {} | confidence={:?}{}{}",
                port.port,
                port.protocol,
                port.address_kind,
                port.process_name,
                port.identity,
                port.project_confidence,
                monorepo,
                degraded
            ));
            lines.push(format!(
                "    Origin: {} | Health -> TCP: {} | HTTP: {} | App: {}",
                origin, tcp, http, app
            ));
            if !port.project_evidence.is_empty() {
                let summary: Vec<String> = port
                    .project_evidence
                    .iter()
                    .take(4)
                    .map(|ev| format!("{}: {}", ev.source, ev.detail))
                    .collect();
                lines.push(format!("    Evidence: {}", summary.join("; ")));
            }
            let cmd_preview = port.command_preview();
            if !cmd_preview.is_empty() {
                lines.push(format!("    Cmd: {}", cmd_preview));
            }
        }
    }

    lines.join("\n")
}
