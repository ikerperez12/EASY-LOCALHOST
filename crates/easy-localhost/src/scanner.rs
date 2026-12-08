use std::collections::HashMap;
use std::path::Path;

use tracing::{debug, warn};

use easy_core::{
    DockerClient, DockerPortMapping, EasyError, ListenerOrigin, NetworkProvider, PortInfo,
    PortStatus, ProcessIdentity, ProcessProvider, Protocol, RawListeningSocket, RawProcessInfo,
    SocketAddressKind,
};

use crate::errors::{LocalhostError, LocalhostResult};

/// Filters raw OS listening sockets down to local loopback and wildcard-bound entries.
pub fn filter_localhost_sockets(sockets: &[RawListeningSocket]) -> Vec<&RawListeningSocket> {
    sockets
        .iter()
        .filter(|socket| {
            socket.pid > 0
                && (socket.address_kind.is_localhost_scope()
                    || SocketAddressKind::from_ip(&socket.local_ip).is_localhost_scope())
        })
        .collect()
}

/// Normalizes a socket's bound local IP classification across IPv4, IPv6, and IPv4-mapped forms.
pub fn classify_socket_address(socket: &RawListeningSocket) -> SocketAddressKind {
    if socket.address_kind != SocketAddressKind::Other {
        return socket.address_kind;
    }
    classify_ip_str(&socket.local_ip)
}

fn classify_ip_str(ip: &str) -> SocketAddressKind {
    let trimmed = ip.trim();
    match SocketAddressKind::from_ip(trimmed) {
        SocketAddressKind::Other => match trimmed.to_ascii_lowercase().as_str() {
            "[::1]" => SocketAddressKind::LoopbackV6,
            "::ffff:127.0.0.1" => SocketAddressKind::LoopbackV4,
            "::ffff:0.0.0.0" => SocketAddressKind::WildcardV4,
            _ => SocketAddressKind::Other,
        },
        kind => kind,
    }
}

/// Deterministic tie-breaker preferring loopback over wildcard and IPv4 over IPv6.
fn address_priority(kind: SocketAddressKind) -> u8 {
    match kind {
        SocketAddressKind::LoopbackV4 => 0,
        SocketAddressKind::LoopbackV6 => 1,
        SocketAddressKind::WildcardV4 => 2,
        SocketAddressKind::WildcardV6 => 3,
        SocketAddressKind::Other => 4,
    }
}

/// Infers a usable working directory from `command_args[1..]` or `exe_path` when `cwd` is unavailable.
pub fn infer_working_directory(command_args: &[String], exe_path: &str) -> String {
    infer_working_directory_with(
        command_args,
        exe_path,
        |path| path.is_dir(),
        |path| path.is_file(),
    )
}

/// Pure testable variant of [`infer_working_directory`] using injected filesystem predicates.
pub fn infer_working_directory_with<FDir, FFile>(
    command_args: &[String],
    exe_path: &str,
    is_dir: FDir,
    is_file: FFile,
) -> String
where
    FDir: Fn(&Path) -> bool,
    FFile: Fn(&Path) -> bool,
{
    for raw_arg in command_args.iter().skip(1) {
        if raw_arg.is_empty() || raw_arg.starts_with('-') {
            continue;
        }
        let cleaned = raw_arg.trim_matches('"');
        if cleaned.is_empty() {
            continue;
        }

        let candidate = Path::new(cleaned);
        if is_dir(candidate) {
            return cleaned.to_string();
        }
        if is_file(candidate) {
            if let Some(parent) = candidate.parent() {
                if !parent.as_os_str().is_empty() && is_dir(parent) {
                    return parent.to_string_lossy().into_owned();
                }
            }
        }
    }

    if !exe_path.is_empty() {
        let exe = Path::new(exe_path);
        if let Some(parent) = exe.parent() {
            if !parent.as_os_str().is_empty() && is_dir(parent) {
                return parent.to_string_lossy().into_owned();
            }
        }
    }

    String::new()
}

/// Correlates OS listening TCP sockets, process metadata, WSL2 relays, and optional Docker port mappings.
#[derive(Debug, Clone, Default)]
pub struct LocalhostScanner;

impl LocalhostScanner {
    /// Creates a new stateless [`LocalhostScanner`].
    pub fn new() -> Self {
        Self
    }

    /// Scans localhost TCP listening sockets and correlates owning processes and container/WSL2 origins.
    pub fn scan(
        &self,
        processes: &dyn ProcessProvider,
        network: &dyn NetworkProvider,
        docker: Option<&dyn DockerClient>,
    ) -> LocalhostResult<Vec<PortInfo>> {
        let raw_sockets = network
            .list_listening_sockets()
            .map_err(LocalhostError::SocketScan)?;
        self.correlate_sockets(&raw_sockets, processes, None, docker)
    }

    /// Scans with a process snapshot already collected for the current refresh.
    /// Listeners missing from the snapshot still use the live process provider.
    pub fn scan_with_process_snapshot(
        &self,
        processes: &dyn ProcessProvider,
        snapshot: &[RawProcessInfo],
        network: &dyn NetworkProvider,
        docker: Option<&dyn DockerClient>,
    ) -> LocalhostResult<Vec<PortInfo>> {
        let raw_sockets = network
            .list_listening_sockets()
            .map_err(LocalhostError::SocketScan)?;
        self.correlate_sockets(&raw_sockets, processes, Some(snapshot), docker)
    }

    /// Lenient parity scan returning an empty list if global socket enumeration hits `AccessDenied`.
    pub fn scan_lenient(
        &self,
        processes: &dyn ProcessProvider,
        network: &dyn NetworkProvider,
        docker: Option<&dyn DockerClient>,
    ) -> LocalhostResult<Vec<PortInfo>> {
        let raw_sockets = match network.list_listening_sockets() {
            Ok(sockets) => sockets,
            Err(EasyError::AccessDenied { target }) => {
                warn!(target = %target, "access denied when scanning listening sockets; returning empty port list");
                return Ok(Vec::new());
            }
            Err(err) => return Err(LocalhostError::SocketScan(err)),
        };
        self.correlate_sockets(&raw_sockets, processes, None, docker)
    }

    fn correlate_sockets(
        &self,
        raw_sockets: &[RawListeningSocket],
        processes: &dyn ProcessProvider,
        snapshot: Option<&[RawProcessInfo]>,
        docker: Option<&dyn DockerClient>,
    ) -> LocalhostResult<Vec<PortInfo>> {
        let deduped = deduplicate_localhost_sockets(raw_sockets);
        if deduped.is_empty() {
            return Ok(Vec::new());
        }

        let owned_processes;
        let proc_list = match snapshot {
            Some(snapshot) => snapshot,
            None => {
                let listener_pids = deduped.iter().map(|&(_, pid, _)| pid).collect();
                owned_processes = processes
                    .list_processes_by_pid(&listener_pids)
                    .map_err(LocalhostError::ProcessScan)?;
                &owned_processes
            }
        };
        let proc_by_pid: HashMap<u32, &RawProcessInfo> = proc_list
            .iter()
            .map(|proc_info| (proc_info.identity.pid, proc_info))
            .collect();

        let docker_mappings = fetch_docker_mappings_best_effort(docker);

        let mut results = Vec::with_capacity(deduped.len());
        for (port, pid, kind) in deduped {
            if let Some(port_info) =
                build_port_info(port, pid, kind, &proc_by_pid, processes, &docker_mappings)
            {
                results.push(port_info);
            }
        }

        results.sort_by_key(|item| (item.port, item.pid()));
        Ok(results)
    }
}

/// Filters to TCP localhost-scope sockets (`pid > 0`, `port > 0`) and deduplicates per `(port, pid)`.
fn deduplicate_localhost_sockets(
    raw_sockets: &[RawListeningSocket],
) -> Vec<(u16, u32, SocketAddressKind)> {
    let mut best_by_key: HashMap<(u16, u32), SocketAddressKind> = HashMap::new();

    for socket in raw_sockets {
        if socket.protocol != Protocol::Tcp || socket.pid == 0 || socket.port == 0 {
            continue;
        }
        let kind = classify_socket_address(socket);
        if !kind.is_localhost_scope() {
            continue;
        }

        let key = (socket.port, socket.pid);
        match best_by_key.get_mut(&key) {
            Some(existing) => {
                if address_priority(kind) < address_priority(*existing) {
                    *existing = kind;
                }
            }
            None => {
                best_by_key.insert(key, kind);
            }
        }
    }

    let mut entries: Vec<(u16, u32, SocketAddressKind)> = best_by_key
        .into_iter()
        .map(|((port, pid), kind)| (port, pid, kind))
        .collect();
    entries.sort_by_key(|(port, pid, _)| (*port, *pid));
    entries
}

fn fetch_docker_mappings_best_effort(docker: Option<&dyn DockerClient>) -> Vec<DockerPortMapping> {
    let Some(client) = docker else {
        return Vec::new();
    };
    if !client.is_available() {
        return Vec::new();
    }
    match client.list_port_mappings() {
        Ok(mappings) => mappings,
        Err(err) => {
            debug!(error = %err, "docker port mapping query failed; continuing without docker attribution");
            Vec::new()
        }
    }
}

fn build_port_info(
    port: u16,
    pid: u32,
    address_kind: SocketAddressKind,
    proc_by_pid: &HashMap<u32, &RawProcessInfo>,
    processes: &dyn ProcessProvider,
    docker_mappings: &[DockerPortMapping],
) -> Option<PortInfo> {
    let owned_proc;
    let raw_proc = match proc_by_pid.get(&pid).copied() {
        Some(found) => found,
        None => {
            let Ok(unverified) = ProcessIdentity::unverified_pid(pid) else {
                return None;
            };
            match processes.get_process(unverified) {
                Ok(Some(found)) => {
                    owned_proc = found;
                    &owned_proc
                }
                Ok(None) | Err(EasyError::ProcessNotFound { .. }) => {
                    debug!(
                        pid,
                        port, "process exited between socket scan and inspection"
                    );
                    return None;
                }
                Err(EasyError::AccessDenied { .. }) => {
                    return Some(build_access_denied_port_info(
                        port,
                        unverified,
                        address_kind,
                        docker_mappings,
                    ));
                }
                Err(err) => {
                    warn!(pid, port, error = %err, "unexpected error inspecting process for listening port");
                    return None;
                }
            }
        }
    };

    if !raw_proc.is_accessible {
        let mut info =
            build_access_denied_port_info(port, raw_proc.identity, address_kind, docker_mappings);
        let trimmed_name = raw_proc.name.trim();
        if !trimmed_name.is_empty() {
            info.process_name = trimmed_name.to_string();
        }
        info.origin =
            resolve_listener_origin(port, address_kind, &info.process_name, "", docker_mappings);
        return Some(info);
    }

    let process_name = if raw_proc.name.trim().is_empty() {
        "Unknown".to_string()
    } else {
        raw_proc.name.clone()
    };

    let exe_path = raw_proc
        .exe_path
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();

    let command_args = raw_proc.command_args.clone();
    let command_line = match &raw_proc.command_line {
        Some(cmd) if !cmd.is_empty() => Some(cmd.clone()),
        _ if !command_args.is_empty() => Some(command_args.join(" ")),
        _ => None,
    };

    let cwd = match &raw_proc.cwd {
        Some(path) if !path.as_os_str().is_empty() => path.to_string_lossy().into_owned(),
        _ => infer_working_directory(&command_args, &exe_path),
    };

    let mut info = PortInfo::new(
        port,
        raw_proc.identity,
        &process_name,
        PortStatus::Listening,
    );
    info.exe_path = exe_path;
    info.cwd = cwd;
    info.protocol = Protocol::Tcp;
    info.address_kind = address_kind;
    info.command_line = command_line;
    info.command_args = command_args;
    info.peb_read_degraded = raw_proc.peb_read_degraded;
    info.origin = resolve_listener_origin(
        port,
        address_kind,
        &info.process_name,
        &info.exe_path,
        docker_mappings,
    );

    Some(info)
}

fn build_access_denied_port_info(
    port: u16,
    identity: ProcessIdentity,
    address_kind: SocketAddressKind,
    docker_mappings: &[DockerPortMapping],
) -> PortInfo {
    let mut info = PortInfo::new(port, identity, "[Access Denied]", PortStatus::Unknown);
    info.protocol = Protocol::Tcp;
    info.address_kind = address_kind;
    info.peb_read_degraded = true;
    info.origin = resolve_listener_origin(port, address_kind, "", "", docker_mappings);
    info
}

fn resolve_listener_origin(
    port: u16,
    socket_kind: SocketAddressKind,
    process_name: &str,
    exe_path: &str,
    docker_mappings: &[DockerPortMapping],
) -> ListenerOrigin {
    if let Some(docker_origin) = match_docker_mapping(port, socket_kind, docker_mappings) {
        return docker_origin;
    }
    if is_wsl2_relay(process_name, exe_path) {
        return ListenerOrigin::Wsl2Relay;
    }
    ListenerOrigin::Native
}

fn is_wsl2_relay(process_name: &str, exe_path: &str) -> bool {
    let name = process_name.trim();
    if name.eq_ignore_ascii_case("wslrelay.exe") || name.eq_ignore_ascii_case("wslrelay") {
        return true;
    }
    if !exe_path.is_empty() {
        if let Some(file_name) = Path::new(exe_path).file_name().and_then(|s| s.to_str()) {
            return file_name.eq_ignore_ascii_case("wslrelay.exe")
                || file_name.eq_ignore_ascii_case("wslrelay");
        }
    }
    false
}

fn match_docker_mapping(
    port: u16,
    socket_kind: SocketAddressKind,
    mappings: &[DockerPortMapping],
) -> Option<ListenerOrigin> {
    let mut best: Option<(u8, &DockerPortMapping)> = None;

    for mapping in mappings {
        if mapping.protocol != Protocol::Tcp || mapping.host_port != port {
            continue;
        }
        let host_ip = mapping.host_ip.trim();
        let mapping_kind = if host_ip.is_empty() {
            SocketAddressKind::WildcardV4
        } else {
            let classified = classify_ip_str(host_ip);
            if !classified.is_localhost_scope() {
                continue;
            }
            classified
        };

        let rank = docker_family_match_rank(socket_kind, mapping_kind, host_ip.is_empty());
        match best {
            Some((best_rank, _)) if rank >= best_rank => {}
            _ => best = Some((rank, mapping)),
        }
    }

    best.map(|(_, m)| ListenerOrigin::DockerContainer {
        container_name: non_empty_trimmed(&m.container_name),
        compose_project: m.compose_project.as_deref().and_then(non_empty_trimmed),
    })
}

fn docker_family_match_rank(
    socket_kind: SocketAddressKind,
    mapping_kind: SocketAddressKind,
    empty_host_ip: bool,
) -> u8 {
    if empty_host_ip {
        return 1;
    }
    let socket_is_v6 = matches!(
        socket_kind,
        SocketAddressKind::LoopbackV6 | SocketAddressKind::WildcardV6
    );
    let mapping_is_v6 = matches!(
        mapping_kind,
        SocketAddressKind::LoopbackV6 | SocketAddressKind::WildcardV6
    );
    if socket_is_v6 == mapping_is_v6 {
        0
    } else {
        2
    }
}

fn non_empty_trimmed(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use easy_core::{
        ClosePlan, EasyError, EasyResult, ProcessMemoryMetrics, ProcessNode, TreeCloseResult,
    };
    use tempfile::TempDir;

    use super::*;

    struct MockProcesses {
        processes: Vec<RawProcessInfo>,
        fallback_get: HashMap<u32, EasyResult<Option<RawProcessInfo>>>,
    }

    impl ProcessProvider for MockProcesses {
        fn list_processes(&self) -> EasyResult<Vec<RawProcessInfo>> {
            Ok(self.processes.clone())
        }

        fn get_process(&self, identity: ProcessIdentity) -> EasyResult<Option<RawProcessInfo>> {
            match self.fallback_get.get(&identity.pid) {
                Some(Ok(val)) => Ok(val.clone()),
                Some(Err(EasyError::AccessDenied { target })) => Err(EasyError::AccessDenied {
                    target: target.clone(),
                }),
                Some(Err(EasyError::ProcessNotFound { identity })) => {
                    Err(EasyError::ProcessNotFound {
                        identity: *identity,
                    })
                }
                Some(Err(other)) => Err(EasyError::Platform {
                    operation: "mock_get_process".to_string(),
                    message: other.to_string(),
                }),
                None => Ok(None),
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
            Err(EasyError::Platform {
                operation: "execute_close_plan".to_string(),
                message: "not used in scanner tests".to_string(),
            })
        }
    }

    struct MockNetwork {
        sockets: EasyResult<Vec<RawListeningSocket>>,
    }

    impl NetworkProvider for MockNetwork {
        fn list_listening_sockets(&self) -> EasyResult<Vec<RawListeningSocket>> {
            match &self.sockets {
                Ok(list) => Ok(list.clone()),
                Err(EasyError::AccessDenied { target }) => Err(EasyError::AccessDenied {
                    target: target.clone(),
                }),
                Err(other) => Err(EasyError::Platform {
                    operation: "list_listening_sockets".to_string(),
                    message: other.to_string(),
                }),
            }
        }

        fn probe_localhost_health(
            &self,
            _port: u16,
            _timeout_ms: u64,
        ) -> EasyResult<easy_core::PortHealthProbe> {
            Ok(easy_core::PortHealthProbe::default())
        }
    }

    struct MockDocker {
        available: bool,
        mappings: EasyResult<Vec<DockerPortMapping>>,
    }

    impl DockerClient for MockDocker {
        fn is_available(&self) -> bool {
            self.available
        }

        fn list_port_mappings(&self) -> EasyResult<Vec<DockerPortMapping>> {
            match &self.mappings {
                Ok(items) => Ok(items.clone()),
                Err(other) => Err(EasyError::Platform {
                    operation: "docker".to_string(),
                    message: other.to_string(),
                }),
            }
        }
    }

    fn mk_proc(pid: u32, name: &str) -> RawProcessInfo {
        RawProcessInfo {
            identity: ProcessIdentity::new(pid, 10_000 + u64::from(pid)).unwrap(),
            parent_pid: Some(1),
            windows_session_id: Some(1),
            name: name.to_string(),
            exe_path: None,
            cwd: None,
            command_line: None,
            command_args: Vec::new(),
            env_vars: Vec::new(),
            peb_read_degraded: false,
            has_top_level_hwnd: false,
            in_own_process_group: false,
            in_session_job: false,
            memory: ProcessMemoryMetrics::default(),
            is_accessible: true,
        }
    }

    #[test]
    fn deduplicates_dual_stack_sockets_preferring_loopback_and_ipv4() {
        let processes = MockProcesses {
            processes: vec![
                mk_proc(101, "node.exe"),
                mk_proc(102, "python.exe"),
                mk_proc(103, "caddy.exe"),
            ],
            fallback_get: HashMap::new(),
        };

        // Deliberately place wildcard/IPv6 sockets BEFORE loopback/IPv4 sockets.
        let network = MockNetwork {
            sockets: Ok(vec![
                RawListeningSocket {
                    protocol: Protocol::Tcp,
                    local_ip: "::".to_string(),
                    port: 3000,
                    pid: 101,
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
                    local_ip: "0.0.0.0".to_string(),
                    port: 3000,
                    pid: 101,
                    address_kind: SocketAddressKind::WildcardV4,
                },
                RawListeningSocket {
                    protocol: Protocol::Tcp,
                    local_ip: "127.0.0.1".to_string(),
                    port: 3000,
                    pid: 101,
                    address_kind: SocketAddressKind::LoopbackV4,
                },
                // Loopback IPv6 should win over Wildcard IPv4.
                RawListeningSocket {
                    protocol: Protocol::Tcp,
                    local_ip: "0.0.0.0".to_string(),
                    port: 8000,
                    pid: 102,
                    address_kind: SocketAddressKind::WildcardV4,
                },
                RawListeningSocket {
                    protocol: Protocol::Tcp,
                    local_ip: "::1".to_string(),
                    port: 8000,
                    pid: 102,
                    address_kind: SocketAddressKind::LoopbackV6,
                },
                // Wildcard IPv4 should win over Wildcard IPv6.
                RawListeningSocket {
                    protocol: Protocol::Tcp,
                    local_ip: "::".to_string(),
                    port: 8080,
                    pid: 103,
                    address_kind: SocketAddressKind::WildcardV6,
                },
                RawListeningSocket {
                    protocol: Protocol::Tcp,
                    local_ip: "0.0.0.0".to_string(),
                    port: 8080,
                    pid: 103,
                    address_kind: SocketAddressKind::WildcardV4,
                },
                // External IP, UDP, and PID 0 must be filtered out.
                RawListeningSocket {
                    protocol: Protocol::Tcp,
                    local_ip: "192.168.1.50".to_string(),
                    port: 9000,
                    pid: 101,
                    address_kind: SocketAddressKind::Other,
                },
                RawListeningSocket {
                    protocol: Protocol::Udp,
                    local_ip: "127.0.0.1".to_string(),
                    port: 5353,
                    pid: 101,
                    address_kind: SocketAddressKind::LoopbackV4,
                },
                RawListeningSocket {
                    protocol: Protocol::Tcp,
                    local_ip: "127.0.0.1".to_string(),
                    port: 4444,
                    pid: 0,
                    address_kind: SocketAddressKind::LoopbackV4,
                },
            ]),
        };

        let scanner = LocalhostScanner::new();
        let ports = scanner.scan(&processes, &network, None).unwrap();

        assert_eq!(ports.len(), 3);
        assert_eq!(ports[0].port, 3000);
        assert_eq!(ports[0].address_kind, SocketAddressKind::LoopbackV4);
        assert_eq!(ports[1].port, 8000);
        assert_eq!(ports[1].address_kind, SocketAddressKind::LoopbackV6);
        assert_eq!(ports[2].port, 8080);
        assert_eq!(ports[2].address_kind, SocketAddressKind::WildcardV4);
    }

    #[test]
    fn identifies_wsl2_relay_and_docker_containers_and_handles_docker_errors_silently() {
        let processes = MockProcesses {
            processes: vec![
                mk_proc(201, "wslrelay.exe"),
                mk_proc(202, "com.docker.backend.exe"),
                mk_proc(203, "node.exe"),
            ],
            fallback_get: HashMap::new(),
        };

        let network = MockNetwork {
            sockets: Ok(vec![
                RawListeningSocket {
                    protocol: Protocol::Tcp,
                    local_ip: "127.0.0.1".to_string(),
                    port: 5173,
                    pid: 201,
                    address_kind: SocketAddressKind::LoopbackV4,
                },
                RawListeningSocket {
                    protocol: Protocol::Tcp,
                    local_ip: "127.0.0.1".to_string(),
                    port: 5432,
                    pid: 202,
                    address_kind: SocketAddressKind::LoopbackV4,
                },
                RawListeningSocket {
                    protocol: Protocol::Tcp,
                    local_ip: "127.0.0.1".to_string(),
                    port: 3000,
                    pid: 203,
                    address_kind: SocketAddressKind::LoopbackV4,
                },
            ]),
        };

        let docker = MockDocker {
            available: true,
            mappings: Ok(vec![DockerPortMapping {
                container_id: "abc123".to_string(),
                container_name: "local-postgres".to_string(),
                compose_project: Some("acme-stack".to_string()),
                host_ip: "0.0.0.0".to_string(),
                host_port: 5432,
                container_port: 5432,
                protocol: Protocol::Tcp,
            }]),
        };

        let scanner = LocalhostScanner::new();
        let ports = scanner.scan(&processes, &network, Some(&docker)).unwrap();
        assert_eq!(ports.len(), 3);
        assert_eq!(ports[0].port, 3000);
        assert_eq!(ports[0].origin, ListenerOrigin::Native);
        assert_eq!(ports[1].port, 5173);
        assert_eq!(ports[1].origin, ListenerOrigin::Wsl2Relay);
        assert_eq!(ports[2].port, 5432);
        assert_eq!(
            ports[2].origin,
            ListenerOrigin::DockerContainer {
                container_name: Some("local-postgres".to_string()),
                compose_project: Some("acme-stack".to_string()),
            }
        );

        // Failing Docker daemon must not fail the localhost scan.
        let broken_docker = MockDocker {
            available: true,
            mappings: Err(EasyError::Platform {
                operation: "pipe".to_string(),
                message: "timeout".to_string(),
            }),
        };
        let ports_no_docker = scanner
            .scan(&processes, &network, Some(&broken_docker))
            .unwrap();
        assert_eq!(ports_no_docker.len(), 3);
        assert_eq!(ports_no_docker[2].origin, ListenerOrigin::Native);
    }

    #[test]
    fn infers_cwd_from_args_or_exe_when_peb_is_degraded_and_handles_access_denied() {
        let tmp = TempDir::new().unwrap();
        let app_dir = tmp.path().join("my-app");
        std::fs::create_dir_all(&app_dir).unwrap();
        let script = app_dir.join("server.py");
        std::fs::write(&script, "print('ok')").unwrap();

        let mut p1 = mk_proc(301, "python.exe");
        p1.peb_read_degraded = true;
        p1.cwd = None;
        p1.command_args = vec![
            "python.exe".to_string(),
            "-u".to_string(),
            script.to_string_lossy().into_owned(),
        ];

        let mut p2 = mk_proc(302, "service.exe");
        p2.peb_read_degraded = true;
        p2.cwd = None;
        p2.exe_path = Some(app_dir.join("service.exe"));

        let mut fallback_get = HashMap::new();
        fallback_get.insert(
            303,
            Err(EasyError::AccessDenied {
                target: "pid=303".to_string(),
            }),
        );
        // 304 exited in race (Ok(None))

        let mut processes = MockProcesses {
            processes: vec![p1, p2],
            fallback_get,
        };
        let network = MockNetwork {
            sockets: Ok(vec![
                RawListeningSocket {
                    protocol: Protocol::Tcp,
                    local_ip: "127.0.0.1".to_string(),
                    port: 8001,
                    pid: 301,
                    address_kind: SocketAddressKind::LoopbackV4,
                },
                RawListeningSocket {
                    protocol: Protocol::Tcp,
                    local_ip: "127.0.0.1".to_string(),
                    port: 8002,
                    pid: 302,
                    address_kind: SocketAddressKind::LoopbackV4,
                },
                RawListeningSocket {
                    protocol: Protocol::Tcp,
                    local_ip: "127.0.0.1".to_string(),
                    port: 8003,
                    pid: 303,
                    address_kind: SocketAddressKind::LoopbackV4,
                },
                RawListeningSocket {
                    protocol: Protocol::Tcp,
                    local_ip: "127.0.0.1".to_string(),
                    port: 8004,
                    pid: 304,
                    address_kind: SocketAddressKind::LoopbackV4,
                },
            ]),
        };

        let scanner = LocalhostScanner::new();
        let ports = scanner.scan(&processes, &network, None).unwrap();
        assert_eq!(ports.len(), 3);

        assert_eq!(ports[0].port, 8001);
        assert!(ports[0].peb_read_degraded);
        assert_eq!(PathBuf::from(&ports[0].cwd), app_dir);

        assert_eq!(ports[1].port, 8002);
        assert!(ports[1].peb_read_degraded);
        assert_eq!(PathBuf::from(&ports[1].cwd), app_dir);

        assert_eq!(ports[2].port, 8003);
        assert_eq!(ports[2].process_name, "[Access Denied]");
        assert_eq!(ports[2].status, PortStatus::Unknown);
        assert!(ports[2].peb_read_degraded);

        let snapshot = std::mem::take(&mut processes.processes);
        assert_eq!(
            scanner
                .scan_with_process_snapshot(&processes, &snapshot, &network, None)
                .unwrap(),
            ports
        );
    }

    #[test]
    fn infer_working_directory_matches_v3_0_4_scanner_tests() {
        let tmp = TempDir::new().unwrap();
        let dir_str = tmp.path().to_string_lossy().into_owned();
        let inferred_dir = infer_working_directory(&["python".to_string(), dir_str.clone()], "");
        assert_eq!(inferred_dir, dir_str);

        let script = tmp.path().join("server.py");
        std::fs::write(&script, "print('hello')").unwrap();
        let inferred_file_parent = infer_working_directory(
            &["python".to_string(), script.to_string_lossy().into_owned()],
            "",
        );
        assert_eq!(inferred_file_parent, dir_str);
    }

    #[test]
    fn lenient_scan_returns_empty_on_global_access_denied_and_handles_ipv6_aliases() {
        let processes = MockProcesses {
            processes: vec![mk_proc(901, "api.exe"), mk_proc(902, "api2.exe")],
            fallback_get: HashMap::new(),
        };
        let denied_net = MockNetwork {
            sockets: Err(EasyError::AccessDenied {
                target: "GetExtendedTcpTable".to_string(),
            }),
        };
        let scanner = LocalhostScanner::new();
        assert!(scanner.scan(&processes, &denied_net, None).is_err());
        assert_eq!(
            scanner
                .scan_lenient(&processes, &denied_net, None)
                .unwrap()
                .len(),
            0
        );

        let alias_net = MockNetwork {
            sockets: Ok(vec![
                RawListeningSocket {
                    protocol: Protocol::Tcp,
                    local_ip: "[::1]".to_string(),
                    port: 4000,
                    pid: 901,
                    address_kind: SocketAddressKind::Other,
                },
                RawListeningSocket {
                    protocol: Protocol::Tcp,
                    local_ip: "::ffff:127.0.0.1".to_string(),
                    port: 4000,
                    pid: 902,
                    address_kind: SocketAddressKind::Other,
                },
            ]),
        };
        let ports = scanner.scan(&processes, &alias_net, None).unwrap();
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0].pid(), 901);
        assert_eq!(ports[0].address_kind, SocketAddressKind::LoopbackV6);
        assert_eq!(ports[1].pid(), 902);
        assert_eq!(ports[1].address_kind, SocketAddressKind::LoopbackV4);
    }
}
