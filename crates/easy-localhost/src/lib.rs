#![forbid(unsafe_code)]
#![deny(unused_must_use)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Localhost port scanning, project root & monorepo attribution, and 3-layer HTTP health probing.

pub mod errors;
pub mod health;
pub mod projects;
pub mod scanner;

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use easy_core::{Clock, DockerClient, NetworkProvider, PortInfo, ProcessProvider};

pub use errors::{LocalhostError, LocalhostResult};
pub use health::{
    loopback_ip_for_socket, AsyncHealthChecker, HealthCheckerConfig, DEFAULT_MAX_CONCURRENCY,
    MAX_PROBE_TIMEOUT_MS,
};
pub use projects::{
    extract_git_origin_repo_name, is_ignored_runtime_path, CacheStats, ProjectResolver,
    ProjectResolverConfig, DEFAULT_CACHE_TTL_MS, DEFAULT_MAX_CACHE_ENTRIES,
    DEFAULT_MAX_TRAVERSAL_DEPTH, IGNORED_PATH_SEGMENTS, PROJECT_MARKERS,
};
pub use scanner::{
    classify_socket_address, filter_localhost_sockets, infer_working_directory,
    infer_working_directory_with, LocalhostScanner,
};

/// Output returned by a single [`LocalhostPipeline`] refresh cycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanOutput {
    pub ports: Vec<PortInfo>,
    pub elapsed_ms: u64,
}

/// Unified pipeline orchestrating localhost socket scanning, project resolution, and 3-layer health probing.
#[derive(Debug, Default)]
pub struct LocalhostPipeline {
    scanner: LocalhostScanner,
    resolver: ProjectResolver,
    health_checker: AsyncHealthChecker,
}

impl LocalhostPipeline {
    /// Creates a [`LocalhostPipeline`] with default scanner, resolver, and health checker configurations.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`LocalhostPipeline`] from custom components.
    pub fn with_components(
        scanner: LocalhostScanner,
        resolver: ProjectResolver,
        health_checker: AsyncHealthChecker,
    ) -> Self {
        Self {
            scanner,
            resolver,
            health_checker,
        }
    }

    /// Exposes the underlying [`LocalhostScanner`].
    pub fn scanner(&self) -> &LocalhostScanner {
        &self.scanner
    }

    /// Exposes the underlying [`ProjectResolver`] (e.g., for cache inspection or invalidation).
    pub fn resolver(&self) -> &ProjectResolver {
        &self.resolver
    }

    /// Exposes the underlying [`AsyncHealthChecker`].
    pub fn health_checker(&self) -> &AsyncHealthChecker {
        &self.health_checker
    }

    /// Executes the full 3-stage pipeline asynchronously (scan -> project mapping -> health probing).
    pub async fn run_async(
        &self,
        processes: &dyn ProcessProvider,
        network: &dyn NetworkProvider,
        docker: Option<&dyn DockerClient>,
        clock: &dyn Clock,
        cancel: &CancellationToken,
    ) -> LocalhostResult<ScanOutput> {
        let started_ms = clock.monotonic_ms();

        let mut ports = self.scanner.scan(processes, network, docker)?;
        self.resolve_projects(&mut ports, clock);

        if !cancel.is_cancelled() {
            self.health_checker
                .check_ports_health(&mut ports, cancel)
                .await;
        }

        let elapsed_ms = clock.monotonic_ms().saturating_sub(started_ms);
        Ok(ScanOutput { ports, elapsed_ms })
    }

    /// Executes the full 3-stage pipeline synchronously for non-async callers.
    pub fn run_blocking(
        &self,
        processes: &dyn ProcessProvider,
        network: &dyn NetworkProvider,
        docker: Option<&dyn DockerClient>,
        clock: &dyn Clock,
        cancel: &CancellationToken,
    ) -> LocalhostResult<ScanOutput> {
        let started_ms = clock.monotonic_ms();

        let mut ports = self.scanner.scan(processes, network, docker)?;
        self.resolve_projects(&mut ports, clock);

        if !cancel.is_cancelled() {
            self.health_checker
                .check_ports_health_blocking(&mut ports, cancel)?;
        }

        let elapsed_ms = clock.monotonic_ms().saturating_sub(started_ms);
        Ok(ScanOutput { ports, elapsed_ms })
    }

    fn resolve_projects(&self, ports: &mut [PortInfo], clock: &dyn Clock) {
        for port_info in ports {
            let matched = self.resolver.resolve_port(port_info, clock);
            port_info.apply_project_match(matched);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    use chrono::{DateTime, Utc};
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use easy_core::{
        ClosePlan, DockerPortMapping, EasyError, EasyResult, ListenerOrigin, PortStatus,
        ProcessIdentity, ProcessMemoryMetrics, ProcessNode, Protocol, RawListeningSocket,
        RawProcessInfo, SocketAddressKind, TreeCloseResult,
    };

    use super::*;

    struct FakeClock {
        ms: AtomicU64,
        now: DateTime<Utc>,
    }

    impl FakeClock {
        fn new(initial: u64) -> Self {
            Self {
                ms: AtomicU64::new(initial),
                now: Utc::now(),
            }
        }
    }

    impl Clock for FakeClock {
        fn now_utc(&self) -> DateTime<Utc> {
            self.now
        }

        fn monotonic_ms(&self) -> u64 {
            self.ms.fetch_add(12, Ordering::SeqCst)
        }
    }

    struct PipelineMockProcesses(Vec<RawProcessInfo>);

    impl ProcessProvider for PipelineMockProcesses {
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
            Err(EasyError::Platform {
                operation: "close".to_string(),
                message: "unused".to_string(),
            })
        }
    }

    struct PipelineMockNetwork(Vec<RawListeningSocket>);

    impl NetworkProvider for PipelineMockNetwork {
        fn list_listening_sockets(&self) -> EasyResult<Vec<RawListeningSocket>> {
            Ok(self.0.clone())
        }

        fn probe_localhost_health(
            &self,
            _port: u16,
            _timeout_ms: u64,
        ) -> EasyResult<easy_core::PortHealthProbe> {
            Ok(easy_core::PortHealthProbe::default())
        }
    }

    struct PipelineMockDocker(Vec<DockerPortMapping>);

    impl DockerClient for PipelineMockDocker {
        fn is_available(&self) -> bool {
            true
        }

        fn list_port_mappings(&self) -> EasyResult<Vec<DockerPortMapping>> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn filter_localhost_sockets_excludes_external_and_zero_pid_entries() {
        let sockets = vec![
            RawListeningSocket {
                protocol: Protocol::Tcp,
                local_ip: "127.0.0.1".to_string(),
                port: 3000,
                pid: 1001,
                address_kind: SocketAddressKind::LoopbackV4,
            },
            RawListeningSocket {
                protocol: Protocol::Tcp,
                local_ip: "192.168.1.50".to_string(),
                port: 8080,
                pid: 1002,
                address_kind: SocketAddressKind::Other,
            },
            RawListeningSocket {
                protocol: Protocol::Tcp,
                local_ip: "0.0.0.0".to_string(),
                port: 5173,
                pid: 0,
                address_kind: SocketAddressKind::WildcardV4,
            },
        ];

        let filtered = filter_localhost_sockets(&sockets);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].port, 3000);
    }

    #[tokio::test]
    async fn full_pipeline_snapshot_correlates_projects_docker_wsl2_and_health() {
        let tmp = TempDir::new().unwrap();
        let web_root = tmp.path().join("web-portal");
        std::fs::create_dir_all(&web_root).unwrap();
        std::fs::write(
            web_root.join("package.json"),
            r#"{"name": "@org/web-portal"}"#,
        )
        .unwrap();

        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = http_listener.local_addr().unwrap().port();
        let http_srv = tokio::spawn(async move {
            let (mut sock, _) = http_listener.accept().await.unwrap();
            let mut buf = [0u8; 256];
            let _ = sock.read(&mut buf).await;
            sock.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });

        let pg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let pg_port = pg_listener.local_addr().unwrap().port();
        let pg_srv = tokio::spawn(async move {
            let (mut sock, _) = pg_listener.accept().await.unwrap();
            let mut buf = [0u8; 256];
            let _ = sock.read(&mut buf).await;
            sock.write_all(b"E\x00\x00\x00\x10SFATAL").await.unwrap();
        });

        let proc_web = RawProcessInfo {
            identity: ProcessIdentity::new(4100, 888_001).unwrap(),
            parent_pid: Some(10),
            windows_session_id: Some(1),
            name: "node.exe".to_string(),
            exe_path: Some(web_root.join("node.exe")),
            cwd: Some(web_root.clone()),
            command_line: Some("node.exe server.js".to_string()),
            command_args: vec!["node.exe".to_string(), "server.js".to_string()],
            env_vars: Vec::new(),
            peb_read_degraded: false,
            has_top_level_hwnd: false,
            in_own_process_group: false,
            in_session_job: false,
            memory: ProcessMemoryMetrics::default(),
            is_accessible: true,
        };
        let proc_pg = RawProcessInfo {
            identity: ProcessIdentity::new(4200, 888_002).unwrap(),
            parent_pid: Some(10),
            windows_session_id: Some(1),
            name: "wslrelay.exe".to_string(),
            exe_path: None,
            cwd: Some(web_root.clone()),
            command_line: None,
            command_args: Vec::new(),
            env_vars: Vec::new(),
            peb_read_degraded: false,
            has_top_level_hwnd: false,
            in_own_process_group: false,
            in_session_job: false,
            memory: ProcessMemoryMetrics::default(),
            is_accessible: true,
        };

        let processes = PipelineMockProcesses(vec![proc_web, proc_pg]);
        let network = PipelineMockNetwork(vec![
            RawListeningSocket {
                protocol: Protocol::Tcp,
                local_ip: "127.0.0.1".to_string(),
                port: http_port,
                pid: 4100,
                address_kind: SocketAddressKind::LoopbackV4,
            },
            RawListeningSocket {
                protocol: Protocol::Tcp,
                local_ip: "127.0.0.1".to_string(),
                port: pg_port,
                pid: 4200,
                address_kind: SocketAddressKind::LoopbackV4,
            },
        ]);
        let docker = PipelineMockDocker(vec![DockerPortMapping {
            container_id: "pg-cid".to_string(),
            container_name: "orders-db".to_string(),
            compose_project: Some("orders".to_string()),
            host_ip: "127.0.0.1".to_string(),
            host_port: pg_port,
            container_port: 5432,
            protocol: Protocol::Tcp,
        }]);

        let clock = FakeClock::new(1_000);
        let pipeline = LocalhostPipeline::new();
        let output = pipeline
            .run_async(
                &processes,
                &network,
                Some(&docker),
                &clock,
                &CancellationToken::new(),
            )
            .await
            .unwrap();

        http_srv.await.unwrap();
        pg_srv.await.unwrap();

        assert_eq!(output.ports.len(), 2);
        assert_eq!(output.elapsed_ms, 24);

        let mut by_pid: HashMap<u32, PortInfo> =
            output.ports.iter().cloned().map(|p| (p.pid(), p)).collect();

        let web = by_pid.remove(&4100).unwrap();
        assert_eq!(web.project_name, "web-portal");
        assert_eq!(web.status, PortStatus::Active);
        assert_eq!(web.http_status_code, Some(200));
        assert_eq!(web.origin, ListenerOrigin::Native);

        let pg = by_pid.remove(&4200).unwrap();
        assert_eq!(pg.status, PortStatus::Listening);
        assert_eq!(
            pg.origin,
            ListenerOrigin::DockerContainer {
                container_name: Some("orders-db".to_string()),
                compose_project: Some("orders".to_string()),
            }
        );
        assert!(pg.project_root.is_empty());
        assert!(pg.launch_path().is_empty());

        // Structured insta JSON snapshot (redacting ephemeral ports & dynamic temp paths)
        let normalized_view = serde_json::json!({
            "elapsed_ms": output.elapsed_ms,
            "ports": [
                {
                    "pid": web.pid(),
                    "process_name": web.process_name,
                    "project_name": web.project_name,
                    "status": web.status,
                    "health": web.health,
                    "probe": web.probe,
                    "origin": web.origin,
                    "confidence": web.project_confidence,
                },
                {
                    "pid": pg.pid(),
                    "process_name": pg.process_name,
                    "project_name": pg.project_name,
                    "status": pg.status,
                    "health": pg.health,
                    "probe": pg.probe,
                    "origin": pg.origin,
                    "confidence": pg.project_confidence,
                }
            ]
        });

        insta::assert_json_snapshot!(normalized_view, @r#"
        {
          "elapsed_ms": 24,
          "ports": [
            {
              "confidence": "medium",
              "health": {
                "kind": "http_ok",
                "status_code": 200
              },
              "origin": {
                "kind": "native"
              },
              "pid": 4100,
              "probe": {
                "app_status": "healthy",
                "fallback_used": false,
                "http_response": {
                  "kind": "success",
                  "method": "head",
                  "status_code": 200
                },
                "tcp_available": true
              },
              "process_name": "node.exe",
              "project_name": "web-portal",
              "status": "active"
            },
            {
              "confidence": "none",
              "health": {
                "kind": "tcp_open_non_http"
              },
              "origin": {
                "compose_project": "orders",
                "container_name": "orders-db",
                "kind": "docker_container"
              },
              "pid": 4200,
              "probe": {
                "app_status": "non_http_listener",
                "fallback_used": false,
                "http_response": {
                  "kind": "non_http_response"
                },
                "tcp_available": true
              },
              "process_name": "wslrelay.exe",
              "project_name": "orders",
              "status": "listening"
            }
          ]
        }
        "#);
    }

    #[test]
    fn blocking_pipeline_runs_cleanly_for_synchronous_callers() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("sync-svc");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Cargo.toml"), "[package]\nname = \"sync-svc\"\n").unwrap();

        let processes = PipelineMockProcesses(vec![RawProcessInfo {
            identity: ProcessIdentity::new(5001, 777).unwrap(),
            parent_pid: Some(1),
            windows_session_id: Some(1),
            name: "sync-svc.exe".to_string(),
            exe_path: Some(dir.join("sync-svc.exe")),
            cwd: Some(dir),
            command_line: None,
            command_args: Vec::new(),
            env_vars: Vec::new(),
            peb_read_degraded: false,
            has_top_level_hwnd: false,
            in_own_process_group: false,
            in_session_job: false,
            memory: ProcessMemoryMetrics::default(),
            is_accessible: true,
        }]);
        // Pick an unused loopback port so TCP connect fails quickly with ConnectionRefused
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);

        let network = PipelineMockNetwork(vec![RawListeningSocket {
            protocol: Protocol::Tcp,
            local_ip: "127.0.0.1".to_string(),
            port: closed_port,
            pid: 5001,
            address_kind: SocketAddressKind::LoopbackV4,
        }]);

        let clock = FakeClock::new(10);
        let pipeline = LocalhostPipeline::new();
        let output = pipeline
            .run_blocking(
                &processes,
                &network,
                None,
                &clock,
                &CancellationToken::new(),
            )
            .unwrap();

        assert_eq!(output.ports.len(), 1);
        assert_eq!(output.ports[0].project_name, "sync-svc");
        assert!(!output.ports[0].probe.tcp_available);
        assert_eq!(
            output.ports[0].probe.app_status,
            easy_core::AppHealthStatus::Unreachable
        );
    }
}
