use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use easy_core::{
    AppHealthStatus, HttpProbeMethod, HttpResponseKind, PortHealthProbe, PortInfo,
    SocketAddressKind,
};

use crate::errors::{LocalhostError, LocalhostResult};

/// Default maximum concurrent loopback health probes, matching the v3.0.4 scan budget.
pub const DEFAULT_MAX_CONCURRENCY: usize = 24;

const DEFAULT_PROBE_TIMEOUT_MS: u64 = 450;

/// Strict upper bound (in milliseconds) for any loopback health probe.
pub const MAX_PROBE_TIMEOUT_MS: u64 = 800;

/// Configuration for [`AsyncHealthChecker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthCheckerConfig {
    pub max_concurrency: usize,
    pub probe_timeout: Duration,
    pub user_agent: String,
}

impl Default for HealthCheckerConfig {
    fn default() -> Self {
        Self {
            max_concurrency: DEFAULT_MAX_CONCURRENCY,
            probe_timeout: Duration::from_millis(DEFAULT_PROBE_TIMEOUT_MS),
            user_agent: format!("EasyLocalhost/{} HealthCheck", env!("CARGO_PKG_VERSION")),
        }
    }
}

impl HealthCheckerConfig {
    /// Creates a validated configuration clamping concurrency `>= 1` and timeout `<= 800 ms`.
    pub fn clamped(max_concurrency: usize, probe_timeout: Duration) -> Self {
        let max_cap = Duration::from_millis(MAX_PROBE_TIMEOUT_MS);
        Self {
            max_concurrency: max_concurrency.max(1),
            probe_timeout: probe_timeout.min(max_cap).max(Duration::from_millis(1)),
            ..Self::default()
        }
    }

    fn effective_timeout(&self) -> Duration {
        self.probe_timeout
            .min(Duration::from_millis(MAX_PROBE_TIMEOUT_MS))
            .max(Duration::from_millis(1))
    }
}

/// Maps a [`SocketAddressKind`] strictly to its local loopback IP (`127.0.0.1` or `::1`).
pub fn loopback_ip_for_socket(address_kind: SocketAddressKind) -> IpAddr {
    match address_kind {
        SocketAddressKind::LoopbackV6 | SocketAddressKind::WildcardV6 => {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        }
        SocketAddressKind::LoopbackV4
        | SocketAddressKind::WildcardV4
        | SocketAddressKind::Other => IpAddr::V4(Ipv4Addr::LOCALHOST),
    }
}

/// Asynchronous 3-layer localhost health checker with bounded concurrency and `HEAD -> GET` fallback.
#[derive(Debug, Clone)]
pub struct AsyncHealthChecker {
    config: HealthCheckerConfig,
}

impl Default for AsyncHealthChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl AsyncHealthChecker {
    /// Creates an [`AsyncHealthChecker`] with up to 24 concurrent probes and a 450 ms deadline.
    pub fn new() -> Self {
        Self {
            config: HealthCheckerConfig::default(),
        }
    }

    /// Creates an [`AsyncHealthChecker`] enforcing strict loopback timeout (`<= 800 ms`) and concurrency bounds.
    pub fn with_config(config: HealthCheckerConfig) -> Self {
        Self {
            config: HealthCheckerConfig {
                max_concurrency: config.max_concurrency.max(1),
                probe_timeout: config.effective_timeout(),
                user_agent: config.user_agent,
            },
        }
    }

    /// Returns the active checker configuration.
    pub fn config(&self) -> &HealthCheckerConfig {
        &self.config
    }

    /// Probes all provided ports concurrently (capped by semaphore) and updates each [`PortInfo`].
    pub async fn check_ports_health(&self, ports: &mut [PortInfo], cancel: &CancellationToken) {
        if ports.is_empty() || cancel.is_cancelled() {
            return;
        }

        let semaphore = Arc::new(Semaphore::new(self.config.max_concurrency.max(1)));
        let mut join_set = JoinSet::new();

        for (idx, port_info) in ports.iter().enumerate() {
            let sem = Arc::clone(&semaphore);
            let port = port_info.port;
            let address_kind = port_info.address_kind;
            let checker = self.clone();
            let child_cancel = cancel.child_token();

            join_set.spawn(async move {
                let permit = tokio::select! {
                    biased;
                    _ = child_cancel.cancelled() => return None,
                    res = sem.acquire_owned() => match res {
                        Ok(permit) => permit,
                        Err(_) => return None,
                    },
                };
                let probe = checker.probe_port(port, address_kind, &child_cancel).await;
                drop(permit);
                if child_cancel.is_cancelled() {
                    None
                } else {
                    Some((idx, probe))
                }
            });
        }

        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    join_set.abort_all();
                    break;
                }
                next = join_set.join_next() => {
                    match next {
                        Some(Ok(Some((idx, probe)))) => {
                            if let Some(entry) = ports.get_mut(idx) {
                                entry.apply_health_probe(probe);
                            }
                        }
                        Some(Ok(None)) | Some(Err(_)) => {}
                        None => break,
                    }
                }
            }
        }
    }

    /// Synchronous helper executing [`AsyncHealthChecker::check_ports_health`] safely from any thread context.
    pub fn check_ports_health_blocking(
        &self,
        ports: &mut [PortInfo],
        cancel: &CancellationToken,
    ) -> LocalhostResult<()> {
        if ports.is_empty() || cancel.is_cancelled() {
            return Ok(());
        }

        if tokio::runtime::Handle::try_current().is_ok() {
            std::thread::scope(|scope| {
                let handle = scope.spawn(|| run_on_fresh_runtime(self, ports, cancel));
                match handle.join() {
                    Ok(res) => res,
                    Err(_) => Err(LocalhostError::BlockingJoin(
                        "health check worker thread panicked".to_string(),
                    )),
                }
            })
        } else {
            run_on_fresh_runtime(self, ports, cancel)
        }
    }

    /// Probes a single localhost port separating TCP availability, HTTP response, and application health.
    pub async fn probe_port(
        &self,
        port: u16,
        address_kind: SocketAddressKind,
        cancel: &CancellationToken,
    ) -> PortHealthProbe {
        if port == 0 || cancel.is_cancelled() {
            return PortHealthProbe::default();
        }

        let target_ip = loopback_ip_for_socket(address_kind);
        let addr = SocketAddr::new(target_ip, port);
        let deadline = Instant::now() + self.config.effective_timeout();

        let head_attempt = send_http_probe(
            addr,
            port,
            HttpProbeMethod::Head,
            &self.config.user_agent,
            deadline,
            cancel,
        )
        .await;

        match head_attempt {
            SingleAttempt::Cancelled => PortHealthProbe::default(),
            SingleAttempt::TcpRefused => PortHealthProbe {
                tcp_available: false,
                http_response: HttpResponseKind::NotProbed,
                app_status: AppHealthStatus::Unreachable,
                fallback_used: false,
            },
            SingleAttempt::TcpTimedOut => PortHealthProbe {
                tcp_available: false,
                http_response: HttpResponseKind::TimedOut,
                app_status: AppHealthStatus::Unreachable,
                fallback_used: false,
            },
            SingleAttempt::NonHttp => PortHealthProbe {
                tcp_available: true,
                http_response: HttpResponseKind::NonHttpResponse,
                app_status: AppHealthStatus::NonHttpListener,
                fallback_used: false,
            },
            SingleAttempt::HttpTimedOut => PortHealthProbe {
                tcp_available: true,
                http_response: HttpResponseKind::TimedOut,
                app_status: AppHealthStatus::Unreachable,
                fallback_used: false,
            },
            SingleAttempt::AbruptDisconnect => {
                self.run_get_fallback(addr, port, None, deadline, cancel)
                    .await
            }
            SingleAttempt::HttpStatus { code } => {
                if PortHealthProbe::should_fallback_to_get(Some(code), false) {
                    self.run_get_fallback(addr, port, Some(code), deadline, cancel)
                        .await
                } else {
                    probe_from_http_status(code, HttpProbeMethod::Head, false)
                }
            }
        }
    }

    async fn run_get_fallback(
        &self,
        addr: SocketAddr,
        port: u16,
        head_status_code: Option<u16>,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> PortHealthProbe {
        let get_attempt = send_http_probe(
            addr,
            port,
            HttpProbeMethod::GetFallback,
            &self.config.user_agent,
            deadline,
            cancel,
        )
        .await;

        match get_attempt {
            SingleAttempt::Cancelled => PortHealthProbe::default(),
            SingleAttempt::HttpStatus { code } => {
                probe_from_http_status(code, HttpProbeMethod::GetFallback, true)
            }
            SingleAttempt::NonHttp => PortHealthProbe {
                tcp_available: true,
                http_response: HttpResponseKind::NonHttpResponse,
                app_status: AppHealthStatus::NonHttpListener,
                fallback_used: true,
            },
            SingleAttempt::AbruptDisconnect | SingleAttempt::TcpRefused => {
                if let Some(code) = head_status_code {
                    probe_from_http_status(code, HttpProbeMethod::Head, true)
                } else {
                    PortHealthProbe {
                        tcp_available: true,
                        http_response: HttpResponseKind::AbruptDisconnectAfterTcp,
                        app_status: AppHealthStatus::NonHttpListener,
                        fallback_used: true,
                    }
                }
            }
            SingleAttempt::HttpTimedOut | SingleAttempt::TcpTimedOut => {
                if let Some(code) = head_status_code {
                    probe_from_http_status(code, HttpProbeMethod::Head, true)
                } else {
                    PortHealthProbe {
                        tcp_available: true,
                        http_response: HttpResponseKind::TimedOut,
                        app_status: AppHealthStatus::Unreachable,
                        fallback_used: true,
                    }
                }
            }
        }
    }
}

fn run_on_fresh_runtime(
    checker: &AsyncHealthChecker,
    ports: &mut [PortInfo],
    cancel: &CancellationToken,
) -> LocalhostResult<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(LocalhostError::RuntimeInit)?;
    runtime.block_on(checker.check_ports_health(ports, cancel));
    Ok(())
}

fn probe_from_http_status(
    status_code: u16,
    method: HttpProbeMethod,
    fallback_used: bool,
) -> PortHealthProbe {
    if status_code < 400 {
        PortHealthProbe {
            tcp_available: true,
            http_response: HttpResponseKind::Success {
                status_code,
                method,
            },
            app_status: AppHealthStatus::Healthy,
            fallback_used,
        }
    } else {
        PortHealthProbe {
            tcp_available: true,
            http_response: HttpResponseKind::ClientOrServerError {
                status_code,
                method,
            },
            app_status: AppHealthStatus::Degraded,
            fallback_used,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SingleAttempt {
    TcpRefused,
    TcpTimedOut,
    Cancelled,
    HttpStatus { code: u16 },
    NonHttp,
    AbruptDisconnect,
    HttpTimedOut,
}

async fn send_http_probe(
    addr: SocketAddr,
    port: u16,
    method: HttpProbeMethod,
    user_agent: &str,
    deadline: Instant,
    cancel: &CancellationToken,
) -> SingleAttempt {
    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        return SingleAttempt::TcpTimedOut;
    };

    let connect_result = tokio::select! {
        biased;
        _ = cancel.cancelled() => return SingleAttempt::Cancelled,
        res = tokio::time::timeout(remaining, TcpStream::connect(addr)) => res,
    };

    let mut stream = match connect_result {
        Ok(Ok(stream)) => stream,
        Ok(Err(_)) => return SingleAttempt::TcpRefused,
        Err(_) => return SingleAttempt::TcpTimedOut,
    };

    let _ = stream.set_nodelay(true);

    let verb = match method {
        HttpProbeMethod::Head => "HEAD",
        HttpProbeMethod::GetFallback => "GET",
    };
    let request = format!(
        "{verb} / HTTP/1.1\r\nHost: localhost:{port}\r\nUser-Agent: {user_agent}\r\nConnection: close\r\n\r\n"
    );

    let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
        return SingleAttempt::HttpTimedOut;
    };
    let write_result = tokio::select! {
        biased;
        _ = cancel.cancelled() => return SingleAttempt::Cancelled,
        res = tokio::time::timeout(remaining, stream.write_all(request.as_bytes())) => res,
    };
    match write_result {
        Ok(Ok(())) => {}
        Ok(Err(_)) => return SingleAttempt::AbruptDisconnect,
        Err(_) => return SingleAttempt::HttpTimedOut,
    }
    let _ = stream.flush().await;

    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];

    let decision = loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            break classify_partial_buffer(&buf, true);
        };
        let read_result = tokio::select! {
            biased;
            _ = cancel.cancelled() => break SingleAttempt::Cancelled,
            res = tokio::time::timeout(remaining, stream.read(&mut chunk)) => res,
        };

        match read_result {
            Ok(Ok(0)) => break classify_partial_buffer(&buf, false),
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(classified) = try_classify_prefix(&buf) {
                    break classified;
                }
                if buf.len() >= 4096 {
                    break SingleAttempt::NonHttp;
                }
            }
            Ok(Err(_)) => {
                if buf.is_empty() {
                    break SingleAttempt::AbruptDisconnect;
                }
                break classify_partial_buffer(&buf, false);
            }
            Err(_) => break classify_partial_buffer(&buf, true),
        }
    };

    let _ = stream.shutdown().await;
    decision
}

fn try_classify_prefix(buf: &[u8]) -> Option<SingleAttempt> {
    const HTTP_PREFIX: &[u8] = b"HTTP/";
    if buf.len() < HTTP_PREFIX.len() {
        let upper = buf.to_ascii_uppercase();
        if !HTTP_PREFIX.starts_with(&upper) {
            return Some(SingleAttempt::NonHttp);
        }
        return None;
    }

    if !buf[..HTTP_PREFIX.len()].eq_ignore_ascii_case(HTTP_PREFIX) {
        return Some(SingleAttempt::NonHttp);
    }

    if let Some(newline_pos) = buf.iter().position(|&b| b == b'\n') {
        let status_line = &buf[..newline_pos];
        return Some(match parse_http_status_line(status_line) {
            Some(code) => SingleAttempt::HttpStatus { code },
            None => SingleAttempt::NonHttp,
        });
    }

    None
}

fn classify_partial_buffer(buf: &[u8], timed_out: bool) -> SingleAttempt {
    if buf.is_empty() {
        return if timed_out {
            SingleAttempt::HttpTimedOut
        } else {
            SingleAttempt::AbruptDisconnect
        };
    }

    let first_line = match buf.iter().position(|&b| b == b'\n') {
        Some(pos) => &buf[..pos],
        None => buf,
    };
    match parse_http_status_line(first_line) {
        Some(code) => SingleAttempt::HttpStatus { code },
        None => SingleAttempt::NonHttp,
    }
}

fn parse_http_status_line(line_bytes: &[u8]) -> Option<u16> {
    let raw = std::str::from_utf8(line_bytes).ok()?;
    let trimmed = raw.trim_end_matches('\r');
    let mut parts = trimmed.split_whitespace();
    let version = parts.next()?;
    let ver_rest = version.get(5..)?;
    if !version[..5].eq_ignore_ascii_case("HTTP/")
        || ver_rest.is_empty()
        || !ver_rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return None;
    }

    let code_str = parts.next()?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let code: u16 = code_str.parse().ok()?;
    if (100..=599).contains(&code) {
        Some(code)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::net::TcpListener;

    use easy_core::{HealthStatus, PortStatus, ProcessIdentity};

    use super::*;

    async fn read_request_method(stream: &mut TcpStream) -> String {
        let mut buf = [0u8; 512];
        let n = stream.read(&mut buf).await.unwrap_or(0);
        let text = String::from_utf8_lossy(&buf[..n]);
        text.split_whitespace().next().unwrap_or("").to_string()
    }

    #[tokio::test]
    async fn probes_http_200_on_head_with_three_separate_layers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let method = read_request_method(&mut sock).await;
            assert_eq!(method, "HEAD");
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });

        let checker = AsyncHealthChecker::new();
        let cancel = CancellationToken::new();
        let probe = checker
            .probe_port(port, SocketAddressKind::LoopbackV4, &cancel)
            .await;
        server.await.unwrap();

        assert!(probe.tcp_available);
        assert_eq!(
            probe.http_response,
            HttpResponseKind::Success {
                status_code: 200,
                method: HttpProbeMethod::Head,
            }
        );
        assert_eq!(probe.app_status, AppHealthStatus::Healthy);
        assert!(!probe.fallback_used);
        assert_eq!(probe.to_health_status(), HealthStatus::HttpOk(200));
        assert_eq!(
            probe.to_health_status().to_port_status(),
            PortStatus::Active
        );
    }

    #[tokio::test]
    async fn falls_back_from_head_to_get_on_405_501_400_403_and_abrupt_disconnect() {
        for status_trigger in [Some(405u16), Some(501), Some(400), Some(403), None] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();

            let server = tokio::spawn(async move {
                for expected in ["HEAD", "GET"] {
                    let (mut sock, _) = listener.accept().await.unwrap();
                    let method = read_request_method(&mut sock).await;
                    assert_eq!(method, expected);
                    if expected == "HEAD" {
                        if let Some(code) = status_trigger {
                            let resp = format!(
                                "HTTP/1.1 {code} Fallback\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            sock.write_all(resp.as_bytes()).await.unwrap();
                        } else {
                            // Abruptly drop socket right after receiving HEAD.
                            drop(sock);
                        }
                    } else {
                        sock.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await
                        .unwrap();
                    }
                }
            });

            let checker = AsyncHealthChecker::new();
            let cancel = CancellationToken::new();
            let probe = checker
                .probe_port(port, SocketAddressKind::LoopbackV4, &cancel)
                .await;
            server.await.unwrap();

            assert!(probe.tcp_available);
            assert!(probe.fallback_used);
            assert_eq!(
                probe.http_response,
                HttpResponseKind::Success {
                    status_code: 200,
                    method: HttpProbeMethod::GetFallback,
                }
            );
            assert_eq!(probe.app_status, AppHealthStatus::Healthy);
        }
    }

    #[tokio::test]
    async fn classifies_non_http_banners_and_repeated_abrupt_close_as_tcp_open_non_http() {
        // Non-HTTP banner (e.g., Redis/SSH/Postgres wire response)
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let _ = read_request_method(&mut sock).await;
                sock.write_all(b"-ERR unknown command 'HEAD'\r\n")
                    .await
                    .unwrap();
            });

            let checker = AsyncHealthChecker::new();
            let probe = checker
                .probe_port(
                    port,
                    SocketAddressKind::LoopbackV4,
                    &CancellationToken::new(),
                )
                .await;
            server.await.unwrap();

            assert!(probe.tcp_available);
            assert_eq!(probe.http_response, HttpResponseKind::NonHttpResponse);
            assert_eq!(probe.app_status, AppHealthStatus::NonHttpListener);
            assert_eq!(probe.to_health_status(), HealthStatus::TcpOpenNonHttp);
            assert_eq!(
                probe.to_health_status().to_port_status(),
                PortStatus::Listening
            );
        }

        // Repeated abrupt disconnect on both HEAD and GET (e.g., raw TCP socket closing on bad framing)
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                for _ in 0..2 {
                    let (mut sock, _) = listener.accept().await.unwrap();
                    let _ = read_request_method(&mut sock).await;
                    drop(sock);
                }
            });

            let checker = AsyncHealthChecker::new();
            let probe = checker
                .probe_port(
                    port,
                    SocketAddressKind::LoopbackV4,
                    &CancellationToken::new(),
                )
                .await;
            server.await.unwrap();

            assert!(probe.tcp_available);
            assert!(probe.fallback_used);
            assert_eq!(
                probe.http_response,
                HttpResponseKind::AbruptDisconnectAfterTcp
            );
            assert_eq!(probe.app_status, AppHealthStatus::NonHttpListener);
            assert_eq!(probe.to_health_status(), HealthStatus::TcpOpenNonHttp);
        }
    }

    #[tokio::test]
    async fn enforces_strict_timeout_and_ipv6_loopback_support() {
        // Stalled server holding socket open beyond timeout
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(600)).await;
        });

        // Requesting >800ms gets clamped cleanly to <=800ms, and 150ms triggers fast timeout
        let checker = AsyncHealthChecker::with_config(HealthCheckerConfig::clamped(
            8,
            Duration::from_millis(150),
        ));
        let started = Instant::now();
        let probe = checker
            .probe_port(
                port,
                SocketAddressKind::LoopbackV4,
                &CancellationToken::new(),
            )
            .await;
        let elapsed = started.elapsed();

        assert!(elapsed < Duration::from_millis(500));
        assert!(probe.tcp_available);
        assert_eq!(probe.http_response, HttpResponseKind::TimedOut);
        assert_eq!(probe.app_status, AppHealthStatus::Unreachable);
        assert_eq!(probe.to_health_status(), HealthStatus::NoResponseTimeout);
        assert_eq!(
            probe.to_health_status().to_port_status(),
            PortStatus::Zombie
        );
        server.abort();

        // Clamp guard check
        let clamped_cfg = HealthCheckerConfig::clamped(0, Duration::from_secs(10));
        assert_eq!(clamped_cfg.max_concurrency, 1);
        assert_eq!(
            clamped_cfg.probe_timeout,
            Duration::from_millis(MAX_PROBE_TIMEOUT_MS)
        );

        // IPv6 loopback [::1]
        if let Ok(v6_listener) = TcpListener::bind("[::1]:0").await {
            let v6_port = v6_listener.local_addr().unwrap().port();
            let v6_srv = tokio::spawn(async move {
                let (mut sock, _) = v6_listener.accept().await.unwrap();
                let _ = read_request_method(&mut sock).await;
                sock.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
            });
            let v6_probe = AsyncHealthChecker::new()
                .probe_port(
                    v6_port,
                    SocketAddressKind::LoopbackV6,
                    &CancellationToken::new(),
                )
                .await;
            v6_srv.await.unwrap();
            assert_eq!(v6_probe.to_health_status(), HealthStatus::HttpOk(204));
        }
    }

    #[tokio::test]
    async fn enforces_bounded_concurrency_cancellation_and_sync_helper() {
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut ports = Vec::new();
        let mut servers = Vec::new();

        for i in 0..12u16 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let active_c = Arc::clone(&active);
            let peak_c = Arc::clone(&peak);
            servers.push(tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let cur = active_c.fetch_add(1, Ordering::SeqCst) + 1;
                peak_c.fetch_max(cur, Ordering::SeqCst);
                let _ = read_request_method(&mut sock).await;
                tokio::time::sleep(Duration::from_millis(40)).await;
                sock.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
                active_c.fetch_sub(1, Ordering::SeqCst);
            }));

            let id = ProcessIdentity::new(1000 + u32::from(i), 1).unwrap();
            ports.push(PortInfo::new(port, id, "node.exe", PortStatus::Listening));
        }

        let checker = AsyncHealthChecker::with_config(HealthCheckerConfig::clamped(
            4,
            Duration::from_millis(800),
        ));
        checker
            .check_ports_health(&mut ports, &CancellationToken::new())
            .await;

        for srv in servers {
            srv.await.unwrap();
        }

        assert!(peak.load(Ordering::SeqCst) <= 4);
        assert!(ports.iter().all(|p| p.status == PortStatus::Active));
        assert!(ports.iter().all(|p| p.http_status_code == Some(200)));

        // Cancellation short-circuits cleanly
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let mut untouched = vec![PortInfo::new(
            65500,
            ProcessIdentity::new(2000, 1).unwrap(),
            "test.exe",
            PortStatus::Listening,
        )];
        checker.check_ports_health(&mut untouched, &cancelled).await;
        assert_eq!(untouched[0].status, PortStatus::Listening);
        assert!(untouched[0].probe.http_response == HttpResponseKind::NotProbed);
    }

    #[test]
    fn blocking_helper_runs_cleanly_for_synchronous_callers() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let sync_port = listener.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 256];
            let _ = sock.read(&mut buf);
            let _ =
                sock.write_all(b"HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\n\r\n");
        });

        let checker = AsyncHealthChecker::new();
        let mut sync_ports = vec![PortInfo::new(
            sync_port,
            ProcessIdentity::new(3000, 1).unwrap(),
            "app.exe",
            PortStatus::Listening,
        )];
        checker
            .check_ports_health_blocking(&mut sync_ports, &CancellationToken::new())
            .unwrap();
        srv.join().unwrap();
        assert_eq!(sync_ports[0].status, PortStatus::Active);
        assert_eq!(sync_ports[0].http_status_code, Some(500));
        assert_eq!(sync_ports[0].probe.app_status, AppHealthStatus::Degraded);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn blocking_helper_also_works_safely_inside_multithread_tokio_runtime() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sync_port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let _ = read_request_method(&mut sock).await;
            sock.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        });
        let checker = AsyncHealthChecker::new();
        let mut sync_ports = vec![PortInfo::new(
            sync_port,
            ProcessIdentity::new(3001, 1).unwrap(),
            "app.exe",
            PortStatus::Listening,
        )];
        checker
            .check_ports_health_blocking(&mut sync_ports, &CancellationToken::new())
            .unwrap();
        srv.await.unwrap();
        assert_eq!(sync_ports[0].status, PortStatus::Active);
        assert_eq!(sync_ports[0].http_status_code, Some(200));
    }

    #[tokio::test]
    async fn does_not_fallback_on_404_or_500_and_supports_inflight_cancellation() {
        for status_code in [404u16, 500u16] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let method = read_request_method(&mut sock).await;
                assert_eq!(method, "HEAD");
                let resp = format!(
                    "HTTP/1.1 {status_code} Err\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            });

            let probe = AsyncHealthChecker::new()
                .probe_port(
                    port,
                    SocketAddressKind::LoopbackV4,
                    &CancellationToken::new(),
                )
                .await;
            server.await.unwrap();

            assert!(probe.tcp_available);
            assert!(!probe.fallback_used);
            assert_eq!(
                probe.http_response,
                HttpResponseKind::ClientOrServerError {
                    status_code,
                    method: HttpProbeMethod::Head,
                }
            );
            assert_eq!(probe.app_status, AppHealthStatus::Degraded);
            assert_eq!(
                probe.to_health_status(),
                HealthStatus::HttpError(status_code)
            );
            assert_eq!(
                probe.to_health_status().to_port_status(),
                PortStatus::Active
            );
        }

        // Mid-flight cancellation interrupts stalled probe promptly
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (_sock, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(750)).await;
        });

        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            cancel_clone.cancel();
        });

        let started = Instant::now();
        let probe = AsyncHealthChecker::new()
            .probe_port(port, SocketAddressKind::LoopbackV4, &cancel)
            .await;
        assert!(started.elapsed() < Duration::from_millis(350));
        assert_eq!(probe.http_response, HttpResponseKind::NotProbed);
        server.abort();
    }
}
