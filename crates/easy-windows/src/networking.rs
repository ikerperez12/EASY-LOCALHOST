use std::collections::{HashMap, HashSet};
use std::io::{ErrorKind, Read, Write};
use std::mem::size_of;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream};
use std::time::Duration;

use easy_core::{
    AppHealthStatus, EasyError, EasyResult, HttpProbeMethod, HttpResponseKind, ListenerOrigin,
    NetworkProvider, PortHealthProbe, Protocol, RawListeningSocket, SocketAddressKind,
};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_LISTEN, TCP_TABLE_OWNER_PID_LISTENER,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use crate::error::WindowsError;

const MIN_PROBE_TIMEOUT_MS: u64 = 50;
const MAX_PROBE_TIMEOUT_MS: u64 = 5_000;
const MAX_HTTP_RESPONSE_READ_BYTES: usize = 4096;

/// Win32 implementation of [`easy_core::NetworkProvider`].
#[derive(Debug, Clone, Default)]
pub struct WindowsNetworkProvider;

impl WindowsNetworkProvider {
    /// Creates a new Windows network adapter.
    pub fn new() -> Self {
        Self
    }
}

impl NetworkProvider for WindowsNetworkProvider {
    fn list_listening_sockets(&self) -> EasyResult<Vec<RawListeningSocket>> {
        let mut sockets = Vec::new();
        sockets.extend(query_tcp_v4_listeners()?);
        sockets.extend(query_tcp_v6_listeners()?);

        let mut seen = HashSet::with_capacity(sockets.len());
        sockets.retain(|sock| {
            seen.insert((sock.protocol, sock.local_ip.clone(), sock.port, sock.pid))
        });

        sockets.sort_by(|a, b| {
            a.port
                .cmp(&b.port)
                .then_with(|| a.pid.cmp(&b.pid))
                .then_with(|| {
                    address_kind_rank(a.address_kind).cmp(&address_kind_rank(b.address_kind))
                })
                .then_with(|| a.local_ip.cmp(&b.local_ip))
        });

        Ok(sockets)
    }

    fn probe_localhost_health(&self, port: u16, timeout_ms: u64) -> EasyResult<PortHealthProbe> {
        if port == 0 {
            return Err(EasyError::InvalidPort { port });
        }
        let timeout =
            Duration::from_millis(timeout_ms.clamp(MIN_PROBE_TIMEOUT_MS, MAX_PROBE_TIMEOUT_MS));
        Ok(probe_loopback_three_layer(port, timeout))
    }
}

/// Returns `true` if `process_name` identifies the Windows WSL2 port relay (`wslrelay.exe`).
pub fn is_wslrelay_process_name(process_name: &str) -> bool {
    let lower = process_name.trim().to_ascii_lowercase();
    lower == "wslrelay.exe" || lower == "wslrelay"
}

/// Classifies a listener's execution origin from its owning process name (`wslrelay.exe` vs native).
pub fn classify_listener_origin(process_name: &str) -> ListenerOrigin {
    if is_wslrelay_process_name(process_name) {
        ListenerOrigin::Wsl2Relay
    } else {
        ListenerOrigin::Native
    }
}

/// Deduplicates dual-stack IPv4/IPv6 sockets sharing the same `(port, pid)` while preserving
/// the most specific loopback/bind-all `SocketAddressKind`.
pub fn deduplicate_dual_stack_sockets(sockets: Vec<RawListeningSocket>) -> Vec<RawListeningSocket> {
    let mut best_by_key: HashMap<(Protocol, u16, u32), RawListeningSocket> = HashMap::new();
    for sock in sockets {
        let key = (sock.protocol, sock.port, sock.pid);
        match best_by_key.get(&key) {
            Some(existing)
                if address_kind_rank(existing.address_kind)
                    <= address_kind_rank(sock.address_kind) => {}
            _ => {
                best_by_key.insert(key, sock);
            }
        }
    }
    let mut deduped: Vec<RawListeningSocket> = best_by_key.into_values().collect();
    deduped.sort_by(|a, b| a.port.cmp(&b.port).then_with(|| a.pid.cmp(&b.pid)));
    deduped
}

fn address_kind_rank(kind: SocketAddressKind) -> u8 {
    match kind {
        SocketAddressKind::LoopbackV4 => 0,
        SocketAddressKind::LoopbackV6 => 1,
        SocketAddressKind::WildcardV4 => 2,
        SocketAddressKind::WildcardV6 => 3,
        SocketAddressKind::Other => 4,
    }
}

fn decode_mib_port(raw_port: u32) -> u16 {
    u16::from_be((raw_port & 0xFFFF) as u16)
}

fn query_extended_tcp_table_bytes(address_family: u16) -> EasyResult<Vec<u32>> {
    let mut size_bytes: u32 = 0;

    for _ in 0..6 {
        // SAFETY: Passing null with `size_bytes == 0` queries the required buffer size cleanly.
        let initial_rc = unsafe {
            GetExtendedTcpTable(
                core::ptr::null_mut(),
                &mut size_bytes,
                0,
                u32::from(address_family),
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if initial_rc != ERROR_INSUFFICIENT_BUFFER && initial_rc != ERROR_SUCCESS {
            return Err(WindowsError::from_win32_code(
                "GetExtendedTcpTable",
                initial_rc,
                format!("query buffer size for address family {address_family}"),
            )
            .into());
        }
        if size_bytes == 0 {
            return Ok(Vec::new());
        }

        let words_needed = (size_bytes as usize).div_ceil(size_of::<u32>());
        let mut buffer = vec![0u32; words_needed];
        let mut actual_bytes = u32::try_from(words_needed * size_of::<u32>()).unwrap_or(u32::MAX);

        // SAFETY: `buffer` is `u32`-aligned (matching MIB TCP table header & row alignment)
        // and provides `actual_bytes` writable bytes.
        let rc = unsafe {
            GetExtendedTcpTable(
                buffer.as_mut_ptr().cast(),
                &mut actual_bytes,
                0,
                u32::from(address_family),
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if rc == ERROR_SUCCESS {
            return Ok(buffer);
        }
        if rc == ERROR_INSUFFICIENT_BUFFER {
            size_bytes = actual_bytes;
            continue;
        }
        return Err(WindowsError::from_win32_code(
            "GetExtendedTcpTable",
            rc,
            format!("read table for address family {address_family}"),
        )
        .into());
    }

    Err(WindowsError::Win32Call {
        api: "GetExtendedTcpTable",
        code: ERROR_INSUFFICIENT_BUFFER,
        message: "TCP table size kept growing past retry budget".to_string(),
    }
    .into())
}

fn query_tcp_v4_listeners() -> EasyResult<Vec<RawListeningSocket>> {
    let buffer = query_extended_tcp_table_bytes(AF_INET)?;
    if buffer.is_empty() {
        return Ok(Vec::new());
    }

    let total_bytes = buffer.len() * size_of::<u32>();
    if total_bytes < size_of::<u32>() {
        return Ok(Vec::new());
    }

    // SAFETY: `buffer` is non-empty, `u32`-aligned, and populated by `GetExtendedTcpTable` for `AF_INET`.
    let table = unsafe { &*(buffer.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>()) };
    let num_entries = table.dwNumEntries as usize;
    let table_offset = core::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
    let max_rows_fitting =
        total_bytes.saturating_sub(table_offset) / size_of::<MIB_TCPROW_OWNER_PID>();
    let count = num_entries.min(max_rows_fitting);

    let rows_ptr = (&raw const table.table).cast::<MIB_TCPROW_OWNER_PID>();
    // SAFETY: `count` is bounded by `max_rows_fitting`, guaranteeing all `count` rows reside within `buffer`.
    let rows = unsafe { core::slice::from_raw_parts(rows_ptr, count) };

    let mut out = Vec::with_capacity(count);
    for row in rows {
        if row.dwState != MIB_TCP_STATE_LISTEN as u32 || row.dwOwningPid == 0 {
            continue;
        }
        let port = decode_mib_port(row.dwLocalPort);
        if port == 0 {
            continue;
        }
        let ip = Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string();
        let address_kind = SocketAddressKind::from_ip(&ip);
        out.push(RawListeningSocket {
            protocol: Protocol::Tcp,
            local_ip: ip,
            port,
            pid: row.dwOwningPid,
            address_kind,
        });
    }
    Ok(out)
}

fn query_tcp_v6_listeners() -> EasyResult<Vec<RawListeningSocket>> {
    let buffer = query_extended_tcp_table_bytes(AF_INET6)?;
    if buffer.is_empty() {
        return Ok(Vec::new());
    }

    let total_bytes = buffer.len() * size_of::<u32>();
    if total_bytes < size_of::<u32>() {
        return Ok(Vec::new());
    }

    // SAFETY: `buffer` is non-empty, `u32`-aligned, and populated by `GetExtendedTcpTable` for `AF_INET6`.
    let table = unsafe { &*(buffer.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>()) };
    let num_entries = table.dwNumEntries as usize;
    let table_offset = core::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table);
    let max_rows_fitting =
        total_bytes.saturating_sub(table_offset) / size_of::<MIB_TCP6ROW_OWNER_PID>();
    let count = num_entries.min(max_rows_fitting);

    let rows_ptr = (&raw const table.table).cast::<MIB_TCP6ROW_OWNER_PID>();
    // SAFETY: `count` is bounded by `max_rows_fitting`, guaranteeing all `count` rows reside within `buffer`.
    let rows = unsafe { core::slice::from_raw_parts(rows_ptr, count) };

    let mut out = Vec::with_capacity(count);
    for row in rows {
        if row.dwState != MIB_TCP_STATE_LISTEN as u32 || row.dwOwningPid == 0 {
            continue;
        }
        let port = decode_mib_port(row.dwLocalPort);
        if port == 0 {
            continue;
        }
        let addr = Ipv6Addr::from(row.ucLocalAddr);
        let ip = if let Some(v4_mapped) = addr.to_ipv4_mapped() {
            v4_mapped.to_string()
        } else {
            addr.to_string()
        };
        let address_kind = SocketAddressKind::from_ip(&ip);
        out.push(RawListeningSocket {
            protocol: Protocol::Tcp,
            local_ip: ip,
            port,
            pid: row.dwOwningPid,
            address_kind,
        });
    }
    Ok(out)
}

#[derive(Debug)]
enum TcpConnectOutcome {
    Connected(TcpStream, SocketAddr),
    TimedOut,
    Refused,
}

fn connect_loopback_only(port: u16, timeout: Duration) -> TcpConnectOutcome {
    let candidates = [
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)),
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0)),
    ];

    let mut saw_timeout = false;
    for addr in candidates {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => return TcpConnectOutcome::Connected(stream, addr),
            Err(err) => {
                if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) {
                    saw_timeout = true;
                }
            }
        }
    }

    if saw_timeout {
        TcpConnectOutcome::TimedOut
    } else {
        TcpConnectOutcome::Refused
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SingleHttpOutcome {
    StatusCode(u16),
    AbruptDisconnect,
    NonHttpResponse,
    TimedOut,
}

fn probe_loopback_three_layer(port: u16, timeout: Duration) -> PortHealthProbe {
    let (stream, connected_addr) = match connect_loopback_only(port, timeout) {
        TcpConnectOutcome::Connected(stream, addr) => (stream, addr),
        TcpConnectOutcome::TimedOut => {
            return PortHealthProbe {
                tcp_available: false,
                http_response: HttpResponseKind::TimedOut,
                app_status: AppHealthStatus::Unreachable,
                fallback_used: false,
            };
        }
        TcpConnectOutcome::Refused => {
            return PortHealthProbe {
                tcp_available: false,
                http_response: HttpResponseKind::NotProbed,
                app_status: AppHealthStatus::Unreachable,
                fallback_used: false,
            };
        }
    };

    let head_result = execute_http_probe_on_stream(stream, port, "HEAD", timeout);
    let (needs_fallback, head_response) = match head_result {
        SingleHttpOutcome::StatusCode(code) => {
            if PortHealthProbe::should_fallback_to_get(Some(code), false) {
                (true, classify_http_code(code, HttpProbeMethod::Head))
            } else {
                (false, classify_http_code(code, HttpProbeMethod::Head))
            }
        }
        SingleHttpOutcome::AbruptDisconnect => (true, HttpResponseKind::AbruptDisconnectAfterTcp),
        SingleHttpOutcome::NonHttpResponse => {
            return PortHealthProbe {
                tcp_available: true,
                http_response: HttpResponseKind::NonHttpResponse,
                app_status: AppHealthStatus::NonHttpListener,
                fallback_used: false,
            };
        }
        SingleHttpOutcome::TimedOut => {
            return PortHealthProbe {
                tcp_available: true,
                http_response: HttpResponseKind::TimedOut,
                app_status: AppHealthStatus::Degraded,
                fallback_used: false,
            };
        }
    };

    if !needs_fallback {
        let app_status = app_status_from_http(&head_response);
        return PortHealthProbe {
            tcp_available: true,
            http_response: head_response,
            app_status,
            fallback_used: false,
        };
    }

    let Ok(fallback_stream) = TcpStream::connect_timeout(&connected_addr, timeout) else {
        let app_status = app_status_from_http(&head_response);
        return PortHealthProbe {
            tcp_available: true,
            http_response: head_response,
            app_status,
            fallback_used: true,
        };
    };

    let get_result = execute_http_probe_on_stream(fallback_stream, port, "GET", timeout);
    let final_response = match get_result {
        SingleHttpOutcome::StatusCode(code) => {
            classify_http_code(code, HttpProbeMethod::GetFallback)
        }
        SingleHttpOutcome::AbruptDisconnect => HttpResponseKind::AbruptDisconnectAfterTcp,
        SingleHttpOutcome::NonHttpResponse => HttpResponseKind::NonHttpResponse,
        SingleHttpOutcome::TimedOut => HttpResponseKind::TimedOut,
    };

    let app_status = app_status_from_http(&final_response);
    PortHealthProbe {
        tcp_available: true,
        http_response: final_response,
        app_status,
        fallback_used: true,
    }
}

fn execute_http_probe_on_stream(
    mut stream: TcpStream,
    port: u16,
    method: &str,
    timeout: Duration,
) -> SingleHttpOutcome {
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let request = format!(
        "{method} / HTTP/1.1\r\nHost: localhost:{port}\r\nUser-Agent: EasyLocalhost/4.0 HealthCheck\r\nConnection: close\r\n\r\n"
    );
    if let Err(err) = stream.write_all(request.as_bytes()) {
        return classify_stream_io_error(&err);
    }
    let _ = stream.flush();

    let mut buffer = [0u8; MAX_HTTP_RESPONSE_READ_BYTES];
    let mut total_read = 0usize;

    loop {
        if total_read >= buffer.len() {
            break;
        }
        match stream.read(&mut buffer[total_read..]) {
            Ok(0) => {
                if total_read == 0 {
                    return SingleHttpOutcome::AbruptDisconnect;
                }
                break;
            }
            Ok(n) => {
                total_read += n;
                if let Some(outcome) = try_parse_http_status_line(&buffer[..total_read]) {
                    return outcome;
                }
            }
            Err(err) => {
                if total_read > 0 {
                    break;
                }
                return classify_stream_io_error(&err);
            }
        }
    }

    try_parse_http_status_line(&buffer[..total_read]).unwrap_or(SingleHttpOutcome::NonHttpResponse)
}

fn classify_stream_io_error(err: &std::io::Error) -> SingleHttpOutcome {
    match err.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => SingleHttpOutcome::TimedOut,
        ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::BrokenPipe
        | ErrorKind::UnexpectedEof => SingleHttpOutcome::AbruptDisconnect,
        _ => SingleHttpOutcome::AbruptDisconnect,
    }
}

pub(crate) fn parse_http_status_code(raw: &[u8]) -> Option<u16> {
    let line_end = raw.iter().position(|&b| b == b'\n').unwrap_or(raw.len());
    let line = std::str::from_utf8(&raw[..line_end])
        .ok()?
        .trim_end_matches('\r');
    let rest = line.strip_prefix("HTTP/")?;
    let mut parts = rest.split_whitespace();
    let _version = parts.next()?;
    let code_str = parts.next()?;
    if code_str.len() != 3 {
        return None;
    }
    code_str.parse::<u16>().ok()
}

fn try_parse_http_status_line(raw: &[u8]) -> Option<SingleHttpOutcome> {
    if raw.is_empty() {
        return None;
    }
    let line_complete = raw.contains(&b'\n');
    if raw.len() >= 5 && !raw.starts_with(b"HTTP/") {
        return Some(SingleHttpOutcome::NonHttpResponse);
    }
    if let Some(code) = parse_http_status_code(raw) {
        if line_complete || raw.len() >= 12 {
            return Some(SingleHttpOutcome::StatusCode(code));
        }
    }
    if line_complete {
        return Some(SingleHttpOutcome::NonHttpResponse);
    }
    None
}

fn classify_http_code(status_code: u16, method: HttpProbeMethod) -> HttpResponseKind {
    if status_code < 400 {
        HttpResponseKind::Success {
            status_code,
            method,
        }
    } else {
        HttpResponseKind::ClientOrServerError {
            status_code,
            method,
        }
    }
}

fn app_status_from_http(resp: &HttpResponseKind) -> AppHealthStatus {
    match resp {
        HttpResponseKind::Success { .. } => AppHealthStatus::Healthy,
        HttpResponseKind::ClientOrServerError { .. } => AppHealthStatus::Degraded,
        HttpResponseKind::NonHttpResponse | HttpResponseKind::AbruptDisconnectAfterTcp => {
            AppHealthStatus::NonHttpListener
        }
        HttpResponseKind::TimedOut => AppHealthStatus::Degraded,
        HttpResponseKind::NotProbed => AppHealthStatus::Unreachable,
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;

    #[test]
    fn tcp_table_captures_real_ipv4_and_ipv6_listeners_for_current_pid() {
        let provider = WindowsNetworkProvider::new();
        let pid = std::process::id();

        let v4 = TcpListener::bind("127.0.0.1:0").unwrap();
        let v4_port = v4.local_addr().unwrap().port();

        let v6_opt = TcpListener::bind("[::1]:0").ok();
        let v6_port_opt = v6_opt.as_ref().map(|l| l.local_addr().unwrap().port());

        let sockets = provider.list_listening_sockets().unwrap();

        let v4_match = sockets.iter().find(|s| {
            s.port == v4_port && s.pid == pid && s.address_kind == SocketAddressKind::LoopbackV4
        });
        assert!(
            v4_match.is_some(),
            "expected IPv4 loopback socket on port {v4_port}"
        );

        if let Some(v6_port) = v6_port_opt {
            let v6_match = sockets.iter().find(|s| {
                s.port == v6_port && s.pid == pid && s.address_kind == SocketAddressKind::LoopbackV6
            });
            assert!(
                v6_match.is_some(),
                "expected IPv6 loopback socket on port {v6_port}"
            );
        }
    }

    #[test]
    fn dual_stack_deduplication_and_wslrelay_origin_classification() {
        assert_eq!(
            classify_listener_origin("wslrelay.exe"),
            ListenerOrigin::Wsl2Relay
        );
        assert_eq!(
            classify_listener_origin("WSLRELAY.EXE"),
            ListenerOrigin::Wsl2Relay
        );
        assert_eq!(classify_listener_origin("node.exe"), ListenerOrigin::Native);

        let raw = vec![
            RawListeningSocket {
                protocol: Protocol::Tcp,
                local_ip: "::".to_string(),
                port: 3000,
                pid: 42,
                address_kind: SocketAddressKind::WildcardV6,
            },
            RawListeningSocket {
                protocol: Protocol::Tcp,
                local_ip: "0.0.0.0".to_string(),
                port: 3000,
                pid: 42,
                address_kind: SocketAddressKind::WildcardV4,
            },
        ];
        let deduped = deduplicate_dual_stack_sockets(raw);
        assert_eq!(deduped.len(), 1);
        assert_eq!(deduped[0].address_kind, SocketAddressKind::WildcardV4);
    }

    fn spawn_single_server<F>(handler: F) -> (u16, std::thread::JoinHandle<()>)
    where
        F: Fn(TcpStream) + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming().take(2).flatten() {
                handler(stream);
            }
        });
        (port, handle)
    }

    #[test]
    fn health_probe_handles_head_get_fallbacks_non_http_and_abrupt_close() {
        let provider = WindowsNetworkProvider::new();

        // 1. HEAD -> 405, GET -> 200
        let listener1 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port1 = listener1.local_addr().unwrap().port();
        let h1 = std::thread::spawn(move || {
            for mut stream in listener1.incoming().take(2).flatten() {
                let mut req = [0u8; 512];
                let n = stream.read(&mut req).unwrap_or(0);
                let text = String::from_utf8_lossy(&req[..n]);
                if text.starts_with("HEAD ") {
                    let _ = stream
                        .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n");
                } else {
                    let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
                }
            }
        });
        let probe1 = provider.probe_localhost_health(port1, 500).unwrap();
        assert!(probe1.tcp_available);
        assert!(probe1.fallback_used);
        assert_eq!(
            probe1.http_response,
            HttpResponseKind::Success {
                status_code: 200,
                method: HttpProbeMethod::GetFallback
            }
        );
        assert_eq!(probe1.app_status, AppHealthStatus::Healthy);
        let _ = h1.join();

        // 2. Abrupt disconnect on HEAD -> GET 204
        let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        let h2 = std::thread::spawn(move || {
            for mut stream in listener2.incoming().take(2).flatten() {
                let mut req = [0u8; 512];
                let n = stream.read(&mut req).unwrap_or(0);
                let text = String::from_utf8_lossy(&req[..n]);
                if text.starts_with("HEAD ") {
                    drop(stream);
                } else {
                    let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\n\r\n");
                }
            }
        });
        let probe2 = provider.probe_localhost_health(port2, 500).unwrap();
        assert!(probe2.tcp_available);
        assert!(probe2.fallback_used);
        assert_eq!(
            probe2.http_response,
            HttpResponseKind::Success {
                status_code: 204,
                method: HttpProbeMethod::GetFallback
            }
        );
        let _ = h2.join();

        // 3. Non-HTTP TCP listener (like Redis / custom binary banner)
        let (port3, h3) = spawn_single_server(|mut stream| {
            let mut req = [0u8; 256];
            let _ = stream.read(&mut req);
            let _ = stream.write_all(b"-ERR unknown command\r\n");
        });
        let probe3 = provider.probe_localhost_health(port3, 500).unwrap();
        assert!(probe3.tcp_available);
        assert_eq!(probe3.http_response, HttpResponseKind::NonHttpResponse);
        assert_eq!(probe3.app_status, AppHealthStatus::NonHttpListener);
        drop(TcpStream::connect(("127.0.0.1", port3)));
        let _ = h3.join();

        // 4. Closed port -> tcp_available = false
        let temp = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = temp.local_addr().unwrap().port();
        drop(temp);
        let probe4 = provider.probe_localhost_health(closed_port, 200).unwrap();
        assert!(!probe4.tcp_available);
        assert_eq!(probe4.app_status, AppHealthStatus::Unreachable);
    }
}
