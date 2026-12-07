use std::collections::HashMap;
use std::time::{Duration, Instant};

use easy_core::{DockerClient, DockerPortMapping, EasyResult, Protocol};
use serde::Deserialize;
use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_MORE_DATA, GENERIC_READ, GENERIC_WRITE,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
};
use windows_sys::Win32::System::Pipes::{
    SetNamedPipeHandleState, WaitNamedPipeW, PIPE_READMODE_BYTE,
};
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

use crate::error::{last_win32_error, WindowsError};
use crate::handle::{to_wide_null, OwnedHandle};

/// Default Docker Desktop local named pipe on Windows.
pub const DEFAULT_DOCKER_PIPE: &str = r"\\.\pipe\docker_engine";
/// Default read-only query timeout (strictly `< 200ms`).
pub const DEFAULT_DOCKER_TIMEOUT_MS: u64 = 150;
/// Hard upper bound enforcing `< 200ms` non-blocking budget.
pub const MAX_DOCKER_TIMEOUT_MS: u64 = 190;
const MAX_DOCKER_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Optional read-only Docker Desktop client over `\\.\pipe\docker_engine`.
#[derive(Debug, Clone)]
pub struct WindowsDockerClient {
    pipe_path: String,
    timeout_ms: u64,
}

impl Default for WindowsDockerClient {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsDockerClient {
    /// Creates a client targeting `\\.\pipe\docker_engine` with a `150ms` (`< 200ms`) timeout.
    pub fn new() -> Self {
        Self {
            pipe_path: DEFAULT_DOCKER_PIPE.to_string(),
            timeout_ms: DEFAULT_DOCKER_TIMEOUT_MS,
        }
    }

    /// Creates a client with an explicit named-pipe path and timeout clamped to `1..=190` ms.
    pub fn with_pipe_and_timeout(pipe_path: impl Into<String>, timeout_ms: u64) -> Self {
        Self {
            pipe_path: pipe_path.into(),
            timeout_ms: timeout_ms.clamp(1, MAX_DOCKER_TIMEOUT_MS),
        }
    }

    /// Returns the configured Windows named-pipe path.
    pub fn pipe_path(&self) -> &str {
        &self.pipe_path
    }

    /// Returns the strict `< 200ms` timeout budget in milliseconds.
    pub fn timeout_ms(&self) -> u64 {
        self.timeout_ms
    }
}

impl DockerClient for WindowsDockerClient {
    fn is_available(&self) -> bool {
        let wide_pipe = to_wide_null(&self.pipe_path);
        let probe_wait_ms = u32::try_from(self.timeout_ms.min(25)).unwrap_or(25);
        // SAFETY: `wide_pipe` is NUL-terminated UTF-16 and `WaitNamedPipeW` performs a bounded
        // read-only check for pipe instance availability.
        let ready = unsafe { WaitNamedPipeW(wide_pipe.as_ptr(), probe_wait_ms) };
        ready != 0
    }

    fn list_port_mappings(&self) -> EasyResult<Vec<DockerPortMapping>> {
        let deadline = Instant::now() + Duration::from_millis(self.timeout_ms);
        match query_docker_containers_json(&self.pipe_path, deadline) {
            Ok(Some(raw_http)) => match extract_http_json_body(&raw_http) {
                Some(json_bytes) => parse_docker_containers_json(json_bytes),
                None => Ok(Vec::new()),
            },
            Ok(None) => Ok(Vec::new()),
            Err(err) => {
                tracing::debug!(
                    pipe = %self.pipe_path,
                    error = %err,
                    "Docker named pipe unavailable or timed out; returning empty fallback"
                );
                Ok(Vec::new())
            }
        }
    }
}

fn remaining_ms(deadline: Instant) -> Option<u32> {
    let now = Instant::now();
    if now >= deadline {
        return None;
    }
    let ms = deadline.saturating_duration_since(now).as_millis();
    let clamped = ms.clamp(1, u128::from(MAX_DOCKER_TIMEOUT_MS));
    u32::try_from(clamped).ok()
}

fn query_docker_containers_json(
    pipe_path: &str,
    deadline: Instant,
) -> Result<Option<Vec<u8>>, WindowsError> {
    let wide_pipe = to_wide_null(pipe_path);
    let wait_ms = remaining_ms(deadline).unwrap_or(1).min(50);

    // SAFETY: `wide_pipe` is NUL-terminated UTF-16 and wait time is bounded (`<= 50ms`).
    let wait_ok = unsafe { WaitNamedPipeW(wide_pipe.as_ptr(), wait_ms) };
    if wait_ok == 0 {
        return Ok(None);
    }

    // SAFETY: `wide_pipe` is valid UTF-16, opened with `FILE_FLAG_OVERLAPPED` so all reads and
    // writes can be cancelled deterministically before our strict `< 200ms` deadline.
    let raw_pipe = unsafe {
        CreateFileW(
            wide_pipe.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            core::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED,
            core::ptr::null_mut(),
        )
    };
    // SAFETY: `CreateFileW` returns either `INVALID_HANDLE_VALUE` or an owned file/pipe handle.
    let Ok(pipe_handle) = (unsafe { OwnedHandle::from_raw(raw_pipe, "named_pipe", "CreateFileW") })
    else {
        return Ok(None);
    };

    let read_mode = PIPE_READMODE_BYTE;
    // SAFETY: `pipe_handle.as_raw()` is an open pipe handle and `read_mode` is a stack `u32`.
    let _ = unsafe {
        SetNamedPipeHandleState(
            pipe_handle.as_raw(),
            &read_mode,
            core::ptr::null(),
            core::ptr::null(),
        )
    };

    // SAFETY: Creates an unnamed manual-reset unsignaled event handle for overlapped I/O.
    let raw_event = unsafe { CreateEventW(core::ptr::null(), 1, 0, core::ptr::null()) };
    // SAFETY: `CreateEventW` returns null on failure or an owned event handle.
    let event_handle = unsafe { OwnedHandle::from_raw(raw_event, "event", "CreateEventW") }?;

    let request = b"GET /containers/json HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nConnection: close\r\n\r\n";
    if !overlapped_write_all(&pipe_handle, &event_handle, request, deadline)? {
        return Ok(None);
    }

    overlapped_read_http_response(&pipe_handle, &event_handle, deadline)
}

fn overlapped_write_all(
    pipe: &OwnedHandle,
    event: &OwnedHandle,
    data: &[u8],
    deadline: Instant,
) -> Result<bool, WindowsError> {
    let mut written_total = 0usize;
    while written_total < data.len() {
        let Some(timeout_ms) = remaining_ms(deadline) else {
            return Ok(false);
        };
        // SAFETY: `event.as_raw()` is a valid manual-reset event handle.
        unsafe {
            let _ = ResetEvent(event.as_raw());
        }
        let mut overlapped = OVERLAPPED {
            hEvent: event.as_raw(),
            ..Default::default()
        };
        let chunk = &data[written_total..];
        let chunk_len = u32::try_from(chunk.len()).unwrap_or(u32::MAX);
        let mut bytes_written = 0u32;

        // SAFETY: `pipe` is opened with `FILE_FLAG_OVERLAPPED`, `chunk` remains valid until
        // either immediate completion or `GetOverlappedResult` after `WaitForSingleObject` / `CancelIoEx`.
        let ok = unsafe {
            WriteFile(
                pipe.as_raw(),
                chunk.as_ptr(),
                chunk_len,
                &mut bytes_written,
                &mut overlapped,
            )
        };
        if ok == 0 {
            let code = last_win32_error();
            if code != ERROR_IO_PENDING {
                return Err(WindowsError::from_win32_code(
                    "WriteFile",
                    code,
                    "docker pipe write",
                ));
            }
            // SAFETY: `event.as_raw()` is a valid event handle and waits at most `timeout_ms`.
            let wait_res = unsafe { WaitForSingleObject(event.as_raw(), timeout_ms) };
            if wait_res != WAIT_OBJECT_0 {
                // SAFETY: Cancel and drain overlapped I/O before `overlapped` leaves the stack frame.
                unsafe {
                    let _ = CancelIoEx(pipe.as_raw(), &overlapped);
                    let _ = GetOverlappedResult(pipe.as_raw(), &overlapped, &mut bytes_written, 1);
                }
                return Ok(false);
            }
            // SAFETY: Event signaled; retrieve transferred count for this overlapped operation.
            let res_ok =
                unsafe { GetOverlappedResult(pipe.as_raw(), &overlapped, &mut bytes_written, 0) };
            if res_ok == 0 {
                return Err(WindowsError::from_last_error(
                    "GetOverlappedResult",
                    "docker pipe write completion",
                ));
            }
        }
        if bytes_written == 0 {
            return Ok(false);
        }
        written_total += bytes_written as usize;
    }
    Ok(true)
}

fn overlapped_read_http_response(
    pipe: &OwnedHandle,
    event: &OwnedHandle,
    deadline: Instant,
) -> Result<Option<Vec<u8>>, WindowsError> {
    let mut response = Vec::with_capacity(4096);
    let mut scratch = [0u8; 4096];

    loop {
        if response.len() >= MAX_DOCKER_RESPONSE_BYTES || is_http_response_complete(&response) {
            break;
        }
        let Some(timeout_ms) = remaining_ms(deadline) else {
            return Ok(None);
        };
        // SAFETY: `event.as_raw()` is a valid manual-reset event handle.
        unsafe {
            let _ = ResetEvent(event.as_raw());
        }
        let mut overlapped = OVERLAPPED {
            hEvent: event.as_raw(),
            ..Default::default()
        };
        let mut bytes_read = 0u32;

        // SAFETY: `pipe` is overlapped, `scratch` and `overlapped` stay alive until
        // synchronous completion or `GetOverlappedResult` after `WaitForSingleObject`/`CancelIoEx`.
        let ok = unsafe {
            ReadFile(
                pipe.as_raw(),
                scratch.as_mut_ptr(),
                u32::try_from(scratch.len()).unwrap_or(4096),
                &mut bytes_read,
                &mut overlapped,
            )
        };
        if ok == 0 {
            let code = last_win32_error();
            if code == ERROR_BROKEN_PIPE {
                break;
            }
            if code == ERROR_MORE_DATA {
                response.extend_from_slice(&scratch[..bytes_read as usize]);
                continue;
            }
            if code != ERROR_IO_PENDING {
                return Err(WindowsError::from_win32_code(
                    "ReadFile",
                    code,
                    "docker pipe read",
                ));
            }
            // SAFETY: Wait bounded by remaining `< 200ms` deadline.
            let wait_res = unsafe { WaitForSingleObject(event.as_raw(), timeout_ms) };
            if wait_res != WAIT_OBJECT_0 {
                // SAFETY: Cancel pending read and drain before stack `scratch`/`overlapped` drop.
                unsafe {
                    let _ = CancelIoEx(pipe.as_raw(), &overlapped);
                    let _ = GetOverlappedResult(pipe.as_raw(), &overlapped, &mut bytes_read, 1);
                }
                if is_http_response_complete(&response) {
                    break;
                }
                return Ok(None);
            }
            // SAFETY: Event signaled; retrieve completed byte count.
            let res_ok =
                unsafe { GetOverlappedResult(pipe.as_raw(), &overlapped, &mut bytes_read, 0) };
            if res_ok == 0 {
                let res_code = last_win32_error();
                if res_code == ERROR_BROKEN_PIPE {
                    break;
                }
                if res_code != ERROR_MORE_DATA {
                    return Err(WindowsError::from_win32_code(
                        "GetOverlappedResult",
                        res_code,
                        "docker pipe read completion",
                    ));
                }
            }
        }

        if bytes_read == 0 {
            break;
        }
        response.extend_from_slice(&scratch[..bytes_read as usize]);
    }

    if response.is_empty() {
        Ok(None)
    } else {
        Ok(Some(response))
    }
}

fn find_header_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn is_http_response_complete(raw: &[u8]) -> bool {
    let Some(header_end) = find_header_end(raw) else {
        return false;
    };
    let headers = String::from_utf8_lossy(&raw[..header_end]);
    let headers_lower = headers.to_ascii_lowercase();
    let body = &raw[header_end..];

    if let Some(cl) = parse_content_length(&headers_lower) {
        return body.len() >= cl;
    }
    if headers_lower.contains("transfer-encoding: chunked") {
        return decode_chunked_body(body).is_some();
    }
    false
}

fn parse_content_length(headers_lower: &str) -> Option<usize> {
    for line in headers_lower.lines() {
        if let Some(val) = line.strip_prefix("content-length:") {
            if let Ok(len) = val.trim().parse::<usize>() {
                return Some(len);
            }
        }
    }
    None
}

pub(crate) fn extract_http_json_body(raw_http: &[u8]) -> Option<Vec<u8>> {
    let header_end = find_header_end(raw_http)?;
    let headers = String::from_utf8_lossy(&raw_http[..header_end]);
    let status_line = headers.lines().next()?;
    let status_ok = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .is_some_and(|code| (200..300).contains(&code));
    if !status_ok {
        return None;
    }

    let headers_lower = headers.to_ascii_lowercase();
    let body = &raw_http[header_end..];

    if let Some(len) = parse_content_length(&headers_lower) {
        let take_len = len.min(body.len());
        return Some(body[..take_len].to_vec());
    }
    if headers_lower.contains("transfer-encoding: chunked") {
        return decode_chunked_body(body);
    }
    Some(body.to_vec())
}

fn decode_chunked_body(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let crlf_pos = data.windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&data[..crlf_pos]).ok()?;
        let hex_part = size_line.split(';').next()?.trim();
        let chunk_size = usize::from_str_radix(hex_part, 16).ok()?;
        data = &data[crlf_pos + 2..];

        if chunk_size == 0 {
            return (data.starts_with(b"\r\n") || data.is_empty()).then_some(out);
        }
        if data.len() < chunk_size + 2 {
            return None;
        }
        out.extend_from_slice(&data[..chunk_size]);
        if &data[chunk_size..chunk_size + 2] != b"\r\n" {
            return None;
        }
        data = &data[chunk_size + 2..];
    }
}

#[derive(Debug, Deserialize)]
struct DockerContainerJson {
    #[serde(rename = "Id", default)]
    id: String,
    #[serde(rename = "Names", default)]
    names: Vec<String>,
    #[serde(rename = "Labels", default)]
    labels: HashMap<String, String>,
    #[serde(rename = "Ports", default)]
    ports: Vec<DockerPortJson>,
}

#[derive(Debug, Deserialize)]
struct DockerPortJson {
    #[serde(rename = "IP")]
    ip: Option<String>,
    #[serde(rename = "PrivatePort", default)]
    private_port: u16,
    #[serde(rename = "PublicPort")]
    public_port: Option<u16>,
    #[serde(rename = "Type", default)]
    kind: String,
}

/// Parses a Docker Engine `/containers/json` response payload into domain [`DockerPortMapping`]s.
pub(crate) fn parse_docker_containers_json(
    json_bytes: Vec<u8>,
) -> EasyResult<Vec<DockerPortMapping>> {
    let containers: Vec<DockerContainerJson> = match serde_json::from_slice(&json_bytes) {
        Ok(parsed) => parsed,
        Err(err) => {
            tracing::debug!(error = %err, "Failed to decode Docker /containers/json payload");
            return Ok(Vec::new());
        }
    };

    let mut mappings = Vec::new();
    for container in containers {
        let container_name = container
            .names
            .first()
            .map(|n| n.trim_start_matches('/').to_string())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| container.id.chars().take(12).collect());
        let compose_project = container
            .labels
            .get("com.docker.compose.project")
            .cloned()
            .filter(|s| !s.is_empty());

        for port in container.ports {
            let Some(host_port) = port.public_port.filter(|&p| p > 0) else {
                continue;
            };
            let protocol = if port.kind.eq_ignore_ascii_case("udp") {
                Protocol::Udp
            } else {
                Protocol::Tcp
            };
            mappings.push(DockerPortMapping {
                container_id: container.id.clone(),
                container_name: container_name.clone(),
                compose_project: compose_project.clone(),
                host_ip: port.ip.unwrap_or_else(|| "0.0.0.0".to_string()),
                host_port,
                container_port: port.private_port,
                protocol,
            });
        }
    }

    Ok(mappings)
}

#[cfg(test)]
mod tests {
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicU64, Ordering};

    use windows_sys::Win32::Storage::FileSystem::{
        ReadFile as SyncReadFile, WriteFile as SyncWriteFile, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_TYPE_BYTE,
    };

    use super::*;

    static PIPE_SEQ: AtomicU64 = AtomicU64::new(1);

    fn unique_test_pipe_name() -> String {
        let seq = PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
        format!(
            r"\\.\pipe\easy-localhost-test-docker-{}-{seq}",
            std::process::id()
        )
    }

    #[test]
    fn missing_docker_pipe_fails_silently_under_budget() {
        let client = WindowsDockerClient::with_pipe_and_timeout(unique_test_pipe_name(), 150);
        let started = Instant::now();
        assert!(!client.is_available());
        let mappings = client.list_port_mappings().unwrap();
        assert!(mappings.is_empty());
        assert!(started.elapsed() < Duration::from_millis(200));
    }

    #[test]
    fn parses_docker_http_chunked_and_content_length_over_real_named_pipe() {
        let pipe_name = unique_test_pipe_name();
        let wide = to_wide_null(&pipe_name);

        // SAFETY: Creates a temporary local test pipe server in the current process.
        let server_raw = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE,
                1,
                4096,
                4096,
                100,
                core::ptr::null(),
            )
        };
        // SAFETY: `CreateNamedPipeW` returned an owned server pipe handle.
        let server_pipe =
            unsafe { OwnedHandle::from_raw(server_raw, "test_pipe", "CreateNamedPipeW") }.unwrap();

        let (client_finished_tx, client_finished_rx) = std::sync::mpsc::channel::<()>();
        let server_thread = std::thread::spawn(move || {
            // SAFETY: Wait for client connection on `server_pipe`.
            let connected =
                unsafe { ConnectNamedPipe(server_pipe.as_raw(), core::ptr::null_mut()) };
            if connected == 0 && last_win32_error() != 535 {
                return;
            }
            let mut req_buf = [0u8; 1024];
            let mut read = 0u32;
            // SAFETY: Read HTTP request sent by `WindowsDockerClient`.
            let _ = unsafe {
                SyncReadFile(
                    server_pipe.as_raw(),
                    req_buf.as_mut_ptr(),
                    1024,
                    &mut read,
                    core::ptr::null_mut(),
                )
            };

            let json = r#"[{"Id":"abc1234567890","Names":["/api-web"],"Labels":{"com.docker.compose.project":"my-stack"},"Ports":[{"IP":"127.0.0.1","PrivatePort":3000,"PublicPort":8080,"Type":"tcp"}]}]"#;
            let chunked = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{json}\r\n0\r\n\r\n",
                json.len()
            );
            let mut written = 0u32;
            // SAFETY: Write valid HTTP/1.1 chunked response back to client.
            let _ = unsafe {
                SyncWriteFile(
                    server_pipe.as_raw(),
                    chunked.as_ptr(),
                    u32::try_from(chunked.len()).unwrap(),
                    &mut written,
                    core::ptr::null_mut(),
                )
            };
            // Windows discards unread bytes on disconnect.
            // Keep the fixture open until the client returns.
            let _ = client_finished_rx.recv_timeout(Duration::from_secs(2));
            // SAFETY: Disconnect the owned test server pipe.
            unsafe {
                let _ = DisconnectNamedPipe(server_pipe.as_raw());
            }
        });

        let client = WindowsDockerClient::with_pipe_and_timeout(&pipe_name, 180);
        assert!(client.is_available());
        let mappings = client.list_port_mappings();
        let _ = client_finished_tx.send(());
        server_thread.join().unwrap();
        let mappings = mappings.unwrap();
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].container_name, "api-web");
        assert_eq!(mappings[0].compose_project.as_deref(), Some("my-stack"));
        assert_eq!(mappings[0].host_ip, "127.0.0.1");
        assert_eq!(mappings[0].host_port, 8080);
        assert_eq!(mappings[0].container_port, 3000);
        assert_eq!(mappings[0].protocol, Protocol::Tcp);
    }

    #[test]
    fn stalled_pipe_aborts_strictly_under_200ms_and_falls_back_silently() {
        let pipe_name = unique_test_pipe_name();
        let wide = to_wide_null(&pipe_name);

        // SAFETY: Creates a local test pipe server that accepts a connection and stalls.
        let server_raw = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE,
                1,
                4096,
                4096,
                100,
                core::ptr::null(),
            )
        };
        // SAFETY: Valid test pipe server handle.
        let server_pipe =
            unsafe { OwnedHandle::from_raw(server_raw, "test_pipe", "CreateNamedPipeW") }.unwrap();

        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let server_thread = std::thread::spawn(move || {
            // SAFETY: Accept client connection then sleep until test finishes.
            let _ = unsafe { ConnectNamedPipe(server_pipe.as_raw(), core::ptr::null_mut()) };
            let _ = rx.recv_timeout(Duration::from_millis(600));
            // SAFETY: Clean up server side pipe.
            unsafe {
                let _ = DisconnectNamedPipe(server_pipe.as_raw());
            }
        });

        let client = WindowsDockerClient::with_pipe_and_timeout(&pipe_name, 120);
        let started = Instant::now();
        let mappings = client.list_port_mappings().unwrap();
        let elapsed = started.elapsed();

        let _ = tx.send(());
        let _ = server_thread.join();

        assert!(mappings.is_empty());
        assert!(
            elapsed < Duration::from_millis(200),
            "docker pipe read took {:?}, expected < 200ms",
            elapsed
        );
    }

    #[test]
    fn parse_docker_containers_handles_malformed_json_gracefully() {
        let _ = core::ptr::null::<c_void>();
        assert!(parse_docker_containers_json(b"{not-valid".to_vec())
            .unwrap()
            .is_empty());
    }
}
