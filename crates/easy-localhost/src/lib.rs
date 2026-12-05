#![forbid(unsafe_code)]
#![deny(unused_must_use)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

//! Localhost socket filtering, project attribution, and health probing services.

use easy_core::{RawListeningSocket, SocketAddressKind};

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

#[cfg(test)]
mod tests {
    use easy_core::Protocol;

    use super::*;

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
}
