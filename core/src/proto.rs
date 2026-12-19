//! The bridged protocols: what one pipe carries.

/// What one pipe carries: one ALPN per protocol. Pairing, voice and the other session protocols are named in
/// [`crate::alpn`]; these four are the ones a route opens a byte pipe for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Proto {
    /// One stream per WebSocket: the HTTP upgrade, then WS frames byte for byte, to the gateway's loopback ws port.
    Ws,
    /// One stream carrying the relay's frame protocol (`H P Q A O D F X`) to `relay-bridge`.
    Relay,
    /// Native QUIC streams for a Rust client, each opened with a header naming one service from a closed list.
    Quic,
    /// One stream per TCP connection (ssh first), opened with the same service header as `Quic`; the helper
    /// forwards it byte for byte to that service's loopback port from its fixed allow-list.
    Tcp,
}

impl Proto {
    pub const ALL: [Proto; 4] = [Proto::Ws, Proto::Relay, Proto::Quic, Proto::Tcp];

    /// The protocol's ALPN. A protocol change takes a new version.
    pub fn alpn(self) -> &'static [u8] {
        match self {
            Proto::Ws => crate::alpn::WS_ALPN,
            Proto::Relay => crate::alpn::RELAY_ALPN,
            Proto::Quic => crate::alpn::QUIC_ALPN,
            Proto::Tcp => crate::alpn::TCP_ALPN,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_proto_has_its_own_alpn() {
        let alpns: Vec<&[u8]> = Proto::ALL.into_iter().map(Proto::alpn).collect();
        assert_eq!(
            alpns,
            [
                &b"vulpine/ws/1"[..],
                b"vulpine/relay/1",
                b"vulpine/quic/1",
                b"vulpine/tcp/1"
            ]
        );
    }
}
