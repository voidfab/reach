//! The service name a `vulpine/quic/1` or `vulpine/tcp/1` stream opens with, and the layer-3 service-word registry.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use crate::{alpn, Proto};

/// The longest service name a stream header may carry (one length byte, then the name).
pub const MAX_SERVICE_NAME: usize = 64;
pub const DEFAULT_FALLBACK_HOST: &str = "127.0.0.1";
pub const DEFAULT_FALLBACK_PORT: u16 = 28780;
pub const GATEWAY_WS_SOCKET_FILENAME: &str = "gateway-ws.sock";
pub const BRAIN_LINK_SOCKET_FILENAME: &str = "brain-link.sock";
pub const RETIRED_CARRIED_PORTS: [u16; 3] = [8780, 8792, 22201];

const PORT_FLAG_PREFIXES: [&str; 4] = ["--port=", "-p=", "--port-map=", "--listen-port="];
const PORT_FLAGS: [&str; 4] = ["--port", "-p", "--port-map", "--listen-port"];

/// A service name that is empty, too long or holds a byte outside ASCII letters, digits, `-` and `_`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceNameError;

impl fmt::Display for ServiceNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("service name: 1 to 64 ASCII letters, digits, '-' or '_'")
    }
}

impl std::error::Error for ServiceNameError {}

fn valid_service_name(service: &str) -> bool {
    !service.is_empty()
        && service.len() <= MAX_SERVICE_NAME
        && service
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A stream's service header: one length byte, then the service name (ASCII letters, digits, `-` and `_`).
pub fn service_header(service: &str) -> Result<Vec<u8>, ServiceNameError> {
    if !valid_service_name(service) {
        return Err(ServiceNameError);
    }
    let mut header = Vec::with_capacity(service.len() + 1);
    header.push(service.len() as u8);
    header.extend_from_slice(service.as_bytes());
    Ok(header)
}

/// Decode a length-prefixed service header back to its service name.
pub fn decode_header(bytes: &[u8]) -> Result<&str, ServiceNameError> {
    let Some((&len, rest)) = bytes.split_first() else {
        return Err(ServiceNameError);
    };
    let len = usize::from(len);
    if len == 0 || len > MAX_SERVICE_NAME || rest.len() != len {
        return Err(ServiceNameError);
    }
    let name = std::str::from_utf8(rest).map_err(|_| ServiceNameError)?;
    if !valid_service_name(name) {
        return Err(ServiceNameError);
    }
    Ok(name)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeKind {
    Helper,
    SocketOrFallback,
    Rider,
    StdioOrFallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceSpec {
    pub word: &'static str,
    pub alpn: &'static [u8],
    pub wire_service: Option<&'static str>,
    pub socket_link: Option<&'static str>,
    pub socket_filename: Option<&'static str>,
    pub fallback_port: Option<u16>,
    pub bridge_kind: BridgeKind,
    pub retired_ports: &'static [u16],
    pub requires_attestation: bool,
}

impl ServiceSpec {
    pub fn alpn_str(&self) -> &'static str {
        std::str::from_utf8(self.alpn).unwrap_or("")
    }

    pub fn fallback_addr(&self) -> Option<SocketAddr> {
        self.fallback_port
            .map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
    }

    pub fn wire_header(&self) -> Result<Option<Vec<u8>>, ServiceNameError> {
        self.wire_service.map(service_header).transpose()
    }
}

pub const REGISTRY: [ServiceSpec; 19] = [
    ServiceSpec {
        word: "pair",
        alpn: alpn::PAIR_ALPN,
        wire_service: None,
        socket_link: None,
        socket_filename: None,
        fallback_port: None,
        bridge_kind: BridgeKind::Helper,
        retired_ports: &[],
        requires_attestation: false,
    },
    ServiceSpec {
        word: "ws",
        alpn: alpn::WS_ALPN,
        wire_service: None,
        socket_link: None,
        socket_filename: Some(GATEWAY_WS_SOCKET_FILENAME),
        fallback_port: Some(DEFAULT_FALLBACK_PORT),
        bridge_kind: BridgeKind::SocketOrFallback,
        retired_ports: &[8780],
        requires_attestation: false,
    },
    ServiceSpec {
        word: "relay",
        alpn: alpn::RELAY_ALPN,
        wire_service: None,
        socket_link: None,
        socket_filename: None,
        fallback_port: None,
        bridge_kind: BridgeKind::Helper,
        retired_ports: &[8780, 8792],
        requires_attestation: false,
    },
    ServiceSpec {
        word: "quic",
        alpn: alpn::QUIC_ALPN,
        wire_service: None,
        socket_link: None,
        socket_filename: None,
        fallback_port: None,
        bridge_kind: BridgeKind::Rider,
        retired_ports: &[],
        requires_attestation: false,
    },
    ServiceSpec {
        word: "tcp",
        alpn: alpn::TCP_ALPN,
        wire_service: None,
        socket_link: None,
        socket_filename: None,
        fallback_port: None,
        bridge_kind: BridgeKind::Rider,
        retired_ports: &[],
        requires_attestation: true,
    },
    ServiceSpec {
        word: "brain",
        alpn: alpn::BRAIN_ALPN,
        wire_service: None,
        socket_link: Some("brain-link"),
        socket_filename: Some(BRAIN_LINK_SOCKET_FILENAME),
        fallback_port: Some(8790),
        bridge_kind: BridgeKind::SocketOrFallback,
        retired_ports: &[],
        requires_attestation: true,
    },
    ServiceSpec {
        word: "delegate",
        alpn: alpn::DELEGATE_ALPN,
        wire_service: None,
        socket_link: None,
        socket_filename: None,
        fallback_port: None,
        bridge_kind: BridgeKind::Helper,
        retired_ports: &[],
        requires_attestation: true,
    },
    ServiceSpec {
        word: "presence",
        alpn: alpn::PRESENCE_ALPN,
        wire_service: None,
        socket_link: None,
        socket_filename: None,
        fallback_port: None,
        bridge_kind: BridgeKind::Helper,
        retired_ports: &[],
        requires_attestation: false,
    },
    ServiceSpec {
        word: "voice",
        alpn: alpn::VOICE_ALPN,
        wire_service: None,
        socket_link: None,
        socket_filename: Some(GATEWAY_WS_SOCKET_FILENAME),
        fallback_port: Some(DEFAULT_FALLBACK_PORT),
        bridge_kind: BridgeKind::SocketOrFallback,
        retired_ports: &[],
        requires_attestation: false,
    },
    ServiceSpec {
        word: "avatar",
        alpn: alpn::AVATAR_ALPN,
        wire_service: None,
        socket_link: None,
        socket_filename: None,
        fallback_port: None,
        bridge_kind: BridgeKind::Helper,
        retired_ports: &[],
        requires_attestation: false,
    },
    ServiceSpec {
        word: "mcp",
        alpn: alpn::MCP_ALPN,
        wire_service: None,
        socket_link: None,
        socket_filename: None,
        fallback_port: Some(28797),
        bridge_kind: BridgeKind::StdioOrFallback,
        retired_ports: &[],
        requires_attestation: false,
    },
    ServiceSpec {
        word: "acp",
        alpn: alpn::ACP_ALPN,
        wire_service: None,
        socket_link: None,
        socket_filename: None,
        fallback_port: None,
        bridge_kind: BridgeKind::Helper,
        retired_ports: &[],
        requires_attestation: false,
    },
    ServiceSpec {
        word: "blobs",
        alpn: alpn::BLOBS_ALPN,
        wire_service: None,
        socket_link: None,
        socket_filename: None,
        fallback_port: None,
        bridge_kind: BridgeKind::Helper,
        retired_ports: &[],
        requires_attestation: false,
    },
    ServiceSpec {
        word: "hop",
        alpn: alpn::HOP_ALPN,
        wire_service: None,
        socket_link: None,
        socket_filename: None,
        fallback_port: None,
        bridge_kind: BridgeKind::Helper,
        retired_ports: &[],
        requires_attestation: true,
    },
    ServiceSpec {
        word: "forwarders",
        alpn: alpn::FORWARDERS_ALPN,
        wire_service: None,
        socket_link: None,
        socket_filename: None,
        fallback_port: None,
        bridge_kind: BridgeKind::Helper,
        retired_ports: &[],
        requires_attestation: false,
    },
    ServiceSpec {
        word: "door",
        alpn: alpn::DOOR_ALPN,
        wire_service: None,
        socket_link: None,
        socket_filename: None,
        fallback_port: None,
        bridge_kind: BridgeKind::Helper,
        retired_ports: &[],
        requires_attestation: true,
    },
    ServiceSpec {
        word: "edge-forward",
        alpn: alpn::EDGE_FORWARD_ALPN,
        wire_service: None,
        socket_link: None,
        socket_filename: None,
        fallback_port: None,
        bridge_kind: BridgeKind::Helper,
        retired_ports: &[],
        requires_attestation: true,
    },
    ServiceSpec {
        word: "ssh",
        alpn: alpn::TCP_ALPN,
        wire_service: Some("ssh"),
        socket_link: None,
        socket_filename: None,
        fallback_port: Some(22),
        bridge_kind: BridgeKind::SocketOrFallback,
        retired_ports: &[22201],
        requires_attestation: true,
    },
    ServiceSpec {
        word: "docs",
        alpn: alpn::QUIC_ALPN,
        wire_service: Some("docs"),
        socket_link: None,
        socket_filename: None,
        fallback_port: Some(7806),
        bridge_kind: BridgeKind::SocketOrFallback,
        retired_ports: &[],
        requires_attestation: false,
    },
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceLookupError {
    Empty,
    RawPortRefused(String),
    UnknownService(String),
    InvalidName(ServiceNameError),
    WrongAlpn {
        service: &'static str,
        expected: &'static str,
        actual: &'static str,
    },
    NonLoopbackTarget(SocketAddr),
}

impl fmt::Display for ServiceLookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServiceLookupError::Empty => f.write_str("empty service request"),
            ServiceLookupError::RawPortRefused(raw) => write!(
                f,
                "raw port tunnel {raw:?} is refused; request a reach service word"
            ),
            ServiceLookupError::UnknownService(word) => {
                write!(f, "unknown reach service word {word:?}")
            }
            ServiceLookupError::InvalidName(err) => err.fmt(f),
            ServiceLookupError::WrongAlpn {
                service,
                expected,
                actual,
            } => write!(f, "service {service:?} travels on {actual}, not {expected}"),
            ServiceLookupError::NonLoopbackTarget(addr) => {
                write!(f, "bridge target must be loopback, not {addr}")
            }
        }
    }
}

impl std::error::Error for ServiceLookupError {}

/// Refuse raw port numbers, flags, URLs, `host:port`, and `name=addr` specs on layer-3 requests.
pub fn reject_if_port_like(raw: &str) -> Result<(), ServiceLookupError> {
    let token = raw.trim();
    if token.is_empty() {
        return Err(ServiceLookupError::Empty);
    }
    if PORT_FLAGS.contains(&token)
        || PORT_FLAG_PREFIXES
            .iter()
            .any(|prefix| token.starts_with(prefix))
    {
        return Err(ServiceLookupError::RawPortRefused(token.to_owned()));
    }
    if token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ServiceLookupError::RawPortRefused(token.to_owned()));
    }
    if token.contains("://") || (token.starts_with('[') && token.contains("]:")) {
        return Err(ServiceLookupError::RawPortRefused(token.to_owned()));
    }
    if let Some((head, tail)) = token.split_once(':') {
        if (!tail.is_empty() && tail.bytes().all(|b| b.is_ascii_digit()))
            || head.is_empty()
            || matches!(head, "127.0.0.1" | "localhost" | "::1")
        {
            return Err(ServiceLookupError::RawPortRefused(token.to_owned()));
        }
    }
    if token.contains('=') {
        return Err(ServiceLookupError::RawPortRefused(token.to_owned()));
    }
    Ok(())
}

pub fn resolve(word: &str) -> Result<&'static ServiceSpec, ServiceLookupError> {
    reject_if_port_like(word)?;
    let cleaned = word.trim();
    REGISTRY
        .iter()
        .find(|spec| spec.word == cleaned)
        .ok_or_else(|| ServiceLookupError::UnknownService(cleaned.to_owned()))
}

pub fn word_to_alpn(word: &str) -> Result<&'static [u8], ServiceLookupError> {
    resolve(word).map(|spec| spec.alpn)
}

pub fn canonical_word(alpn_bytes: &[u8]) -> Option<&'static str> {
    REGISTRY
        .iter()
        .find(|spec| spec.wire_service.is_none() && spec.alpn == alpn_bytes)
        .map(|spec| spec.word)
}

pub fn words_for_alpn(alpn_bytes: &[u8]) -> Vec<&'static str> {
    REGISTRY
        .iter()
        .filter(|spec| spec.alpn == alpn_bytes)
        .map(|spec| spec.word)
        .collect()
}

pub fn encode_wire_service_header(word: &str) -> Result<Option<Vec<u8>>, ServiceLookupError> {
    let spec = resolve(word)?;
    spec.wire_header().map_err(ServiceLookupError::InvalidName)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientRequest {
    pub proto: Proto,
    pub service_word: String,
    pub wire_service: Option<String>,
}

fn alpn_proto(alpn_bytes: &[u8]) -> Option<Proto> {
    match alpn_bytes {
        alpn::WS_ALPN => Some(Proto::Ws),
        alpn::RELAY_ALPN => Some(Proto::Relay),
        alpn::QUIC_ALPN => Some(Proto::Quic),
        alpn::TCP_ALPN => Some(Proto::Tcp),
        _ => None,
    }
}

/// Parse a client service request (`ws`, `relay`, `ssh`, `docs`, `quic:SERVICE`, `tcp:SERVICE`), refusing raw ports.
pub fn parse_client_request(raw: &str) -> Result<ClientRequest, ServiceLookupError> {
    reject_if_port_like(raw)?;
    let cleaned = raw.trim();
    if let Some((proto_word, name)) = cleaned.split_once(':') {
        reject_if_port_like(name)?;
        let proto = match proto_word {
            "quic" => Proto::Quic,
            "tcp" => Proto::Tcp,
            _ => return Err(ServiceLookupError::UnknownService(cleaned.to_owned())),
        };
        service_header(name).map_err(ServiceLookupError::InvalidName)?;
        if let Ok(spec) = resolve(name) {
            if spec.alpn != proto.alpn() {
                return Err(ServiceLookupError::WrongAlpn {
                    service: spec.word,
                    expected: std::str::from_utf8(proto.alpn()).unwrap_or(""),
                    actual: spec.alpn_str(),
                });
            }
        }
        return Ok(ClientRequest {
            proto,
            service_word: name.to_owned(),
            wire_service: Some(name.to_owned()),
        });
    }
    let spec = resolve(cleaned)?;
    if spec.bridge_kind == BridgeKind::Rider {
        return Err(ServiceLookupError::UnknownService(cleaned.to_owned()));
    }
    let proto = alpn_proto(spec.alpn)
        .ok_or_else(|| ServiceLookupError::UnknownService(cleaned.to_owned()))?;
    Ok(ClientRequest {
        proto,
        service_word: spec.word.to_owned(),
        wire_service: spec.wire_service.map(str::to_owned),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetLocation {
    Socket(PathBuf),
    Loopback(SocketAddr),
    HelperInternal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetSource {
    Layer1Socket,
    RuntimeListener,
    RegistryFallback,
    HelperInternal,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTarget {
    pub spec: &'static ServiceSpec,
    pub location: TargetLocation,
    pub source: TargetSource,
}

/// Resolve a service word on the helper to a layer-1 socket, a runtime loopback listener, or the registry fallback.
pub fn resolve_target(
    word: &str,
    socket: Option<PathBuf>,
    listener: Option<SocketAddr>,
) -> Result<ResolvedTarget, ServiceLookupError> {
    let spec = resolve(word)?;
    if matches!(spec.bridge_kind, BridgeKind::Helper | BridgeKind::Rider) {
        return Ok(ResolvedTarget {
            spec,
            location: TargetLocation::HelperInternal,
            source: TargetSource::HelperInternal,
        });
    }
    if let Some(path) = socket {
        return Ok(ResolvedTarget {
            spec,
            location: TargetLocation::Socket(path),
            source: TargetSource::Layer1Socket,
        });
    }
    if let Some(addr) = listener {
        if !is_loopback_addr(addr.ip()) {
            return Err(ServiceLookupError::NonLoopbackTarget(addr));
        }
        return Ok(ResolvedTarget {
            spec,
            location: TargetLocation::Loopback(addr),
            source: TargetSource::RuntimeListener,
        });
    }
    if let Some(addr) = spec.fallback_addr() {
        return Ok(ResolvedTarget {
            spec,
            location: TargetLocation::Loopback(addr),
            source: TargetSource::RegistryFallback,
        });
    }
    Err(ServiceLookupError::UnknownService(spec.word.to_owned()))
}

fn is_loopback_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_header_is_the_length_then_the_name() {
        assert_eq!(service_header("echo").unwrap(), b"\x04echo".to_vec());
        assert_eq!(service_header(&"a".repeat(64)).unwrap().len(), 65);
        assert_eq!(decode_header(b"\x04echo").unwrap(), "echo");
    }

    #[test]
    fn an_empty_long_or_odd_name_is_refused() {
        for bad in ["", "has space", "dot.name", "sl/ash", &"a".repeat(65)] {
            assert_eq!(service_header(bad), Err(ServiceNameError), "{bad:?}");
        }
        for bad in [&b""[..], b"\x00", b"\x05echo", b"\x03echo", b"\x03a b"] {
            assert_eq!(decode_header(bad), Err(ServiceNameError), "{bad:?}");
        }
    }

    #[test]
    fn registry_covers_all_protocol_words_and_rider_services() {
        for (word, alpn) in alpn::ALL {
            // load is the relay harness's test traffic: no registry row resolves it.
            if word == "load" {
                continue;
            }
            assert_eq!(word_to_alpn(word), Ok(alpn), "{word}");
            assert_eq!(canonical_word(alpn), Some(word), "{word}");
        }
        assert_eq!(word_to_alpn("ssh"), Ok(alpn::TCP_ALPN));
        assert_eq!(word_to_alpn("docs"), Ok(alpn::QUIC_ALPN));
        assert_eq!(words_for_alpn(alpn::TCP_ALPN), vec!["tcp", "ssh"]);
        assert_eq!(words_for_alpn(alpn::QUIC_ALPN), vec!["quic", "docs"]);
        assert_eq!(
            encode_wire_service_header("ssh").unwrap(),
            Some(b"\x03ssh".to_vec())
        );
        assert_eq!(
            encode_wire_service_header("docs").unwrap(),
            Some(b"\x04docs".to_vec())
        );
        assert_eq!(encode_wire_service_header("ws").unwrap(), None);
    }

    #[test]
    fn client_requests_accept_service_words_and_refuse_raw_ports() {
        let ws = parse_client_request("ws").unwrap();
        assert_eq!(
            (ws.proto, ws.service_word.as_str(), ws.wire_service),
            (Proto::Ws, "ws", None)
        );

        let ssh = parse_client_request("ssh").unwrap();
        assert_eq!(
            (
                ssh.proto,
                ssh.service_word.as_str(),
                ssh.wire_service.as_deref()
            ),
            (Proto::Tcp, "ssh", Some("ssh"))
        );

        let docs = parse_client_request("quic:docs").unwrap();
        assert_eq!(
            (
                docs.proto,
                docs.service_word.as_str(),
                docs.wire_service.as_deref()
            ),
            (Proto::Quic, "docs", Some("docs"))
        );

        let echo = parse_client_request("quic:echo").unwrap();
        assert_eq!(
            (
                echo.proto,
                echo.service_word.as_str(),
                echo.wire_service.as_deref()
            ),
            (Proto::Quic, "echo", Some("echo"))
        );

        for raw in [
            "8780",
            "8792",
            "22201",
            "28780",
            "--port",
            "--port=8780",
            "-p=22201",
            "--port-map=8780:28780",
            "127.0.0.1:28780",
            "localhost:8780",
            "[::1]:28780",
            "ws:8780",
            "ssh=127.0.0.1:22",
            "ws://127.0.0.1:28780",
        ] {
            assert!(
                matches!(
                    parse_client_request(raw),
                    Err(ServiceLookupError::RawPortRefused(_))
                ),
                "{raw:?}"
            );
        }

        assert!(matches!(
            parse_client_request("tcp:docs"),
            Err(ServiceLookupError::WrongAlpn { .. })
        ));
        assert!(matches!(
            parse_client_request("telnet"),
            Err(ServiceLookupError::UnknownService(_))
        ));
    }

    #[test]
    fn helper_target_prefers_layer1_socket_then_listener_then_fallback() {
        let fallback = resolve_target("ws", None, None).unwrap();
        assert_eq!(fallback.source, TargetSource::RegistryFallback);
        assert_eq!(
            fallback.location,
            TargetLocation::Loopback(SocketAddr::from((Ipv4Addr::LOCALHOST, 28780)))
        );

        let picked = SocketAddr::from((Ipv4Addr::LOCALHOST, 41234));
        let listener = resolve_target("ws", None, Some(picked)).unwrap();
        assert_eq!(listener.source, TargetSource::RuntimeListener);
        assert_eq!(listener.location, TargetLocation::Loopback(picked));

        let sock = PathBuf::from("sockets/gateway-ws.sock");
        let layer1 = resolve_target("ws", Some(sock.clone()), Some(picked)).unwrap();
        assert_eq!(layer1.source, TargetSource::Layer1Socket);
        assert_eq!(layer1.location, TargetLocation::Socket(sock));

        let off_loopback = "192.0.2.5:28780".parse().unwrap();
        assert!(matches!(
            resolve_target("ws", None, Some(off_loopback)),
            Err(ServiceLookupError::NonLoopbackTarget(_))
        ));

        assert_eq!(
            resolve_target("ssh", None, None).unwrap().location,
            TargetLocation::Loopback("127.0.0.1:22".parse().unwrap())
        );
        assert_eq!(
            resolve_target("docs", None, None).unwrap().location,
            TargetLocation::Loopback("127.0.0.1:7806".parse().unwrap())
        );
        assert_eq!(
            resolve_target("mcp", None, None).unwrap().location,
            TargetLocation::Loopback("127.0.0.1:28797".parse().unwrap())
        );
        assert_eq!(
            resolve_target("brain", None, None).unwrap().location,
            TargetLocation::Loopback("127.0.0.1:8790".parse().unwrap())
        );
        assert_eq!(
            resolve_target("pair", None, None).unwrap().source,
            TargetSource::HelperInternal
        );
    }
}
