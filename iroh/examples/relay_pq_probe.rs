//! Which TLS key-exchange group a reach endpoint gets from a relay's two TLS faces, under each `[reach] pq` policy.
//! The provider is reach's own (`pq::provider`), the trust roots iroh's embedded
//! webpki set, so the answer is the one a real endpoint would get.
//!
//!     relay_pq_probe --host NAME [--https-port 443] [--quic-port 7842]
//!
//! - `https`: a TCP + TLS 1.3 handshake on the relay's HTTPS port: the face a client's relay connection opens (behind
//!   a TLS-terminating proxy this is the proxy's TLS, not the relay's).
//! - `relay`: the same TLS handshake, then the WebSocket upgrade to `/relay` an iroh client sends
//!   (no key, no auth header): `status` 101 with an `iroh-relay-v*` `subprotocol` means a client under that policy gets
//!   through the proxy to the relay. The in-band key handshake that follows is never started.
//! - `qad`: a QUIC handshake with the `/iroh-qad/0` ALPN on the relay's QUIC address-discovery port: iroh-relay's own
//!   TLS. The connection is closed as soon as the handshake completes; the observed address is never read.
//!
//! One JSON line per face and policy: `face`, `policy`, `ok`, `group` (the negotiated group, or null), `ms`, `error`
//! when the handshake failed, and for `relay` the HTTP `status` and the `subprotocol` the relay chose. No host name, address or key is printed. It sends no key: neither face asks for
//! one, so the relay's access list is not involved. Not part of any shipped binary; built only on demand.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::tls::CaTlsConfig;
use reach_iroh::pq::{self, PqPolicy};
use rustls::pki_types::ServerName;

const ALPN_QAD: &[u8] = b"/iroh-qad/0";
const TIMEOUT: Duration = Duration::from_secs(10);

struct Args {
    host: String,
    https_port: u16,
    quic_port: u16,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        host: String::new(),
        https_port: 443,
        quic_port: 7842,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--host" => args.host = value,
            "--https-port" => {
                args.https_port = value.parse().map_err(|_| "--https-port is a port")?
            }
            "--quic-port" => args.quic_port = value.parse().map_err(|_| "--quic-port is a port")?,
            _ => return Err(format!("unknown flag {flag}")),
        }
    }
    if args.host.is_empty() {
        return Err(
            "usage: relay_pq_probe --host NAME [--https-port 443] [--quic-port 7842]".into(),
        );
    }
    Ok(args)
}

fn client_config(policy: PqPolicy, alpn: Option<&[u8]>) -> Result<rustls::ClientConfig, String> {
    let mut config = CaTlsConfig::embedded()
        .client_config(pq::provider(policy))
        .map_err(|e| e.to_string())?;
    if let Some(alpn) = alpn {
        config.alpn_protocols = vec![alpn.to_vec()];
    }
    Ok(config)
}

fn resolve(host: &str, port: u16) -> Result<SocketAddr, String> {
    (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve: {e}"))?
        .find(SocketAddr::is_ipv4)
        .ok_or_else(|| "resolve: no IPv4 address".to_string())
}

/// The TLS handshake on the HTTPS port; the group rustls settled on.
fn https_group(args: &Args, policy: PqPolicy) -> Result<String, String> {
    https_exchange(args, policy, None).map(|(group, _)| group)
}

/// What the relay answered to a WebSocket upgrade of `/relay`: the HTTP status and the chosen subprotocol.
struct Upgrade {
    status: u16,
    subprotocol: Option<String>,
}

/// The TLS handshake, then the upgrade request iroh's relay client sends (iroh-relay 1.7.0 src/client.rs: GET
/// `/relay`, WebSocket version 13, the relay protocol versions it speaks). The connection is closed after the head.
fn relay_upgrade(args: &Args, policy: PqPolicy) -> Result<(String, Upgrade), String> {
    let request = format!(
        "GET /relay HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Protocol: iroh-relay-v3, iroh-relay-v2, iroh-relay-v1\r\n\r\n",
        args.host
    );
    let (group, head) = https_exchange(args, policy, Some(request.as_bytes()))?;
    let head = head.unwrap_or_default();
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| "no HTTP status line in the answer".to_string())?;
    let subprotocol = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("sec-websocket-protocol")
            .then(|| value.trim().to_string())
    });
    Ok((
        group,
        Upgrade {
            status,
            subprotocol,
        },
    ))
}

/// The TLS handshake, and when `request` is given, that request written and the answer's head (up to the blank line)
/// read back.
fn https_exchange(
    args: &Args,
    policy: PqPolicy,
    request: Option<&[u8]>,
) -> Result<(String, Option<String>), String> {
    let config = Arc::new(client_config(policy, None)?);
    let name = ServerName::try_from(args.host.clone()).map_err(|e| e.to_string())?;
    let mut conn = rustls::ClientConnection::new(config, name).map_err(|e| e.to_string())?;
    let mut sock = TcpStream::connect_timeout(&resolve(&args.host, args.https_port)?, TIMEOUT)
        .map_err(|e| format!("connect: {e}"))?;
    sock.set_read_timeout(Some(TIMEOUT))
        .map_err(|e| e.to_string())?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).map_err(|e| e.to_string())?;
    }
    let group = conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()));
    let head = match request {
        Some(request) => Some(read_head(
            &mut rustls::Stream::new(&mut conn, &mut sock),
            request,
        )?),
        None => None,
    };
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    let _ = sock.flush();
    let _ = sock.read(&mut [0u8; 1]);
    let group = group.ok_or_else(|| "handshake finished without a group".to_string())?;
    Ok((group, head))
}

/// Write `request`, then read until the end of the answer's head (at most 16 KiB).
fn read_head(stream: &mut impl ReadWrite, request: &[u8]) -> Result<String, String> {
    stream
        .write_all(request)
        .and_then(|()| stream.flush())
        .map_err(|e| format!("write: {e}"))?;
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 16 * 1024 {
        let n = stream.read(&mut buf).map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            break;
        }
        head.extend_from_slice(&buf[..n]);
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

/// The QUIC handshake with the address-discovery ALPN; the group rustls settled on.
async fn qad_group(args: &Args, policy: PqPolicy) -> Result<String, String> {
    let tls = client_config(policy, Some(ALPN_QAD))?;
    let quic = noq::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e| e.to_string())?;
    let endpoint =
        noq::Endpoint::client("0.0.0.0:0".parse().expect("literal")).map_err(|e| e.to_string())?;
    let connecting = endpoint
        .connect_with(
            noq::ClientConfig::new(Arc::new(quic)),
            resolve(&args.host, args.quic_port)?,
            &args.host,
        )
        .map_err(|e| e.to_string())?;
    let conn = tokio::time::timeout(TIMEOUT, connecting)
        .await
        .map_err(|_| "handshake timed out".to_string())?
        .map_err(|e| e.to_string())?;
    let group = conn
        .handshake_data()
        .and_then(|data| data.downcast::<noq::crypto::rustls::HandshakeData>().ok())
        .and_then(|data| data.negotiated_key_exchange_group)
        .map(|g| format!("{g:?}"));
    conn.close(1u32.into(), b"finished");
    endpoint.wait_idle().await;
    group.ok_or_else(|| "handshake finished without a group".to_string())
}

fn line(face: &str, policy: PqPolicy, started: Instant, result: Result<String, String>) {
    let ms = (started.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
    let row = match result {
        Ok(group) => {
            serde_json::json!({"face": face, "policy": policy.word(), "ok": true, "group": group, "ms": ms})
        }
        Err(error) => serde_json::json!({
            "face": face, "policy": policy.word(), "ok": false, "group": null, "ms": ms, "error": error,
        }),
    };
    println!("{row}");
}

fn relay_line(policy: PqPolicy, started: Instant, result: Result<(String, Upgrade), String>) {
    let ms = (started.elapsed().as_secs_f64() * 1000.0 * 10.0).round() / 10.0;
    let row = match result {
        Ok((group, upgrade)) => serde_json::json!({
            "face": "relay", "policy": policy.word(), "ok": upgrade.status == 101, "group": group, "ms": ms,
            "status": upgrade.status, "subprotocol": upgrade.subprotocol,
        }),
        Err(error) => serde_json::json!({
            "face": "relay", "policy": policy.word(), "ok": false, "group": null, "ms": ms, "error": error,
        }),
    };
    println!("{row}");
}

#[tokio::main]
async fn main() {
    let args = match parse_args() {
        Ok(args) => args,
        Err(e) => {
            eprintln!("relay_pq_probe: {e}");
            std::process::exit(64);
        }
    };
    for policy in [PqPolicy::Prefer, PqPolicy::Require] {
        let started = Instant::now();
        let https = tokio::task::block_in_place(|| https_group(&args, policy));
        line("https", policy, started, https);
        let started = Instant::now();
        let relay = tokio::task::block_in_place(|| relay_upgrade(&args, policy));
        relay_line(policy, started, relay);
        let started = Instant::now();
        let qad = qad_group(&args, policy).await;
        line("qad", policy, started, qad);
    }
}
