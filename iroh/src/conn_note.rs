//! What one connection's transport has carried so far, as one line of counts and closed words.
//!
//! A phone's first dials stood at `hello_sent` (QUIC up in 45 to 189 ms, the hello written, no answer in
//! 10 s) and nothing said whether the hello left the phone, reached the helper, or was answered into a path that
//! carried nothing. [`conn_note`] says it from the connection's own counters: datagrams and packets each way, packets
//! lost, stream and ack frames each way, and each open path with its kind, its address class
//! ([`crate::path_log::class_of`]), whether it is the selected one, its round trip and its own counts.
//!
//! Reading it at a hello that stands: `stream_rx=0` with `acks_rx` growing means the helper's transport holds the
//! hello and its handler has not answered; `acks_rx` standing still with `lost` growing means the phone's packets
//! are not arriving (or the acks are not coming back) on the selected path.
//!
//! No address, port, id or key: a path is `ip` or `relay` and its class.

use std::fmt::Write as _;

use iroh::endpoint::Connection;
use iroh::TransportAddr;

/// The most paths one note lists.
const PATHS_MAX: usize = 6;

/// The class of a path's remote address: `relay`, `custom`, or an IP's class (`lan`, `ula-v6`, `public`, ...).
fn class(addr: &TransportAddr) -> &'static str {
    match addr {
        TransportAddr::Relay(_) => "relay",
        TransportAddr::Ip(ip) => crate::path_log::class_of(ip),
        _ => "custom",
    }
}

/// `conn`'s counters and open paths, as `key=value` words (see the module doc).
pub fn conn_note(conn: &Connection) -> String {
    let stats = conn.stats();
    let closed = if conn.close_reason().is_some() { 1 } else { 0 };
    let mut out = format!(
        "udp_tx={} udp_rx={} sent={} lost={} stream_tx={} stream_rx={} acks_tx={} acks_rx={} closed={closed}",
        stats.udp_tx.datagrams,
        stats.udp_rx.datagrams,
        stats.sent_packets,
        stats.lost_packets,
        stats.frame_tx.stream,
        stats.frame_rx.stream,
        stats.frame_tx.acks + stats.frame_tx.path_acks,
        stats.frame_rx.acks + stats.frame_rx.path_acks,
    );
    let paths = conn.paths();
    let _ = write!(out, " paths={}", paths.len());
    for (n, path) in paths.iter().take(PATHS_MAX).enumerate() {
        let s = path.stats();
        let _ = write!(
            out,
            " p{n}={}{},rtt_ms={},tx={},rx={},lost={},challenge_tx={},response_rx={}",
            class(path.remote_addr()),
            if path.is_selected() { ",sel" } else { "" },
            path.rtt().as_millis(),
            s.udp_tx.datagrams,
            s.udp_rx.datagrams,
            s.lost_packets,
            s.frame_tx.path_challenge,
            s.frame_rx.path_response,
        );
    }
    out
}
