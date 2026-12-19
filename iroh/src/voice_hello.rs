//! The wait for the helper's answer to the hello, and the dial that hears nothing after its
//! handshake.
//!
//! A phone lost first dials at `hello_sent`: QUIC up, the hello written, no answer in 10 s. The phone's
//! path log (a few launches in ten lost) showed the same picture in both: after `connected` the phone received 2
//! more datagrams in 10 s, no ack and no stream frame, while it kept sending. The cause is on the gateway's host:
//!
//! - the gateway's Mac answers on two IPv4 addresses of one network (two interfaces), and the phone's record lists
//!   both, so iroh sends a dial's first datagram to each;
//! - the helper's connection is made by whichever copy arrives first and keeps that copy's destination as its local
//!   address; macOS sends the reply from the Mac's primary address whatever the helper asked (noq-udp names the source
//!   with a control message macOS only reads on receive), so the phone carries on with the primary address;
//! - until the handshake is confirmed, noq's server drops every packet that arrives on another local address than
//!   the connection's (`discarding packet sent to incorrect interface`). When the first copy was the one for the
//!   other address, that is every packet the phone sends: the helper never sees the handshake finish, never runs its
//!   handler, and the phone, whose own handshake is complete, waits out the hello.
//!
//! The phone cannot repair that connection, but it knows where the helper answers from: the selected path's remote
//! address. [`answer`] gives the dial up as [`VoiceError::Deaf`] with that address once the hello has stood
//! [`DEAF_AFTER`] with nothing acknowledged, and the caller dials again with that one address, so the helper's
//! connection is made on the address it answers from. A hello that is being acknowledged (a slow helper, a slow
//! path) keeps its whole [`HELLO_TIMEOUT`]; so does a connection whose selected path is the relay.
//!
//! While a hello stands, and when it ends, the connection's counters go to the path log ([`crate::conn_note`]);
//! nothing is formatted while that is off.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use iroh::endpoint::Connection;
use iroh::TransportAddr;

use reach_core::session::RecvPipe;

use super::{read_control, VoiceError, HELLO_TIMEOUT};

/// How long a hello stands with nothing acknowledged before the dial is given up as deaf. The answer itself takes
/// 4 to 30 ms on a local network (the helper's leg: median 14 ms).
pub const DEAF_AFTER: Duration = Duration::from_millis(400);
/// A path slower than a quarter of [`DEAF_AFTER`] gets this many round trips instead.
const DEAF_ROUND_TRIPS: u32 = 4;
/// How often the wait looks at the connection.
const LOOK_EVERY: Duration = Duration::from_millis(100);
/// How often a standing hello says what its connection has carried (the path log).
const NOTE_EVERY: Duration = Duration::from_secs(2);

/// The address a deaf dial was answered from. It is what the caller dials next and nothing else: its `Debug` never
/// prints it, so an error that carries it can be logged.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AnsweredFrom(pub SocketAddr);

impl std::fmt::Debug for AnsweredFrom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AnsweredFrom(<address>)")
    }
}

/// Ack frames received on `conn` so far, on any path.
fn acks(conn: &Connection) -> u64 {
    let rx = conn.stats().frame_rx;
    rx.acks + rx.path_acks
}

/// Whether a hello that has stood `elapsed` on a path of round trip `rtt` is deaf: `acked` acks and `streamed` stream
/// frames came since it was written.
pub(crate) fn is_deaf(elapsed: Duration, rtt: Duration, acked: u64, streamed: u64) -> bool {
    acked == 0 && streamed == 0 && elapsed >= DEAF_AFTER.max(rtt.saturating_mul(DEAF_ROUND_TRIPS))
}

/// The selected path's round trip and remote address, when it is a direct one.
fn selected_direct(conn: &Connection) -> Option<(Duration, SocketAddr)> {
    let paths = conn.paths();
    let path = paths.iter().find(|path| path.is_selected())?;
    match path.remote_addr() {
        TransportAddr::Ip(addr) => Some((path.rtt(), *addr)),
        _ => None,
    }
}

/// The helper's answer to the hello just written on `conn`'s control stream.
pub(super) async fn answer(
    conn: &Connection,
    recv: &mut dyn RecvPipe,
) -> Result<Vec<u8>, VoiceError> {
    let began = Instant::now();
    let acked_before = acks(conn);
    let mut noted = Duration::ZERO;
    let read = tokio::time::timeout(HELLO_TIMEOUT, read_control(recv));
    tokio::pin!(read);
    let answer = loop {
        tokio::select! {
            answer = &mut read => break answer,
            () = tokio::time::sleep(LOOK_EVERY) => {}
        }
        let elapsed = began.elapsed();
        let acked = acks(conn).saturating_sub(acked_before);
        let streamed = conn.stats().frame_rx.stream;
        if let Some((rtt, to)) = selected_direct(conn) {
            if is_deaf(elapsed, rtt, acked, streamed) {
                tracing::info!(
                    target: "reach::voice",
                    "hello deaf ms={} {}",
                    elapsed.as_millis(),
                    crate::conn_note::conn_note(conn)
                );
                return Err(VoiceError::Deaf(AnsweredFrom(to)));
            }
        }
        if elapsed >= noted + NOTE_EVERY {
            noted = elapsed;
            tracing::info!(
                target: "reach::voice",
                "hello standing ms={} {}",
                elapsed.as_millis(),
                crate::conn_note::conn_note(conn)
            );
        }
    };
    tracing::info!(
        target: "reach::voice",
        "hello {} ms={} {}",
        if matches!(answer, Ok(Ok(Some(_)))) {
            "answered"
        } else {
            "unanswered"
        },
        began.elapsed().as_millis(),
        crate::conn_note::conn_note(conn)
    );
    answer
        .map_err(|_| VoiceError::Protocol("no answer to the hello"))??
        .ok_or(VoiceError::Protocol("no answer to the hello"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: fn(u64) -> Duration = Duration::from_millis;

    #[test]
    fn a_hello_nobody_acknowledged_is_deaf_after_the_wait_and_never_before() {
        assert!(!is_deaf(MS(399), MS(10), 0, 0));
        assert!(is_deaf(MS(400), MS(10), 0, 0));
        // The device's lost dial: a 117 ms handshake, then nothing.
        assert!(!is_deaf(MS(460), MS(117), 0, 0));
        assert!(is_deaf(MS(468), MS(117), 0, 0));
    }

    #[test]
    fn a_deaf_dials_error_never_prints_the_address() {
        let err = VoiceError::Deaf(AnsweredFrom("192.0.2.7:7843".parse().unwrap()));
        for text in [format!("{err:?}"), format!("{err}")] {
            assert!(
                !text.contains("192.0.2.7") && !text.contains("7843"),
                "{text}"
            );
        }
    }

    #[test]
    fn a_hello_that_is_being_acknowledged_keeps_its_whole_wait() {
        // A slow helper (its gateway dial) acknowledges the hello long before it answers it.
        assert!(!is_deaf(MS(9_000), MS(10), 1, 0));
        assert!(!is_deaf(MS(9_000), MS(10), 0, 1));
    }
}
