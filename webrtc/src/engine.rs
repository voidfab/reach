//! The packet loop: one UDP socket, any number of connections, each a sans-IO `str0m::Rtc` this task drives.
//!
//! str0m opens no socket and names no runtime, and it has one rule: every change to an `Rtc` is followed by
//! draining its output before the next change. So one task owns every `Rtc` of a socket and nothing else touches
//! them. A session's owner reaches its connection only through its [`Link`]: it queues frames and datagrams there
//! and wakes this task.
//!
//! A panic inside the stack while it handles one connection's packet ends that connection, never the socket.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;
use std::time::{Duration, Instant};

use reach_core::close;
use reach_core::door_rtc::{
    self, Frame, DATAGRAMS_CHANNEL, DATAGRAMS_LABEL, STREAMS_CHANNEL, STREAMS_LABEL,
};
use reach_core::session::Ended;
use str0m::channel::{ChannelConfig, ChannelId, Reliability};
use str0m::config::{DtlsCert, Fingerprint};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, IceCreds, Input, Output, Rtc, RtcConfig};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Notify};

use crate::crypto;
use crate::mux::{Link, Out};

/// How long a closed connection is given to hand its last frame to the far side before its DTLS is closed.
const LINGER: Duration = Duration::from_secs(1);
/// How long after it ended a connection is dropped whatever its state.
const GONE: Duration = Duration::from_secs(3);
/// The longest the loop sleeps with nothing due.
const IDLE: Duration = Duration::from_secs(5);
/// How many packets are read in one turn before the loop looks at its timers again.
const BURST: usize = 64;

fn lost(why: &str) -> Ended {
    Ended {
        code: None,
        reason: why.to_string(),
    }
}

/// The socket and the address str0m is told every packet arrived on.
///
/// The socket listens on every interface and the system picks the source of what it sends, so one nominal local
/// address per family stands for all of them: the far side learns where the door is from its own packets.
pub(crate) struct Io {
    socket: UdpSocket,
    /// The socket is IPv6 and carries IPv4 as mapped addresses.
    mapped: bool,
    port: u16,
}

impl Io {
    pub fn new(socket: UdpSocket) -> std::io::Result<Io> {
        let local = socket.local_addr()?;
        Ok(Io {
            socket,
            mapped: local.is_ipv6(),
            port: local.port(),
        })
    }

    /// The local address a packet from (or a connection to) `far` is said to be on.
    pub fn nominal(&self, far: SocketAddr) -> SocketAddr {
        match far {
            SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::LOCALHOST, self.port)),
            SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::LOCALHOST, self.port)),
        }
    }

    fn send(&self, bytes: &[u8], to: SocketAddr) {
        let to = match to.ip() {
            IpAddr::V4(v4) if self.mapped => SocketAddr::from((v4.to_ipv6_mapped(), to.port())),
            _ => to,
        };
        // A full socket buffer loses the packet, as a network would: DTLS and SCTP resend what must arrive.
        let _sent = self.socket.try_send_to(bytes, to);
    }
}

fn channel(label: &str, id: u16, reliable: bool) -> ChannelConfig {
    ChannelConfig {
        label: label.to_string(),
        ordered: reliable,
        reliability: if reliable {
            Reliability::Reliable
        } else {
            Reliability::MaxRetransmits { retransmits: 0 }
        },
        negotiated: Some(id),
        protocol: String::new(),
    }
}

/// One connection: its `Rtc` and the link its owner holds.
pub(crate) struct Conn {
    rtc: Rtc,
    link: Arc<Link>,
    queued: mpsc::UnboundedReceiver<Out>,
    /// A frame SCTP had no room for yet.
    pending: Option<Out>,
    streams: ChannelId,
    datagrams: ChannelId,
    open: [bool; 2],
    /// A client's pins: the door's certificate must be one of them. None at the door, which proves its client by
    /// the hello and takes any certificate.
    pins: Option<Vec<[u8; 32]>>,
    /// When this end first saw the session over.
    ended: Option<Instant>,
    /// When the session's close frame was handed to SCTP.
    closing: Option<Instant>,
    /// The DTLS close was started.
    shut: bool,
    /// When str0m next wants a timeout.
    next: Instant,
}

/// A connection the loop drops tells whoever holds its link.
impl Drop for Conn {
    fn drop(&mut self) {
        self.link.end(lost("lost"));
    }
}

impl Conn {
    fn new(
        mut rtc: Rtc,
        link: Arc<Link>,
        queued: mpsc::UnboundedReceiver<Out>,
        client: bool,
        pins: Option<Vec<[u8; 32]>>,
        now: Instant,
    ) -> Option<Conn> {
        let mut api = rtc.direct_api();
        api.set_ice_controlling(client);
        api.start_dtls(client).ok()?;
        api.start_sctp(client);
        let streams = api.create_data_channel(channel(STREAMS_LABEL, STREAMS_CHANNEL, true));
        let datagrams = api.create_data_channel(channel(DATAGRAMS_LABEL, DATAGRAMS_CHANNEL, false));
        Some(Conn {
            rtc,
            link,
            queued,
            pending: None,
            streams,
            datagrams,
            open: [false; 2],
            pins,
            ended: None,
            closing: None,
            shut: false,
            next: now,
        })
    }

    /// The door's end of a connection a first check from `ufrag` asked for.
    pub fn door(
        cert: &DtlsCert,
        local: SocketAddr,
        ufrag: &str,
        link: Arc<Link>,
        queued: mpsc::UnboundedReceiver<Out>,
        now: Instant,
    ) -> Option<Conn> {
        let mut rtc = RtcConfig::new()
            .set_crypto_provider(Arc::new(crypto::provider()))
            .set_dtls_cert(cert.clone())
            .set_ice_lite(true)
            .set_local_ice_credentials(IceCreds {
                ufrag: door_rtc::ICE_UFRAG.to_string(),
                pass: door_rtc::ICE_PWD.to_string(),
            })
            // The door proves its client by the door hello, never by a certificate: any certificate is taken.
            .set_fingerprint_verification(false)
            .build(now);
        rtc.add_local_candidate(Candidate::host(local, "udp").ok()?)?;
        let mut api = rtc.direct_api();
        // An ICE-lite end sends no check of its own, so the client's password is never used. Its name is what
        // its checks carry, and what tells this connection's checks from another's.
        api.set_remote_ice_credentials(IceCreds {
            ufrag: ufrag.to_string(),
            pass: door_rtc::ICE_PWD.to_string(),
        });
        api.set_remote_fingerprint(Fingerprint {
            hash_func: "sha-256".to_string(),
            bytes: vec![0; 32],
        });
        Conn::new(rtc, link, queued, false, None, now)
    }

    /// A client's end of a connection to the door at `door`, trusted by `pins`.
    #[allow(clippy::too_many_arguments)]
    pub fn client(
        cert: DtlsCert,
        creds: IceCreds,
        local: SocketAddr,
        door: SocketAddr,
        pins: Vec<[u8; 32]>,
        link: Arc<Link>,
        queued: mpsc::UnboundedReceiver<Out>,
        now: Instant,
    ) -> Option<Conn> {
        let mut rtc = RtcConfig::new()
            .set_crypto_provider(Arc::new(crypto::provider()))
            .set_dtls_cert(cert)
            .set_local_ice_credentials(creds)
            // More than one certificate may be pinned (the one served and the next), and the stack compares
            // against one: the certificate is checked here instead, once the handshake shows it ([`Conn::pinned`]).
            .set_fingerprint_verification(false)
            .build(now);
        rtc.add_local_candidate(Candidate::host(local, "udp").ok()?)?;
        rtc.add_remote_candidate(Candidate::host(door, "udp").ok()?);
        let mut api = rtc.direct_api();
        api.set_remote_ice_credentials(IceCreds {
            ufrag: door_rtc::ICE_UFRAG.to_string(),
            pass: door_rtc::ICE_PWD.to_string(),
        });
        api.set_remote_fingerprint(Fingerprint {
            hash_func: "sha-256".to_string(),
            bytes: vec![0; 32],
        });
        Conn::new(rtc, link, queued, true, Some(pins), now)
    }

    fn accepts(&self, input: &Input<'_>) -> bool {
        self.rtc.is_alive() && self.rtc.accepts(input)
    }

    /// The session is over and nothing more is to be said: start the DTLS close.
    fn shutdown(&mut self) {
        if !self.shut {
            self.shut = true;
            if self.rtc.close().is_err() {
                self.rtc.disconnect();
            }
        }
    }

    /// A client's check that the door showed a certificate it pinned. True at the door, which pins nothing.
    fn pinned(&mut self) -> bool {
        let Some(pins) = &self.pins else {
            return true;
        };
        if self.link.fingerprint().is_some() {
            return true;
        }
        let shown = self
            .rtc
            .direct_api()
            .remote_dtls_fingerprint()
            .filter(|shown| shown.hash_func.eq_ignore_ascii_case("sha-256"))
            .and_then(|shown| <[u8; 32]>::try_from(shown.bytes.as_slice()).ok());
        match shown {
            Some(shown) if pins.contains(&shown) => {
                self.link.note_fingerprint(shown);
                true
            }
            _ => {
                self.link.end(lost("the door's certificate is not pinned"));
                self.rtc.disconnect();
                false
            }
        }
    }

    fn on_event(&mut self, event: Event) {
        match event {
            Event::Connected => {
                self.pinned();
            }
            Event::ChannelOpen(id, _) => {
                if id == self.streams {
                    self.open[0] = true;
                } else if id == self.datagrams {
                    self.open[1] = true;
                }
                if self.open == [true; 2] && self.pinned() {
                    self.link.set_ready();
                }
            }
            Event::ChannelData(data) if data.id == self.datagrams => {
                if self.pinned() {
                    self.link.on_datagram(data.data);
                }
            }
            Event::ChannelData(data) if data.id == self.streams => {
                if !self.pinned() {
                    return;
                }
                match Frame::decode(&data.data) {
                    Some(Frame::Close { code, reason }) => {
                        self.link.end(Ended {
                            code: Some(code),
                            reason: reason.to_string(),
                        });
                        self.shutdown();
                    }
                    Some(frame) => {
                        if let Err((code, word)) = self.link.on_frame(frame) {
                            self.link.fail(code, word);
                        }
                    }
                    None => self.link.fail(close::REFUSED, "frame"),
                }
            }
            Event::ChannelClose(_) | Event::Closed => {
                self.link.end(lost("lost"));
                self.shutdown();
            }
            Event::IceConnectionStateChange(IceConnectionState::Disconnected) => {
                self.link.end(lost("lost"));
                self.rtc.disconnect();
            }
            _ => {}
        }
    }

    /// Drain the stack's output. None when the connection is over.
    fn drain(&mut self, io: &Io) -> Option<Instant> {
        loop {
            match self.rtc.poll_output() {
                Ok(Output::Timeout(at)) => {
                    return self.rtc.is_alive().then_some(at);
                }
                Ok(Output::Transmit(out)) => io.send(&out.contents, out.destination),
                Ok(Output::Event(event)) => self.on_event(event),
                Err(_) => {
                    self.link.end(lost("lost"));
                    self.rtc.disconnect();
                    return None;
                }
            }
        }
    }

    /// Hand the stack one queued thing. True when it took something, so its output is drained again.
    fn step(&mut self, now: Instant) -> bool {
        if self.open != [true; 2] || self.shut {
            return false;
        }
        if let Some(at) = self.closing {
            // The close frame is with SCTP. Once it has left (or the wait is over) the DTLS close follows.
            let left = self
                .rtc
                .channel(self.streams)
                .is_none_or(|mut streams| streams.buffered_amount() == 0);
            if left || now.duration_since(at) >= LINGER {
                self.shutdown();
                return true;
            }
            return false;
        }
        if let Some(datagram) = self.link.take_datagram() {
            if let Some(mut datagrams) = self.rtc.channel(self.datagrams) {
                // Not taken (no room) is a lost datagram, which is what a datagram may always be.
                let _taken = datagrams.write(true, &datagram);
            }
            return true;
        }
        let Some(out) = self.pending.take().or_else(|| self.queued.try_recv().ok()) else {
            return false;
        };
        let taken = self
            .rtc
            .channel(self.streams)
            .map(|mut streams| streams.write(true, &out.bytes));
        match taken {
            Some(Ok(true)) => {
                if out.credit {
                    self.link.refund();
                }
                if out.close {
                    self.closing = Some(now);
                }
                true
            }
            Some(Ok(false)) => {
                // No room: it is offered again when the far side's acknowledgements have made some.
                self.pending = Some(out);
                false
            }
            _ => {
                self.link.end(lost("lost"));
                self.rtc.disconnect();
                true
            }
        }
    }

    /// Run the connection until it has nothing to send and nothing to take. False when it is over.
    fn pump(&mut self, io: &Io, now: Instant) -> bool {
        self.link.take_dirty();
        loop {
            let Some(next) = self.drain(io) else {
                return false;
            };
            self.next = next;
            if !self.step(now) {
                break;
            }
        }
        if self.link.ended().is_some() {
            let since = *self.ended.get_or_insert(now);
            // Closed before its channels opened: there is no way to say so, and nothing to wait for.
            let unsaid = self.open != [true; 2];
            if unsaid || now.duration_since(since) >= GONE {
                self.rtc.disconnect();
                return false;
            }
            let wait = if self.closing.is_some() && !self.shut {
                LINGER
            } else {
                GONE
            };
            self.next = self.next.min(since + wait);
        }
        true
    }

    fn feed(&mut self, input: Input<'_>) {
        if self.rtc.handle_input(input).is_err() {
            self.link.end(lost("lost"));
            self.rtc.disconnect();
        }
    }
}

/// Run `work` on one connection. A panic inside the stack ends that connection and no other.
fn guarded(conn: &mut Conn, work: impl FnOnce(&mut Conn) -> bool) -> bool {
    match catch_unwind(AssertUnwindSafe(|| work(conn))) {
        Ok(alive) => alive,
        Err(_) => {
            conn.link.end(lost("lost"));
            false
        }
    }
}

/// What a door does with a packet that belongs to no connection: a first check from a new client makes one.
pub(crate) trait Newcomers: Send + Sync {
    fn arrive(
        &self,
        packet: &[u8],
        from: SocketAddr,
        local: SocketAddr,
        now: Instant,
    ) -> Option<Conn>;
}

/// The loop for one socket. With `door` it runs until it is dropped; without, until its connections are over.
pub(crate) async fn run(
    io: Io,
    mut conns: Vec<Conn>,
    wake: Arc<Notify>,
    door: Option<Arc<dyn Newcomers>>,
) {
    let mut buf = vec![0u8; 2000];
    let now = Instant::now();
    conns.retain_mut(|conn| guarded(conn, |conn| conn.pump(&io, now)));
    loop {
        if door.is_none() && conns.is_empty() {
            return;
        }
        let now = Instant::now();
        let next = conns
            .iter()
            .map(|conn| conn.next)
            .min()
            .map_or(now + IDLE, |next| next.min(now + IDLE));
        tokio::select! {
            biased;
            () = wake.notified() => {
                let now = Instant::now();
                conns.retain_mut(|conn| guarded(conn, |conn| conn.pump(&io, now)));
            }
            got = io.socket.recv_from(&mut buf) => {
                let mut got = got.ok();
                let mut burst = 0;
                while let Some((n, from)) = got {
                    receive(&io, &mut conns, door.as_deref(), &buf[..n], from);
                    burst += 1;
                    got = if burst < BURST {
                        io.socket.try_recv_from(&mut buf).ok()
                    } else {
                        None
                    };
                }
            }
            () = tokio::time::sleep_until(tokio::time::Instant::from_std(next)) => {
                let now = Instant::now();
                conns.retain_mut(|conn| {
                    if conn.next > now {
                        return true;
                    }
                    guarded(conn, |conn| {
                        conn.feed(Input::Timeout(now));
                        conn.pump(&io, now)
                    })
                });
            }
        }
    }
}

fn receive(
    io: &Io,
    conns: &mut Vec<Conn>,
    door: Option<&dyn Newcomers>,
    packet: &[u8],
    from: SocketAddr,
) {
    let now = Instant::now();
    let from = SocketAddr::new(from.ip().to_canonical(), from.port());
    let local = io.nominal(from);
    let Ok(received) = Receive::new(Protocol::Udp, from, local, packet) else {
        return;
    };
    let input = Input::Receive(now, received);
    let at = conns.iter().position(|conn| conn.accepts(&input));
    let at = match (at, door) {
        (Some(at), _) => at,
        (None, Some(door)) => {
            let Some(conn) = door.arrive(packet, from, local, now) else {
                return;
            };
            conns.push(conn);
            let at = conns.len() - 1;
            // What making the connection queued is drained before its first packet goes in.
            if !guarded(&mut conns[at], |conn| conn.pump(io, now)) {
                conns.swap_remove(at);
                return;
            }
            at
        }
        (None, None) => return,
    };
    let alive = guarded(&mut conns[at], |conn| {
        conn.link.note_heard();
        conn.feed(input);
        conn.pump(io, now)
    });
    if !alive {
        conns.swap_remove(at);
    }
}
