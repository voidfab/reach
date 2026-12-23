//! One `vulpine/door/1` session's two sides: what the relay and the gateway's helper both speak.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use reach_core::door_relay::{self as wire, Frame, Kind, Lane};

/// The largest UDP payload read: more than [`wire::PACKET_MAX`], so an oversize packet is seen whole and refused.
pub const READ: usize = 2048;

/// One session's sending side.
pub struct Leg {
    conn: Connection,
    control: tokio::sync::Mutex<SendStream>,
    /// Packets sent as datagrams, sent on the stream, and refused as larger than any path carries.
    lanes: [AtomicU64; 3],
}

impl Leg {
    pub fn new(conn: Connection, control: SendStream) -> Arc<Leg> {
        Arc::new(Leg {
            conn,
            control: tokio::sync::Mutex::new(control),
            lanes: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
        })
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Packets sent so far: as datagrams, on the stream, refused as too large.
    pub fn lanes(&self) -> [u64; 3] {
        [0, 1, 2].map(|lane| self.lanes[lane].load(Ordering::Relaxed))
    }

    async fn write(&self, bytes: &[u8]) -> bool {
        self.control.lock().await.write_all(bytes).await.is_ok()
    }

    /// Write one control frame. False when the session is over.
    pub async fn frame(&self, frame: &Frame) -> bool {
        match frame.encode() {
            Some(bytes) => self.write(&bytes).await,
            None => false,
        }
    }

    /// Send one of `flow`'s packets by the contract's rule: a datagram when it fits, the control stream when not.
    pub async fn carry(&self, flow: u32, packet: &[u8]) {
        if !self.datagram(flow, packet) {
            self.stream(flow, packet).await;
        }
    }

    /// The part of [`Leg::carry`] that never waits: `packet` is sent as a datagram, or refused as too large. False
    /// when it has to go on the control stream, and nothing was done with it.
    pub fn datagram(&self, flow: u32, packet: &[u8]) -> bool {
        match wire::lane(packet.len(), self.conn.max_datagram_size()) {
            // A datagram the session cannot take after all (its size just shrank, it is closing) is a lost packet.
            Lane::Datagram => {
                self.lanes[0].fetch_add(1, Ordering::Relaxed);
                let _lost = self
                    .conn
                    .send_datagram(Bytes::from(wire::datagram(flow, packet)));
            }
            Lane::Stream => return false,
            Lane::Drop => {
                self.lanes[2].fetch_add(1, Ordering::Relaxed);
            }
        }
        true
    }

    /// Send one of `flow`'s packets on the control stream. False when the session is over.
    pub async fn stream(&self, flow: u32, packet: &[u8]) -> bool {
        self.lanes[1].fetch_add(1, Ordering::Relaxed);
        let frame = Frame::Packet {
            flow,
            bytes: packet.to_vec(),
        };
        self.frame(&frame).await
    }

    /// Open `flow` and send its first packet behind the open in one write, so the far side never meets a packet of
    /// a flow it has not heard of.
    pub async fn open(&self, flow: u32, kind: Kind, first: &[u8]) -> bool {
        let open = Frame::Open { flow, kind }.encode();
        let packet = Frame::Packet {
            flow,
            bytes: first.to_vec(),
        }
        .encode();
        let (Some(mut bytes), Some(packet)) = (open, packet) else {
            return false;
        };
        bytes.extend_from_slice(&packet);
        self.lanes[1].fetch_add(1, Ordering::Relaxed);
        self.write(&bytes).await
    }
}

/// One session's receiving side: frames from the control stream, and datagrams as packet frames.
pub struct Reader {
    conn: Connection,
    control: RecvStream,
    held: Vec<u8>,
}

impl Reader {
    pub fn new(conn: Connection, control: RecvStream) -> Reader {
        Reader {
            conn,
            control,
            held: Vec::new(),
        }
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    /// The next frame; None when the session ended or sent bytes that are no frame. Cancel-safe: a frame half read
    /// stays held.
    pub async fn next(&mut self) -> Option<Frame> {
        loop {
            match Frame::take(&self.held) {
                Ok(Some((frame, used))) => {
                    self.held.drain(..used);
                    return Some(frame);
                }
                Ok(None) => {}
                Err(_) => return None,
            }
            let mut buf = [0u8; READ];
            tokio::select! {
                read = self.control.read(&mut buf) => match read {
                    Ok(Some(n)) => self.held.extend_from_slice(&buf[..n]),
                    _ => return None,
                },
                datagram = self.conn.read_datagram() => match datagram {
                    // A datagram too short to hold a packet is skipped: it is no frame boundary to lose.
                    Ok(whole) => if let Some((flow, packet)) = wire::split(&whole) {
                        return Some(Frame::Packet { flow, bytes: packet.to_vec() });
                    },
                    Err(_) => return None,
                },
            }
        }
    }
}

/// When something last happened, readable from two tasks.
pub struct Stamp {
    base: Instant,
    at_ms: AtomicU64,
}

impl Stamp {
    pub fn now() -> Stamp {
        Stamp {
            base: Instant::now(),
            at_ms: AtomicU64::new(0),
        }
    }

    fn ms(&self) -> u64 {
        u64::try_from(self.base.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    pub fn touch(&self) {
        self.at_ms.store(self.ms(), Ordering::Relaxed);
    }

    pub fn idle_ms(&self) -> u64 {
        self.ms().saturating_sub(self.at_ms.load(Ordering::Relaxed))
    }
}
