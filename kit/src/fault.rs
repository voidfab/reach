//! The fault model: what a bad link does to each packet, decided from one seed.
//!
//! A [`Profile`] says how bad the link is: loss, duplicates, reordering, delay and jitter, a rate limit and
//! outages. A [`Link`] is one direction of it. For every packet a carrier is about to send it asks
//! [`Link::fate`], and does what the answer says: drop it, or deliver it (once or twice) after a wait. The same
//! seed and the same packets give the same answers, so a failure under faults can be run again.
//!
//! The model is only arithmetic: it has no clock, no timer and no network. The carrier that applies it supplies the
//! time a packet was sent and does the waiting.
//!
//! - A carrier below the session (under QUIC, say) applies all of it. Loss there is what a real network does: the
//!   transport above resends its streams and loses its datagrams.
//! - [`Lossy`] applies what needs no timer to the datagrams of any [`Session`]: loss, duplicates, outages, and
//!   reordering as a swap with the next datagram. A protocol test over the in-memory carrier uses it.
//!
//! Each packet draws the same four random numbers whatever the profile, so turning one knob never changes which
//! packets another knob picks.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use reach_core::path::{OpenError, PathReport};
use reach_core::session::{
    BoxFuture, Bytes, Caps, DatagramError, Ended, Pipe, RecvPipe, SendPipe, Session,
};
use reach_core::PeerId;

/// One in this many: the unit of every chance in a [`Profile`].
pub const MILLION: u32 = 1_000_000;

/// A stretch of time in which every packet sent is lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outage {
    /// When it starts, counted from the link's start.
    pub from: Duration,
    pub len: Duration,
}

/// A rate limit: packets leave one after another at `bytes_per_sec`, and one that would wait longer than `queue`
/// is lost, as a full router queue drops it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    pub bytes_per_sec: u32,
    pub queue: Duration,
}

/// How bad a link is. The default is a perfect link.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Profile {
    pub seed: u64,
    /// Packets lost, in parts per million.
    pub loss_ppm: u32,
    /// Packets delivered twice, in parts per million.
    pub duplicate_ppm: u32,
    /// Packets held back by `reorder_by`, in parts per million, so that later ones overtake them.
    pub reorder_ppm: u32,
    pub reorder_by: Duration,
    /// Every packet's wait.
    pub delay: Duration,
    /// Up to this much more wait, different for each packet.
    pub jitter: Duration,
    pub rate: Option<Rate>,
    pub outages: Vec<Outage>,
}

impl Profile {
    /// A link that loses `percent` of its packets and does nothing else.
    pub fn lossy(seed: u64, percent: f64) -> Profile {
        Profile {
            seed,
            loss_ppm: ppm(percent),
            ..Profile::default()
        }
    }

    /// One direction of this link. `direction` tells the directions apart (0 up, 1 down, by convention): each has
    /// its own random sequence from the one seed.
    pub fn link(&self, direction: u64) -> Link {
        Link {
            profile: self.clone(),
            // An odd multiplier keeps two directions of one seed, and one direction of two seeds, apart.
            state: self.seed
                ^ direction
                    .wrapping_add(1)
                    .wrapping_mul(0x9E37_79B9_7F4A_7C15),
            free_at: Duration::ZERO,
            counts: Counts::default(),
        }
    }
}

/// `percent` as parts per million, held between 0 and 100 percent.
pub fn ppm(percent: f64) -> u32 {
    (percent.clamp(0.0, 100.0) * f64::from(MILLION) / 100.0).round() as u32
}

/// Why a packet was lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// The link's random loss.
    Loss,
    /// It was sent during an outage.
    Outage,
    /// The rate limit's queue was full.
    Rate,
}

/// What happens to one packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    Lost(Why),
    /// It is delivered `copies` times (1 or 2), `after` it was sent. `late` says the link held it back on purpose
    /// (the reorder knob), so that packets sent after it overtake it.
    Arrives {
        after: Duration,
        copies: u8,
        late: bool,
    },
}

/// What a link has done so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Counts {
    pub sent: u64,
    pub lost: u64,
    pub lost_in_outage: u64,
    pub lost_to_rate: u64,
    pub duplicated: u64,
    pub reordered: u64,
}

impl Counts {
    /// Packets that were delivered at least once.
    pub fn arrived(&self) -> u64 {
        self.sent - self.lost - self.lost_in_outage - self.lost_to_rate
    }
}

/// One direction of a link under a [`Profile`].
#[derive(Debug, Clone)]
pub struct Link {
    profile: Profile,
    state: u64,
    /// When the rate limit has sent everything queued so far.
    free_at: Duration,
    counts: Counts,
}

impl Link {
    /// splitmix64: small, fast, and the same on every machine.
    fn draw(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// The fate of a packet of `len` bytes sent `at` this long after the link's start.
    pub fn fate(&mut self, at: Duration, len: usize) -> Fate {
        // Always four draws, in this order, so the knobs are independent of each other.
        let (lose, twice, behind, shake) = (self.draw(), self.draw(), self.draw(), self.draw());
        let chance = |draw: u64, ppm: u32| draw % u64::from(MILLION) < u64::from(ppm);
        self.counts.sent += 1;
        let out =
            |outage: &Outage| at >= outage.from && at < outage.from.saturating_add(outage.len);
        if self.profile.outages.iter().any(out) {
            self.counts.lost_in_outage += 1;
            return Fate::Lost(Why::Outage);
        }
        if chance(lose, self.profile.loss_ppm) {
            self.counts.lost += 1;
            return Fate::Lost(Why::Loss);
        }
        let mut after = self.profile.delay;
        if let Some(rate) = self.profile.rate {
            let leaves = self.free_at.max(at);
            let queued = leaves - at;
            if queued > rate.queue {
                self.counts.lost_to_rate += 1;
                return Fate::Lost(Why::Rate);
            }
            let on_the_wire =
                Duration::try_from_secs_f64(len as f64 / f64::from(rate.bytes_per_sec.max(1)))
                    .unwrap_or(Duration::MAX);
            self.free_at = leaves.saturating_add(on_the_wire);
            after = after.saturating_add(queued).saturating_add(on_the_wire);
        }
        let jitter = self.profile.jitter.as_nanos().min(u128::from(u64::MAX));
        if jitter > 0 {
            let extra = (u128::from(shake) % (jitter + 1)) as u64;
            after = after.saturating_add(Duration::from_nanos(extra));
        }
        let late = chance(behind, self.profile.reorder_ppm);
        if late {
            self.counts.reordered += 1;
            after = after.saturating_add(self.profile.reorder_by);
        }
        let copies = if chance(twice, self.profile.duplicate_ppm) {
            self.counts.duplicated += 1;
            2
        } else {
            1
        };
        Fate::Arrives {
            after,
            copies,
            late,
        }
    }

    pub fn counts(&self) -> Counts {
        self.counts
    }

    /// Add an outage to a link in use: a test that cuts the link at a moment it picks (mid-reply, say) rather than
    /// at a time fixed beforehand.
    pub fn add_outage(&mut self, outage: Outage) {
        self.profile.outages.push(outage);
    }
}

struct Sending {
    link: Link,
    /// A datagram held back, to go out behind the next one.
    held: Option<Bytes>,
}

/// A session whose datagrams this end sends through a [`Link`]: loss, outages and duplicates, and a datagram the
/// link reorders goes out behind the next one sent. There is no timer here, so delay, jitter and the rate limit's
/// waiting are not applied (the rate limit still drops), and a reordered datagram with none sent after it never
/// leaves. Streams, and the datagrams this end receives, are the inner session's untouched. Wrap both ends for
/// faults both ways.
pub struct Lossy {
    inner: Box<dyn Session>,
    started: Instant,
    sending: Mutex<Sending>,
}

impl Lossy {
    pub fn new(inner: Box<dyn Session>, link: Link) -> Lossy {
        Lossy {
            inner,
            started: Instant::now(),
            sending: Mutex::new(Sending { link, held: None }),
        }
    }

    /// What the link has done to this end's datagrams so far.
    pub fn counts(&self) -> Counts {
        let sending = self.sending.lock().unwrap_or_else(PoisonError::into_inner);
        sending.link.counts()
    }
}

impl Session for Lossy {
    fn peer(&self) -> PeerId {
        self.inner.peer()
    }

    fn alpn(&self) -> &[u8] {
        self.inner.alpn()
    }

    fn caps(&self) -> Caps {
        self.inner.caps()
    }

    fn open_bi(&self) -> BoxFuture<'_, Result<Pipe, OpenError>> {
        self.inner.open_bi()
    }

    fn accept_bi(&self) -> BoxFuture<'_, Result<Pipe, Ended>> {
        self.inner.accept_bi()
    }

    fn open_uni(&self) -> BoxFuture<'_, Result<Box<dyn SendPipe>, OpenError>> {
        self.inner.open_uni()
    }

    fn accept_uni(&self) -> BoxFuture<'_, Result<Box<dyn RecvPipe>, Ended>> {
        self.inner.accept_uni()
    }

    fn send_datagram(&self, bytes: Bytes) -> Result<(), DatagramError> {
        // The carrier's own refusals come first: a lost datagram must not hide that it was too large to send.
        let max = self
            .inner
            .caps()
            .datagram_max
            .ok_or(DatagramError::Unsupported)?;
        if bytes.len() > max {
            return Err(DatagramError::TooLarge);
        }
        if self.inner.ended().is_some() {
            return Err(DatagramError::Closed);
        }
        let mut sending = self.sending.lock().unwrap_or_else(PoisonError::into_inner);
        match sending.link.fate(self.started.elapsed(), bytes.len()) {
            Fate::Lost(_) => Ok(()),
            Fate::Arrives { copies, late, .. } => {
                if late && sending.held.is_none() {
                    sending.held = Some(bytes);
                    return Ok(());
                }
                for _ in 0..copies {
                    self.inner.send_datagram(bytes.clone())?;
                }
                match sending.held.take() {
                    Some(held) => self.inner.send_datagram(held),
                    None => Ok(()),
                }
            }
        }
    }

    fn recv_datagram(&self) -> BoxFuture<'_, Result<Bytes, Ended>> {
        self.inner.recv_datagram()
    }

    fn path(&self) -> PathReport {
        self.inner.path()
    }

    fn heard(&self) -> Option<u64> {
        self.inner.heard()
    }

    fn close(&self, code: u32, reason: &[u8]) {
        self.inner.close(code, reason);
    }

    fn ended(&self) -> Option<Ended> {
        self.inner.ended()
    }

    fn closed(&self) -> BoxFuture<'_, Ended> {
        self.inner.closed()
    }
}
