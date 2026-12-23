//! The hellos a door is waiting on, by source address.
//!
//! A door holds a few dozen hellos at once, and a passkey's hello may take a minute. Counted only in all, one sender
//! with that many knocks keeps every newcomer out. [`Seats`] counts them by source address as well: a source holds at
//! most `per_source` seats, and its next arrival takes the place of its own oldest, whose closer the door is handed
//! back to end that hello. So a sender crowds only itself, and a client behind the same address still gets in.
//!
//! A hello that came through a relay is counted by its flow instead ([`Source::flow`]): every relayed flow reaches the
//! door from this machine's own address, so only the port tells them apart. The relay bounds how many flows one sender
//! has, and a flow that ends takes its hellos with it ([`Seats::clear`]).
//!
//! Runtime-free: a door keeps what it needs to end a hello (a connection handle) as the seat's closer, and drops the
//! [`Seat`] when the hello is over, however it ends.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use crate::door_relay::plain;

/// How many hellos one source address may have in flight at a door, by default.
pub const PER_SOURCE: usize = 4;

/// Who a hello counts against. Its `Debug` says which kind, never the address.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Source {
    /// A client that dialed the door: its IP address, whatever its port.
    Address(IpAddr),
    /// A relayed flow: the local address it reaches the door from, port and all.
    Flow(SocketAddr),
}

impl Source {
    pub fn flow(local: &SocketAddr) -> Source {
        Source::Flow(plain(local))
    }
}

impl From<IpAddr> for Source {
    fn from(ip: IpAddr) -> Source {
        Source::Address(ip.to_canonical())
    }
}

impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Source::Address(_) => "Source(address)",
            Source::Flow(_) => "Source(flow)",
        })
    }
}

/// The pending hellos of each source, each with what ends it. Its `Debug` counts sources, never names one.
pub struct Seats<T> {
    per_source: usize,
    state: Mutex<State<T>>,
}

struct State<T> {
    next: u64,
    by_source: HashMap<Source, VecDeque<(u64, T)>>,
}

/// One pending hello's seat. Dropping it gives the seat up.
pub struct Seat<T> {
    seats: Arc<Seats<T>>,
    source: Source,
    id: u64,
}

impl<T> Seats<T> {
    /// Seats for at most `per_source` hellos from one source address (at least one).
    pub fn new(per_source: usize) -> Arc<Self> {
        Arc::new(Seats {
            per_source: per_source.max(1),
            state: Mutex::new(State {
                next: 0,
                by_source: HashMap::new(),
            }),
        })
    }

    /// Seat a hello from `source`, ended by `closer`. When the source already holds its share, its oldest hello
    /// gives up its seat and its closer is returned: the caller ends that hello.
    pub fn take(self: &Arc<Self>, source: impl Into<Source>, closer: T) -> (Seat<T>, Option<T>) {
        let source = source.into();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let id = state.next;
        state.next = state.next.wrapping_add(1);
        let held = state.by_source.entry(source).or_default();
        let displaced = if held.len() >= self.per_source {
            held.pop_front().map(|(_, closer)| closer)
        } else {
            None
        };
        held.push_back((id, closer));
        let seat = Seat {
            seats: Arc::clone(self),
            source,
            id,
        };
        (seat, displaced)
    }

    /// `source` is gone: every seat it holds is given up, and their closers returned. The caller ends those hellos.
    pub fn clear(&self, source: impl Into<Source>) -> Vec<T> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_source
            .remove(&source.into())
            .map(|held| held.into_iter().map(|(_, closer)| closer).collect())
            .unwrap_or_default()
    }

    /// How many hellos from `source` hold a seat.
    pub fn held(&self, source: impl Into<Source>) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_source
            .get(&source.into())
            .map_or(0, VecDeque::len)
    }

    /// How many sources hold a seat. Never an address.
    pub fn sources(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_source
            .len()
    }
}

impl<T> std::fmt::Debug for Seats<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Seats({} source(s))", self.sources())
    }
}

impl<T> std::fmt::Debug for Seat<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Seat({})", self.id)
    }
}

impl<T> Drop for Seat<T> {
    fn drop(&mut self) {
        let mut state = self
            .seats
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(held) = state.by_source.get_mut(&self.source) {
            held.retain(|(id, _)| *id != self.id);
            if held.is_empty() {
                state.by_source.remove(&self.source);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([198, 51, 100, last])
    }

    #[test]
    fn a_source_holds_its_share_and_its_next_arrival_ends_its_oldest() {
        let seats = Seats::new(2);
        let (first, none) = seats.take(ip(1), "first");
        assert!(none.is_none());
        let (_second, none) = seats.take(ip(1), "second");
        assert!(none.is_none());
        let (_third, displaced) = seats.take(ip(1), "third");
        assert_eq!(displaced, Some("first"));
        assert_eq!(seats.held(ip(1)), 2);
        // Another source is not touched.
        let (_other, none) = seats.take(ip(2), "other");
        assert!(none.is_none());
        assert_eq!(seats.held(ip(2)), 1);
        // The displaced hello's own seat, dropped late, takes nothing from the others.
        drop(first);
        assert_eq!(seats.held(ip(1)), 2);
        assert_eq!(format!("{seats:?}"), "Seats(2 source(s))");
    }

    #[test]
    fn a_hello_that_ends_gives_its_seat_up_and_an_empty_source_is_forgotten() {
        let seats = Seats::new(PER_SOURCE);
        let taken: Vec<_> = (0..PER_SOURCE).map(|n| seats.take(ip(3), n).0).collect();
        assert_eq!(seats.held(ip(3)), PER_SOURCE);
        drop(taken);
        assert_eq!(seats.held(ip(3)), 0);
        assert_eq!(seats.sources(), 0);
    }

    /// Every relayed flow comes from this machine's own address: one flow's share is not another's, nor that of a
    /// client on this machine. A flow that ends gives all its seats up at once.
    #[test]
    fn a_relayed_flow_is_a_source_of_its_own_and_its_end_clears_it() {
        let seats = Seats::new(2);
        let at = |port: u16| Source::flow(&SocketAddr::from(([127, 0, 0, 1], port)));
        let (first, none) = seats.take(at(40_001), 1);
        assert!(none.is_none());
        let (_second, none) = seats.take(at(40_001), 2);
        assert!(none.is_none());
        let (_other, none) = seats.take(at(40_002), 3);
        assert!(none.is_none());
        let (_here, none) = seats.take(IpAddr::from([127, 0, 0, 1]), 4);
        assert!(none.is_none());
        let (_third, displaced) = seats.take(at(40_001), 5);
        assert_eq!(displaced, Some(1));
        // The same flow, as a door on an IPv6 socket sees it.
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:40001".parse().unwrap();
        assert_eq!(seats.clear(Source::flow(&mapped)), [2, 5]);
        assert_eq!(seats.held(at(40_001)), 0);
        assert_eq!((seats.held(at(40_002)), seats.sources()), (1, 2));
        // A seat of the ended flow, dropped late, takes nothing from its next holder.
        let (_again, none) = seats.take(at(40_001), 6);
        assert!(none.is_none());
        drop(first);
        assert_eq!(seats.held(at(40_001)), 1);
        assert_eq!(format!("{:?}", at(40_001)), "Source(flow)");
    }

    #[test]
    fn a_mapped_address_is_its_ipv4_source() {
        let seats = Seats::new(1);
        let mapped: IpAddr = "::ffff:198.51.100.4".parse().unwrap();
        let (_seat, none) = seats.take(mapped, 1);
        assert!(none.is_none());
        let (_seat, displaced) = seats.take(ip(4), 2);
        assert_eq!(displaced, Some(1));
    }
}
