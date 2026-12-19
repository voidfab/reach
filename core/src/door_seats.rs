//! The hellos a door is waiting on, by source address.
//!
//! A door holds a few dozen hellos at once, and a passkey's hello may take a minute. Counted only in all, one sender
//! with that many knocks keeps every newcomer out. [`Seats`] counts them by source address as well: a source holds at
//! most `per_source` seats, and its next arrival takes the place of its own oldest, whose closer the door is handed
//! back to end that hello. So a sender crowds only itself, and a client behind the same address still gets in.
//!
//! Runtime-free: a door keeps what it needs to end a hello (a connection handle) as the seat's closer, and drops the
//! [`Seat`] when the hello is over, however it ends.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

/// How many hellos one source address may have in flight at a door, by default.
pub const PER_SOURCE: usize = 4;

/// The pending hellos of each source address, each with what ends it. Its `Debug` counts sources, never names one.
pub struct Seats<T> {
    per_source: usize,
    state: Mutex<State<T>>,
}

struct State<T> {
    next: u64,
    by_source: HashMap<IpAddr, VecDeque<(u64, T)>>,
}

/// One pending hello's seat. Dropping it gives the seat up.
pub struct Seat<T> {
    seats: Arc<Seats<T>>,
    source: IpAddr,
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
    pub fn take(self: &Arc<Self>, source: IpAddr, closer: T) -> (Seat<T>, Option<T>) {
        let source = source.to_canonical();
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

    /// How many hellos from `source` hold a seat.
    pub fn held(&self, source: IpAddr) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_source
            .get(&source.to_canonical())
            .map_or(0, VecDeque::len)
    }

    /// How many source addresses hold a seat. Never an address.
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
