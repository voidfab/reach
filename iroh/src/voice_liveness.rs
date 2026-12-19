//! The bridge's watch on a voice connection that went silent.
//!
//! A phone that iOS kills sends no goodbye, so its QUIC connection lives on in the helper until QUIC's idle timeout
//! (30 s), and the gateway socket the bridge holds for it keeps the phone's gateway owner Attached that long. A live
//! peer is never silent for long: iroh sends a keep-alive every 5 s on the connection and on each path, and answers
//! the helper's own keep-alives, so a received-datagram count that stands still for [`SILENT_AFTER`] (two keep-alive
//! rounds and a margin) means the peer is gone. The bridge then ends the session and closes the gateway socket, so
//! the gateway's teardown frees the owner at about 12 s instead of 30 s. A redial over `vulpine/voice/1` is faster
//! still (the owner seat ends the older session at once, [`super::owners`]); this covers a phone that does not redial
//! there (it fell back to `vulpine/ws/1` or the ssh route, or stays dead).
//!
//! Pure: the caller reads the connection's count every [`LISTEN_EVERY`] and feeds it with the clock.

use std::time::{Duration, Instant};

/// How long a voice connection may carry nothing before the bridge ends its session.
pub const SILENT_AFTER: Duration = Duration::from_secs(12);
/// How often the bridge reads the connection's received-datagram count.
pub const LISTEN_EVERY: Duration = Duration::from_secs(1);

/// The last count seen and when it last moved.
#[derive(Debug, Clone, Copy)]
pub struct Liveness {
    seen: u64,
    heard_at: Instant,
}

impl Liveness {
    /// Start watching with the connection's count as it is `now`.
    pub fn new(seen: u64, now: Instant) -> Self {
        Liveness {
            seen,
            heard_at: now,
        }
    }

    /// Feed the connection's received-datagram count; true once it has not moved for [`SILENT_AFTER`].
    pub fn silent(&mut self, seen: u64, now: Instant) -> bool {
        if seen != self.seen {
            self.seen = seen;
            self.heard_at = now;
            return false;
        }
        now.saturating_duration_since(self.heard_at) >= SILENT_AFTER
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_count_that_moves_is_never_silent_and_one_that_stands_still_is_after_the_bound() {
        let t0 = Instant::now();
        let mut live = Liveness::new(7, t0);
        assert!(!live.silent(7, t0 + SILENT_AFTER - Duration::from_millis(1)));
        assert!(
            !live.silent(8, t0 + SILENT_AFTER),
            "a packet arrived: heard again"
        );
        assert!(!live.silent(8, t0 + SILENT_AFTER * 2 - Duration::from_millis(1)));
        assert!(
            live.silent(8, t0 + SILENT_AFTER * 2),
            "nothing for the bound since"
        );
    }

    #[test]
    fn a_clock_read_before_the_start_is_not_silent() {
        let t0 = Instant::now() + Duration::from_secs(1);
        let mut live = Liveness::new(0, t0);
        assert!(!live.silent(0, t0 - Duration::from_millis(500)));
    }
}
