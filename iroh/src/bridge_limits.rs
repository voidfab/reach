//! The byte bridges' own limits. Before these the porter set none: how many streams a
//! connection might have served at once was the carrier's default of 100, a stream that never named its service
//! was held open, and a connect to a target had only the system's wait.
//!
//! **Streams served at once for one key**, by rider, over all that key's connections (an earlier rule
//! counted them for each connection). A stream over the number is not refused: the porter serves it when one being
//! served ends. A connection that arrives while its key is at the number is closed with the limit code. The count
//! is the accept loop's own ([`PerKey`]), since the carrier does not take back stream credit it granted at the
//! handshake. What is bounded is open files: a served stream holds a loopback socket or a child's pipes, and a
//! connection holds none.
//!
//! **No idle cut.** A stream that is open and carries nothing is kept: an ssh session must be able to sit idle.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use iroh::EndpointId;
use reach_core::Proto;
use tokio::sync::Semaphore;

/// `vulpine/ws/1`: a client holds one WebSocket.
pub const WS_STREAMS: usize = 8;
/// `vulpine/relay/1`: a relay holds one session.
pub const RELAY_STREAMS: usize = 4;
/// `vulpine/quic/1` and `vulpine/tcp/1`: a forward or ssh opens many.
pub const SERVICE_STREAMS: usize = 32;
/// `vulpine/brain/1`: every stream starts a brain process.
pub const BRAIN_STREAMS: usize = 8;
/// How long a `quic` or `tcp` stream has to name its service before it is refused.
pub const SERVICE_HEADER_WAIT: Duration = Duration::from_secs(10);
/// How long the connect to a stream's loopback target gets before the stream is refused.
pub const TARGET_CONNECT_WAIT: Duration = Duration::from_secs(10);

/// The streams one key has served at once on `proto`.
pub fn streams_at_once(proto: Proto) -> usize {
    match proto {
        Proto::Ws => WS_STREAMS,
        Proto::Relay => RELAY_STREAMS,
        Proto::Quic | Proto::Tcp => SERVICE_STREAMS,
    }
}

/// One bridge's count of the streams it is serving for each key. A key's connections share its slots.
#[derive(Clone, Debug)]
pub struct PerKey {
    streams: usize,
    keys: Arc<Mutex<HashMap<EndpointId, Arc<Semaphore>>>>,
}

impl PerKey {
    /// At most `streams` served at once for one key (at least one).
    pub fn new(streams: usize) -> Self {
        Self {
            streams: streams.max(1),
            keys: Arc::default(),
        }
    }

    /// A connection from `key` arrives: the key's slots, or None when every one is taken and the connection is to
    /// be closed. A served stream holds one slot until it ends.
    pub fn arrive(&self, key: EndpointId) -> Option<Arc<Semaphore>> {
        let mut keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        // A key nobody else holds has no connection and no stream being served: its row goes.
        keys.retain(|held, slots| *held == key || Arc::strong_count(slots) > 1);
        let slots = keys
            .entry(key)
            .or_insert_with(|| Arc::new(Semaphore::new(self.streams)));
        (slots.available_permits() > 0).then(|| Arc::clone(slots))
    }

    /// How many keys have a row (a test's view of the cleanup).
    pub fn keys(&self) -> usize {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> EndpointId {
        iroh::SecretKey::generate().public()
    }

    #[test]
    fn a_key_at_its_number_is_turned_away_and_let_in_when_a_stream_ends() {
        let per_key = PerKey::new(2);
        let mine = key();
        let slots = per_key.arrive(mine).expect("a new key is let in");
        let one = Arc::clone(&slots).try_acquire_owned().unwrap();
        let _two = Arc::clone(&slots).try_acquire_owned().unwrap();
        assert!(
            per_key.arrive(mine).is_none(),
            "a key at its number was let in"
        );
        assert!(
            per_key.arrive(key()).is_some(),
            "another key was turned away"
        );
        drop(one);
        assert!(per_key.arrive(mine).is_some());
    }

    #[test]
    fn a_key_with_nothing_open_keeps_no_row() {
        let per_key = PerKey::new(2);
        for _ in 0..50 {
            drop(per_key.arrive(key()));
        }
        // Each arrival clears the rows nobody holds; only the newest is left.
        assert_eq!(per_key.keys(), 1);
    }
}
