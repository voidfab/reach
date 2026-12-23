//! A queue in which no one sender can take every place: each entry holds shares, and each share is counted until the
//! entry is written or dropped.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::mpsc;

/// What a share is counted for.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum For {
    Flow(u32),
    Source(IpAddr),
    /// Every flow that is not admitted, together.
    Unadmitted,
}

type Counts = Arc<Mutex<HashMap<For, usize>>>;

/// One counted place, given back when it is dropped.
pub(crate) struct Share {
    of: For,
    counts: Counts,
}

impl Share {
    fn take(counts: &Counts, of: For, most: usize) -> Option<Share> {
        let mut held = counts.lock().unwrap_or_else(PoisonError::into_inner);
        let count = held.entry(of).or_default();
        if *count >= most {
            return None;
        }
        *count += 1;
        Some(Share {
            of,
            counts: Arc::clone(counts),
        })
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let mut held = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = held.get_mut(&self.of) {
            *count -= 1;
            if *count == 0 {
                held.remove(&self.of);
            }
        }
    }
}

/// An entry and the shares it holds. Keep both until the entry is written.
pub(crate) type Queued<T> = (T, Vec<Share>);

/// The sending end of a bounded queue with shares.
pub(crate) struct Queue<T> {
    entries: mpsc::Sender<Queued<T>>,
    counts: Counts,
}

impl<T> Queue<T> {
    pub(crate) fn new(places: usize) -> (Queue<T>, mpsc::Receiver<Queued<T>>) {
        let (entries, out) = mpsc::channel(places);
        let counts = Counts::default();
        (Queue { entries, counts }, out)
    }

    /// One share of each of `limits`, or None when one of them is used up.
    pub(crate) fn shares(&self, limits: &[(For, usize)]) -> Option<Vec<Share>> {
        limits
            .iter()
            .map(|(of, most)| Share::take(&self.counts, *of, *most))
            .collect()
    }

    /// A place for an entry to come, or None when the queue is full. Never waits.
    pub(crate) fn room(&self) -> Option<mpsc::Permit<'_, Queued<T>>> {
        self.entries.try_reserve().ok()
    }

    /// Queue `entry` within `limits`. False when it was dropped: the queue or one of its shares is full. Never waits.
    pub(crate) fn push(&self, entry: T, limits: &[(For, usize)]) -> bool {
        let Some(shares) = self.shares(limits) else {
            return false;
        };
        self.entries.try_send((entry, shares)).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_share_is_given_back_when_its_entry_is_written_or_dropped() {
        let (queue, mut out) = Queue::new(8);
        let limits = [(For::Flow(7), 2), (For::Unadmitted, 3)];
        assert!(queue.push('a', &limits));
        assert!(queue.push('b', &limits));
        assert!(!queue.push('c', &limits), "the flow's share is used up");
        // The refusal kept nothing: another flow gets the third place, and a fourth is refused.
        assert!(queue.push('d', &[(For::Unadmitted, 3), (For::Flow(8), 2)]));
        assert!(!queue.push('e', &[(For::Flow(9), 2), (For::Unadmitted, 3)]));
        let (first, shares) = out.try_recv().unwrap();
        assert_eq!(first, 'a');
        assert!(!queue.push('f', &limits), "it is still being written");
        drop(shares);
        assert!(queue.push('g', &limits));
        drop(out);
        assert!(!queue.push('h', &[]), "the session is over");
        assert!(queue.counts.lock().unwrap().is_empty());
    }
}
