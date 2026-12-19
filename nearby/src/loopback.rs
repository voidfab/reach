//! The in-process advertiser fixture: registrations on one [`LoopbackBus`] are what its browser finds, so the list,
//! the clients' cards and the gateway's advertise path are tested without a network or a Bonjour daemon. A
//! registration lasts while its [`LoopbackRegistration`] is held, as a real one lasts while its handle is.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::nearby::{Advertisement, BrowseError, Browser, Resolved};

/// How long the browse waits for the list to stop changing before it answers early.
const SETTLE: Duration = Duration::from_millis(150);
const TICK: Duration = Duration::from_millis(20);

#[derive(Default)]
struct Entries {
    next: u64,
    live: Vec<(u64, Resolved)>,
}

/// One shared bus; clones share it.
#[derive(Clone, Default)]
pub struct LoopbackBus {
    entries: Arc<Mutex<Entries>>,
}

/// A registration on the bus: dropped, it leaves.
pub struct LoopbackRegistration {
    id: u64,
    entries: Arc<Mutex<Entries>>,
}

impl Drop for LoopbackRegistration {
    fn drop(&mut self) {
        if let Ok(mut entries) = self.entries.lock() {
            entries.live.retain(|(id, _)| *id != self.id);
        }
    }
}

impl LoopbackBus {
    /// Register `ad` as if served by `host`.
    pub fn register(&self, ad: &Advertisement, host: &str) -> LoopbackRegistration {
        let resolved = Resolved {
            instance: ad.instance.clone(),
            host: host.to_string(),
            port: ad.port,
            txt: crate::txt::parse_rdata(&ad.txt.to_rdata()),
        };
        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        entries.next += 1;
        let id = entries.next;
        entries.live.push((id, resolved));
        LoopbackRegistration {
            id,
            entries: Arc::clone(&self.entries),
        }
    }

    /// The bus's browser.
    pub fn browser(&self) -> LoopbackBrowser {
        LoopbackBrowser { bus: self.clone() }
    }

    fn snapshot(&self) -> Vec<Resolved> {
        let entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        entries.live.iter().map(|(_, r)| r.clone()).collect()
    }
}

/// Browses one bus.
pub struct LoopbackBrowser {
    bus: LoopbackBus,
}

impl Browser for LoopbackBrowser {
    /// Answers once something is listed and the list has not changed for a moment, else at the window's end.
    fn browse(&self, window: Duration) -> Result<Vec<Resolved>, BrowseError> {
        let bounded = window.min(Duration::from_secs(3600));
        let deadline = Instant::now()
            .checked_add(bounded)
            .unwrap_or_else(Instant::now);
        let mut last = self.bus.snapshot();
        let mut stable_since = Instant::now();
        loop {
            let now = Instant::now();
            if now >= deadline || (!last.is_empty() && now.duration_since(stable_since) >= SETTLE) {
                return Ok(last);
            }
            std::thread::sleep(TICK.min(deadline.saturating_duration_since(now)));
            let next = self.bus.snapshot();
            if next != last {
                last = next;
                stable_since = Instant::now();
            }
        }
    }
}
