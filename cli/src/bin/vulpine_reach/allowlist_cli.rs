//! `serve`'s relay allow-list sync (`[reach] relay_allowlist`, off by default). It syncs at start
//! and then every [`EVERY`]: a new pairing reaches the list within that, a revoke leaves it within that. Counts only in
//! the log, never a key.

use std::time::Duration;

use reach_helper::allowlist::{sync, CloudSink, FileSink, Mode, Sink, SyncError};
use reach_helper::pairing::Store;

/// How often the helper compares the paired list with the relay's.
const EVERY: Duration = Duration::from_secs(10);

/// The sync task for `mode`, or None while it is off.
pub(crate) fn spawn_sync(
    store: Store,
    gateway: iroh::EndpointId,
    mode: Mode,
) -> Option<tokio::task::JoinHandle<()>> {
    let sink: Box<dyn Sink + Send> = match mode {
        Mode::Off => return None,
        Mode::Local => Box::new(FileSink::in_store(&store)),
        Mode::Cloud => Box::new(CloudSink),
    };
    let gateway = gateway.to_string();
    Some(tokio::spawn(async move {
        let mut tick = tokio::time::interval(EVERY);
        let mut said_error = false;
        loop {
            tick.tick().await;
            match sync(&store, &gateway, sink.as_ref()) {
                Ok(outcome) if outcome.added + outcome.removed > 0 => {
                    said_error = false;
                    eprintln!(
                        "vulpine-reach: relay allow-list: added {}, removed {}",
                        outcome.added, outcome.removed
                    );
                }
                Ok(_) => said_error = false,
                Err(SyncError::NotAccepted) => {
                    eprintln!(
                        "vulpine-reach: {}; the allow-list stays manual",
                        SyncError::NotAccepted
                    );
                    return;
                }
                Err(err) if !said_error => {
                    said_error = true;
                    eprintln!("vulpine-reach: {err}");
                }
                Err(_) => {}
            }
        }
    }))
}
