//! One iroh bind at a time in this process.
//!
//! Every `Endpoint::bind` starts a netwatch monitor whose first state walks the interface list (netdev
//! `get_interfaces`). On macOS netdev reads the interface names from SystemConfiguration's plists; when that read
//! fails (the process is out of file descriptors) it falls back to `SCNetworkInterfaceCopyAll` and
//! `SCNetworkInterfaceGetLocalizedDisplayName`, which crash when two threads run them at once (SIGSEGV in
//! `CFNumberFormatterCreateNumberFromString`; `tests/bind_concurrent.rs` reproduces it). On iOS netdev has no plist
//! path and asks SystemConfiguration for the display names on every walk. Two binds overlap in the phone when pairing
//! and the voice link bind together, and in any test binary that binds from several threads.
//!
//! Every bind in this crate goes through [`bind`], which holds one process-wide async lock for the whole bind, so the
//! walks never overlap. The lock is a `tokio` mutex, so a waiting bind yields its runtime thread instead of blocking
//! it, and it works across runtimes (each phone link has its own). A bind cancelled while waiting (a timeout) drops
//! its place in the queue.
//!
//! What it does not cover: a bound endpoint's monitor walks again on a network change, inside netwatch's own actor,
//! where no caller can hold this lock. On macOS that walk takes the SystemConfiguration path only when the plist read
//! fails as well; on iOS a network change that lands during another bind can still overlap.
//!
//! Cost: an uncontended bind pays one lock (microseconds); a contended one waits for the binds ahead of it (one bind
//! took about 10 ms in a release build on a laptop; `tests/bind_concurrent.rs` prints the times).
//!
//! The gate is also where the process's post-quantum policy (`crate::pq`) meets every endpoint:
//! [`bind`] sets the crypto provider for [`crate::pq::policy`] before it binds, so no bind in this crate can leave it out.

use iroh::endpoint::{BindError, Builder};
use iroh::Endpoint;
use tokio::sync::Mutex;

static BIND: Mutex<()> = Mutex::const_new(());

/// `builder.bind()` under this process's post-quantum policy, one at a time in this process.
pub(crate) async fn bind(builder: Builder) -> Result<Endpoint, BindError> {
    bind_with(builder, crate::pq::policy()).await
}

/// [`bind`] under `policy` rather than the process's (the policy's tests bind both kinds in one process).
pub(crate) async fn bind_with(
    builder: Builder,
    policy: crate::pq::PqPolicy,
) -> Result<Endpoint, BindError> {
    bind_with_provider(builder, crate::pq::provider(policy)).await
}

/// [`bind`] with an explicit crypto provider (the policy's tests stand up a classical, iroh 1.4-shaped peer).
pub(crate) async fn bind_with_provider(
    builder: Builder,
    provider: std::sync::Arc<rustls::crypto::CryptoProvider>,
) -> Result<Endpoint, BindError> {
    let builder = builder.crypto_provider(provider);
    let _one_at_a_time = BIND.lock().await;
    builder.bind().await
}
