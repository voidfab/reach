//! Gateways nearby: a vulpine gateway advertises one DNS-SD service, `_vulpine._tcp`, whose TXT
//! record carries a short random gateway id, its protocol version, whether it takes pairing requests and, when the
//! network can reach it, its WebSocket port (never an address, a key or a name beyond what Bonjour itself shows).
//! Clients browse it into one "Gateways nearby" list and read every port from the record.
//! Choosing a row never grants anything: it opens a pairing request on the gateway's door ([`door`], the `door`
//! feature) that the owner approves in the Admin with a six-digit code shown on both screens, and only then does the
//! device receive a one-use reach invitation, sealed to it.
//!
//! - [`txt`]: the TXT record, refused at build when a value looks like a secret or an address;
//! - [`nearby`]: the advertisement, a browse's results and the list every client shows;
//! - [`loopback`]: the in-process advertiser fixture the tests list from;
//! - [`bonjour`] (macOS): the system's mDNSResponder through `dns_sd.h`;
//! - [`door`] (feature `door`): the pairing request's wire, its comparison code and its sealed answer;
//! - [`pair`] (feature `pair`): the reach helper's `pair --json` answer, in each shell's words.

pub mod loopback;
pub mod nearby;
pub mod txt;

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub mod bonjour;

#[cfg(feature = "door")]
pub mod door;

#[cfg(feature = "pair")]
pub mod pair;

pub use nearby::{
    nearby, Advertisement, BrowseError, Browser, NearbyGateway, Resolved, BROWSE_WINDOW,
    INSTANCE_NAME, SERVICE_TYPE,
};
pub use txt::{ServiceTxt, TxtError, TxtRecord};

/// The system's browser on this platform (None: no Bonjour here).
pub fn system_browser() -> Option<Box<dyn Browser + Send + Sync>> {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        Some(Box::new(bonjour::SystemBrowser::default()))
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        None
    }
}
