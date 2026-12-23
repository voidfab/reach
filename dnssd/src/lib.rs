//! Reach discovery over DNS-SD.
//!
//! A reach helper advertises one standard DNS-SD service, [`SERVICE_TYPE`], through the system's own responder, so
//! any DNS-SD browser lists it (`dns-sd -B`, Apple's `NWBrowser`, Android's `NsdManager`): the responder publishes
//! the PTR record iroh's own mDNS lookup leaves out. A client browses it as a [`Discovery`].
//!
//! - [`Record`]: what is advertised. The SRV port is the helper's UDP port; the TXT record carries a version and
//!   the gateway key's public tag ([`reach_core::PeerId::tag`]), and nothing else: no address, no name beyond the
//!   instance, no whole key.
//! - [`advertise`]: hold the record while the returned [`Advertised`] lives.
//! - [`DnsSd`]: the browse. Each gateway it lists is a [`Found`] whose hints are `iroh` route addresses.
//!
//! What is found is a place to dial and never trust. The record is unsigned, so anything on the network can
//! announce any tag: the dial still proves the key, and a client that is not paired with that key gets nothing.
//!
//! The system's responder does the multicast, so this crate opens no socket and never fights it for port 5353. It
//! names no async runtime: a browse runs on a thread of its own and is awaited through a waker. On a platform with
//! no system responder (anything but macOS and iOS today) [`advertise`] and the browse answer `Unsupported`.

use std::collections::VecDeque;
use std::fmt;
use std::future::poll_fn;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Poll, Waker};
use std::time::Duration;

use reach_core::path::route;
use reach_core::session::{discovery, BoxFuture, Browse, Discovery, Found, Hint};
use reach_core::tag_ok;

#[cfg(any(target_os = "macos", target_os = "ios"))]
mod sys;
// Kani proof harnesses, built only by `cargo kani`.
#[cfg(kani)]
mod proofs;

/// The SRV host check, reachable from the fuzz target (this crate's `fuzz` folder) and built only under cargo-fuzz's
/// `cfg(fuzzing)`: the host is a LAN peer's bytes, and the real caller resolves it, which a fuzzer must not.
#[cfg(fuzzing)]
#[doc(hidden)]
pub fn local_host_ok_for_fuzzing(host: &str) -> bool {
    local_host_ok(host)
}

/// The DNS-SD service type, with no domain (`local.` is the responder's default). The helper's direct paths are
/// QUIC, so the service is a UDP one.
pub const SERVICE_TYPE: &str = "_vulpine-reach._udp";
/// The instance name a helper asks for; the responder adds ` (2)` when two share a network.
pub const INSTANCE: &str = "Vulpine reach";
/// The TXT record's version.
pub const TXT_VERSION: &str = "1";
/// The TXT keys, a closed set.
pub const KEYS: [&str; 2] = ["txtvers", "tag"];
/// How long a browse listens.
pub const BROWSE_WINDOW: Duration = Duration::from_secs(2);
/// The most hints one found gateway carries.
pub const HINTS_MAX: usize = 8;
/// The longest instance name kept (DNS-SD's own limit is 63 bytes).
pub const LABEL_MAX: usize = 63;
/// The most discovered gateways buffered for one browse.
pub const FOUND_MAX: usize = 256;

/// Which interfaces a record or a browse uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Interface {
    /// Every interface: the local network.
    #[default]
    Any,
    /// This machine only: nothing leaves it. A test's scope.
    LocalOnly,
}

/// Why a record was refused or the responder did not answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsSdError {
    /// The record's port is 0.
    Port,
    /// The tag is not eight lowercase hex characters.
    Tag,
    /// The instance name is empty, too long or holds a control character.
    Instance,
    /// The system's responder refused (its own error code).
    System(i32),
    /// No system responder on this platform.
    Unsupported,
}

impl fmt::Display for DnsSdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DnsSdError::Port => f.write_str("a discovery record needs a port"),
            DnsSdError::Tag => f.write_str("a discovery tag is eight lowercase hex characters"),
            DnsSdError::Instance => f.write_str("a discovery instance name is 1 to 63 printable bytes"),
            DnsSdError::System(-65570) => f.write_str(
                "this program may not use the local network (System Settings, Privacy, Local Network)",
            ),
            DnsSdError::System(code) => write!(f, "the system's DNS-SD responder refused (error {code})"),
            DnsSdError::Unsupported => f.write_str("this platform has no system DNS-SD responder"),
        }
    }
}

impl std::error::Error for DnsSdError {}

fn is_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn instance_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= LABEL_MAX
        && !name.chars().any(|c| c.is_control() || is_bidi(c))
}

/// What a helper advertises.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub instance: String,
    /// The helper's UDP port for direct paths.
    pub port: u16,
    /// The gateway key's public tag.
    pub tag: String,
}

impl Record {
    /// A record under the default instance name, checked.
    pub fn new(port: u16, tag: &str) -> Result<Record, DnsSdError> {
        Record::named(INSTANCE, port, tag)
    }

    /// A record under `instance`, checked: a port, a tag of a tag's shape, a printable name.
    pub fn named(instance: &str, port: u16, tag: &str) -> Result<Record, DnsSdError> {
        if port == 0 {
            return Err(DnsSdError::Port);
        }
        if !tag_ok(tag) {
            return Err(DnsSdError::Tag);
        }
        if !instance_ok(instance) {
            return Err(DnsSdError::Instance);
        }
        Ok(Record {
            instance: instance.to_string(),
            port,
            tag: tag.to_string(),
        })
    }

    /// The DNS TXT rdata: each `key=value` behind its one length byte.
    pub fn rdata(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (key, value) in [(KEYS[0], TXT_VERSION), (KEYS[1], self.tag.as_str())] {
            let item = format!("{key}={value}");
            // The closed keys and the checked tag keep every item far below 255 bytes.
            out.push(u8::try_from(item.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(item.as_bytes());
        }
        out
    }
}

/// Read TXT rdata into pairs. A reader is lenient: a malformed string ends the read, a string with no `=` is
/// skipped, and at most 16 strings are read.
pub fn parse_rdata(rdata: &[u8]) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let mut at = 0usize;
    while at < rdata.len() && pairs.len() < 16 {
        let len = usize::from(rdata[at]);
        let Some(item) = rdata.get(at + 1..at + 1 + len) else {
            break;
        };
        at += 1 + len;
        if let Some((key, value)) = std::str::from_utf8(item)
            .ok()
            .and_then(|text| text.split_once('='))
        {
            pairs.push((key.to_string(), value.to_string()));
        }
    }
    pairs
}

/// One browse result as the responder resolved it.
#[derive(Clone, PartialEq, Eq)]
pub struct Resolved {
    pub instance: String,
    /// The host the responder named (`<name>.local.`, RFC 6762).
    pub host: String,
    pub port: u16,
    pub txt: Vec<(String, String)>,
}

/// The instance and the port only: a host name is never formatted into a log line or a test failure.
impl fmt::Debug for Resolved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Resolved({:?}, port {})", self.instance, self.port)
    }
}

fn local_host_ok(host: &str) -> bool {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    let is_localhost = trimmed.eq_ignore_ascii_case("localhost");
    // `get`, not an index: the host is a LAN peer's text, and a cut inside a character panics.
    let is_dot_local = trimmed.len() > 6
        && trimmed
            .get(trimmed.len() - 6..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(".local"));
    if !is_localhost && !is_dot_local {
        return false;
    }
    trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn addr_usable(addr: &SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    let ip = addr.ip();
    if ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    !matches!(ip, std::net::IpAddr::V4(v4) if v4.is_broadcast())
}

/// The system resolver's addresses for `host`.
pub fn system_addresses(host: &str, port: u16) -> Vec<SocketAddr> {
    if port == 0 || !local_host_ok(host) {
        return Vec::new();
    }
    (host.trim_end_matches('.'), port)
        .to_socket_addrs()
        .map(|iter| iter.filter(addr_usable).collect())
        .unwrap_or_default()
}

/// A resolved record as a [`Found`], with `addresses` turning its host into socket addresses. None for a record
/// that is not a reach helper's: another TXT version, no tag of a tag's shape, no port, or a name that is not
/// printable. A record whose host has no address is still found, with no hints.
pub fn found_of(
    resolved: &Resolved,
    addresses: impl Fn(&str, u16) -> Vec<SocketAddr>,
) -> Option<Found> {
    let value = |key: &str| {
        resolved
            .txt
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    };
    if value(KEYS[0]) != Some(TXT_VERSION) || resolved.port == 0 || !instance_ok(&resolved.instance)
    {
        return None;
    }
    let tag = value(KEYS[1]).filter(|tag| tag_ok(tag))?;
    let mut hints: Vec<Hint> = Vec::new();
    for addr in addresses(&resolved.host, resolved.port) {
        if !addr_usable(&addr) {
            continue;
        }
        let hint = Hint {
            route: route::IROH,
            addr: addr.to_string(),
        };
        if hints.len() < HINTS_MAX && !hints.contains(&hint) {
            hints.push(hint);
        }
    }
    Some(Found {
        label: resolved.instance.clone(),
        tag: tag.to_string(),
        hints,
    })
}

/// A held advertisement: the record is served while this lives and withdrawn when it is dropped.
pub struct Advertised {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    _held: sys::Registration,
}

// Where nothing can be advertised the type holds nothing, yet a caller still drops it to withdraw the record.
#[cfg(not(any(target_os = "macos", target_os = "ios")))]
impl Drop for Advertised {
    fn drop(&mut self) {}
}

impl fmt::Debug for Advertised {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Advertised")
    }
}

/// Advertise `record` on `interface` through the system's responder.
pub fn advertise(record: &Record, interface: Interface) -> Result<Advertised, DnsSdError> {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    {
        sys::register(record, interface).map(|held| Advertised { _held: held })
    }
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        let _unused = (record, interface);
        Err(DnsSdError::Unsupported)
    }
}

#[derive(Default)]
struct Queue {
    found: VecDeque<Found>,
    over: bool,
    waker: Option<Waker>,
}

struct Shared {
    queue: Mutex<Queue>,
    stop: AtomicBool,
}

impl Shared {
    fn queue(&self) -> std::sync::MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn push(&self, found: Option<Found>) {
        let mut queue = self.queue();
        match found {
            Some(found) => {
                if queue.found.len() < FOUND_MAX {
                    queue.found.push_back(found);
                }
            }
            None => queue.over = true,
        }
        if let Some(waker) = queue.waker.take() {
            waker.wake();
        }
    }
}

/// The DNS-SD browse as a [`Discovery`].
#[derive(Debug, Clone, Copy)]
pub struct DnsSd {
    pub interface: Interface,
    /// How long one browse listens before it is over.
    pub window: Duration,
}

impl Default for DnsSd {
    fn default() -> Self {
        DnsSd {
            interface: Interface::Any,
            window: BROWSE_WINDOW,
        }
    }
}

struct Browsing(Arc<Shared>);

impl Drop for Browsing {
    fn drop(&mut self) {
        self.0.stop.store(true, Ordering::Relaxed);
    }
}

impl Browse for Browsing {
    fn next(&mut self) -> BoxFuture<'_, Option<Found>> {
        let shared = Arc::clone(&self.0);
        Box::pin(poll_fn(move |cx| {
            let mut queue = shared.queue();
            if let Some(found) = queue.found.pop_front() {
                return Poll::Ready(Some(found));
            }
            if queue.over {
                return Poll::Ready(None);
            }
            queue.waker = Some(cx.waker().clone());
            Poll::Pending
        }))
    }
}

impl Discovery for DnsSd {
    fn kind(&self) -> &'static str {
        discovery::DNSSD
    }

    /// Start a browse on a thread of its own. It lists each gateway once, as it is resolved, and is over when the
    /// window ends, when the responder refuses, or when the browse is dropped.
    fn browse(&self) -> Box<dyn Browse> {
        let shared = Arc::new(Shared {
            queue: Mutex::new(Queue::default()),
            stop: AtomicBool::new(false),
        });
        let (worker, interface, window) = (Arc::clone(&shared), self.interface, self.window);
        let spawned = std::thread::Builder::new()
            .name("reach-dnssd".to_string())
            .spawn(move || {
                struct Finish<'a>(&'a Shared);
                impl Drop for Finish<'_> {
                    fn drop(&mut self) {
                        self.0.push(None);
                    }
                }
                let _finish = Finish(&worker);
                run(interface, window, &worker);
            });
        if spawned.is_err() {
            shared.push(None);
        }
        Box::new(Browsing(shared))
    }
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn run(interface: Interface, window: Duration, shared: &Shared) {
    let mut seen: Vec<(String, String)> = Vec::new();
    // A refused browse lists nothing: discovery is a hint, and the record a client holds still dials.
    let _refused = sys::browse(interface, window, &shared.stop, |resolved| {
        if let Some(found) = found_of(&resolved, system_addresses) {
            let key = (found.label.clone(), found.tag.clone());
            if !seen.contains(&key) && seen.len() < FOUND_MAX {
                seen.push(key);
                shared.push(Some(found));
            }
        }
    });
}

#[cfg(not(any(target_os = "macos", target_os = "ios")))]
fn run(_interface: Interface, _window: Duration, _shared: &Shared) {}

#[cfg(test)]
mod tests {
    use super::*;

    /// The mDNS domain every responder host sits under (RFC 6762).
    const DOT_LOCAL: &str = ".local.";

    /// A responder host name: `label` under the mDNS domain.
    fn mdns(label: &str) -> String {
        format!("{label}{DOT_LOCAL}")
    }

    fn resolved(txt: &[(&str, &str)], port: u16) -> Resolved {
        Resolved {
            instance: "Vulpine reach".to_string(),
            host: mdns("gateway"),
            port,
            txt: txt
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
        }
    }

    fn two(_host: &str, port: u16) -> Vec<SocketAddr> {
        vec![
            SocketAddr::from(([192, 168, 77, 20], port)),
            SocketAddr::from(([192, 168, 77, 20], port)),
            SocketAddr::from(([10, 20, 30, 4], port)),
        ]
    }

    // The SRV host is a LAN peer's bytes, and `to_string_lossy` makes one bad byte a 3-byte
    // U+FFFD. A suffix cut that lands inside a multi-byte character must refuse the host, never panic the browse.
    #[test]
    fn a_host_whose_last_six_bytes_split_a_character_is_refused_not_a_panic() {
        for host in [
            "a\u{FFFD}xyzw",
            "\u{FFFD}\u{FFFD}\u{FFFD}",
            "hub\u{FFFD}local",
            "é.loca",
            "x\u{1F98A}local.",
        ] {
            assert!(!local_host_ok(host), "{host:?}");
        }
        assert!(local_host_ok(&mdns("gateway")));
        assert!(local_host_ok("HUB.LOCAL"));
    }

    #[test]
    fn a_record_is_checked_and_its_txt_carries_a_version_and_the_tag_alone() {
        let record = Record::new(7843, "abcd019f").unwrap();
        assert_eq!(
            parse_rdata(&record.rdata()),
            vec![
                ("txtvers".to_string(), "1".to_string()),
                ("tag".to_string(), "abcd019f".to_string())
            ]
        );
        assert_eq!(Record::new(0, "abcd019f"), Err(DnsSdError::Port));
        for tag in ["", "abcd019", "ABCD019F", &"ab".repeat(32)] {
            assert_eq!(Record::new(7843, tag), Err(DnsSdError::Tag), "{tag:?}");
        }
        for name in ["", &"n".repeat(64), "a\nb"] {
            assert_eq!(
                Record::named(name, 7843, "abcd019f"),
                Err(DnsSdError::Instance)
            );
        }
    }

    #[test]
    fn a_resolved_record_becomes_iroh_hints_one_per_address() {
        let found = found_of(
            &resolved(&[("txtvers", "1"), ("tag", "abcd019f")], 7843),
            two,
        )
        .unwrap();
        assert_eq!(
            (found.label.as_str(), found.tag.as_str()),
            ("Vulpine reach", "abcd019f")
        );
        let hints: Vec<(&str, &str)> = found
            .hints
            .iter()
            .map(|h| (h.route, h.addr.as_str()))
            .collect();
        let (first, second) = (
            SocketAddr::from(([192, 168, 77, 20], 7843)).to_string(),
            SocketAddr::from(([10, 20, 30, 4], 7843)).to_string(),
        );
        assert_eq!(hints, [("iroh", first.as_str()), ("iroh", second.as_str())]);
        // A host with no address is still listed: the label and the tag stand, with nothing to dial.
        let bare = found_of(
            &resolved(&[("txtvers", "1"), ("tag", "abcd019f")], 7843),
            |_, _| Vec::new(),
        );
        assert_eq!(bare.map(|found| found.hints.len()), Some(0));
    }

    #[test]
    fn a_record_that_is_not_a_reach_helpers_is_not_found() {
        for (txt, port) in [
            (&[("txtvers", "2"), ("tag", "abcd019f")][..], 7843),
            (&[("tag", "abcd019f")][..], 7843),
            (&[("txtvers", "1")][..], 7843),
            (&[("txtvers", "1"), ("tag", "not-a-tag")][..], 7843),
            (&[("txtvers", "1"), ("tag", "abcd019f")][..], 0),
        ] {
            assert_eq!(found_of(&resolved(txt, port), two), None, "{txt:?} {port}");
        }
    }

    #[test]
    fn hints_are_capped_and_no_address_is_ever_formatted() {
        let many = |_: &str, port: u16| {
            (0..40u8)
                .map(|n| SocketAddr::from(([10, 20, 30, n], port)))
                .collect()
        };
        let found = found_of(
            &resolved(&[("txtvers", "1"), ("tag", "abcd019f")], 7843),
            many,
        )
        .unwrap();
        assert_eq!(found.hints.len(), HINTS_MAX);
        let shown = format!("{found:?} {:?}", resolved(&[], 7843));
        assert!(
            !shown.contains("10.20.30.") && !shown.contains(mdns("gateway").trim_end_matches('.')),
            "{shown}"
        );
    }

    #[test]
    fn malformed_txt_ends_the_read_without_a_panic() {
        assert_eq!(parse_rdata(&[5, b'a', b'=']), Vec::new());
        assert_eq!(
            parse_rdata(&[3, b'a', b'=', b'b', 200]),
            vec![("a".to_string(), "b".to_string())]
        );
        assert_eq!(parse_rdata(&[1, b'x']), Vec::new());
    }
}
