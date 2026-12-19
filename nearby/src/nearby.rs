//! "Gateways nearby": what a browse of `_vulpine._tcp` found, read into one list every client shows the same way.
//! A [`Browser`] is the system's Bonjour on a Mac ([`crate::bonjour`]) or the in-process [`crate::loopback`] fixture;
//! [`nearby`] keeps only records this client can talk to (its protocol version), one row per gateway id, sorted by
//! name. Being listed grants nothing: choosing a row starts a pairing request that the gateway's owner approves.

use std::collections::BTreeSet;
use std::time::Duration;

use serde::Serialize;

use crate::txt::{ServiceTxt, TxtRecord};

/// Maximum distinct nearby gateways returned by [`nearby`] (bounds flooded LAN responses).
pub const NEARBY_MAX: usize = 64;

/// The DNS-SD service type (with no domain: `local.` is Bonjour's default).
pub const SERVICE_TYPE: &str = "_vulpine._tcp";
/// The instance name a gateway asks for; Bonjour adds ` (2)` when two gateways share a network.
pub const INSTANCE_NAME: &str = "Vulpine gateway";
/// How long a client browses before it shows the list (the test's bound).
pub const BROWSE_WINDOW: Duration = Duration::from_secs(2);

/// What a gateway registers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advertisement {
    pub instance: String,
    /// The SRV port: its pairing door's when [`ServiceTxt::pairing`], else the gateway's own bind port (which a
    /// loopback-bound gateway's network cannot reach). The port a client dials for the WebSocket is the record's
    /// `ws` value ([`Advertisement::with_ws_port`]), never this one.
    pub port: u16,
    pub txt: TxtRecord,
}

impl Advertisement {
    /// The gateway's record: its TXT checked at build.
    pub fn gateway(port: u16, txt: &ServiceTxt) -> Result<Self, crate::txt::TxtError> {
        Ok(Self {
            instance: INSTANCE_NAME.to_string(),
            port,
            txt: txt.record()?,
        })
    }

    /// The same record naming the gateway's WebSocket port as well (`ws`). Call it only for a port a
    /// device on the network can reach; port 0 is refused.
    pub fn with_ws_port(self, ws_port: u16) -> Result<Self, crate::txt::TxtError> {
        if ws_port == 0 {
            return Err(crate::txt::TxtError::Shape(crate::txt::WS_KEY.to_string()));
        }
        let txt = self.txt.with(crate::txt::WS_KEY, &ws_port.to_string())?;
        Ok(Self { txt, ..self })
    }
}

/// One browse result, resolved: what Bonjour says about one instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub instance: String,
    /// The host name Bonjour resolved (`<name>.local.`, RFC 6762): what Bonjour itself shows every device on the network.
    pub host: String,
    pub port: u16,
    pub txt: Vec<(String, String)>,
}

/// One row of "Gateways nearby".
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NearbyGateway {
    /// Bonjour's instance name (`Vulpine gateway`, or `Vulpine gateway (2)`).
    pub name: String,
    /// The host Bonjour named, without the trailing dot (`<name>.local`).
    pub host: String,
    pub port: u16,
    pub gateway_id: String,
    pub protocol_version: u32,
    /// The gateway takes pairing requests now.
    pub pairing: bool,
    /// The gateway's WebSocket port on this network, when its record names one (`ws`). None: the gateway listens on
    /// loopback only, or is older than the value; there is then no home-network route, and no port is assumed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ws_port: Option<u16>,
}

fn valid_ws_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

impl NearbyGateway {
    /// The gateway's WebSocket on the home network, read from the record: `ws://<host>:<ws port>`.
    /// None when the record names no WebSocket port or Bonjour named no valid host.
    pub fn ws_url(&self) -> Option<String> {
        let port = self.ws_port.filter(|p| *p != 0)?;
        valid_ws_host(&self.host).then(|| format!("ws://{}:{port}", self.host))
    }

    /// A resolved record this client can use (None: not vulpine's, or another protocol version).
    pub fn from_resolved(resolved: &Resolved, protocol_version: u32) -> Option<Self> {
        let txt = ServiceTxt::from_pairs(&resolved.txt)?;
        if txt.protocol_version != protocol_version || resolved.port == 0 {
            return None;
        }
        let host = resolved.host.trim_end_matches('.').to_string();
        if !host.is_empty() && !valid_ws_host(&host) {
            return None;
        }
        let name: String = resolved
            .instance
            .chars()
            .filter(|c| {
                !c.is_control()
                    && !matches!(
                        c,
                        '\u{061C}'
                            | '\u{200E}'
                            | '\u{200F}'
                            | '\u{202A}'..='\u{202E}'
                            | '\u{2066}'..='\u{2069}'
                    )
            })
            .take(63)
            .collect();
        if name.trim().is_empty() {
            return None;
        }
        Some(Self {
            name,
            host,
            port: resolved.port,
            gateway_id: txt.gateway_id,
            protocol_version: txt.protocol_version,
            pairing: txt.pairing,
            ws_port: crate::txt::ws_port_of(&resolved.txt),
        })
    }

    /// The words a list row shows: the name, and the host when Bonjour named one.
    pub fn words(&self) -> String {
        if self.host.is_empty() {
            self.name.clone()
        } else {
            format!("{} on {}", self.name, self.host)
        }
    }
}

/// Why a browse could not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowseError {
    /// The system refused (a DNS-SD error code; `-65570` is Local Network access denied on recent macOS).
    System(i32),
    /// No browser on this platform.
    Unsupported,
}

impl std::fmt::Display for BrowseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BrowseError::System(-65570) => {
                write!(f, "this app may not look for devices on the local network (System Settings, Privacy, Local Network)")
            }
            BrowseError::System(code) => write!(f, "Bonjour did not browse (error {code})"),
            BrowseError::Unsupported => write!(f, "this computer has no Bonjour browser"),
        }
    }
}

impl std::error::Error for BrowseError {}

/// Lists what answers `_vulpine._tcp` within a time window.
pub trait Browser {
    fn browse(&self, window: Duration) -> Result<Vec<Resolved>, BrowseError>;
}

/// "Gateways nearby": every resolved record this client can use, one per gateway id (the first seen), by name.
pub fn nearby(
    browser: &dyn Browser,
    window: Duration,
    protocol_version: u32,
) -> Result<Vec<NearbyGateway>, BrowseError> {
    let mut rows: Vec<NearbyGateway> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for resolved in browser.browse(window)? {
        if rows.len() >= NEARBY_MAX {
            break;
        }
        if let Some(row) = NearbyGateway::from_resolved(&resolved, protocol_version) {
            if seen.insert(row.gateway_id.clone()) {
                rows.push(row);
            }
        }
    }
    rows.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.host.cmp(&b.host)));
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;
    use crate::loopback::LoopbackBus;

    /// A responder host name: `label` under the mDNS domain (RFC 6762), with the trailing dot.
    fn mdns_host(label: &str) -> String {
        format!("{label}.local.")
    }

    fn txt(id: &str, proto: u32) -> ServiceTxt {
        ServiceTxt {
            gateway_id: id.into(),
            protocol_version: proto,
            pairing: true,
        }
    }

    /// A loopback advertiser fixture is listed within 2 s, and a record of another protocol version is
    /// not listed at all.
    #[test]
    fn a_loopback_advertiser_is_listed_within_two_seconds() {
        let bus = LoopbackBus::default();
        let advertiser = bus.clone();
        let late = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            let ad = Advertisement::gateway(8781, &txt("abcdefgh23", 5)).unwrap();
            let other = Advertisement {
                instance: "Vulpine gateway (2)".into(),
                ..Advertisement::gateway(8782, &txt("zzzzzzzz77", 4)).unwrap()
            };
            (
                advertiser.register(&ad, &mdns_host("gateway")),
                advertiser.register(&other, &mdns_host("old")),
            )
        });
        let started = Instant::now();
        let rows = nearby(&bus.browser(), BROWSE_WINDOW, 5).unwrap();
        let took = started.elapsed();
        let _held = late.join().unwrap();
        assert!(
            took <= BROWSE_WINDOW + Duration::from_millis(200),
            "took {took:?}"
        );
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].gateway_id, "abcdefgh23");
        assert_eq!(
            rows[0].words(),
            format!(
                "Vulpine gateway on {}",
                mdns_host("gateway").trim_end_matches('.')
            )
        );
        assert!(rows[0].pairing);
    }

    /// A client reads the gateway's WebSocket port from the record. While
    /// the pairing door is open the SRV port is the door's, and the record still names the WebSocket; a record that
    /// names none gives no route, so no client falls back to a number it assumed.
    #[test]
    fn the_gateways_ws_port_is_read_from_the_record_and_never_assumed() {
        let bus = LoopbackBus::default();
        let open_door = Advertisement::gateway(51111, &txt("abcdefgh23", 5))
            .unwrap()
            .with_ws_port(28780)
            .unwrap();
        let loopback_only = Advertisement {
            instance: "Vulpine gateway (2)".into(),
            ..Advertisement::gateway(8780, &txt("zzzzzzzz77", 5)).unwrap()
        };
        let _held = (
            bus.register(&open_door, &mdns_host("gateway")),
            bus.register(&loopback_only, &mdns_host("den")),
        );
        let rows = nearby(&bus.browser(), Duration::from_millis(300), 5).unwrap();
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(rows[0].port, 51111, "the SRV port stays the door's");
        assert_eq!(rows[0].ws_port, Some(28780));
        assert_eq!(
            rows[0].ws_url().as_deref(),
            Some(format!("ws://{}:28780", mdns_host("gateway").trim_end_matches('.')).as_str())
        );
        assert_eq!(rows[1].ws_port, None);
        assert_eq!(rows[1].ws_url(), None, "8780 is never assumed");
        assert_eq!(
            Advertisement::gateway(51111, &txt("abcdefgh23", 5))
                .unwrap()
                .with_ws_port(0),
            Err(crate::txt::TxtError::Shape("ws".into()))
        );
    }

    /// A `ws` value that is not one port number is read as none; the row is still listed.
    #[test]
    fn a_malformed_ws_value_names_no_port() {
        for bad in ["0", "65536", "080", "80a", "-1", "8780,8792", ""] {
            let record = txt("abcdefgh23", 5).record().unwrap();
            let mut pairs = crate::txt::parse_rdata(&record.to_rdata());
            pairs.push(("ws".to_string(), bad.to_string()));
            let resolved = Resolved {
                instance: INSTANCE_NAME.into(),
                host: mdns_host("gateway"),
                port: 8780,
                txt: pairs,
            };
            let row = NearbyGateway::from_resolved(&resolved, 5).expect("still listed");
            assert_eq!(row.ws_port, None, "{bad:?}");
        }
        let nameless = NearbyGateway {
            host: String::new(),
            ws_port: Some(28780),
            ..NearbyGateway::from_resolved(
                &Resolved {
                    instance: INSTANCE_NAME.into(),
                    host: mdns_host("gateway"),
                    port: 8780,
                    txt: crate::txt::parse_rdata(
                        &txt("abcdefgh23", 5).record().unwrap().to_rdata(),
                    ),
                },
                5,
            )
            .unwrap()
        };
        assert_eq!(nameless.ws_url(), None, "no host, no route");
    }

    #[test]
    fn a_dropped_registration_leaves_the_list_and_ids_are_listed_once() {
        let bus = LoopbackBus::default();
        let ad = Advertisement::gateway(8781, &txt("abcdefgh23", 5)).unwrap();
        let first = bus.register(&ad, &mdns_host("gateway"));
        let second = bus.register(&ad, &mdns_host("gateway"));
        assert_eq!(
            nearby(&bus.browser(), Duration::from_millis(200), 5)
                .unwrap()
                .len(),
            1
        );
        drop(first);
        drop(second);
        assert!(nearby(&bus.browser(), Duration::from_millis(200), 5)
            .unwrap()
            .is_empty());
    }
}
