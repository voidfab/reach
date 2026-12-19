//! The door link: what a browser is handed so it can reach a gateway's door.
//!
//! A browser cannot read a config file or browse the network, so everything it needs travels in the fragment of a
//! page's URL, which a browser never sends to the server that hosts the page:
//!
//! ```text
//! https://<page>/#v=1&g=<gateway key>&p=<port>&h=<host>[,<host>]&c=<sha256>.<not_after>[,...]&s=<signature>[&w=<port>][&t=<token>][&k=<1|2>][&r=<host>@<port>[@<port>]]
//! ```
//!
//! - `g`, `p`, `c` and `s` are the signed pins list ([`crate::door::Pins`]): the gateway's key, the door's port,
//!   the certificates it serves and the gateway's signature over them.
//! - `h` is where to dial: the gateway host's addresses or names, tried together.
//! - `w`, when present, is the UDP port of the gateway's WebRTC door, which serves the same certificates. It is
//!   not signed, as the hosts are not: the certificate's hash is what a client trusts.
//! - `t`, when present, is a one-use invitation token: the link then also pairs the browser's key.
//! - `k`, only beside `t`: the invitation is for a passkey, so the page makes one and pairs it in
//!   place of its own key. `1`: a touch at each connect is enough. `2`: the row asks for user verification. It is
//!   a hint to the page; the gateway holds the invitation to what it was minted for.
//!
//! - `r`, when present, is a relay door: a host with a public address, its UDP port for
//!   WebTransport and, after a second `@`, for WebRTC. A browser dials it when the hosts in `h` do not answer. It
//!   is not signed, as `h` is not: the relay passes sealed packets to the same door, whose certificate the pins
//!   name.
//!
//! A link with a token is a credential until it is used, and its hosts are a home's addresses: [`Link`]'s `Debug`
//! prints neither. A link without a token only refreshes a paired browser's pins, and a paired browser takes it
//! only when the signature is its own gateway's.

use std::fmt;

use crate::door::{Pin, Pins, FINGERPRINT_BYTES, PINS_MAX};
use crate::hex::{hex, unhex};
use crate::PeerId;

/// The link's version, its `v`.
pub const LINK_VERSION: &str = "1";
/// The most hosts a link names.
pub const HOSTS_MAX: usize = 8;
/// An invitation token's length.
pub const TOKEN_BYTES: usize = 32;

/// A door link's fields.
#[derive(Clone, PartialEq, Eq)]
pub struct Link {
    pub pins: Pins,
    /// The gateway's Ed25519 signature over [`Pins::statement`].
    pub signature: Vec<u8>,
    /// Where the door is dialed: IP addresses or DNS names, one to [`HOSTS_MAX`].
    pub hosts: Vec<String>,
    /// The WebRTC door's UDP port, when the gateway serves one.
    pub rtc_port: Option<u16>,
    /// A one-use invitation token, when the link pairs.
    pub token: Option<[u8; TOKEN_BYTES]>,
    /// The invitation is for a passkey; the value is whether its row asks for user verification.
    /// Only with a token.
    pub passkey: Option<bool>,
    /// A relay door to dial when the hosts do not answer.
    pub relay: Option<Relay>,
}

/// A relay door as a link names it: where it is, and its UDP port for each door kind.
#[derive(Clone, PartialEq, Eq)]
pub struct Relay {
    /// An IP address or a DNS name.
    pub host: String,
    /// The relay's UDP port for WebTransport.
    pub port: u16,
    /// The relay's UDP port for WebRTC, when it passes that door too.
    pub rtc_port: Option<u16>,
}

/// Which doors. Never the host.
impl fmt::Debug for Relay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Relay({})",
            if self.rtc_port.is_some() {
                "two doors"
            } else {
                "one door"
            }
        )
    }
}

impl Relay {
    fn text(&self) -> Option<String> {
        if !host_ok(&self.host) || self.port == 0 || self.rtc_port == Some(0) {
            return None;
        }
        Some(match self.rtc_port {
            Some(rtc) => format!("{}@{}@{rtc}", self.host, self.port),
            None => format!("{}@{}", self.host, self.port),
        })
    }

    fn parse(text: &str) -> Option<Relay> {
        let port = |text: &str| text.parse::<u16>().ok().filter(|port| *port != 0);
        let mut parts = text.split('@');
        let host = parts.next().filter(|host| host_ok(host))?.to_string();
        let relay = Relay {
            host,
            port: port(parts.next()?)?,
            rtc_port: match parts.next() {
                Some(rtc) => Some(port(rtc)?),
                None => None,
            },
        };
        parts.next().is_none().then_some(relay)
    }
}

/// How many hosts and whether it pairs. Never a host, a token or a key.
impl fmt::Debug for Link {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Link({} host(s), {})",
            self.hosts.len(),
            if self.token.is_some() {
                "pairs"
            } else {
                "pins only"
            }
        )
    }
}

/// An IP address or a DNS name in its plain text form.
fn host_ok(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return !ip.is_unspecified();
    }
    if host.contains(':') || host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

impl Link {
    /// The fragment, without its `#`. None when the pins list or the hosts are not what a link may carry.
    pub fn fragment(&self) -> Option<String> {
        self.pins.statement()?;
        if self.pins.port == 0
            || self.signature.len() != 64
            || self.hosts.is_empty()
            || self.hosts.len() > HOSTS_MAX
            || !self.hosts.iter().all(|host| host_ok(host))
            || self.rtc_port == Some(0)
            || (self.passkey.is_some() && self.token.is_none())
        {
            return None;
        }
        let pins: Vec<String> = self
            .pins
            .pins
            .iter()
            .map(|pin| format!("{}.{}", hex(&pin.sha256), pin.not_after))
            .collect();
        let mut out = format!(
            "v={LINK_VERSION}&g={}&p={}&h={}&c={}&s={}",
            self.pins.gateway,
            self.pins.port,
            self.hosts.join(","),
            pins.join(","),
            hex(&self.signature)
        );
        if let Some(port) = self.rtc_port {
            out.push_str(&format!("&w={port}"));
        }
        if let Some(token) = &self.token {
            out.push_str("&t=");
            out.push_str(&hex(token));
        }
        if let Some(verify) = self.passkey {
            out.push_str(if verify { "&k=2" } else { "&k=1" });
        }
        if let Some(relay) = &self.relay {
            out.push_str("&r=");
            out.push_str(&relay.text()?);
        }
        Some(out)
    }

    /// Read a fragment (with or without its `#`). None for another version, a missing or repeated field, a field
    /// this version does not know, or a value that is not what it should be. Nothing is trusted yet.
    pub fn parse(fragment: &str) -> Option<Link> {
        let fragment = fragment.strip_prefix('#').unwrap_or(fragment);
        let mut fields: [Option<&str>; 10] = [None; 10];
        for pair in fragment.split('&') {
            let (key, value) = pair.split_once('=')?;
            let at = ["v", "g", "p", "h", "c", "s", "t", "w", "k", "r"]
                .iter()
                .position(|known| *known == key)?;
            if fields[at].replace(value).is_some() {
                return None;
            }
        }
        let [version, gateway, port, hosts, pins, signature, token, rtc_port, passkey, relay] =
            fields;
        if version? != LINK_VERSION {
            return None;
        }
        let gateway: PeerId = gateway?.parse().ok()?;
        let port: u16 = port?.parse().ok().filter(|port| *port != 0)?;
        let hosts: Vec<String> = hosts?.split(',').map(str::to_string).collect();
        if hosts.len() > HOSTS_MAX || !hosts.iter().all(|host| host_ok(host)) {
            return None;
        }
        let pins = pins?
            .split(',')
            .map(|pin| {
                let (sha256, not_after) = pin.split_once('.')?;
                Some(Pin {
                    sha256: <[u8; FINGERPRINT_BYTES]>::try_from(unhex(sha256)?).ok()?,
                    not_after: not_after.parse().ok()?,
                })
            })
            .collect::<Option<Vec<Pin>>>()?;
        if pins.is_empty() || pins.len() > PINS_MAX {
            return None;
        }
        let signature = unhex(signature?).filter(|signature| signature.len() == 64)?;
        let token = match token {
            Some(token) => Some(<[u8; TOKEN_BYTES]>::try_from(unhex(token)?).ok()?),
            None => None,
        };
        let rtc_port = match rtc_port {
            Some(port) => Some(port.parse::<u16>().ok().filter(|port| *port != 0)?),
            None => None,
        };
        let passkey = match (passkey, &token) {
            (None, _) => None,
            (Some("1"), Some(_)) => Some(false),
            (Some("2"), Some(_)) => Some(true),
            _ => return None,
        };
        let relay = match relay {
            Some(text) => Some(Relay::parse(text)?),
            None => None,
        };
        Some(Link {
            pins: Pins {
                gateway,
                port,
                pins,
            },
            signature,
            hosts,
            rtc_port,
            token,
            passkey,
            relay,
        })
    }

    /// Whether the link's pins carry the signature of the gateway key the link itself names. A browser that is
    /// already paired also checks that key is its own gateway's.
    #[cfg(feature = "attest")]
    pub fn vouched(&self) -> bool {
        self.pins.signed_by_gateway(&self.signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link() -> Link {
        Link {
            pins: Pins {
                gateway: PeerId::from_bytes([8u8; 32]),
                port: 28844,
                pins: vec![
                    Pin {
                        sha256: [1u8; 32],
                        not_after: 1_764_547_200,
                    },
                    Pin {
                        sha256: [2u8; 32],
                        not_after: 1_765_152_000,
                    },
                ],
            },
            signature: vec![5u8; 64],
            hosts: vec!["192.0.2.7".to_string(), "localhost".to_string()],
            rtc_port: None,
            token: Some([6u8; 32]),
            passkey: None,
            relay: None,
        }
    }

    /// A link may name a relay door, with one port or two.
    #[test]
    fn a_link_names_a_relay_door_and_its_ports() {
        let mut one = link();
        one.relay = Some(Relay {
            host: "door.example.com".to_string(),
            port: 28844,
            rtc_port: None,
        });
        let fragment = one.fragment().unwrap();
        assert!(
            fragment.ends_with("&r=door.example.com@28844"),
            "{fragment}"
        );
        assert_eq!(Link::parse(&fragment), Some(one.clone()));
        let mut two = one.clone();
        two.relay = Some(Relay {
            host: "203.0.113.9".to_string(),
            port: 28844,
            rtc_port: Some(28845),
        });
        let both = two.fragment().unwrap();
        assert!(both.ends_with("&r=203.0.113.9@28844@28845"), "{both}");
        assert_eq!(Link::parse(&both), Some(two.clone()));
        // A link without it reads as before: no relay.
        assert_eq!(
            Link::parse(&link().fragment().unwrap()).unwrap().relay,
            None
        );
        for bad in [
            "&r=",
            "&r=door.example.com",
            "&r=door.example.com@0",
            "&r=door.example.com@28844@0",
            "&r=door.example.com@28844@28845@1",
            "&r=door.example.com/x@28844",
            "&r=@28844",
            "&r=a@1&r=b@2",
        ] {
            let fragment = fragment.replace("&r=door.example.com@28844", bad);
            assert_eq!(Link::parse(&fragment), None, "{fragment}");
        }
        two.relay.as_mut().unwrap().host = "bad host".to_string();
        assert_eq!(two.fragment(), None);
        // Debug prints no host.
        assert!(!format!("{:?}", one.relay).contains("example"));
    }

    /// A link may say its invitation is for a passkey, and only a link that pairs may.
    #[test]
    fn a_link_says_when_its_invitation_is_for_a_passkey() {
        let mut touch = link();
        touch.passkey = Some(false);
        let fragment = touch.fragment().unwrap();
        assert!(fragment.ends_with("&k=1"), "{fragment}");
        assert_eq!(Link::parse(&fragment), Some(touch.clone()));
        let mut verified = touch.clone();
        verified.passkey = Some(true);
        let strict = verified.fragment().unwrap();
        assert!(strict.ends_with("&k=2"), "{strict}");
        assert_eq!(Link::parse(&strict), Some(verified));
        // A link without it reads as before: the page pairs its own key.
        assert_eq!(
            Link::parse(&link().fragment().unwrap()).unwrap().passkey,
            None
        );
        for bad in ["&k=0", "&k=3", "&k=", "&k=1&k=1"] {
            let fragment = fragment.replace("&k=1", bad);
            assert_eq!(Link::parse(&fragment), None, "{fragment}");
        }
        // Without an invitation there is nothing to pair a passkey with.
        let no_token = fragment.replace(&format!("&t={}", "06".repeat(32)), "");
        assert_eq!(Link::parse(&no_token), None);
        touch.token = None;
        assert_eq!(touch.fragment(), None);
    }

    #[test]
    fn a_link_reads_back_as_it_was_written_with_and_without_a_token() {
        let pairs = link();
        let fragment = pairs.fragment().unwrap();
        assert_eq!(
            fragment,
            format!(
                "v=1&g={}&p=28844&h=192.0.2.7,localhost&c={}.1764547200,{}.1765152000&s={}&t={}",
                "08".repeat(32),
                "01".repeat(32),
                "02".repeat(32),
                "05".repeat(64),
                "06".repeat(32)
            )
        );
        assert_eq!(Link::parse(&fragment), Some(pairs.clone()));
        assert_eq!(Link::parse(&format!("#{fragment}")), Some(pairs));
        let mut refresh = link();
        refresh.token = None;
        let fragment = refresh.fragment().unwrap();
        assert!(!fragment.contains("&t="));
        assert_eq!(Link::parse(&fragment), Some(refresh));
    }

    #[test]
    fn a_link_names_the_webrtc_doors_port_when_the_gateway_serves_one() {
        let mut both = link();
        both.rtc_port = Some(28845);
        let fragment = both.fragment().unwrap();
        assert!(fragment.contains("&w=28845&t="), "{fragment}");
        assert_eq!(Link::parse(&fragment), Some(both.clone()));
        // A link without it reads as before: a gateway with no WebRTC door.
        assert_eq!(
            Link::parse(&fragment.replace("&w=28845", ""))
                .unwrap()
                .rtc_port,
            None
        );
        for bad in ["&w=0", "&w=70000", "&w=", "&w=28845&w=28846"] {
            let fragment = fragment.replace("&w=28845", bad);
            assert_eq!(Link::parse(&fragment), None, "{fragment}");
        }
        both.rtc_port = Some(0);
        assert_eq!(both.fragment(), None);
    }

    #[test]
    fn a_link_of_another_shape_is_refused_whole() {
        let good = link().fragment().unwrap();
        let bad = [
            good.replace("v=1", "v=2"),
            good.replace("&p=28844", ""),
            good.replace("&p=28844", "&p=0"),
            format!("{good}&p=1"),
            format!("{good}&x=1"),
            good.replace("192.0.2.7", "192.0.2.7/admin"),
            good.replace("192.0.2.7,localhost", ""),
            good.replace(".1764547200", ""),
            good.replace(&"05".repeat(64), &"05".repeat(63)),
            good.replace(&"06".repeat(32), &"06".repeat(31)),
            String::new(),
        ];
        for fragment in bad {
            assert_eq!(Link::parse(&fragment), None, "{fragment}");
        }
        let mut many = link();
        many.hosts = vec!["a".to_string(); HOSTS_MAX + 1];
        assert_eq!(many.fragment(), None);
        let mut odd = link();
        odd.hosts = vec!["has space".to_string()];
        assert_eq!(odd.fragment(), None);
    }

    #[test]
    fn debug_prints_no_host_no_token_and_no_key() {
        let text = format!("{:?}", link());
        assert_eq!(text, "Link(2 host(s), pairs)");
    }
}
