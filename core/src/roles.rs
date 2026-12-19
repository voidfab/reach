//! Identities per role, not only per machine (moved here from the iroh adapter unchanged). `Gate`, `attest`,
//! `delegate`, `voice`, `mcp` and `blobs` below name the
//! adapter's modules (`reach_iroh`).
//!
//! A paired row carries a [`Role`] and its [`Grants`]: which ALPNs its key may open on the helper and, inside
//! `vulpine/quic/1` and `vulpine/tcp/1`, which services. The accept rule (`helper::Gate`) admits a
//! connection only when the remote key is paired **and** its row grants the connection's ALPN, before a byte; the
//! bridge checks the stream header's service against the row again before it dials anything.
//!
//! | role | may open |
//! |---|---|
//! | `client` | `vulpine/ws/1`, `vulpine/relay/1`, `vulpine/quic/1`, `vulpine/acp/1`, `vulpine/voice/1`, `vulpine/avatar/1` (served once the avatar stream lands), and `vulpine/tcp/1` only for the services its row lists |
//! | `brain` | `vulpine/brain/1` only (the brain serves it to its gateway; the helper serves it to no one yet) |
//! | `agent-signer` | `vulpine/delegate/1` only (`delegate`): its `may_delegate` bounds what the keys it vouches for may open |
//!
//! **Agent sessions:** `mcp` names `vulpine/mcp/1`, the agent door over reach. It
//! sits in the client role's set **only so `may_delegate` may name it** (a delegation covers only what a client
//! could open): no row ever carries it ([`Grants::check`] refuses it at load, so `invite --grant mcp` is refused), and
//! the accept rule admits the ALPN only from a one-shot delegated admission (`helper::Gate` closes a paired key on it
//! with `ROLE` before a byte, whatever its row says). A delegated MCP key names its session's kind word as the service
//! (`claude-code`, `codex`, ...); `may_delegate: mcp` covers every kind. A `cloud-agent` row is planned.
//!
//! Grants may narrow a role's set, never widen it: a row that asks for more is refused at load, and the whole file
//! with it (fail closed). **ssh needs an attested row**: a new row gets `vulpine/tcp/1` only by
//! an explicit `tcp:<service>` grant, and since custody landed the redeem of such an invitation requires a
//! hardware attestation (`attest`); with `[reach] attest = "off"` a tcp grant is refused at mint. A row
//! migrated from a `version: 1` file reads with today's grants, `tcp:*` included, but is `pre_custody`, so the accept
//! rule refuses it under `attest = "sensitive"` until it re-pairs.
//!
//! **Voice and avatar:** `voice` and `avatar` are in the client role's set, and a new client row gets both by default
//! ([`Grants::for_role`]), now that `vulpine/voice/1` carries a real session (the
//! helper's bridge to the gateway). A row paired before does not gain them by itself: grants are explicit, so it
//! re-pairs. The cost of the default: a binary older than the voice protocol refuses a paired list naming `voice`, and
//! one older than the avatar protocol a list naming `avatar` (an unknown ALPN fails the whole file closed), so going
//! back to such a binary
//! means revoking those rows first (the host's `revoke LABEL`) or the older helper serves no row at all; the ssh route
//! is untouched either way. Neither is a sensitive grant (no attestation) and neither is ever delegated: an agent has
//! no microphone to lend and no face to show, so `may_delegate` refuses both at load and covers them never.
//!
//! **Asset packs:** `blobs` names `vulpine/blobs/1` (`blobs`), iroh-blobs fetches of a
//! shared voice or avatar pack. It is in the client role's set but **never a new row's default** (a row gains it only
//! by an explicit `invite --grant blobs`), and never delegated (an agent moves no packs). Going back to a binary older
//! than asset packs means revoking rows that name it (an unknown ALPN fails the whole file closed).
//!
//! **Reach through a paired device:** `hop` names `vulpine/hop/1` ([`crate::hop`]), and a row that
//! grants it is a forwarder: it may carry the sealed sessions of the labels its `peers` list names (`hop:<label>`, or
//! `hop:*` for every client row). It is **never a new row's default**, never delegated, and **sensitive**: the
//! row needs a hardware attestation, as an ssh row does. A row has `peers` exactly when it grants `hop`. Going back to
//! a binary older than forwarding means revoking forwarder rows first (an unknown ALPN or field fails the whole file
//! closed).
//!
//! **The relay door:** `door` names `vulpine/door/1` ([`crate::door_relay`]), and a row that grants it
//! is a relay: a device with a public address that passes a browser's sealed packets to the home door. The grant
//! **stands alone**: a relay's row grants nothing else, so a relay that is taken over opens no other protocol. It is
//! never a new row's default, never delegated, and **sensitive**. Going back to a binary older than the relay door
//! means revoking relay rows first.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::Proto;

/// The ACP ALPN (served once the ACP transport lands).
pub const ACP_ALPN: &[u8] = b"vulpine/acp/1";
/// The gateway-to-brain ALPN (served by the brain endpoint, `brain`).
pub const BRAIN_ALPN: &[u8] = b"vulpine/brain/1";
/// The delegation ALPN (`delegate`): an ephemeral key presents its record here, and an agent-signer
/// revokes one of its own delegations.
pub const DELEGATE_ALPN: &[u8] = b"vulpine/delegate/1";
/// The voice ALPN (`voice`): a control stream and media datagrams, `client` rows only, never delegated.
pub const VOICE_ALPN: &[u8] = b"vulpine/voice/1";
/// The avatar side ALPN: granted to new client rows, served once the avatar stream lands, never delegated.
pub const AVATAR_ALPN: &[u8] = b"vulpine/avatar/1";
/// The agent-session ALPN (`mcp`): delegated-only, never a row's grant.
pub const MCP_ALPN: &[u8] = b"vulpine/mcp/1";
/// The asset-pack ALPN (`blobs`): client rows by explicit grant only, never delegated.
pub const BLOBS_ALPN: &[u8] = b"vulpine/blobs/1";
/// The forwarding ALPN ([`crate::hop`]): client rows by explicit grant only, never delegated.
pub const HOP_ALPN: &[u8] = b"vulpine/hop/1";
/// The relay door's ALPN ([`crate::door_relay`]): a client row by explicit grant, alone on its row,
/// never delegated.
pub const DOOR_ALPN: &[u8] = b"vulpine/door/1";

/// Client ALPNs a row never carries: they are opened only by a delegated key (each ask is bound to a session, and
/// a machine's long-lived key has no session).
const DELEGATED_ONLY: [&[u8]; 1] = [MCP_ALPN];

/// Client ALPNs no delegation may name (an agent has no microphone to lend and no face to show, moves
/// no asset packs, carries no other device's session and no browser's packets).
const NOT_DELEGABLE: [&[u8]; 5] = [VOICE_ALPN, AVATAR_ALPN, BLOBS_ALPN, HOP_ALPN, DOOR_ALPN];

/// A service grant's "every service in the helper's table" name.
pub const ANY_SERVICE: &str = "*";

/// A forwarder's "every client row" peer.
pub const ANY_PEER: &str = "*";

/// The most grants one row may carry (ALPNs, services, delegations and peers together).
pub const MAX_GRANTS: usize = 16;

/// The short words `invite --grant` and the public read use, with their ALPNs.
const WORDS: [(&str, &[u8]); 13] = [
    ("ws", b"vulpine/ws/1"),
    ("relay", b"vulpine/relay/1"),
    ("quic", b"vulpine/quic/1"),
    ("acp", ACP_ALPN),
    ("tcp", b"vulpine/tcp/1"),
    ("brain", BRAIN_ALPN),
    ("delegate", DELEGATE_ALPN),
    ("voice", VOICE_ALPN),
    ("avatar", AVATAR_ALPN),
    ("mcp", MCP_ALPN),
    ("blobs", BLOBS_ALPN),
    ("hop", HOP_ALPN),
    ("door", DOOR_ALPN),
];

/// What a paired key is for. A role is chosen by the operator's invitation, never by the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Role {
    /// A native app, a browser shell, a Client Core or an ACP machine.
    #[default]
    Client,
    /// The brain endpoint the gateway drives.
    Brain,
    /// A key that signs single-use agent delegations.
    AgentSigner,
}

impl Role {
    pub const ALL: [Role; 3] = [Role::Client, Role::Brain, Role::AgentSigner];

    pub fn word(self) -> &'static str {
        match self {
            Role::Client => "client",
            Role::Brain => "brain",
            Role::AgentSigner => "agent-signer",
        }
    }

    pub fn from_word(word: &str) -> Option<Role> {
        Role::ALL.into_iter().find(|r| r.word() == word)
    }

    /// The ALPNs this role may ever open; a row's grants are a subset.
    pub fn alpns(self) -> &'static [&'static [u8]] {
        match self {
            Role::Client => &[
                b"vulpine/ws/1",
                b"vulpine/relay/1",
                b"vulpine/quic/1",
                ACP_ALPN,
                b"vulpine/tcp/1",
                VOICE_ALPN,
                AVATAR_ALPN,
                MCP_ALPN,
                BLOBS_ALPN,
                HOP_ALPN,
                DOOR_ALPN,
            ],
            Role::Brain => &[BRAIN_ALPN],
            Role::AgentSigner => &[DELEGATE_ALPN],
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.word())
    }
}

/// Why a set of grants was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantError {
    /// A word, ALPN or service that is not one.
    Unknown,
    /// An ALPN the row's role does not list (grants narrow a role, never widen it).
    OutsideRole,
    /// A service whose ALPN the row does not grant.
    ServiceWithoutAlpn,
    /// `may_delegate` on a row that is not an `agent-signer`, or naming something a client could not open.
    Delegation,
    /// More than [`MAX_GRANTS`], or one named twice.
    TooMany,
    /// A new `vulpine/tcp/1` or `vulpine/hop/1` grant while attestation is off (ssh needs an attested row;
    /// so does a forwarder).
    NeedsAttestation,
    /// `peers` without `vulpine/hop/1`, `vulpine/hop/1` with no peer, or a peer that is not a label or `*`.
    Peers,
    /// `vulpine/door/1` beside any other grant (a relay's row grants that and nothing else).
    DoorAlone,
}

impl fmt::Display for GrantError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            GrantError::Unknown => {
                "a grant is ws, relay, quic, quic:<service>, acp, voice, avatar, blobs, tcp:<service>, hop:<label>, hop:*, door, brain or delegate"
            }
            GrantError::OutsideRole => "a grant outside the role's set (grants narrow a role, never widen it)",
            GrantError::ServiceWithoutAlpn => "a service grant whose protocol is not granted",
            GrantError::Delegation => "only an agent-signer row may delegate, and only what a client may open",
            GrantError::TooMany => "too many grants, or one named twice",
            GrantError::NeedsAttestation => {
                "ssh grants need an attested device, and so do hop and door grants; [reach] attest is off: set attest = \"sensitive\""
            }
            GrantError::Peers => {
                "a forwarder names who it carries: hop:<label> for one paired device, hop:* for every client"
            }
            GrantError::DoorAlone => "a relay's row grants door and nothing else",
        })
    }
}

impl std::error::Error for GrantError {}

/// What one paired row may open: ALPNs, the services inside `vulpine/quic/1` and `vulpine/tcp/1` (`quic:<name>`,
/// `tcp:<name>`, or `<proto>:*` for every service in the helper's table), what an `agent-signer` may delegate, and
/// whose sessions a forwarder may carry.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grants {
    pub alpns: Vec<String>,
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub may_delegate: Vec<String>,
    /// The labels whose sessions this row may carry to the gateway, or [`ANY_PEER`]. Empty, and absent
    /// from the stored row, unless the row grants `vulpine/hop/1`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peers: Vec<String>,
}

fn alpn_of(word: &str) -> Option<&'static [u8]> {
    WORDS.iter().find(|(w, _)| *w == word).map(|(_, a)| *a)
}

fn word_of(alpn: &[u8]) -> Option<&'static str> {
    WORDS.iter().find(|(_, a)| *a == alpn).map(|(w, _)| *w)
}

fn alpn_text(word: &str) -> String {
    String::from_utf8_lossy(alpn_of(word).unwrap_or_default()).into_owned()
}

/// `quic:<name>` or `tcp:<name>`: the protocol word and the name, when both are well formed.
fn split_service(grant: &str) -> Option<(&str, &str)> {
    let (proto, name) = grant.split_once(':')?;
    let named = name == ANY_SERVICE || crate::service_header(name).is_ok();
    (matches!(proto, "quic" | "tcp") && named).then_some((proto, name))
}

impl Grants {
    /// A new row's grants for `role` when the invitation names none: the role's whole set, except `vulpine/tcp/1`,
    /// which a new row gets only by an explicit grant once custody lands. A client gets `voice` and `avatar`
    /// (an older row re-pairs to gain them).
    pub fn for_role(role: Role) -> Grants {
        match role {
            Role::Client => Grants {
                alpns: ["ws", "relay", "quic", "acp", "voice", "avatar"]
                    .map(alpn_text)
                    .to_vec(),
                services: vec![format!("quic:{ANY_SERVICE}")],
                ..Grants::default()
            },
            Role::Brain => Grants {
                alpns: vec![alpn_text("brain")],
                ..Grants::default()
            },
            Role::AgentSigner => Grants {
                alpns: vec![alpn_text("delegate")],
                ..Grants::default()
            },
        }
    }

    /// A row read from a `version: 1` file: today's grants, ws, relay, quic and every `helper_tcp` service.
    pub fn legacy_client() -> Grants {
        Grants {
            alpns: ["ws", "relay", "quic", "tcp"].map(alpn_text).to_vec(),
            services: vec![format!("quic:{ANY_SERVICE}"), format!("tcp:{ANY_SERVICE}")],
            ..Grants::default()
        }
    }

    /// The grants `invite --role ROLE --grant WORD...` asks for: none named means [`Grants::for_role`]; otherwise
    /// exactly the words named (`ws`, `relay`, `quic`, `quic:<service>`, `acp`, `tcp:<service>`, `brain`,
    /// `delegate`), checked against the role. A tcp grant names its one service (`--grant tcp:ssh`); a
    /// bare `tcp` or `tcp:*` is refused, so no new row gets every service on the allow-list. A forwarder's grant names
    /// who it carries (`hop:<label>` or `hop:*`); a bare `hop` is refused.
    pub fn from_words(role: Role, words: &[&str]) -> Result<Grants, GrantError> {
        if words.is_empty() {
            return Ok(Grants::for_role(role));
        }
        let mut grants = Grants::default();
        for word in words {
            if *word == "tcp" || *word == "tcp:*" {
                return Err(GrantError::Unknown);
            }
            if *word == "hop" {
                return Err(GrantError::Peers);
            }
            if let Some(peer) = word.strip_prefix("hop:") {
                if !peer_ok(peer) {
                    return Err(GrantError::Peers);
                }
                if grants.peers.iter().any(|p| p == peer) {
                    return Err(GrantError::TooMany);
                }
                let alpn = alpn_text("hop");
                if !grants.alpns.contains(&alpn) {
                    grants.alpns.push(alpn);
                }
                grants.peers.push(peer.to_string());
                continue;
            }
            let (alpn_word, service) = match split_service(word) {
                Some((proto, name)) => (proto, Some(format!("{proto}:{name}"))),
                None if *word == "quic" => ("quic", Some(format!("quic:{ANY_SERVICE}"))),
                None if alpn_of(word).is_some() => (*word, None),
                None => return Err(GrantError::Unknown),
            };
            let alpn = alpn_text(alpn_word);
            if !grants.alpns.contains(&alpn) {
                grants.alpns.push(alpn);
            }
            if let Some(service) = service {
                if grants.services.contains(&service) {
                    return Err(GrantError::TooMany);
                }
                grants.services.push(service);
            }
        }
        grants.check(role)?;
        Ok(grants)
    }

    /// The load rule: every ALPN known and in the role's set, every service under a granted ALPN, delegation only
    /// for an `agent-signer`, peers exactly when `vulpine/hop/1` is granted, `vulpine/door/1` alone on its row,
    /// nothing twice, at most [`MAX_GRANTS`].
    pub fn check(&self, role: Role) -> Result<(), GrantError> {
        let total =
            self.alpns.len() + self.services.len() + self.may_delegate.len() + self.peers.len();
        if total > MAX_GRANTS
            || has_duplicates(&self.alpns)
            || has_duplicates(&self.services)
            || has_duplicates(&self.peers)
        {
            return Err(GrantError::TooMany);
        }
        if self.carries_any() == self.peers.is_empty() || !self.peers.iter().all(|p| peer_ok(p)) {
            return Err(GrantError::Peers);
        }
        if self.relays_doors() && total != 1 {
            return Err(GrantError::DoorAlone);
        }
        for alpn in &self.alpns {
            if word_of(alpn.as_bytes()).is_none() {
                return Err(GrantError::Unknown);
            }
            if !role.alpns().contains(&alpn.as_bytes()) || DELEGATED_ONLY.contains(&alpn.as_bytes())
            {
                return Err(GrantError::OutsideRole);
            }
        }
        for service in &self.services {
            let (proto, _name) = split_service(service).ok_or(GrantError::Unknown)?;
            if !self.alpns.contains(&alpn_text(proto)) {
                return Err(GrantError::ServiceWithoutAlpn);
            }
        }
        if !self.may_delegate.is_empty() {
            if role != Role::AgentSigner || has_duplicates(&self.may_delegate) {
                return Err(GrantError::Delegation);
            }
            let client = Role::Client.alpns();
            for grant in &self.may_delegate {
                // A delegated tcp key names its one service, as a row's tcp grant does.
                let ok = match split_service(grant) {
                    Some(("tcp", ANY_SERVICE)) => false,
                    Some(_) => true,
                    None => {
                        grant != "tcp"
                            && alpn_of(grant).is_some_and(|a| client.contains(&a) && delegable(a))
                    }
                };
                if !ok {
                    return Err(GrantError::Delegation);
                }
            }
        }
        Ok(())
    }

    /// True when this row may open `alpn`.
    pub fn allows_alpn(&self, alpn: &[u8]) -> bool {
        self.alpns.iter().any(|a| a.as_bytes() == alpn)
    }

    /// True when this row may open `service` inside `proto` (`Quic` or `Tcp`): the ALPN is granted and the services
    /// name it or `<proto>:*`.
    pub fn allows_service(&self, proto: Proto, service: &str) -> bool {
        let word = match proto {
            Proto::Quic => "quic",
            Proto::Tcp => "tcp",
            Proto::Ws | Proto::Relay => return false,
        };
        self.allows_alpn(proto.alpn())
            && self.services.iter().any(|s| {
                split_service(s)
                    .is_some_and(|(p, n)| p == word && (n == ANY_SERVICE || n == service))
            })
    }

    /// True when this row is a forwarder (it grants `vulpine/hop/1`).
    pub fn carries_any(&self) -> bool {
        self.allows_alpn(HOP_ALPN)
    }

    /// True when this row is a relay (it grants `vulpine/door/1`).
    pub fn relays_doors(&self) -> bool {
        self.allows_alpn(DOOR_ALPN)
    }

    /// True when this row may carry the sessions of the row labeled `label`.
    pub fn carries(&self, label: &str) -> bool {
        self.carries_any() && self.peers.iter().any(|p| p == ANY_PEER || p == label)
    }

    /// True when this row may open `vulpine/tcp/1` at all.
    pub fn opens_tcp(&self) -> bool {
        self.allows_alpn(Proto::Tcp.alpn())
    }

    /// True when this row may delegate a `vulpine/tcp/1` service (an ssh key by delegation needs an attested signer,
    /// as an ssh row does).
    pub fn delegates_tcp(&self) -> bool {
        self.may_delegate.iter().any(|g| g.starts_with("tcp:"))
    }

    /// True when `may_delegate` covers one connection on `alpn` (a client protocol) and, for `vulpine/quic/1` and
    /// `vulpine/tcp/1`, its one `service`: the word itself (`ws`, `relay`, `acp`, `quic` for every quic service), or
    /// `quic:<name>`, `quic:*`, `tcp:<name>`. Fail closed: a service where none belongs, or none where one must be.
    /// `vulpine/mcp/1` names its session's kind as the service, and the word `mcp` covers every kind; the kind
    /// word itself is checked by the ledger (`mcp::kind_ok`).
    pub fn may_delegate_covers(&self, alpn: &[u8], service: Option<&str>) -> bool {
        let Some(word) =
            word_of(alpn).filter(|_| Role::Client.alpns().contains(&alpn) && delegable(alpn))
        else {
            return false;
        };
        let named = matches!(word, "quic" | "tcp" | "mcp");
        match (named, service) {
            (false, None) => self.may_delegate.iter().any(|g| g == word),
            (true, Some(name)) => self.may_delegate.iter().any(|g| {
                (matches!(word, "quic" | "mcp") && g == word)
                    || split_service(g).is_some_and(|(p, n)| {
                        p == word && (n == name || (p != "tcp" && n == ANY_SERVICE))
                    })
            }),
            _ => false,
        }
    }

    /// `invite --role agent-signer --may-delegate G...`: what the signer's delegations may open, checked by the
    /// load rule (only an agent-signer delegates; only client protocols; a tcp delegation names its service).
    pub fn delegating(mut self, role: Role, words: &[&str]) -> Result<Grants, GrantError> {
        self.may_delegate = words.iter().map(|w| (*w).to_string()).collect();
        self.check(role)?;
        Ok(self)
    }

    /// The public read (`paired`, the Admin cards): short words, never a key. `quic` and `tcp` read as their
    /// services (`quic` alone for every service, `tcp:ssh` for one), `hop` as who it carries (`hop:<label>`, `hop:*`).
    pub fn words(&self) -> Vec<String> {
        let mut out = Vec::new();
        for alpn in &self.alpns {
            let Some(word) = word_of(alpn.as_bytes()) else {
                continue;
            };
            if matches!(word, "quic" | "tcp") {
                for service in &self.services {
                    if let Some((proto, name)) = split_service(service).filter(|(p, _)| *p == word)
                    {
                        out.push(if name == ANY_SERVICE {
                            proto.to_string()
                        } else {
                            format!("{proto}:{name}")
                        });
                    }
                }
            } else if word == "hop" {
                out.extend(self.peers.iter().map(|peer| format!("hop:{peer}")));
            } else {
                out.push(word.to_string());
            }
        }
        out
    }
}

/// True for one entry of a forwarder's `peers`: a fleet label, or [`ANY_PEER`].
fn peer_ok(peer: &str) -> bool {
    peer == ANY_PEER || crate::pairing::valid_label(peer)
}

/// True when a delegation may name `alpn` (voice and avatar never).
fn delegable(alpn: &[u8]) -> bool {
    !NOT_DELEGABLE.contains(&alpn)
}

fn has_duplicates(items: &[String]) -> bool {
    items
        .iter()
        .enumerate()
        .any(|(i, item)| items[..i].contains(item))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_client_gets_ws_relay_quic_acp_voice_and_avatar_and_never_tcp() {
        let g = Grants::for_role(Role::Client);
        assert_eq!(g.words(), ["ws", "relay", "quic", "acp", "voice", "avatar"]);
        assert!(g.allows_alpn(VOICE_ALPN), "voice by default");
        assert!(g.allows_alpn(AVATAR_ALPN), "avatar by default");
        assert!(!g.opens_tcp());
        assert!(g.allows_service(Proto::Quic, "echo"));
        assert!(!g.allows_service(Proto::Tcp, "ssh"));
        g.check(Role::Client).unwrap();
    }

    #[test]
    fn a_v1_row_keeps_todays_grants_tcp_included() {
        let g = Grants::legacy_client();
        assert_eq!(g.words(), ["ws", "relay", "quic", "tcp"]);
        assert!(g.allows_service(Proto::Tcp, "ssh"));
        assert!(!g.allows_alpn(ACP_ALPN));
        assert!(
            !g.allows_alpn(VOICE_ALPN),
            "an older row re-pairs to gain voice"
        );
        g.check(Role::Client).unwrap();
    }

    #[test]
    fn voice_is_a_client_grant_and_never_delegated() {
        let g = Grants::from_words(Role::Client, &["ws", "relay", "quic", "acp", "voice"]).unwrap();
        assert_eq!(g.words(), ["ws", "relay", "quic", "acp", "voice"]);
        g.check(Role::Client).unwrap();
        let g = Grants::from_words(Role::Client, &["voice"]).unwrap();
        assert_eq!(g.words(), ["voice"]);
        assert!(g.allows_alpn(VOICE_ALPN));
        assert!(!g.allows_alpn(Proto::Ws.alpn()));
        for role in [Role::Brain, Role::AgentSigner] {
            assert_eq!(
                Grants::from_words(role, &["voice"]),
                Err(GrantError::OutsideRole)
            );
            assert!(!Grants::for_role(role).allows_alpn(VOICE_ALPN));
        }
        assert_eq!(
            Grants::for_role(Role::AgentSigner).delegating(Role::AgentSigner, &["voice"]),
            Err(GrantError::Delegation)
        );
        let mut signer = Grants::for_role(Role::AgentSigner)
            .delegating(Role::AgentSigner, &["ws"])
            .unwrap();
        signer.may_delegate.push("voice".into());
        assert_eq!(signer.check(Role::AgentSigner), Err(GrantError::Delegation));
        assert!(!signer.may_delegate_covers(VOICE_ALPN, None));
        assert_eq!(
            Grants::for_role(Role::AgentSigner).delegating(Role::AgentSigner, &["avatar"]),
            Err(GrantError::Delegation)
        );
        assert!(!signer.may_delegate_covers(AVATAR_ALPN, None));
        assert_eq!(
            Grants::from_words(Role::Brain, &["avatar"]),
            Err(GrantError::OutsideRole)
        );
    }

    #[test]
    fn an_ssh_grant_names_its_one_service() {
        let g = Grants::from_words(Role::Client, &["ws", "tcp:ssh"]).unwrap();
        assert_eq!(g.words(), ["ws", "tcp:ssh"]);
        assert!(g.allows_service(Proto::Tcp, "ssh"));
        assert!(!g.allows_service(Proto::Tcp, "git"));
        for words in [&["tcp"][..], &["tcp:*"]] {
            assert_eq!(
                Grants::from_words(Role::Client, words),
                Err(GrantError::Unknown)
            );
        }
        assert_eq!(
            Grants::from_words(Role::Brain, &["tcp:ssh"]),
            Err(GrantError::OutsideRole)
        );
    }

    #[test]
    fn grants_narrow_a_role_and_never_widen_it() {
        let g = Grants::from_words(Role::Client, &["ws", "quic:echo"]).unwrap();
        assert_eq!(g.words(), ["ws", "quic:echo"]);
        assert!(g.allows_service(Proto::Quic, "echo"));
        assert!(!g.allows_service(Proto::Quic, "tts"));
        assert!(!g.allows_alpn(Proto::Relay.alpn()));
        assert_eq!(
            Grants::from_words(Role::Brain, &["ws"]),
            Err(GrantError::OutsideRole)
        );
        assert_eq!(
            Grants::from_words(Role::Client, &["brain"]),
            Err(GrantError::OutsideRole)
        );
        assert_eq!(
            Grants::from_words(Role::Client, &["telnet"]),
            Err(GrantError::Unknown)
        );
        assert_eq!(
            Grants::from_words(Role::Client, &["quic:a b"]),
            Err(GrantError::Unknown)
        );
        assert_eq!(Grants::for_role(Role::Brain).words(), ["brain"]);
        assert_eq!(Grants::for_role(Role::AgentSigner).words(), ["delegate"]);
    }

    #[test]
    fn the_load_rule_fails_closed() {
        let mut g = Grants::for_role(Role::Brain);
        g.alpns.push("vulpine/tcp/1".into());
        assert_eq!(g.check(Role::Brain), Err(GrantError::OutsideRole));
        let mut g = Grants::for_role(Role::Client);
        g.services.push("tcp:ssh".into());
        assert_eq!(g.check(Role::Client), Err(GrantError::ServiceWithoutAlpn));
        let mut g = Grants::for_role(Role::Client);
        g.may_delegate.push("ws".into());
        assert_eq!(g.check(Role::Client), Err(GrantError::Delegation));
        let mut g = Grants::for_role(Role::AgentSigner);
        g.may_delegate = vec!["ws".into(), "tcp:ssh".into()];
        g.check(Role::AgentSigner).unwrap();
        g.may_delegate.push("brain".into());
        assert_eq!(g.check(Role::AgentSigner), Err(GrantError::Delegation));
        let mut g = Grants::for_role(Role::Client);
        g.alpns.push("vulpine/ws/2".into());
        assert_eq!(g.check(Role::Client), Err(GrantError::Unknown));
        let mut g = Grants::for_role(Role::Client);
        g.alpns.push("vulpine/ws/1".into());
        assert_eq!(g.check(Role::Client), Err(GrantError::TooMany));
    }

    #[test]
    fn may_delegate_covers_exactly_what_it_names() {
        let g = Grants::for_role(Role::AgentSigner)
            .delegating(Role::AgentSigner, &["ws", "quic:echo", "tcp:ssh"])
            .unwrap();
        assert!(g.may_delegate_covers(b"vulpine/ws/1", None));
        assert!(!g.may_delegate_covers(b"vulpine/ws/1", Some("echo")));
        assert!(!g.may_delegate_covers(b"vulpine/relay/1", None));
        assert!(g.may_delegate_covers(b"vulpine/quic/1", Some("echo")));
        assert!(!g.may_delegate_covers(b"vulpine/quic/1", Some("tts")));
        assert!(!g.may_delegate_covers(b"vulpine/quic/1", None));
        assert!(g.may_delegate_covers(b"vulpine/tcp/1", Some("ssh")));
        assert!(!g.may_delegate_covers(b"vulpine/tcp/1", Some("git")));
        assert!(!g.may_delegate_covers(BRAIN_ALPN, None));
        assert!(!g.may_delegate_covers(DELEGATE_ALPN, None));
        assert!(g.delegates_tcp());
        let every = Grants::for_role(Role::AgentSigner)
            .delegating(Role::AgentSigner, &["quic"])
            .unwrap();
        assert!(every.may_delegate_covers(b"vulpine/quic/1", Some("tts")));
        assert!(!every.delegates_tcp());
        for bad in [&["tcp"][..], &["tcp:*"], &["brain"], &["delegate"]] {
            assert_eq!(
                Grants::for_role(Role::AgentSigner).delegating(Role::AgentSigner, bad),
                Err(GrantError::Delegation),
                "{bad:?}"
            );
        }
        assert_eq!(
            Grants::for_role(Role::Client).delegating(Role::Client, &["ws"]),
            Err(GrantError::Delegation)
        );
    }

    /// `mcp` is delegated-only. No row carries it (an invitation asking for it is refused, as is a hand-edited
    /// row), an agent-signer may delegate it, and the delegation names one kind as its service.
    #[test]
    fn mcp_is_never_a_rows_grant_and_only_delegated_with_its_kind() {
        for role in Role::ALL {
            assert_eq!(
                Grants::from_words(role, &["mcp"]),
                Err(GrantError::OutsideRole),
                "{role}"
            );
            assert!(!Grants::for_role(role).allows_alpn(MCP_ALPN));
        }
        let mut row = Grants::for_role(Role::Client);
        row.alpns.push("vulpine/mcp/1".into());
        assert_eq!(row.check(Role::Client), Err(GrantError::OutsideRole));
        let signer = Grants::for_role(Role::AgentSigner)
            .delegating(Role::AgentSigner, &["mcp"])
            .unwrap();
        assert!(signer.may_delegate_covers(MCP_ALPN, Some("claude-code")));
        assert!(signer.may_delegate_covers(MCP_ALPN, Some("codex")));
        assert!(
            !signer.may_delegate_covers(MCP_ALPN, None),
            "an MCP delegation names its kind"
        );
        assert!(!signer.may_delegate_covers(b"vulpine/ws/1", None));
        let ws_only = Grants::for_role(Role::AgentSigner)
            .delegating(Role::AgentSigner, &["ws"])
            .unwrap();
        assert!(!ws_only.may_delegate_covers(MCP_ALPN, Some("claude-code")));
        assert_eq!(
            Grants::for_role(Role::AgentSigner).delegating(Role::AgentSigner, &["mcp:codex"]),
            Err(GrantError::Delegation)
        );
    }

    /// `blobs` is a client grant by explicit word only, never a default, never another role's, never delegated.
    #[test]
    fn blobs_is_an_explicit_client_grant_and_never_delegated() {
        for role in Role::ALL {
            assert!(!Grants::for_role(role).allows_alpn(BLOBS_ALPN), "{role}");
        }
        assert!(!Grants::legacy_client().allows_alpn(BLOBS_ALPN));
        let g = Grants::from_words(Role::Client, &["ws", "blobs"]).unwrap();
        assert_eq!(g.words(), ["ws", "blobs"]);
        assert!(g.allows_alpn(BLOBS_ALPN));
        for role in [Role::Brain, Role::AgentSigner] {
            assert_eq!(
                Grants::from_words(role, &["blobs"]),
                Err(GrantError::OutsideRole)
            );
        }
        assert_eq!(
            Grants::for_role(Role::AgentSigner).delegating(Role::AgentSigner, &["blobs"]),
            Err(GrantError::Delegation)
        );
    }

    #[test]
    fn a_forwarder_names_who_it_carries_and_is_never_a_default() {
        assert!(!Grants::for_role(Role::Client).carries_any());
        let g =
            Grants::from_words(Role::Client, &["ws", "hop:phone", "hop:kitchen tablet"]).unwrap();
        assert_eq!(g.words(), ["ws", "hop:phone", "hop:kitchen tablet"]);
        assert!(g.carries("phone") && g.carries("kitchen tablet"));
        assert!(!g.carries("laptop"));
        g.check(Role::Client).unwrap();
        let every = Grants::from_words(Role::Client, &["hop:*"]).unwrap();
        assert_eq!(every.words(), ["hop:*"]);
        assert!(every.carries("anyone"));
        // A bare word names nobody; a peer is a label or the star; nothing twice.
        for (words, err) in [
            (&["hop"][..], GrantError::Peers),
            (&["hop:"][..], GrantError::Peers),
            (&["hop:a/b"][..], GrantError::Peers),
            (&["hop:phone", "hop:phone"][..], GrantError::TooMany),
        ] {
            assert_eq!(
                Grants::from_words(Role::Client, words),
                Err(err),
                "{words:?}"
            );
        }
        for role in [Role::Brain, Role::AgentSigner] {
            assert_eq!(
                Grants::from_words(role, &["hop:*"]),
                Err(GrantError::OutsideRole)
            );
        }
        // Never delegated: an agent carries no other device's session.
        let signer = Grants::for_role(Role::AgentSigner);
        assert_eq!(
            signer.clone().delegating(Role::AgentSigner, &["hop"]),
            Err(GrantError::Delegation)
        );
        assert!(!signer.may_delegate_covers(HOP_ALPN, None));
    }

    /// A relay's row grants `door` and nothing else, is never a default, and is never delegated.
    #[test]
    fn a_relays_row_grants_door_and_nothing_else() {
        assert!(!Grants::for_role(Role::Client).relays_doors());
        let relay = Grants::from_words(Role::Client, &["door"]).unwrap();
        assert!(relay.relays_doors());
        assert_eq!(relay.words(), ["door"]);
        assert!(relay.allows_alpn(DOOR_ALPN) && !relay.allows_alpn(VOICE_ALPN));
        for beside in [
            &["door", "voice"][..],
            &["ws", "door"][..],
            &["door", "hop:phone"][..],
            &["door", "tcp:ssh"][..],
        ] {
            assert_eq!(
                Grants::from_words(Role::Client, beside),
                Err(GrantError::DoorAlone),
                "{beside:?}"
            );
        }
        for role in [Role::Brain, Role::AgentSigner] {
            assert_eq!(
                Grants::from_words(role, &["door"]),
                Err(GrantError::OutsideRole)
            );
        }
        let signer = Grants::for_role(Role::AgentSigner);
        assert_eq!(
            signer.clone().delegating(Role::AgentSigner, &["door"]),
            Err(GrantError::Delegation)
        );
        assert!(!signer.may_delegate_covers(DOOR_ALPN, None));
        // A stored row that names it beside something else fails the load rule.
        let mut widened = relay;
        widened.alpns.push("vulpine/ws/1".to_string());
        assert_eq!(widened.check(Role::Client), Err(GrantError::DoorAlone));
    }

    #[test]
    fn a_row_has_peers_exactly_when_it_grants_hop() {
        let mut peers_only = Grants::for_role(Role::Client);
        peers_only.peers.push("phone".to_string());
        assert_eq!(peers_only.check(Role::Client), Err(GrantError::Peers));
        let mut hop_only = Grants::for_role(Role::Client);
        hop_only.alpns.push("vulpine/hop/1".to_string());
        assert_eq!(hop_only.check(Role::Client), Err(GrantError::Peers));
        assert!(
            !hop_only.carries("phone"),
            "a forwarder with no peer carries nobody"
        );
        hop_only.peers.push("not a/label".to_string());
        assert_eq!(hop_only.check(Role::Client), Err(GrantError::Peers));
    }

    #[test]
    fn a_stored_row_without_peers_reads_and_writes_as_before() {
        let plain = Grants::for_role(Role::Client);
        let text = serde_json::to_string(&plain).unwrap();
        assert!(
            !text.contains("peers"),
            "an older helper must still read it: {text}"
        );
        assert_eq!(serde_json::from_str::<Grants>(&text).unwrap(), plain);
        let forwarder = Grants::from_words(Role::Client, &["hop:phone"]).unwrap();
        let text = serde_json::to_string(&forwarder).unwrap();
        assert!(text.contains(r#""peers":["phone"]"#), "{text}");
        assert_eq!(serde_json::from_str::<Grants>(&text).unwrap(), forwarder);
    }

    #[test]
    fn roles_have_one_word_each() {
        for role in Role::ALL {
            assert_eq!(Role::from_word(role.word()), Some(role));
            let json = serde_json::to_string(&role).unwrap();
            assert_eq!(json, format!("\"{}\"", role.word()));
        }
        assert_eq!(Role::from_word("admin"), None);
    }
}
