//! Which forwarders may carry this device, and where one is.
//!
//! The gateway hands each client its forwarders' keys while the client can reach it, and
//! local-network discovery supplies only an address. No forwarder announces a whole key.
//!
//! - **The gateway answers** on `vulpine/forwarders/1` ([`ForwardersServer`]): the keys of the paired rows that may
//!   carry the asking key ([`reach_core::hop::forwarders_for`]), at most eight. Any paired row may ask; it learns
//!   only devices already allowed to carry it.
//! - **A client asks and keeps the answer** ([`ask`], [`save`], [`kept`]) in `forwarders.json`, 0600, beside its
//!   `gateway.json`. Public keys only.
//! - **When its own routes fail** it matches what a browse found against the kept keys by their public tag
//!   ([`locate`]) and asks each located forwarder to carry it ([`via`]). A tag proves nothing: the dial names the
//!   forwarder's whole key, and the forwarder's carrying is the gateway's decision.

use std::net::SocketAddr;
use std::time::Duration;

use iroh::endpoint::{Connection, VarInt};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr, EndpointId, TransportAddr};
use reach_core::close::DONE;
use reach_core::hop::{
    decode_forwarders, encode_forwarders, forwarders_for, FORWARDERS_ASK, FORWARDERS_MAX,
};
use reach_core::session::Found;
use serde::{Deserialize, Serialize};

use super::{through, Hop, HopCarrier, HopError, OPEN_WAIT};
use crate::attest::peer_id;
use crate::helper::Gate;
use crate::pairing::{read_private, Store, StoreError};
use crate::{open_error, OpenError, ROUTE_KIND};

/// The gateway's answer to "who may carry me?".
pub use reach_core::alpn::FORWARDERS_ALPN;

/// The client's kept list, in its reach folder.
pub const FORWARDERS_FILE: &str = "forwarders.json";
/// How long one forwarder is given to say it carries this device.
pub const VIA_WAIT: Duration = Duration::from_secs(5);
/// The most addresses one located forwarder is dialed at.
const ADDRS_MAX: usize = 8;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListFile {
    version: u32,
    /// Forwarders' public keys, as hex.
    keys: Vec<String>,
}

/// Keep `keys` as this client's forwarders, replacing what was kept.
pub fn save(store: &Store, keys: &[EndpointId]) -> Result<(), StoreError> {
    let _lock = store.lock()?;
    let file = ListFile {
        version: 1,
        keys: keys
            .iter()
            .take(FORWARDERS_MAX)
            .map(ToString::to_string)
            .collect(),
    };
    store.write_json(FORWARDERS_FILE, &file)
}

/// The forwarders this client kept; empty when it never asked.
pub fn kept(store: &Store) -> Result<Vec<EndpointId>, StoreError> {
    let Some(text) = read_private(&store.dir().join(FORWARDERS_FILE))? else {
        return Ok(Vec::new());
    };
    let file: ListFile =
        serde_json::from_str(&text).map_err(|_| StoreError::Corrupt(FORWARDERS_FILE))?;
    if file.version != 1 || file.keys.len() > FORWARDERS_MAX {
        return Err(StoreError::Corrupt(FORWARDERS_FILE));
    }
    file.keys
        .iter()
        .map(|key| {
            key.parse()
                .map_err(|_| StoreError::Corrupt(FORWARDERS_FILE))
        })
        .collect()
}

/// The helper's handler for `vulpine/forwarders/1`. The accept rule ran first: the asking key is paired.
#[derive(Debug, Clone)]
pub struct ForwardersServer {
    gate: Gate,
}

impl ForwardersServer {
    pub fn new(gate: Gate) -> Self {
        ForwardersServer { gate }
    }
}

impl ProtocolHandler for ForwardersServer {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let asking = conn.remote_id().to_string();
        let exchange = async {
            let (mut send, mut recv) = conn.accept_bi().await.ok()?;
            let mut ask = [0u8; 1];
            recv.read_exact(&mut ask).await.ok()?;
            if ask[0] != FORWARDERS_ASK {
                return None;
            }
            // The list as it is now; a store that cannot be read answers nothing.
            // Only rows the gate would admit under today's pins, the asking one included.
            let policy = self.gate.policy();
            let mut rows = self.gate.store().paired().ok()?;
            rows.retain(|row| row.admissible_under(policy));
            let client = rows.iter().find(|row| row.endpoint_id == asking)?;
            let keys = forwarders_for(&rows, client, policy.mode);
            send.write_all(&encode_forwarders(&keys)).await.ok()?;
            send.finish().ok()?;
            // Wait for the client to read the answer and close (or for the timeout).
            let _closed = conn.closed().await;
            Some(())
        };
        let _done = tokio::time::timeout(OPEN_WAIT, exchange).await;
        conn.close(VarInt::from_u32(DONE), b"");
        Ok(())
    }
}

/// Ask `gateway` which forwarders may carry this endpoint's key. An error when the gateway does not serve the
/// protocol, or gave no whole answer.
pub async fn ask(endpoint: &Endpoint, gateway: EndpointAddr) -> Result<Vec<EndpointId>, OpenError> {
    let conn = endpoint
        .connect(gateway, FORWARDERS_ALPN)
        .await
        .map_err(|err| open_error("forwarders connect", err))?;
    let answer = async {
        let (mut send, mut recv) = conn.open_bi().await.ok()?;
        send.write_all(&[FORWARDERS_ASK]).await.ok()?;
        send.finish().ok()?;
        let bytes = recv.read_to_end(1 + 32 * FORWARDERS_MAX).await.ok()?;
        decode_forwarders(&bytes)
    };
    let answered = tokio::time::timeout(OPEN_WAIT, answer).await.ok().flatten();
    conn.close(VarInt::from_u32(DONE), b"");
    let keys = answered.ok_or_else(|| OpenError::new(ROUTE_KIND, "forwarders: no answer"))?;
    Ok(keys
        .iter()
        .filter_map(crate::session::endpoint_id)
        .collect())
}

/// The kept forwarders a browse found, each with the addresses to dial it at: a found record whose tag is a kept
/// key's tag, and only its addresses on a local network ([`crate::discover::nearby`]). In `kept`'s order.
pub fn locate(kept: &[EndpointId], found: &[Found]) -> Vec<EndpointAddr> {
    let mut out = Vec::new();
    for id in kept {
        let tag = peer_id(*id).tag();
        let mut addrs: Vec<SocketAddr> = Vec::new();
        let hints = found
            .iter()
            .filter(|one| one.tag == tag)
            .flat_map(|one| &one.hints)
            .filter(|hint| hint.route == ROUTE_KIND);
        for hint in hints {
            let Ok(addr) = hint.addr.parse::<SocketAddr>() else {
                continue;
            };
            if crate::discover::nearby(&addr) && !addrs.contains(&addr) && addrs.len() < ADDRS_MAX {
                addrs.push(addr);
            }
        }
        if !addrs.is_empty() {
            let addrs = addrs.into_iter().map(TransportAddr::Ip);
            out.push(EndpointAddr::from_parts(*id, addrs));
        }
    }
    out
}

/// Ask each of `candidates` in turn to carry this endpoint to `gateway`; the first that does is returned. With no
/// candidate, [`HopError::NoForwarder`]; otherwise the last one's refusal.
pub async fn via(
    endpoint: &Endpoint,
    carrier: &HopCarrier,
    candidates: &[EndpointAddr],
    gateway: EndpointId,
) -> Result<Hop, HopError> {
    let mut last = HopError::NoForwarder;
    for candidate in candidates {
        let asked = through(endpoint, carrier, candidate.clone(), gateway);
        match tokio::time::timeout(VIA_WAIT, asked).await {
            Ok(Ok(hop)) => return Ok(hop),
            Ok(Err(err)) => last = err,
            Err(_) => {
                last = HopError::Open(OpenError::new(
                    ROUTE_KIND,
                    "hop: the forwarder did not answer",
                ));
            }
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use reach_core::session::Hint;

    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::path::PathBuf::from(".t").join(format!("hl{}-{name}", std::process::id()));
        let _gone = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn id(seed: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[seed; 32]).public()
    }

    fn found(of: EndpointId, addrs: &[&str]) -> Found {
        Found {
            label: "Vulpine reach".to_string(),
            tag: peer_id(of).tag(),
            hints: addrs
                .iter()
                .map(|addr| Hint {
                    route: ROUTE_KIND,
                    addr: (*addr).to_string(),
                })
                .collect(),
        }
    }

    #[test]
    fn the_kept_list_round_trips_owner_only_and_a_damaged_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let store = Store::open(&scratch("kept")).unwrap();
        assert_eq!(kept(&store).unwrap(), Vec::new());
        save(&store, &[id(1), id(2)]).unwrap();
        assert_eq!(kept(&store).unwrap(), [id(1), id(2)]);
        let path = store.dir().join(FORWARDERS_FILE);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // An empty answer replaces what was kept: a forwarder the gateway no longer names is forgotten.
        save(&store, &[]).unwrap();
        assert_eq!(kept(&store).unwrap(), Vec::new());
        std::fs::write(&path, "{\"version\":1,\"keys\":[\"nope\"]}\n").unwrap();
        assert!(matches!(
            kept(&store),
            Err(StoreError::Corrupt(FORWARDERS_FILE))
        ));
    }

    #[test]
    fn a_forwarder_is_located_by_its_tag_and_only_at_addresses_on_a_local_network() {
        let (mac, hub, other) = (id(1), id(2), id(3));
        // Private IPv4 fixtures are written as octets so no network number is spelled out.
        let lan = |ip: [u8; 4], port: u16| SocketAddr::from((ip, port));
        let (home, neighbor) = (
            lan([192, 168, 77, 20], 40000),
            lan([192, 168, 77, 30], 40001),
        );
        let (home_text, neighbor_text) = (home.to_string(), neighbor.to_string());
        let seen = [
            found(
                mac,
                &[
                    home_text.as_str(),
                    "8.8.8.8:40000",
                    home_text.as_str(),
                    "nonsense",
                ],
            ),
            found(other, &[neighbor_text.as_str()]),
            found(hub, &["203.0.113.9:40002"]),
        ];
        let located = locate(&[hub, mac], &seen);
        // `hub` was found only at a public address, `other` is not ours: one forwarder, one address.
        assert_eq!(located.len(), 1);
        assert_eq!(located[0].id, mac);
        let addrs: Vec<SocketAddr> = located[0].ip_addrs().copied().collect();
        assert_eq!(addrs, [home]);
        assert!(located[0].relay_urls().next().is_none());
        assert!(locate(&[], &seen).is_empty());
        // A hint for another route is not an address to dial.
        let mut odd = found(mac, &[home_text.as_str()]);
        odd.hints[0].route = "tcp";
        assert!(locate(&[mac], &[odd]).is_empty());
    }
}
