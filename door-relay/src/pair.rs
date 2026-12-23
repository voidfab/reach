//! Pairing: the relay redeems an invitation on `vulpine/pair/1`, with its attestation.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use iroh::endpoint::VarInt;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayUrl};
use reach_core::alpn::PAIR_ALPN;
use reach_core::attest::{statement, Attester};
use reach_core::pairing::Refusal;
use reach_core::PeerId;

use crate::store::{decode_direct, StoreError};
use crate::{open_error, OpenError};

/// How long the pairing exchange may take.
const PAIR_TIMEOUT: Duration = Duration::from_secs(10);
const PREFIX_V1: &str = "vulpine-reach:1:";
/// Version 2 adds the gateway's direct addresses.
const PREFIX_V2: &str = "vulpine-reach:2:";

/// What the gateway's operator hands a relay: a one-use token and the gateway's address. `Debug` is redacted so
/// it cannot reach a log by accident.
#[derive(Clone)]
pub struct Invitation {
    token: [u8; 32],
    pub gateway: EndpointAddr,
}

impl fmt::Debug for Invitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Invitation(..)")
    }
}

/// `vulpine-reach:1:<token hex>:<endpoint id>:<relay url, or empty>`, or
/// `vulpine-reach:2:<token hex>:<endpoint id>:<a.b.c.d-port,...>:<relay url, or empty>`: what `vulpine-reach
/// invite` prints.
impl FromStr for Invitation {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const BAD: &str = "not a vulpine-reach invitation";
        let text = text.trim();
        let (rest, fields) = match text.strip_prefix(PREFIX_V1) {
            Some(rest) => (rest, 3),
            None => (text.strip_prefix(PREFIX_V2).ok_or(BAD)?, 4),
        };
        let mut parts = rest.splitn(fields, ':');
        let token = parts
            .next()
            .filter(|hex| hex.len() == 64)
            .and_then(reach_core::hex::unhex)
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .ok_or(BAD)?;
        let id: EndpointId = parts.next().ok_or(BAD)?.parse().map_err(|_| BAD)?;
        let direct = if fields == 4 {
            decode_direct(parts.next().ok_or(BAD)?).ok_or(BAD)?
        } else {
            Vec::new()
        };
        let relay = parts.next().ok_or(BAD)?;
        let mut gateway = EndpointAddr::new(id);
        if !relay.is_empty() {
            let url: RelayUrl = relay.parse().map_err(|_| BAD)?;
            if !reach_core::pairing::relay_scheme_ok(url.scheme(), url.host_str()) {
                return Err(BAD);
            }
            gateway = gateway.with_relay_url(url);
        }
        for addr in direct {
            gateway = gateway.with_ip_addr(addr.into());
        }
        Ok(Invitation { token, gateway })
    }
}

/// Why a pairing failed.
#[derive(Debug)]
pub enum PairError {
    /// The gateway refused the invitation.
    Refused(Refusal),
    /// The exchange did not complete (dial, stream, or an unreadable answer).
    Exchange(OpenError),
    /// The attestation signer failed.
    Attest(String),
    /// The gateway took the invitation, and its address could not be kept: that row is there, and the invitation is
    /// spent.
    Store(StoreError),
}

impl fmt::Display for PairError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PairError::Refused(r) => write!(f, "the gateway refused the invitation: {}", r.word()),
            PairError::Exchange(err) => write!(f, "pairing: {err}"),
            PairError::Attest(err) => write!(f, "pairing: {err}"),
            PairError::Store(err) => write!(
                f,
                "the gateway paired this relay, but its address could not be kept: {err}. Revoke the new row at the \
                 gateway and pair again with a new invitation"
            ),
        }
    }
}

impl std::error::Error for PairError {}

fn peer(id: EndpointId) -> PeerId {
    PeerId::from_bytes(*id.as_bytes())
}

/// Redeem `invitation` from `endpoint`, which is bound with the relay's long-lived key. With `attester`, its
/// signature over this pairing's statement rides with the token; a row that grants `door` is refused without one.
/// Returns the label the gateway paired the relay under.
pub async fn pair(
    endpoint: &Endpoint,
    invitation: &Invitation,
    attester: Option<&dyn Attester>,
) -> Result<String, PairError> {
    let mut payload = invitation.token.to_vec();
    if let Some(attester) = attester {
        let said = statement(
            &peer(endpoint.id()),
            &peer(invitation.gateway.id),
            &invitation.token,
        );
        let signed = attester.attest(&said).map_err(PairError::Attest)?;
        payload.extend_from_slice(&signed.encode());
    }
    let exchange = async {
        let conn = endpoint
            .connect(invitation.gateway.clone(), PAIR_ALPN)
            .await
            .map_err(|err| open_error("connect", err))?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|err| open_error("open stream", err))?;
        send.write_all(&payload)
            .await
            .map_err(|err| open_error("send", err))?;
        send.finish().map_err(|err| open_error("send", err))?;
        let reply = recv
            .read_to_end(256)
            .await
            .map_err(|err| open_error("answer", err))?;
        conn.close(VarInt::from_u32(reach_core::close::DONE), b"");
        Ok::<_, OpenError>(String::from_utf8_lossy(&reply).trim().to_string())
    };
    let reply = tokio::time::timeout(PAIR_TIMEOUT, exchange)
        .await
        .map_err(|_| PairError::Exchange(open_error("pair", "timed out")))?
        .map_err(PairError::Exchange)?;
    if let Some(label) = reply.strip_prefix("ok ") {
        if !reach_core::pairing::valid_label(label) {
            return Err(PairError::Exchange(open_error("answer", "unreadable")));
        }
        return Ok(label.to_string());
    }
    let refusal = reply
        .strip_prefix("no ")
        .and_then(Refusal::from_word)
        .ok_or_else(|| PairError::Exchange(open_error("answer", "unreadable")))?;
    Err(PairError::Refused(refusal))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_invitation_reads_in_both_versions_and_anything_else_is_refused() {
        let id = iroh::SecretKey::generate().public();
        let token = "ab".repeat(32);
        let v1: Invitation = format!("vulpine-reach:1:{token}:{id}:https://relay.example.com")
            .parse()
            .unwrap();
        assert_eq!(v1.gateway.id, id);
        assert_eq!(v1.gateway.relay_urls().count(), 1);
        assert_eq!(v1.gateway.ip_addrs().count(), 0);
        assert_eq!(v1.token, [0xab; 32]);
        let v2: Invitation =
            format!(" vulpine-reach:2:{token}:{id}:203.0.113.9-7843,192.0.2.4-7843:\n")
                .parse()
                .unwrap();
        assert_eq!(v2.gateway.relay_urls().count(), 0);
        assert_eq!(v2.gateway.ip_addrs().count(), 2);
        // A relay URL carries colons of its own: it is the last field, whole.
        let with_port: Invitation =
            format!("vulpine-reach:2:{token}:{id}:192.0.2.4-7843:https://relay.example.com:8443")
                .parse()
                .unwrap();
        assert_eq!(with_port.gateway.relay_urls().count(), 1);
        for bad in [
            String::new(),
            format!("vulpine-reach:3:{token}:{id}:"),
            format!("vulpine-reach:1:{}:{id}:", "ab".repeat(31)),
            format!("vulpine-reach:1:{token}:not-a-key:"),
            format!("vulpine-reach:1:{token}:{id}"),
            format!("vulpine-reach:2:{token}:{id}:nowhere:"),
            format!("vulpine-reach:1:{token}:{id}:not a url"),
        ] {
            assert!(bad.parse::<Invitation>().is_err(), "{bad}");
        }
        // Debug says nothing of the token or the gateway.
        assert_eq!(format!("{v1:?}"), "Invitation(..)");
    }

    #[test]
    fn invitation_pins_relay_url_scheme() {
        let id = iroh::SecretKey::generate().public();
        let token = "ab".repeat(32);
        for good in [
            "https://relay.example",
            "http://127.0.0.1:9",
            "http://[::1]:9",
            "http://localhost:9",
        ] {
            for raw in [
                format!("vulpine-reach:1:{token}:{id}:{good}"),
                format!("vulpine-reach:2:{token}:{id}:192.0.2.4-7843:{good}"),
            ] {
                assert!(raw.parse::<Invitation>().is_ok(), "{raw}");
            }
        }
        for bad in [
            "http://relay.example",
            "ws://relay.example",
            "wss://relay.example",
            "ftp://relay.example",
            "http://localhost.example:9",
        ] {
            for raw in [
                format!("vulpine-reach:1:{token}:{id}:{bad}"),
                format!("vulpine-reach:2:{token}:{id}:192.0.2.4-7843:{bad}"),
            ] {
                assert!(raw.parse::<Invitation>().is_err(), "{raw}");
            }
        }
    }
}
