//! `vulpine/delegate/1` on the wire: the helper's handler, one message in and one line
//! out, and the client calls that present a delegation ([`present`], op 1, by the ephemeral key; [`present_for`], op 3,
//! by the signer) or revoke one ([`revoke_one`], op 2). Split from `delegate.rs` (its file ceiling); the paths stay
//! `reach_iroh::delegate::*`.

use std::fmt;

use iroh::endpoint::{Connection, VarInt};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr, EndpointId};

use super::{
    Presented, Refusal, SignedDelegation, FLAG_ROLLOVER, MAX_MESSAGE, NONCE_LEN, OP_PRESENT,
    OP_PRESENT_FOR, OP_REVOKE, PRESENT_TIMEOUT,
};
use crate::roles::DELEGATE_ALPN;
use crate::{open_error, OpenError};

/// The helper's side of `vulpine/delegate/1`: one message in, one line out.
#[derive(Debug, Clone)]
pub struct DelegateHandler {
    gate: crate::helper::Gate,
    audience: EndpointId,
}

impl DelegateHandler {
    pub fn new(gate: crate::helper::Gate, audience: EndpointId) -> Self {
        Self { gate, audience }
    }

    fn present(&self, remote: EndpointId, rest: &[u8], how: Presented) -> String {
        match SignedDelegation::decode(rest) {
            Some(signed) => match self.gate.present(&signed, remote, self.audience, how) {
                Ok(()) => "ok\n".to_string(),
                Err(refusal) => format!("no {}\n", refusal.word()),
            },
            None => format!("no {}\n", Refusal::Malformed.word()),
        }
    }

    fn answer(&self, remote: EndpointId, message: &[u8]) -> String {
        match message.split_first() {
            Some((&OP_PRESENT, rest)) => self.present(remote, rest, Presented::default()),
            Some((&OP_PRESENT_FOR, [flags, rest @ ..])) if flags & !FLAG_ROLLOVER == 0 => {
                let rollover = flags & FLAG_ROLLOVER != 0;
                let how = Presented {
                    behalf: true,
                    rollover,
                };
                self.present(remote, rest, how)
            }
            Some((&OP_REVOKE, rest)) => match <[u8; NONCE_LEN]>::try_from(rest) {
                Ok(nonce) => match self.gate.revoke_delegation(remote, &nonce) {
                    Some(closed) => format!("ok {closed}\n"),
                    None => format!("no {}\n", Refusal::Unknown.word()),
                },
                Err(_) => format!("no {}\n", Refusal::Malformed.word()),
            },
            _ => format!("no {}\n", Refusal::Malformed.word()),
        }
    }
}

impl ProtocolHandler for DelegateHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let remote = connection.remote_id();
        let exchange = async {
            let (mut send, mut recv) = connection.accept_bi().await.ok()?;
            let message = recv.read_to_end(MAX_MESSAGE).await.ok()?;
            let reply = self.answer(remote, &message);
            send.write_all(reply.as_bytes()).await.ok()?;
            send.finish().ok()?;
            let _closed = connection.closed().await;
            Some(())
        };
        let _done = tokio::time::timeout(PRESENT_TIMEOUT, exchange).await;
        connection.close(VarInt::from_u32(0), b"");
        Ok(())
    }
}

/// Why a client's presentation (or a signer's revoke) failed.
#[derive(Debug)]
pub enum PresentError {
    /// The helper refused it.
    Refused(Refusal),
    /// The exchange did not complete (dial, stream, or an unreadable answer).
    Exchange(OpenError),
}

impl fmt::Display for PresentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PresentError::Refused(refusal) => write!(f, "{refusal}"),
            PresentError::Exchange(err) => write!(f, "delegation: {err}"),
        }
    }
}

impl std::error::Error for PresentError {}

async fn exchange(
    endpoint: &Endpoint,
    gateway: EndpointAddr,
    message: Vec<u8>,
) -> Result<String, PresentError> {
    let talk = async {
        let conn = endpoint
            .connect(gateway, DELEGATE_ALPN)
            .await
            .map_err(|err| open_error("connect", err))?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|err| open_error("open stream", err))?;
        send.write_all(&message)
            .await
            .map_err(|err| open_error("send", err))?;
        send.finish().map_err(|err| open_error("send", err))?;
        let reply = recv
            .read_to_end(64)
            .await
            .map_err(|err| open_error("answer", err))?;
        conn.close(VarInt::from_u32(0), b"");
        Ok::<_, OpenError>(String::from_utf8_lossy(&reply).trim().to_string())
    };
    let reply = tokio::time::timeout(PRESENT_TIMEOUT, talk)
        .await
        .map_err(|_| PresentError::Exchange(open_error("delegation", "timed out")))?
        .map_err(PresentError::Exchange)?;
    if reply == "ok" || reply.starts_with("ok ") {
        return Ok(reply);
    }
    let refusal = reply
        .strip_prefix("no ")
        .and_then(Refusal::from_word)
        .ok_or_else(|| PresentError::Exchange(open_error("answer", "unreadable")))?;
    Err(PresentError::Refused(refusal))
}

/// Client side: present `signed` from `endpoint` (bound with the delegation's own ephemeral key) to `gateway`. On
/// `Ok`, the same endpoint's next connection to the gateway on the record's ALPN is admitted, once.
pub async fn present(
    endpoint: &Endpoint,
    gateway: EndpointAddr,
    signed: &SignedDelegation,
) -> Result<(), PresentError> {
    let mut message = vec![OP_PRESENT];
    message.extend_from_slice(&signed.encode());
    exchange(endpoint, gateway, message).await.map(|_| ())
}

/// Present `signed` from the SIGNER's own `endpoint` (bound with the signer's key), so the
/// delegation's ephemeral key is known to the helper before it dials anything. `rollover` marks a delegation that
/// rolls a live MCP session over (it is held to the session count, not the cap). On `Ok`, the ephemeral key's first
/// connection to the gateway on the record's ALPN is admitted, once.
pub async fn present_for(
    endpoint: &Endpoint,
    gateway: EndpointAddr,
    signed: &SignedDelegation,
    rollover: bool,
) -> Result<(), PresentError> {
    let mut message = vec![OP_PRESENT_FOR, if rollover { FLAG_ROLLOVER } else { 0 }];
    message.extend_from_slice(&signed.encode());
    exchange(endpoint, gateway, message).await.map(|_| ())
}

/// Signer side: revoke one of this signer's delegations by its nonce (`endpoint` bound with the signer's key). Returns
/// how many live connections the helper closed.
pub async fn revoke_one(
    endpoint: &Endpoint,
    gateway: EndpointAddr,
    nonce: &[u8; NONCE_LEN],
) -> Result<usize, PresentError> {
    let mut message = vec![OP_REVOKE];
    message.extend_from_slice(nonce);
    let reply = exchange(endpoint, gateway, message).await?;
    Ok(reply
        .strip_prefix("ok ")
        .and_then(|n| n.parse().ok())
        .unwrap_or(0))
}
