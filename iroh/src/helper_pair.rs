//! The client's side of `vulpine/pair/1`: redeem an invitation at the helper and store the gateway's
//! address. Moved out of `helper.rs` unchanged and re-exported from [`crate::helper`].

use std::fmt;

use iroh::endpoint::VarInt;
use iroh::Endpoint;

use crate::attest::{statement, Attester};
use crate::helper::{PAIRED_DONE, PAIR_ALPN, PAIR_TIMEOUT};
use crate::pairing::{Invitation, Refusal, Store, StoreError};
use crate::{open_error, OpenError};

/// Why a client's `pair` failed.
#[derive(Debug)]
pub enum PairError {
    /// The helper refused the invitation.
    Refused(Refusal),
    /// The exchange did not complete (dial, stream, or an unreadable answer).
    Exchange(OpenError),
    /// The device's attestation signer failed.
    Attest(String),
    /// The gateway's address could not be stored.
    Store(StoreError),
}

impl fmt::Display for PairError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PairError::Refused(r) => write!(f, "the gateway refused the invitation: {}", r.word()),
            PairError::Exchange(err) => write!(f, "pairing: {err}"),
            PairError::Attest(err) => write!(f, "pairing: {err}"),
            PairError::Store(err) => write!(f, "pairing: {err}"),
        }
    }
}

impl std::error::Error for PairError {}

/// Client side: redeem `invitation` from `endpoint` (bound with this client's long-lived key) and store the
/// gateway's address in `store`. Returns the label the gateway paired this client under.
pub async fn pair(
    endpoint: &Endpoint,
    store: &Store,
    invitation: &Invitation,
) -> Result<String, PairError> {
    pair_attested(endpoint, store, invitation, None).await
}

/// [`pair`], with this device's hardware attesting the new key when `attester` is given: it signs the statement
/// naming this endpoint's id, the gateway's and the invitation's token hash, before anything is dialed.
pub async fn pair_attested(
    endpoint: &Endpoint,
    store: &Store,
    invitation: &Invitation,
    attester: Option<&dyn Attester>,
) -> Result<String, PairError> {
    let label = pair_exchange(endpoint, invitation, attester).await?;
    store
        .save_gateway(&label, &invitation.gateway)
        .map_err(PairError::Store)?;
    Ok(label)
}

/// Redeem the invitation without publishing a local gateway record. The caller must validate its still-current
/// context and commit that record under its own mutation guard. The wire/authentication exchange is identical to
/// [`pair_attested`]; successful remote pairing does not itself mean local publication succeeded.
pub async fn pair_exchange(
    endpoint: &Endpoint,
    invitation: &Invitation,
    attester: Option<&dyn Attester>,
) -> Result<String, PairError> {
    Ok(pair_exchange_path(endpoint, invitation, attester).await?.0)
}

/// [`pair_exchange`] with the pairing connection's selected path and RTT, read just before it closes.
pub async fn pair_exchange_path(
    endpoint: &Endpoint,
    invitation: &Invitation,
    attester: Option<&dyn Attester>,
) -> Result<(String, crate::PathReport), PairError> {
    let mut payload = invitation.token.0.to_vec();
    if let Some(attester) = attester {
        let said = statement(endpoint.id(), invitation.gateway.id, &invitation.token);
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
        let path = crate::path_report(&conn);
        conn.close(VarInt::from_u32(PAIRED_DONE), b"");
        Ok::<_, OpenError>((String::from_utf8_lossy(&reply).trim().to_string(), path))
    };
    let (reply, path) = tokio::time::timeout(PAIR_TIMEOUT, exchange)
        .await
        .map_err(|_| PairError::Exchange(open_error("pair", "timed out")))?
        .map_err(PairError::Exchange)?;
    if let Some(label) = reply.strip_prefix("ok ") {
        return Ok((label.to_string(), path));
    }
    let refusal = reply
        .strip_prefix("no ")
        .and_then(Refusal::from_word)
        .ok_or_else(|| PairError::Exchange(open_error("answer", "unreadable")))?;
    Err(PairError::Refused(refusal))
}
