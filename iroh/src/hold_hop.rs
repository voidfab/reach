//! The holder and reach through a paired device.
//!
//! `forwarders` and `open` under `[reach] hop` each used to bind the client's key with its relay, beside a holder
//! that already owned it: the old fault for as long as they ran. Here the holder asks the gateway who may carry
//! this device on its own endpoint (`forwarders`, one line on the folder's socket, answered `ok 0 COUNT KEY...`),
//! and a client that must go through a forwarder binds an endpoint that names **no relay**
//! ([`bind_beside`]), which takes nothing from the holder's relay link.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use iroh::{Endpoint, EndpointId, RelayMap, SecretKey};
use reach_core::hop::FORWARDERS_MAX;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::unix::OwnedWriteHalf;

use super::client::{self, HoldError};
use super::{no, Busy, Report, Shared};
use crate::hop::{bind_hopping, list, HopCarrier};
use crate::{EndpointPlan, OpenError};

impl Shared {
    /// `forwarders`: ask the paired gateway, on this holder's endpoint, which forwarders may carry this key.
    /// Public keys only go back, at most [`FORWARDERS_MAX`]; the client keeps them.
    pub(super) async fn forwarders(self: Arc<Self>, mut write: OwnedWriteHalf) {
        let Some(gateway) = self.paired(&mut write).await else {
            return;
        };
        let _busy = Busy::new(&self);
        match list::ask(&self.endpoint, gateway).await {
            Ok(keys) => {
                let keys: Vec<String> = keys
                    .iter()
                    .take(FORWARDERS_MAX)
                    .map(ToString::to_string)
                    .collect();
                let mut told = format!("ok 0 {}", keys.len());
                for key in &keys {
                    told.push(' ');
                    told.push_str(key);
                }
                told.push('\n');
                let _said = write.write_all(told.as_bytes()).await;
            }
            Err(err) => no(&mut write, &err.to_string()).await,
        }
    }
}

/// Ask `dir`'s holder which forwarders may carry this device: the gateway's answer, asked on the holder's
/// endpoint. [`HoldError::NoHolder`] when no holder serves the folder; [`HoldError::Open`] with the gateway's
/// words when it does not answer the question (its porter has `hop` off).
pub async fn forwarders(dir: &Path) -> Result<Vec<EndpointId>, HoldError> {
    let told = client::said(dir, "forwarders").await?;
    let mut words = told.split(' ');
    let count: Option<usize> = words.next().and_then(|count| count.parse().ok());
    let keys: Option<Vec<EndpointId>> = words.map(|key| key.parse().ok()).collect();
    match (count, keys) {
        (Some(count), Some(keys)) if count == keys.len() && count <= FORWARDERS_MAX => Ok(keys),
        _ => Err(HoldError::Ended(
            "the holder's answer was not a list".to_string(),
        )),
    }
}

/// [`super::open`], giving the holder `wait` to open the gateway's stream. Past it the answer is
/// [`HoldError::Open`] and nothing was read from `input`: a client that has a forwarder to ask goes on to it.
pub async fn open_within<R, W>(
    dir: &Path,
    target: &str,
    wait: Duration,
    input: &mut R,
    output: &mut W,
    report: Report,
) -> Result<(), HoldError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    client::open_asked_within(dir, target, wait, input, output, report).await
}

/// An endpoint for `key` that can dial through a forwarder and names no relay, for a process whose folder has a
/// holder: two endpoints of one key take the key's relay link from each other, and this one has none to take
/// (as [`crate::client::HopRoute`] binds its own). A relay-only plan has no such endpoint.
pub async fn bind_beside(
    plan: EndpointPlan,
    key: SecretKey,
) -> Result<(Endpoint, HopCarrier), OpenError> {
    if plan.relay_only {
        return Err(OpenError::new(
            reach_core::path::route::HOP,
            "the plan is relay only",
        ));
    }
    let plan = EndpointPlan {
        relays: RelayMap::empty(),
        ..plan
    };
    bind_hopping(plan, key).await
}
