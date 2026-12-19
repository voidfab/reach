//! One iroh endpoint per secret key in a process.
//!
//! Two live endpoints with one key share one EndpointId, and a relay keeps one client per EndpointId: the second
//! endpoint to home on the relay takes the id's relay link from the first. A dial that rides the relay on the losing
//! endpoint then hears nothing back: `vulpine/voice/1`'s hello goes unanswered (`no answer to the hello`, 10 s) or the
//! dial runs out its whole budget (tests/voice_dial.rs measured it: two endpoints of one key dialling at once over
//! the relay, one of the two failed in every round). The phone bound a fresh endpoint per link, so a push-to-talk dial
//! beside another dial of the same phone (or a kept link not yet closed) could meet it: the device's intermittent
//! `stage=dial step=voice timed_out=0`.
//!
//! [`endpoint`] hands every caller of one key the same endpoint, bound once on this module's own runtime (so it
//! outlives the caller's runtime) and kept until [`retire`] or until it closes. A plan that differs for the same key
//! (another relay) replaces it. Keys never share: each key has its own entry. No key, id or address is logged.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock, PoisonError};

use iroh::{Endpoint, EndpointId, SecretKey};

use crate::{bind_with_key, open_error, EndpointPlan, OpenError};

/// What must match for a kept endpoint to serve a new plan of the same key.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Shape {
    relays: Vec<String>,
    relay_only: bool,
    alpns: Vec<Vec<u8>>,
}

impl Shape {
    fn of(plan: &EndpointPlan) -> Shape {
        let mut relays: Vec<String> = plan
            .relays
            .urls::<Vec<_>>()
            .into_iter()
            .map(|u| u.to_string())
            .collect();
        relays.sort();
        Shape {
            relays,
            relay_only: plan.relay_only,
            alpns: plan.alpns.clone(),
        }
    }
}

struct Kept {
    shape: Shape,
    endpoint: Endpoint,
}

fn kept() -> &'static Mutex<HashMap<EndpointId, Kept>> {
    static KEPT: OnceLock<Mutex<HashMap<EndpointId, Kept>>> = OnceLock::new();
    KEPT.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Binds are serialized so two first callers of one key get one endpoint, not two.
fn binding() -> &'static tokio::sync::Mutex<()> {
    static BINDING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    &BINDING
}

/// The runtime every shared endpoint is bound on: its socket and relay tasks live here, not on a caller's runtime that
/// ends with the caller's link.
fn runtime() -> Result<&'static tokio::runtime::Runtime, OpenError> {
    static RUNTIME: OnceLock<Option<tokio::runtime::Runtime>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("reach-endpoint")
                .enable_all()
                .build()
                .ok()
        })
        .as_ref()
        .ok_or_else(|| open_error("bind", "the endpoint runtime could not start"))
}

/// The process's endpoint for `key` under `plan`, bound on first use. The flag is true when an endpoint already
/// bound was handed back (a caller whose dial fails on it may [`retire`] it and ask again for a fresh one).
pub async fn endpoint(plan: EndpointPlan, key: SecretKey) -> Result<(Endpoint, bool), OpenError> {
    let id = key.public();
    let shape = Shape::of(&plan);
    let _one = binding().lock().await;
    let stale = {
        let mut kept = kept().lock().unwrap_or_else(PoisonError::into_inner);
        match kept.get(&id) {
            Some(k) if k.shape == shape && !k.endpoint.is_closed() => {
                return Ok((k.endpoint.clone(), true));
            }
            Some(_) => kept.remove(&id).map(|k| k.endpoint),
            None => None,
        }
    };
    let rt = runtime()?;
    if let Some(stale) = stale {
        rt.spawn(async move { stale.close().await });
    }
    let endpoint = rt
        .spawn(bind_with_key(plan, key))
        .await
        .map_err(|err| open_error("bind", err))??;
    kept()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(
            id,
            Kept {
                shape,
                endpoint: endpoint.clone(),
            },
        );
    Ok((endpoint, false))
}

/// Close and forget the endpoint kept for `id` (a forgotten pairing, or one whose dial failed on it). Never waits:
/// the close runs on the module's runtime.
pub fn retire(id: EndpointId) {
    let gone = kept()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&id);
    if let (Some(gone), Some(rt)) = (gone, runtime().ok()) {
        rt.spawn(async move { gone.endpoint.close().await });
    }
}

/// How many endpoints are kept (tests).
pub fn kept_count() -> usize {
    kept().lock().unwrap_or_else(PoisonError::into_inner).len()
}
