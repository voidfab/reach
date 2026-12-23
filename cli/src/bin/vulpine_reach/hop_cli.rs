//! Reach through a paired device at the binary.
//!
//! - `hop pair INVITATION|- [--attest-with PROGRAM]` and `hop serve`: a **forwarder**. Its key lives in its own
//!   folder, `<state>/reach-hop/` (one key per role), never the client's `reach/`: a Mac that forwards and also
//!   runs its own reach clients would otherwise have two endpoints of one key taking the relay link from each other.
//! - `forwarders [--json]`: a client asks its gateway which forwarders may carry it and keeps the answer.
//! - `open TARGET` with `[reach] hop = true` ([`open_hopping`]): when this device's own route gives no stream, it
//!   looks for a kept forwarder on the local network and opens the stream through it.
//!
//! With `[reach] hold = true` the folder's holder owns the key's one endpoint: `forwarders`
//! asks through it, `open` takes its own-route stream from it, and the endpoint `open` binds to go through a
//! forwarder names no relay, so it takes nothing from the holder's relay link.
//!
//! No key, address or host name is printed.

use std::process::ExitCode;
use std::time::Duration;

use iroh::{Endpoint, EndpointAddr, EndpointId};
use reach_core::session::Discovery;
use reach_helper::discover::{self, DnsSd};
use reach_helper::forward::{carry_target, open_pipe, ForwardError};
use reach_helper::hold::{self, HoldError};
use reach_helper::hop::{self, list, Forwarder, HopCarrier};
use reach_helper::pairing::Store;
use reach_helper::{IrohRoute, OpenError};

use super::client_cli::client_plan;
use super::{client_endpoint, fail, hold_cli, settings};

/// The forwarder key's own folder under the state root.
pub(crate) const HOP_DIR: &str = "reach-hop";

/// How long `open` gives this device's own route before it asks a forwarder, when it has kept one.
const OWN_ROUTE_WAIT: Duration = Duration::from_secs(6);

async fn until_stopped() {
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _stop = tokio::signal::ctrl_c() => {}
                _term = term.recv() => {}
            }
        }
        Err(_) => {
            let _stop = tokio::signal::ctrl_c().await;
        }
    }
}

/// `hop serve`: carry paired clients' sealed sessions to the gateway this forwarder is paired with, until ctrl-c or
/// SIGTERM. The gateway decides who is carried; this process keeps no list.
pub(crate) async fn hop_serve(store: &Store) -> ExitCode {
    let settings = match settings() {
        Ok(settings) => settings,
        Err(err) => return fail(2, err),
    };
    if !settings.hop {
        eprintln!("vulpine-reach: hop is off ([reach] hop is not true); not forwarding");
        return ExitCode::SUCCESS;
    }
    let gateway =
        match store.gateway() {
            Ok(Some((_label, gateway))) => gateway,
            Ok(None) => return fail(
                2,
                "the forwarder is not paired with a gateway: run `vulpine-reach hop pair -` first",
            ),
            Err(err) => return fail(2, err),
        };
    let plan = match client_plan(&gateway) {
        Ok(plan) => plan,
        Err(_) => {
            return fail(
                2,
                "the saved gateway names no relay and no address; pair again",
            )
        }
    };
    let key = match store.secret_key() {
        Ok(key) => key,
        Err(err) => return fail(2, err),
    };
    let forwarder = match Forwarder::spawn_waiting(key, plan, gateway).await {
        Ok(forwarder) => forwarder,
        Err(err) => return fail(2, err),
    };
    // A client finds a forwarder by the record it advertises: its port and four bytes of its key, never the key.
    let advertised = if settings.discovery.contains(&discover::DNSSD) {
        match discover::advertise(forwarder.endpoint(), discover::Interface::Any) {
            Ok(held) => Some(held),
            Err(err) => {
                eprintln!("vulpine-reach: hop: not advertised: {err}");
                None
            }
        }
    } else {
        eprintln!(
            "vulpine-reach: hop: not advertised ([reach] discovery does not list dnssd): no client can find this forwarder"
        );
        None
    };
    eprintln!(
        "vulpine-reach: hop: forwarding to the paired gateway{}; ctrl-c stops",
        if forwarder.connected() {
            ""
        } else {
            " (not reached yet; trying again)"
        }
    );
    if advertised.is_some() {
        eprintln!("vulpine-reach: hop: advertised on the local network (dnssd)");
    }
    until_stopped().await;
    let (up, down) = forwarder.carried();
    drop(advertised);
    forwarder.shutdown().await;
    eprintln!(
        "vulpine-reach: hop: stopped after carrying {up} packet(s) to the gateway and {down} back"
    );
    ExitCode::SUCCESS
}

/// `forwarders [--json]`: ask the paired gateway which forwarders may carry this device, and keep the answer in
/// `forwarders.json`. Prints a count, never a key.
pub(crate) async fn forwarders(store: &Store, json: bool) -> ExitCode {
    // With `[reach] hold = true` the folder's holder asks, on the one endpoint this key has.
    let held = if settings().is_ok_and(|settings| settings.hold) && hold_cli::ready(store).await {
        match hold::forwarders(store.dir()).await {
            Ok(keys) => Some(keys),
            Err(HoldError::NoHolder) => None,
            Err(err) => return fail(1, format!("forwarders: {err}")),
        }
    } else {
        None
    };
    let keys = match held {
        Some(keys) => keys,
        None => {
            let (endpoint, gateway) = match client_endpoint(store).await {
                Ok(pair) => pair,
                Err(err) => return fail(2, err),
            };
            let asked = list::ask(&endpoint, gateway).await;
            let _closed = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
            match asked {
                Ok(keys) => keys,
                Err(err) => return fail(1, format!("forwarders: {err}")),
            }
        }
    };
    if let Err(err) = list::save(store, &keys) {
        return fail(2, err);
    }
    if json {
        println!("{}", serde_json::json!({ "forwarders": keys.len() }));
    } else {
        println!("{} forwarder(s) may carry this device; kept", keys.len());
    }
    ExitCode::SUCCESS
}

/// Browse the local network for a kept forwarder and carry `target` between stdin and stdout through the first
/// one that carries. The hop is held until the stream ends: dropping it ends the forwarder's session.
async fn through_forwarder(
    endpoint: &Endpoint,
    carrier: &HopCarrier,
    kept: &[EndpointId],
    gateway: EndpointId,
    target: &str,
) -> Result<(), ForwardError> {
    let mut browsing = DnsSd::default().browse();
    let mut found = Vec::new();
    while let Some(one) = browsing.next().await {
        found.push(one);
    }
    let candidates = list::locate(kept, &found);
    let hop = match list::via(endpoint, carrier, &candidates, gateway).await {
        Ok(hop) => hop,
        Err(err) => {
            eprintln!("vulpine-reach: open {target}: {err}");
            std::process::exit(1)
        }
    };
    eprintln!("vulpine-reach: open {target}: through a forwarder");
    let through = IrohRoute::new(endpoint.clone(), hop.gateway().clone());
    let (pipe, started) = open_pipe(&through, target).await?;
    carry_target(
        pipe,
        started,
        tokio::io::stdin(),
        tokio::io::stdout(),
        |line: &str| eprintln!("{line}"),
    )
    .await
}

/// [`open_hopping`] beside a holder: the holder's endpoint is this device's own route, and
/// this process binds an endpoint only to go through a forwarder, one that names no relay
/// ([`hold::bind_beside`]). None when no holder is to be had: the caller goes on as it did, and nothing was read
/// from stdin.
async fn open_hopping_held(
    store: &Store,
    target: &str,
    gateway: &EndpointAddr,
    kept: &[EndpointId],
) -> Option<i32> {
    if !hold_cli::ready(store).await {
        return None;
    }
    let dir = store.dir().to_path_buf();
    // While the gateway is reachable, learn again who may carry this device.
    let refresh = tokio::spawn({
        let store = store.clone();
        async move {
            if let Ok(keys) = hold::forwarders(store.dir()).await {
                let _kept = list::save(&store, &keys);
            }
        }
    });
    let said = format!("open {target}");
    if kept.is_empty() {
        let code = hold_cli::open_held(store, target, &said).await;
        refresh.abort();
        return code;
    }
    let report: hold::Report = std::sync::Arc::new(|line| eprintln!("{line}"));
    let mut input = tokio::io::stdin();
    let mut output = tokio::io::stdout();
    let own = hold::open_within(
        &dir,
        target,
        OWN_ROUTE_WAIT,
        &mut input,
        &mut output,
        report,
    )
    .await;
    refresh.abort();
    match own {
        Ok(()) => return Some(0),
        Err(HoldError::NoHolder) => return None,
        // No stream on the device's own route, and nothing read from stdin: a forwarder is asked.
        Err(HoldError::Open(_)) => {}
        Err(err) => {
            eprintln!("vulpine-reach: {said}: {err}");
            return Some(1);
        }
    }
    drop((input, output));
    let bound = match (client_plan(gateway), store.secret_key()) {
        (Ok(plan), Ok(key)) => hold::bind_beside(plan, key).await,
        _ => {
            eprintln!("vulpine-reach: {said}: the saved gateway names no relay; pair again");
            return Some(2);
        }
    };
    let (endpoint, carrier) = match bound {
        Ok(bound) => bound,
        Err(err) => {
            eprintln!("vulpine-reach: {said}: {err}");
            return Some(1);
        }
    };
    let carried = through_forwarder(&endpoint, &carrier, kept, gateway.id, target).await;
    let _closed = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
    Some(match carried {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("vulpine-reach: {said}: {err}");
            1
        }
    })
}

/// `open TARGET` with `[reach] hop = true`: this device's own route first; when it gives no stream and a forwarder
/// was kept, a browse of the local network, then the stream through the first kept forwarder that carries.
///
/// Nothing is read from stdin until a stream is open, so the caller loses no input to a route that failed. With no
/// kept forwarder this is `open` as it was, on an endpoint that can also hop.
pub(crate) async fn open_hopping(store: &Store, target: &str) -> ExitCode {
    let gateway = match store.gateway() {
        Ok(Some((_label, gateway))) => gateway,
        Ok(None) => {
            return fail(
                2,
                "not paired with a gateway: run `vulpine-reach pair -` first",
            )
        }
        Err(err) => return fail(2, err),
    };
    // A kept list that cannot be read is no list: the device's own route still stands.
    let kept = list::kept(store).unwrap_or_default();
    // With a holder this process binds no endpoint that names the relay.
    if settings().is_ok_and(|settings| settings.hold) {
        if let Some(code) = open_hopping_held(store, target, &gateway, &kept).await {
            std::process::exit(code);
        }
    }
    let plan = match client_plan(&gateway) {
        Ok(plan) => plan,
        Err(_) => return fail(2, "the saved gateway names no relay; pair again"),
    };
    let key = match store.secret_key() {
        Ok(key) => key,
        Err(err) => return fail(2, err),
    };
    let (endpoint, carrier) = match hop::bind_hopping(plan, key).await {
        Ok(bound) => bound,
        Err(err) => return fail(2, err),
    };
    let own = IrohRoute::new(endpoint.clone(), gateway.clone());
    let first = if kept.is_empty() {
        open_pipe(&own, target).await
    } else {
        match tokio::time::timeout(OWN_ROUTE_WAIT, open_pipe(&own, target)).await {
            Ok(opened) => opened,
            Err(_) => Err(ForwardError::Open(OpenError::new(
                reach_helper::ROUTE_KIND,
                "no answer on this device's own route",
            ))),
        }
    };
    let report = |line: &str| eprintln!("{line}");
    let carried = match first {
        Ok((pipe, started)) => {
            // While the gateway is reachable, learn again who may carry this device.
            let refresh = tokio::spawn({
                let (endpoint, gateway, store) = (endpoint.clone(), gateway.clone(), store.clone());
                async move {
                    if let Ok(keys) = list::ask(&endpoint, gateway).await {
                        let _kept = list::save(&store, &keys);
                    }
                }
            });
            let carried = carry_target(
                pipe,
                started,
                tokio::io::stdin(),
                tokio::io::stdout(),
                report,
            )
            .await;
            refresh.abort();
            carried
        }
        Err(err) if kept.is_empty() => Err(err),
        Err(_own_route_failed) => {
            through_forwarder(&endpoint, &carrier, &kept, gateway.id, target).await
        }
    };
    let _closed = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
    let code = match carried {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("vulpine-reach: open {target}: {err}");
            1
        }
    };
    std::process::exit(code)
}
