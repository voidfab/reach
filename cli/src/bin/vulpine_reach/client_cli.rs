//! The client side's pairing and plain routes: `pair INVITATION|- [--attest-with PROGRAM]`, `forward SERVICE --listen`
//! and `proxy SERVICE`, plus the endpoint helpers the other client verbs share (`client_route`, `client_endpoint`).

use std::io::Read;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use iroh::tls::CaTlsConfig;
use iroh::RelayMap;
use reach_helper::forward::{listen_addr, proxy, serve_forward};
use reach_helper::helper::{pair_attested, pair_exchange_path, PairError};
use reach_helper::pairing::{Invitation, Store};
use reach_helper::{EndpointPlan, IrohRoute};

use super::{custody_cli, fail};

pub(crate) async fn pair_cli(store: &Store, text: &str, attest_with: Option<&str>) -> ExitCode {
    let key = match store.secret_key() {
        Ok(key) => key,
        Err(err) => return fail(2, err),
    };
    pair_with_key(store, key, text, attest_with).await
}

/// An invitation on standard input. It is a few hundred bytes, so a longer text is refused and not read to its end.
pub(crate) fn invitation_stdin() -> Result<String, String> {
    const MAX: u64 = 4096;
    let mut text = String::new();
    std::io::stdin()
        .take(MAX + 1)
        .read_to_string(&mut text)
        .map_err(|err| format!("stdin: {err}"))?;
    if text.len() as u64 > MAX {
        return Err("stdin: invitation too long".to_string());
    }
    Ok(text)
}

pub(crate) async fn pair_with_key(
    store: &Store,
    key: iroh::SecretKey,
    text: &str,
    attest_with: Option<&str>,
) -> ExitCode {
    let attester = match attest_with.map(custody_cli::attester) {
        None => None,
        Some(Ok(attester)) => Some(attester),
        Some(Err(err)) => return fail(2, err),
    };
    let text = if text == "-" {
        match invitation_stdin() {
            Ok(text) => text,
            Err(why) => return fail(2, why),
        }
    } else {
        text.to_string()
    };
    let invitation: Invitation = match text.parse() {
        Ok(invitation) => invitation,
        Err(err) => return fail(2, err),
    };
    let plan = match client_plan(&invitation.gateway) {
        Ok(plan) => plan,
        Err(err) => return fail(2, err),
    };
    let endpoint = match reach_helper::bind_with_key(plan, key).await {
        Ok(endpoint) => endpoint,
        Err(err) => return fail(2, err),
    };
    let result = pair_attested(&endpoint, store, &invitation, attester.as_deref()).await;
    endpoint.close().await;
    match result {
        Ok(label) => {
            println!("paired as {label}");
            ExitCode::SUCCESS
        }
        Err(err) => fail(1, err),
    }
}

/// `pair - --json`, the connect screens' pairing (what an app's Connect step runs): the
/// invitation on stdin, one JSON line on stdout, never the invitation, a key, an address or a relay. Paired:
/// `{"paired":true,"label":L,"route":"direct"|"relay"|"local"|"unknown","rtt_ms":N|null}`, exit 0. Refused:
/// `{"paired":false,"refused":WORD}`, exit 1: the helper's refusal word, `unreachable`, or `store` (paired, and the
/// gateway could not be written down here). `not-an-invitation` exits 2.
pub(crate) async fn pair_json(store: &Store) -> ExitCode {
    let refused = |word: &str, code: u8| {
        println!(
            "{}",
            serde_json::json!({ "paired": false, "refused": word })
        );
        ExitCode::from(code)
    };
    let Ok(text) = invitation_stdin() else {
        return refused("not-an-invitation", 2);
    };
    let Ok(invitation) = text.parse::<Invitation>() else {
        return refused("not-an-invitation", 2);
    };
    let (Ok(key), Ok(plan)) = (store.secret_key(), client_plan(&invitation.gateway)) else {
        return refused("unreachable", 1);
    };
    let Ok(endpoint) = reach_helper::bind_with_key(plan, key).await else {
        return refused("unreachable", 1);
    };
    let result = pair_exchange_path(&endpoint, &invitation, None).await;
    endpoint.close().await;
    match result {
        Ok((label, path)) => {
            // As `pair_attested` does: the gateway saved before the line says paired.
            if store.save_gateway(&label, &invitation.gateway).is_err() {
                return refused("store", 1);
            }
            let line = serde_json::json!({
                "paired": true,
                "label": label,
                "route": path.via.unwrap_or("unknown"),
                "rtt_ms": path.rtt_ms,
            });
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(PairError::Refused(why)) => refused(why.word(), 1),
        Err(_) => refused("unreachable", 1),
    }
}

/// A client's endpoint plan for `gateway`: its relay, and IP transport for its direct addresses. A gateway with
/// direct LAN addresses and no relay is dialed directly (no relay at all); one with neither cannot be dialed.
pub(crate) fn client_plan(gateway: &iroh::EndpointAddr) -> Result<EndpointPlan, &'static str> {
    let relays = match gateway.relay_urls().next().cloned() {
        Some(relay) => RelayMap::from_iter([relay]),
        None if gateway.ip_addrs().next().is_some() => RelayMap::empty(),
        None => return Err("the invitation names no relay and no LAN address"),
    };
    Ok(EndpointPlan {
        relays,
        ca: CaTlsConfig::default(),
        relay_only: false,
        alpns: Vec::new(),
    })
}

/// Client side: bind this machine's key and aim a route at the gateway saved by `pair` (`gateway.json`).
pub(crate) async fn client_route(store: &Store) -> Result<(iroh::Endpoint, IrohRoute), String> {
    let (endpoint, gateway) = client_endpoint(store).await?;
    let route = IrohRoute::new(endpoint.clone(), gateway);
    Ok((endpoint, route))
}

/// This client's endpoint (its paired key, the saved gateway's relay) and the saved gateway's address.
pub(crate) async fn client_endpoint(
    store: &Store,
) -> Result<(iroh::Endpoint, iroh::EndpointAddr), String> {
    let Some((_label, gateway)) = store.gateway().map_err(|err| err.to_string())? else {
        return Err("not paired with a gateway: run `vulpine-reach pair -` first".to_string());
    };
    let plan = client_plan(&gateway).map_err(|_| "the saved gateway names no relay; pair again")?;
    let key = store.secret_key().map_err(|err| err.to_string())?;
    let endpoint = reach_helper::bind_with_key(plan, key)
        .await
        .map_err(|err| err.to_string())?;
    Ok((endpoint, gateway))
}

pub(crate) async fn forward_cli(store: &Store, service: &str, listen: &str) -> ExitCode {
    let addr = match listen_addr(listen) {
        Ok(addr) => addr,
        Err(err) => return fail(2, err),
    };
    if let Err(err) = reach_helper::service_header(service) {
        return fail(2, err);
    }
    // With `[reach] hold = true` each connection's stream is the folder's holder's, and this
    // process binds no endpoint. With no holder to be had it goes on below, as it did before.
    if super::settings().is_ok_and(|settings| settings.hold) && super::hold_cli::ready(store).await
    {
        let listener = match tokio::net::TcpListener::bind(addr).await {
            Ok(listener) => listener,
            Err(err) => return fail(2, format!("--listen {addr}: {err}")),
        };
        eprintln!(
            "vulpine-reach: forwarding {addr} to the gateway's {service} through this folder's holder; ctrl-c stops"
        );
        let served = tokio::select! {
            served = super::hold_cli::serve_held(store, service, listener) => served,
            _stop = tokio::signal::ctrl_c() => Ok(()),
        };
        return match served {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => fail(1, format!("forward: {err}")),
        };
    }
    let (endpoint, route) = match client_route(store).await {
        Ok(pair) => pair,
        Err(err) => return fail(2, err),
    };
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(listener) => listener,
        Err(err) => return fail(2, format!("--listen {addr}: {err}")),
    };
    eprintln!("vulpine-reach: forwarding {addr} to the gateway's {service}; ctrl-c stops");
    let served = tokio::select! {
        served = serve_forward(Arc::new(route), service.to_string(), listener) => served,
        _stop = tokio::signal::ctrl_c() => Ok(()),
    };
    endpoint.close().await;
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => fail(1, format!("forward: {err}")),
    }
}

/// ssh's ProxyCommand: stdout carries only the service's bytes. The process exits from here, because tokio's stdin
/// reader is a blocking read that would hold the runtime open after the server side has ended.
pub(crate) async fn proxy_cli(store: &Store, service: &str) -> ExitCode {
    // With `[reach] hold = true` the folder's holder opens the stream.
    if super::settings().is_ok_and(|settings| settings.hold) {
        let (target, said) = (format!("tcp:{service}"), format!("proxy {service}"));
        if let Some(code) = super::hold_cli::open_held(store, &target, &said).await {
            std::process::exit(code);
        }
    }
    let (endpoint, route) = match client_route(store).await {
        Ok(pair) => pair,
        Err(err) => return fail(2, err),
    };
    let carried = proxy(&route, service, tokio::io::stdin(), tokio::io::stdout()).await;
    let _closed = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
    let code = match carried {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("vulpine-reach: proxy {service}: {err}");
            1
        }
    };
    std::process::exit(code)
}
