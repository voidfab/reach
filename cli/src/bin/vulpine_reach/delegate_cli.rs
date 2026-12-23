//! `vulpine-reach delegate --service S [--ttl SECONDS]`: one delegated connection on a fresh key the
//! agent-signer key signs for.

use std::process::ExitCode;
use std::time::Duration;

use iroh::tls::CaTlsConfig;
use iroh::RelayMap;
use reach_helper::delegate::{delegate, parse_target, present};
use reach_helper::forward::carry;
use reach_helper::pairing::Store;
use reach_helper::{EndpointPlan, IrohRoute, Proto};

use super::fail;

/// One delegated connection. The agent-signer key (this machine's `reach-signer` store, paired with the gateway
/// saved there) signs a delegation for a fresh key; the fresh key presents it on `vulpine/delegate/1`, opens the one
/// connection it allows, and carries stdin and stdout over it. The key is never written anywhere and dies with the
/// process. Exits from here for the same reason as `proxy`.
pub(crate) async fn delegate_cli(store: &Store, service: &str, ttl: &str) -> ExitCode {
    let (proto, name) = match parse_target(service) {
        Ok(target) => target,
        Err(err) => return fail(2, err),
    };
    let Ok(ttl) = ttl.parse::<u64>() else {
        return fail(2, "--ttl is a number of seconds");
    };
    let Some((_label, gateway)) = (match store.gateway() {
        Ok(gateway) => gateway,
        Err(err) => return fail(2, err),
    }) else {
        return fail(
            2,
            "no agent-signer key is paired: run `vulpine-reach signer pair -` first",
        );
    };
    let Some(relay) = gateway.relay_urls().next().cloned() else {
        return fail(2, "the saved gateway names no relay; pair the signer again");
    };
    let signer = match store.secret_key() {
        Ok(key) => key,
        Err(err) => return fail(2, err),
    };
    let delegated = match delegate(&signer, gateway.id, proto, name.as_deref(), ttl) {
        Ok(delegated) => delegated,
        Err(err) => return fail(2, err),
    };
    drop(signer);
    let plan = EndpointPlan {
        relays: RelayMap::from_iter([relay]),
        ca: CaTlsConfig::default(),
        relay_only: false,
        alpns: Vec::new(),
    };
    let endpoint = match reach_helper::bind_with_key(plan, delegated.key).await {
        Ok(endpoint) => endpoint,
        Err(err) => return fail(2, err),
    };
    if let Err(err) = present(&endpoint, gateway.clone(), &delegated.signed).await {
        endpoint.close().await;
        return fail(1, err);
    }
    let route = IrohRoute::new(endpoint.clone(), gateway);
    let opened = match (&name, proto) {
        (Some(service), Proto::Quic | Proto::Tcp) => route.open_named(proto, service).await,
        _ => route.open(proto).await,
    };
    let carried = match opened {
        Ok(pipe) => carry(pipe, tokio::io::stdin(), tokio::io::stdout())
            .await
            .map_err(|err| err.to_string()),
        Err(err) => Err(err.to_string()),
    };
    let _closed = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
    let code = match carried {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("vulpine-reach: delegate {service}: {err}");
            1
        }
    };
    std::process::exit(code)
}
