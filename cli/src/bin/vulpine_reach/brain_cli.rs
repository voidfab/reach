//! The brain mode: `brain pair`, `brain serve` on the brain host, and `brain dial`, the gateway's
//! shim in place of `pi`. The brain's store is its own (`<state root>/reach-brain/`), never the helper's.

use std::process::ExitCode;

use iroh::tls::CaTlsConfig;
use iroh::RelayMap;
use reach_helper::brain::{brain_key, BrainCommand, BrainEndpoint};
use reach_helper::custody::{sealer_for, EX_CONFIG};
use reach_helper::pairing::Store;
use reach_helper::EndpointPlan;

use super::{fail, pair_with_key, settings, USAGE};

/// Pair the brain's own key (unsealed under `brain_key_custody`; exit 78 when it cannot be had).
pub(crate) async fn brain_pair(store: &Store, text: &str, attest_with: Option<&str>) -> ExitCode {
    let settings = match settings() {
        Ok(settings) => settings,
        Err(err) => return fail(2, err),
    };
    let sealer = sealer_for(settings.sealer, &settings, store);
    let key = match brain_key(store, settings.brain.custody, sealer.as_ref()) {
        Ok(key) => key,
        Err(err) => return fail(EX_CONFIG, err),
    };
    pair_with_key(store, key, text, attest_with).await
}

/// The gateway's side: `brain dial --link 127.0.0.1:PORT [-- ARGS...]`, the process the gateway spawns
/// in place of `pi` under `[brain] reach_link`. One launch line (ARGS, this cwd, the `VULPINE_*` names of this
/// environment), then stdin and stdout over the helper's loopback link. Exit 0 when the link ends, 69 when the
/// helper's link does not answer (its line lands in the gateway's stderr tail), 2 on usage. Runs without a tokio
/// runtime's help: plain threads, then `exit`, so a blocked stdin read never holds the process.
pub(crate) fn brain_dial(words: &[String]) -> ExitCode {
    let (link, rest) = match words {
        [flag, link, rest @ ..] if flag == "--link" => (link, rest),
        _ => return fail(2, USAGE),
    };
    let args = match rest {
        [] => Vec::new(),
        [dash, args @ ..] if dash == "--" => args.to_vec(),
        _ => return fail(2, USAGE),
    };
    let link = match link.parse() {
        Ok(link) => link,
        Err(_) => {
            return fail(
                2,
                format!("brain dial: {link:?} is not an address and port"),
            )
        }
    };
    let link = match reach_helper::brain::link_addr(link) {
        Ok(link) => link,
        Err(err) => return fail(2, format!("brain dial: {err}")),
    };
    let launch = reach_helper::brain_launch::Launch::from_parts(
        args,
        std::env::current_dir().ok(),
        std::env::vars(),
    );
    let code = match reach_helper::brain_launch::dial(
        link,
        &launch,
        std::io::stdin(),
        std::io::stdout(),
    ) {
        Ok(()) => 0,
        Err(err) => {
            eprintln!("vulpine-reach: brain dial: the helper's brain link did not carry the session: {err}");
            69
        }
    };
    std::process::exit(code)
}

/// The brain host: serve `vulpine/brain/1` with the brain's own key to the gateway pinned at pairing, one
/// `brain_command` per session. Exit 78 when the sealed key cannot be had (never a plain fallback), 0 when reach is off.
pub(crate) async fn brain_serve(store: &Store) -> ExitCode {
    let settings = match settings() {
        Ok(settings) => settings,
        Err(err) => return fail(2, err),
    };
    if !settings.enabled {
        eprintln!(
            "vulpine-reach: reach is off ([reach] enabled is not true); the brain is not serving"
        );
        return ExitCode::SUCCESS;
    }
    let Some(program) = settings.brain.command.clone() else {
        return fail(
            2,
            "[reach] brain_command is not set; the brain is not serving",
        );
    };
    let gateway =
        match store.gateway() {
            Ok(Some((_label, gateway))) => gateway,
            Ok(None) => return fail(
                2,
                "the brain is not paired with a gateway: run `vulpine-reach brain pair -` first",
            ),
            Err(err) => return fail(2, err),
        };
    let Some(relay) = gateway.relay_urls().next().cloned() else {
        return fail(2, "the saved gateway names no relay; pair the brain again");
    };
    let sealer = sealer_for(settings.sealer, &settings, store);
    let key = match brain_key(store, settings.brain.custody, sealer.as_ref()) {
        Ok(key) => key,
        Err(err) => return fail(EX_CONFIG, err),
    };
    let plan = EndpointPlan {
        relays: RelayMap::from_iter([relay]),
        ca: CaTlsConfig::default(),
        relay_only: false,
        alpns: Vec::new(),
    };
    let command = BrainCommand {
        program,
        args: settings.brain.args,
        launch: settings.brain.launch,
    };
    let brain = match BrainEndpoint::spawn(key, gateway.id, plan, command).await {
        Ok(brain) => brain,
        Err(err) => return fail(2, err),
    };
    eprintln!("vulpine-reach: the brain is serving its gateway");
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
    let sessions = brain.sessions();
    brain.shutdown().await;
    eprintln!("vulpine-reach: the brain stopped after {sessions} session(s)");
    ExitCode::SUCCESS
}
