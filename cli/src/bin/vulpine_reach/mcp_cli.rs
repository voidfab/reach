//! `vulpine-reach mcp --kind KIND`: an agent host's MCP server over stdio. Each run is
//! one agent session: a fresh key in memory, a delegation for `vulpine/mcp/1` naming KIND, signed by this machine's
//! agent-signer key (`<state>/reach-signer/`), presented on `vulpine/delegate/1`, then one session whose frames are
//! the host's stdin lines and whose answers become stdout lines. MCP itself ends on the gateway.
//!
//! stdout carries MCP messages only (the stdio binding's MUST); anything else goes to stderr.
//! In [`reach_helper::mcp_shim`] the signer presents each delegation itself (op 3) before the session's key is bound,
//! the session rolls over to a new key before its live cap with the accept's resume secret, the hello carries the keyed
//! project tag, and a gateway that cannot be reached is answered per request (`-32000`, `unreachable`) instead of
//! ending the run.

use std::process::ExitCode;

use iroh::tls::CaTlsConfig;
use iroh::RelayMap;
use reach_helper::delegate::DEFAULT_TTL_SECS;
use reach_helper::mcp::{kind_ok, session_label_ok, Framing, Hello, KIND_USE};
use reach_helper::mcp_shim::{
    project_folder, project_salt, project_tag, run_shim, SignerDialer, Timing,
};
use reach_helper::pairing::Store;
use reach_helper::EndpointPlan;

use super::fail;

const USE: &str = "mcp --kind KIND [--label NAME] [--framing len32|ndjson]";

/// `mcp --kind KIND [--label NAME] [--framing len32|ndjson]`.
pub(crate) async fn mcp(store: &Store, rest: &[&str]) -> ExitCode {
    let (mut kind, mut label, mut framing) = (None, None, None);
    let mut words = rest.iter();
    while let Some(word) = words.next() {
        let value = words.next().copied();
        match (*word, value) {
            ("--kind", Some(v)) if kind_ok(v) => kind = Some(v),
            ("--kind", _) => return fail(2, KIND_USE),
            ("--label", Some(v)) if session_label_ok(v) => label = Some(v.to_string()),
            ("--label", _) => {
                return fail(
                    2,
                    "--label is 1 to 16 letters, digits, spaces, '-', '_' or '.'",
                )
            }
            ("--framing", Some(v)) => match Framing::from_word(v) {
                Some(f) => framing = Some(f),
                None => return fail(2, "--framing is len32 or ndjson"),
            },
            _ => return fail(2, format!("usage: vulpine-reach {USE}")),
        }
    }
    let Some(kind) = kind else {
        return fail(2, format!("usage: vulpine-reach {USE}"));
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
    // The signer key must be readable now; each delegation reads it again and drops it at once.
    if let Err(err) = store.secret_key() {
        return fail(2, err);
    }
    let mut hello = Hello::new(kind);
    hello.label = label;
    if let Some(framing) = framing {
        hello.framing = vec![framing.word().to_string()];
    }
    hello.project = match (project_salt(store.dir()), project_folder()) {
        (Ok(salt), Some(folder)) => Some(project_tag(&salt, &folder)),
        (Err(err), _) => return fail(2, format!("the project salt: {err}")),
        (Ok(_), None) => None,
    };
    let mut dialer = SignerDialer {
        store: store.clone(),
        gateway,
        plan: Box::new(move || EndpointPlan {
            relays: RelayMap::from_iter([relay.clone()]),
            ca: CaTlsConfig::default(),
            relay_only: false,
            alpns: Vec::new(),
        }),
        hello,
        ttl_secs: DEFAULT_TTL_SECS,
    };
    let input = tokio::io::BufReader::new(tokio::io::stdin());
    let carried = run_shim(&mut dialer, input, tokio::io::stdout(), Timing::default()).await;
    let code = match carried {
        Ok(_counts) => 0,
        Err(err) => {
            eprintln!("vulpine-reach: mcp: {err}");
            1
        }
    };
    // Exits from here, as `proxy` does: stdin's reader thread may still be blocked on a read.
    std::process::exit(code)
}
