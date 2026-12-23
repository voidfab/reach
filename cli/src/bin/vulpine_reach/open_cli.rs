//! `vulpine-reach open TARGET`: the client's one stream to the paired gateway, on stdin and stdout. A
//! local relay may run it as the child of a route. Its path goes to stderr as `reach_path` lines
//! (`reach_helper::forward::open_target`).

use std::process::ExitCode;
use std::time::Duration;

use reach_helper::pairing::Store;

use super::{client_route, fail};

/// `open TARGET`: one stream to the paired gateway, its path reported on stderr (the relay's `iroh` route).
pub(crate) async fn open_cli(store: &Store, target: &str) -> ExitCode {
    if let Err(err) = reach_core::service::parse_client_request(target) {
        return fail(2, err);
    }
    // With `[reach] hop = true` a forwarder is asked when this device's own route gives no stream.
    // A config that cannot be read leaves `open` as it was.
    if super::settings().is_ok_and(|settings| settings.hop) {
        return super::hop_cli::open_hopping(store, target).await;
    }
    // With `[reach] hold = true` the folder's holder opens the stream and this process
    // binds no endpoint. With no holder to be had it goes on below, as it did before.
    if super::settings().is_ok_and(|settings| settings.hold) {
        let said = format!("open {target}");
        if let Some(code) = super::hold_cli::open_held(store, target, &said).await {
            std::process::exit(code);
        }
    }
    let (endpoint, route) = match client_route(store).await {
        Ok(pair) => pair,
        Err(err) => return fail(2, err),
    };
    let carried = reach_helper::forward::open_target(
        &route,
        target,
        tokio::io::stdin(),
        tokio::io::stdout(),
        |line| eprintln!("{line}"),
    )
    .await;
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
