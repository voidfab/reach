//! The relay door at the binary.
//!
//! `door relay pair INVITATION|- [--attest-with PROGRAM]` and `door relay serve`: a **relay**, a machine with a
//! public address that passes browsers' sealed packets to the gateway it is paired with. Its key lives in its own
//! folder, `<state>/reach-door-relay/` (one key per role), never the client's `reach/`.
//!
//! `serve` listens on the UDP ports of the doors `[reach] doors` lists (`door_port`, `door_rtc_port`) and runs
//! only with `[reach] door_relay = true`. It ends no connection and holds no certificate. No secret key, address or
//! host name is printed, but what iroh's own words for a failed dial may name.

use std::net::SocketAddr;
use std::process::ExitCode;

use reach_core::door::kind;
use reach_door_relay::cli::{every_interface, Said};
use reach_door_relay::store::Store;
use reach_helper::door_relay::Kind;

use super::{fail, settings};

/// The relay key's own folder under the state root: the one `vulpine-door-relay --dir` names.
pub(crate) const RELAY_DIR: &str = reach_door_relay::store::DIR;

/// How the relay's lines read from this program.
const SAID: Said = Said {
    program: "vulpine-reach",
    pair: "vulpine-reach door relay pair -",
};

/// `door relay serve`: pass browsers' packets to the paired gateway until ctrl-c or SIGTERM. The relay is
/// the `reach_door_relay` crate's; this adds the `[reach]` switch and its doors and ports.
pub(crate) async fn serve(dir: &std::path::Path) -> ExitCode {
    let settings = match settings() {
        Ok(settings) => settings,
        Err(err) => return fail(2, err),
    };
    if !settings.door_relay {
        eprintln!(
            "vulpine-reach: door relay is off ([reach] door_relay is not true); not relaying"
        );
        return ExitCode::SUCCESS;
    }
    let listen: Vec<(Kind, SocketAddr)> = [
        (Kind::WebTransport, kind::WEBTRANSPORT, settings.door_port),
        (Kind::WebRtc, kind::WEBRTC, settings.door_rtc_port),
    ]
    .into_iter()
    .filter(|(_, word, _)| settings.doors.contains(word))
    .map(|(kind, _, port)| (kind, SocketAddr::new(every_interface(), port)))
    .collect();
    if listen.is_empty() {
        return fail(
            2,
            "the relay lists no door: set [reach] doors to the doors the gateway serves, e.g. [\"webtransport\", \"webrtc\"]",
        );
    }
    let store = match Store::open_dir(dir.to_path_buf()) {
        Ok(store) => store,
        Err(err) => return fail(2, err),
    };
    reach_door_relay::cli::serve(SAID, &store, &listen).await
}
