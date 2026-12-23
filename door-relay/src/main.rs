//! `vulpine-door-relay`: the relay door as one program.
//!
//! `pair INVITATION|- [--attest-with PROGRAM]` pairs this machine's relay key with a gateway; `serve` then passes
//! what browsers send to the doors' UDP ports, sealed, to that gateway. See `reach_door_relay::cli`.

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    reach_door_relay::cli::run(std::env::args().skip(1).collect()).await
}
