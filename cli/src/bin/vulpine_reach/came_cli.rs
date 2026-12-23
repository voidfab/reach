//! `vulpine-reach came FROM TO`: which paired row a loopback connection came
//! through. `FROM` and `TO` are the two addresses of a connection something on this machine accepted (the far
//! end's, then its own). The running helper answers over its owner-only control socket; the row's label is the one
//! line printed. Exit 1 with `none` when the connection is not one the helper carries.

use std::net::SocketAddr;
use std::process::ExitCode;

use reach_helper::helper::poke_came;
use reach_helper::pairing::Store;

fn refused(word: &str, code: u8) -> ExitCode {
    eprintln!("vulpine-reach: came: {word}");
    ExitCode::from(code)
}

pub(crate) async fn came(store: &Store, from: &str, to: &str) -> ExitCode {
    let (Ok(from), Ok(to)) = (from.parse::<SocketAddr>(), to.parse::<SocketAddr>()) else {
        return refused("bad_ask", 2);
    };
    match poke_came(store, from, to).await {
        Ok(Some(label)) => {
            println!("{label}");
            ExitCode::SUCCESS
        }
        _ => refused("none", 1),
    }
}
