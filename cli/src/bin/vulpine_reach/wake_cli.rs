//! `vulpine-reach wake-sign`: the gateway's way to have one wake request to a hosted push relay signed
//! by the reach key. The ask is JSON on stdin (never argv: it holds a device token); the running helper signs it
//! over its owner-only control socket, and the answer is one JSON line with the gateway's key and the signature.
//! Nothing of the ask is printed.

use std::io::Read;
use std::process::ExitCode;

use reach_helper::helper::poke_wake_sign;
use reach_helper::pairing::Store;

/// The longest ask read: a 512-character token and a few short fields.
const ASK_MAX: u64 = 4 * 1024;

fn refused(word: &str, code: u8) -> ExitCode {
    eprintln!("vulpine-reach: wake-sign: {word}");
    ExitCode::from(code)
}

pub(crate) async fn wake_sign(store: &Store) -> ExitCode {
    let mut ask = String::new();
    if std::io::stdin()
        .take(ASK_MAX)
        .read_to_string(&mut ask)
        .is_err()
    {
        return refused("bad_ask", 2);
    }
    // Checked here too, so a malformed ask never reaches the socket.
    match serde_json::from_str::<reach_core::wake::Ask>(&ask).map(|ask| ask.check()) {
        Ok(Ok(())) => {}
        Ok(Err(why)) => return refused(why.as_str(), 2),
        Err(_) => return refused("bad_ask", 2),
    }
    // One line: the socket reads a line.
    let ask = ask.split_whitespace().collect::<Vec<_>>().join("");
    match poke_wake_sign(store, &ask).await {
        Ok(Some(Ok((gateway, signature)))) => {
            println!(
                "{}",
                serde_json::json!({ "gateway": gateway, "signature": signature })
            );
            ExitCode::SUCCESS
        }
        Ok(Some(Err(why))) => {
            let known = [
                "off",
                "bad_ask",
                "bad_kind",
                "bad_keep",
                "bad_token",
                "bad_environment",
                "bad_bundle",
            ];
            refused(
                known
                    .iter()
                    .find(|word| **word == why)
                    .copied()
                    .unwrap_or("refused"),
                1,
            )
        }
        Ok(None) => refused("no_helper", 1),
        Err(_) => refused("socket", 1),
    }
}
