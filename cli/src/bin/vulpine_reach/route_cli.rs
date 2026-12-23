//! `vulpine-reach route last | keep WORD | forget`: this client's memory of which
//! route won last on the network it is on, for a client that does not link the library, which runs it
//! around a dial (`[reach] remember`). The memory is `reach_helper::client::memory`: a sealed file in this client's
//! store, keyed by its own key and its paired gateway.
//!
//! `last` prints the remembered word and a newline, or nothing. `keep` and `forget` print nothing. A client that
//! is not paired has no memory: `last` prints nothing and `keep` keeps nothing, both with exit 0, so a caller need
//! not know whether this machine is paired. Exit 2 is a word that is no route word, or a store that cannot be read.

use std::process::ExitCode;

use reach_helper::attest::peer_id;
use reach_helper::client::memory::{word_ok, Memory};
use reach_helper::client::Key;
use reach_helper::pairing::{now_secs, Store};

use super::fail;

const USAGE: &str = "route last | route keep WORD | route forget";

/// This client's memory; None when it is paired with no gateway.
fn memory(store: &Store) -> Result<Option<Memory>, String> {
    let Some((_label, gateway)) = store.gateway().map_err(|err| err.to_string())? else {
        return Ok(None);
    };
    let key = store.secret_key().map_err(|err| err.to_string())?;
    let key = Key::from_bytes(&key.to_bytes());
    Ok(Some(Memory::new(store.dir(), &key, peer_id(gateway.id))))
}

pub(crate) fn route(store: &Store, args: &[&str]) -> ExitCode {
    let asked = match args {
        ["last"] | ["forget"] => true,
        ["keep", word] => word_ok(word),
        _ => false,
    };
    if !asked {
        return fail(2, USAGE);
    }
    let memory = match memory(store) {
        Ok(Some(memory)) => memory,
        Ok(None) => return ExitCode::SUCCESS,
        Err(err) => return fail(2, err),
    };
    match args {
        ["last"] => {
            if let Some(word) = memory.last(now_secs()) {
                println!("{word}");
            }
        }
        ["keep", word] => memory.keep(word, now_secs()),
        _ => memory.forget(now_secs()),
    }
    ExitCode::SUCCESS
}
