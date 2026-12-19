#![no_main]
//! The text a person pastes or a child prints (`door_link::Link::parse`, `path::parse`, a peer
//! id, the attestation key list; the first byte picks one). Nothing panics; a link that parses survives its own
//! fragment; a peer id reads back from its own spelling.

use libfuzzer_sys::fuzz_target;
use reach_core::door_link::Link;
use reach_core::{attest, hex, pairing, path, PeerId};

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    match pick % 3 {
        0 => {
            if let Some(link) = Link::parse(text) {
                let fragment = link.fragment().expect("a parsed link writes its fragment");
                assert!(
                    Link::parse(&fragment) == Some(link),
                    "a link survives its own fragment"
                );
            }
        }
        1 => {
            let report = path::parse(text, &["direct", "relay", "hop"]);
            let _ = path::line(&report);
        }
        _ => {
            if let Ok(id) = text.parse::<PeerId>() {
                assert_eq!(
                    id.to_string().parse::<PeerId>(),
                    Ok(id),
                    "a peer id reads back from its spelling"
                );
            }
            let _ = (
                attest::parse_keys(text),
                hex::unhex(text),
                pairing::valid_label(text),
            );
        }
    }
});
