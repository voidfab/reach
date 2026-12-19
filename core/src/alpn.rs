//! Every reach protocol's name. One ALPN per protocol, `vulpine/<word>/<version>`; a protocol change takes a new
//! version, so two builds never disagree about the bytes under one name.

/// The pairing exchange: an invitation in, a paired row out. The one protocol an unpaired key may open.
pub const PAIR_ALPN: &[u8] = b"vulpine/pair/1";
/// One stream per WebSocket, bridged to the gateway.
pub const WS_ALPN: &[u8] = b"vulpine/ws/1";
/// The relay's frame protocol on one stream.
pub const RELAY_ALPN: &[u8] = b"vulpine/relay/1";
/// Native streams, each opened with a service header.
pub const QUIC_ALPN: &[u8] = b"vulpine/quic/1";
/// One stream per TCP connection, each opened with a service header.
pub const TCP_ALPN: &[u8] = b"vulpine/tcp/1";
/// Presence beats between a home's paired machines.
pub const PRESENCE_ALPN: &[u8] = b"vulpine/presence/1";
/// The relay load harness's test traffic (`reach_iroh`'s `examples/relay_load.rs`). No helper serves
/// it and no row grants it: it is listed because the API catalog publishes it.
pub const LOAD_ALPN: &[u8] = b"vulpine/load/1";
/// The gateway's answer to "who may carry me?" ([`crate::hop`]): open to every paired row.
pub const FORWARDERS_ALPN: &[u8] = b"vulpine/forwarders/1";
/// Terminating edge-forwarder per-device sessions: contract-only until a porter serves it.
pub const EDGE_FORWARD_ALPN: &[u8] = b"vulpine/edge-forward/1";

pub use crate::roles::{
    ACP_ALPN, AVATAR_ALPN, BLOBS_ALPN, BRAIN_ALPN, DELEGATE_ALPN, DOOR_ALPN, HOP_ALPN, MCP_ALPN,
    VOICE_ALPN,
};

/// Every protocol, as its short word and its ALPN. The words are the ones a grant and a public read use.
pub const ALL: [(&str, &[u8]); 18] = [
    ("pair", PAIR_ALPN),
    ("ws", WS_ALPN),
    ("relay", RELAY_ALPN),
    ("quic", QUIC_ALPN),
    ("tcp", TCP_ALPN),
    ("brain", BRAIN_ALPN),
    ("delegate", DELEGATE_ALPN),
    ("presence", PRESENCE_ALPN),
    ("voice", VOICE_ALPN),
    ("avatar", AVATAR_ALPN),
    ("mcp", MCP_ALPN),
    ("acp", ACP_ALPN),
    ("blobs", BLOBS_ALPN),
    ("hop", HOP_ALPN),
    ("forwarders", FORWARDERS_ALPN),
    ("load", LOAD_ALPN),
    ("door", DOOR_ALPN),
    ("edge-forward", EDGE_FORWARD_ALPN),
];

/// The short word of `alpn`, when it is one of ours.
pub fn word_of(alpn: &[u8]) -> Option<&'static str> {
    ALL.iter().find(|(_, a)| *a == alpn).map(|(w, _)| *w)
}

/// The ALPN a short word names.
pub fn of_word(word: &str) -> Option<&'static [u8]> {
    ALL.iter().find(|(w, _)| *w == word).map(|(_, a)| *a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_alpn_is_vulpine_word_version_one() {
        for (word, alpn) in ALL {
            assert_eq!(alpn, format!("vulpine/{word}/1").as_bytes(), "{word}");
            assert_eq!(word_of(alpn), Some(word));
            assert_eq!(of_word(word), Some(alpn));
        }
        assert_eq!(word_of(b"vulpine/ws/2"), None);
        assert_eq!(of_word("nope"), None);
    }
}
