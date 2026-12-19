//! Kani proof harnesses for the contract's decoders and its accept rule. Built only by
//! `cargo kani` (`cfg(kani)`), so no ordinary build or test sees them.
//! Each harness bounds its input (a few bytes, a pick from a closed vocabulary) and proves the property for
//! every value inside the bound: no panic, no frame that claims more bytes than it was given, a decoded frame that is
//! its one encoding, a grant set that keeps the load rule, and no session admitted without a paired row or a
//! delegation. The fuzz targets (this crate's `fuzz` folder) cover the long inputs a bound cannot.

use crate::accept::{admit, Admission};
use crate::alpn::{
    DELEGATE_ALPN, FORWARDERS_ALPN, PAIR_ALPN, PRESENCE_ALPN, QUIC_ALPN, TCP_ALPN, WS_ALPN,
};
use crate::attest::{AttestKind, AttestMode, Attestation};
use crate::hop::{self, Frame, HopError, Verdict, BODY_MAX};
use crate::pairing::Paired;
use crate::roles::{Grants, Role, DOOR_ALPN, HOP_ALPN, MAX_GRANTS, MCP_ALPN};
use crate::PeerId;

/// The first `len` of `M` symbolic bytes: every input of at most `M` bytes.
fn bytes<const M: usize>() -> ([u8; M], usize) {
    let buf: [u8; M] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= M);
    (buf, len)
}

fn pick<T: Copy>(from: &[T]) -> T {
    let at: usize = kani::any();
    kani::assume(at < from.len());
    from[at]
}

fn any_role() -> Role {
    pick(&Role::ALL)
}

fn any_mode() -> AttestMode {
    if kani::any() {
        AttestMode::Off
    } else {
        AttestMode::Sensitive
    }
}

/// `hop::Frame::take` on every input of up to 7 bytes (every kind byte, every length header, every cut; a `Gone` is
/// the longest frame that fits): it never panics, takes exactly its header and its declared body, and answers
/// `None` only while that body is still on its way. That a frame it reads is its one encoding is sampled over every
/// kind and length by `prop_hop_streams_read_back_frame_by_frame_from_any_cut` (tests/formal_codecs.rs): with
/// the encode compared in, the proof did not finish in 300 s.
#[kani::proof]
#[kani::unwind(9)]
fn hop_take_is_total_bounded_and_canonical() {
    let (buf, len) = bytes::<7>();
    let input = &buf[..len];
    let declared = if len >= 2 {
        usize::from(u16::from_be_bytes([buf[0], buf[1]]))
    } else {
        0
    };
    match Frame::take(input) {
        Ok(Some((_, used))) => {
            assert!(used == 2 + declared && used <= len);
            assert!(declared >= 1 && declared <= BODY_MAX);
        }
        Ok(None) => assert!(len < 2 || len < 2 + declared),
        Err(HopError::Length) => assert!(declared == 0 || declared > BODY_MAX),
        Err(HopError::Shape) => assert!(len >= 2 + declared),
    }
}

/// The frames that carry a key or a verdict: encoded, then read back whole, for every key, flow and verdict.
#[kani::proof]
#[kani::unwind(40)]
fn hop_keyed_frames_round_trip() {
    let key = PeerId::from_bytes(kani::any());
    let flow: u32 = kani::any();
    let verdict = pick(&[Verdict::Yes, Verdict::No, Verdict::Busy]);
    let frame = match pick(&[0u8, 1, 2, 3]) {
        0 => Frame::Open { gateway: key },
        1 => Frame::Ask { flow, key },
        2 => Frame::Answer { flow, verdict },
        _ => Frame::Gone { flow },
    };
    let wire = frame.encode().expect("a keyed frame always encodes");
    assert!(Frame::take(&wire) == Ok(Some((frame, wire.len()))));
}

/// A forwarder list: read only as a count of at most 8 and exactly that many keys, for every count byte and every
/// length up to 34 bytes (a count and one key, and one byte over). The key bytes are fixed: the reader's answer turns
/// on the count and the length only, and with all 33 key bytes symbolic the proof did not finish in 300 s.
#[kani::proof]
#[kani::unwind(36)]
fn forwarder_lists_are_bounded() {
    let mut buf = [0x5au8; 34];
    buf[0] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= buf.len());
    if let Some(keys) = hop::decode_forwarders(&buf[..len]) {
        assert!(keys.len() <= hop::FORWARDERS_MAX);
        assert!(len == 1 + 32 * keys.len());
        assert!(usize::from(buf[0]) == keys.len());
    } else {
        assert!(
            len == 0
                || usize::from(buf[0]) > hop::FORWARDERS_MAX
                || len != 1 + 32 * usize::from(buf[0])
        );
    }
}

/// A datagram's flow number never eats its packet: `split` gives a packet of at least one byte, and `datagram` puts
/// the same bytes back.
#[kani::proof]
#[kani::unwind(10)]
fn hop_datagrams_split_and_join() {
    let (buf, len) = bytes::<8>();
    let input = &buf[..len];
    match hop::split(input) {
        Some((flow, packet)) => {
            assert!(!packet.is_empty() && packet.len() + hop::FLOW_BYTES == len);
            assert!(hop::datagram(flow, packet) == input);
        }
        None => assert!(len <= hop::FLOW_BYTES),
    }
}

/// The grant words `invite --grant` takes, valid and not: every closed word, the refused bare `tcp`, `tcp:*` and
/// `hop`, a named service and peer, and a word nobody knows.
const GRANT_WORDS: [&str; 16] = [
    "ws",
    "relay",
    "quic",
    "quic:echo",
    "acp",
    "voice",
    "tcp",
    "tcp:*",
    "tcp:ssh",
    "hop",
    "hop:*",
    "hop:den",
    "door",
    "brain",
    "delegate",
    "mcp",
];

/// Grant words for every role and every single word: a set `from_words` takes keeps the load rule (every ALPN in
/// the role's set and never the delegated-only MCP, no `tcp:*`, a door grant alone on its row, peers exactly with
/// hop, at most 16 grants), and no words at all means the role's own default set, which keeps it too. Pairs and
/// longer lists are sampled by `prop_grant_words_keep_the_load_rule_and_read_back`; with two symbolic words the
/// proof did not finish in 300 s.
#[kani::proof]
#[kani::unwind(20)]
fn grant_words_keep_the_load_rule() {
    let role = any_role();
    let count: usize = kani::any();
    kani::assume(count <= 1);
    let words = [pick(&GRANT_WORDS)];
    let words = &words[..count];
    let Ok(grants) = Grants::from_words(role, words) else {
        return;
    };
    assert!(grants.check(role).is_ok());
    if count == 0 {
        assert!(grants == Grants::for_role(role));
    }
    let total =
        grants.alpns.len() + grants.services.len() + grants.may_delegate.len() + grants.peers.len();
    assert!(total <= MAX_GRANTS);
    for alpn in &grants.alpns {
        assert!(role.alpns().contains(&alpn.as_bytes()));
        assert!(alpn.as_bytes() != MCP_ALPN);
    }
    assert!(!grants.services.iter().any(|s| s == "tcp:*"));
    assert!(grants.carries_any() != grants.peers.is_empty());
    assert!(!grants.relays_doors() || total == 1);
}

/// The closed ALPNs a row may be granted, as text, each beside the constant it spells (checked in `any_row`).
const ROW_ALPNS: [(&str, &[u8]); 7] = [
    ("vulpine/ws/1", WS_ALPN),
    ("vulpine/quic/1", QUIC_ALPN),
    ("vulpine/tcp/1", TCP_ALPN),
    ("vulpine/hop/1", HOP_ALPN),
    ("vulpine/door/1", DOOR_ALPN),
    ("vulpine/mcp/1", MCP_ALPN),
    ("vulpine/delegate/1", DELEGATE_ALPN),
];

/// One paired row with a symbolic role and custody and at most one granted ALPN, drawn from the closed set. The
/// ALPN text is a literal checked against its constant: decoding bytes as UTF-8, and a second grant, kept the accept
/// proofs from finishing in 300 s; rows of more grants are sampled by tests/formal_reach_invariants.rs.
fn any_row() -> Paired {
    let role = any_role();
    let (name, alpn) = pick(&ROW_ALPNS);
    assert!(name.as_bytes() == alpn);
    let grants = Grants {
        alpns: if kani::any() {
            vec![name.to_string()]
        } else {
            Vec::new()
        },
        ..Grants::default()
    };
    let attestation = kani::any::<bool>().then(|| Attestation {
        kind: AttestKind::ALL[0],
        public_key: String::new(),
        signature: String::new(),
        attested_at: 0,
    });
    Paired {
        label: String::new(),
        endpoint_id: String::new(),
        role,
        grants,
        attestation,
        passkey: None,
        pre_custody: kani::any(),
        paired_at: 0,
        last_seen: 0,
    }
}

/// The accept rule admits a session only with a paired row that grants the protocol (or opens presence or the
/// forwarders list) and keeps custody, or with no row and a delegation; it never admits MCP to a row, refuses a row
/// short of custody before anything else, and asks about a delegation only for a key with no row, at most once.
#[kani::proof]
#[kani::unwind(20)]
fn the_accept_rule_admits_only_a_granted_row_or_a_delegation() {
    let paired = kani::any::<bool>().then(any_row);
    let alpn = pick(&[
        WS_ALPN,
        QUIC_ALPN,
        TCP_ALPN,
        MCP_ALPN,
        HOP_ALPN,
        DOOR_ALPN,
        PRESENCE_ALPN,
        FORWARDERS_ALPN,
        PAIR_ALPN,
        DELEGATE_ALPN,
    ]);
    let mode = any_mode();
    let holds_delegation: bool = kani::any();
    let mut asked = 0u8;
    let admission = admit(paired.as_ref(), alpn, mode, || {
        asked += 1;
        holds_delegation
    });
    match &paired {
        None => {
            assert!(asked == 1);
            assert!((admission == Admission::Admit) == holds_delegation);
            assert!(admission == Admission::Admit || admission == Admission::Unpaired);
        }
        Some(row) => {
            assert!(asked == 0);
            if !row.admissible(mode) {
                assert!(admission == Admission::Custody);
            }
            if admission == Admission::Admit {
                assert!(row.admissible(mode));
                assert!(alpn != MCP_ALPN);
                assert!(
                    row.grants.allows_alpn(alpn)
                        || alpn == PRESENCE_ALPN
                        || alpn == FORWARDERS_ALPN
                );
            }
            assert!(admission != Admission::Unpaired);
        }
    }
}

/// Under `sensitive`, a row that needs an attestation (any role but a client, or a tcp, hop or door grant) and has
/// none is refused whatever it asks for.
#[kani::proof]
#[kani::unwind(20)]
fn custody_is_checked_before_any_grant() {
    let row = any_row();
    let needs = row.role != Role::Client
        || row.grants.opens_tcp()
        || row.grants.carries_any()
        || row.grants.relays_doors();
    let alpn = pick(&[WS_ALPN, TCP_ALPN, HOP_ALPN, DOOR_ALPN, PRESENCE_ALPN]);
    let admission = admit(Some(&row), alpn, AttestMode::Sensitive, || true);
    if needs && row.attestation.is_none() {
        assert!(admission == Admission::Custody);
    }
}
