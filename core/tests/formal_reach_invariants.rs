#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use reach_core::accept::{admit, open_to_any, Admission};
use reach_core::alpn::{self, *};
use reach_core::attest::{needs_attestation, AttestKind, AttestMode, Attestation};
use reach_core::door::{self, *};
use reach_core::door_link::{Link, Relay, HOSTS_MAX, TOKEN_BYTES};
use reach_core::hex::{hex, unhex};
use reach_core::pairing::{relay_scheme_ok, valid_label, Paired, PairedRow, Refusal, MAX_LABEL};
use reach_core::passkey::*;
use reach_core::path::{self, via, PathReport};
use reach_core::roles::{GrantError, Grants, Role, ANY_SERVICE, MAX_GRANTS};
use reach_core::service::{self, *};
use reach_core::wake::{self, *};
use reach_core::wake_bind::{self, *};
use reach_core::{
    close, door_relay, door_rtc, hop, service_header, tag_ok, PeerId, Proto, MAX_SERVICE_NAME,
};

struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }
    fn next_u16(&mut self) -> u16 {
        self.next_u64() as u16
    }
    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }
    fn gen_bool(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }
    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }
    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u8()).collect()
    }
    fn bytes_range(&mut self, min_len: usize, span: usize) -> Vec<u8> {
        let len = min_len + self.gen_range(span);
        self.bytes(len)
    }
    fn array<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| self.next_u8())
    }
    fn peer_id(&mut self) -> PeerId {
        PeerId::from_bytes(self.array::<32>())
    }
    fn lower_hex(&mut self, byte_len: usize) -> String {
        hex(&self.bytes(byte_len))
    }
    fn lower_hex_range(&mut self, min_len: usize, span: usize) -> String {
        hex(&self.bytes_range(min_len, span))
    }
    fn pick<'a, T>(&mut self, slice: &'a [T]) -> &'a T {
        &slice[self.gen_range(slice.len())]
    }
    fn valid_service(&mut self) -> String {
        const A: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
        (0..1 + self.gen_range(MAX_SERVICE_NAME))
            .map(|_| char::from(*self.pick(A)))
            .collect()
    }
    fn valid_label(&mut self) -> String {
        const EDGE: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.";
        const MID: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_. ";
        let len = 1 + self.gen_range(MAX_LABEL);
        (0..len)
            .map(|i| char::from(*self.pick(if i == 0 || i + 1 == len { EDGE } else { MID })))
            .collect()
    }
    fn wire_word(&mut self, min_len: usize, max_len: usize) -> String {
        let len = min_len + self.gen_range(max_len.saturating_sub(min_len) + 1);
        (0..len)
            .map(|_| char::from(b'!' + (self.next_u8() % 94)))
            .collect()
    }
    fn arbitrary_string(&mut self, max_len: usize) -> String {
        String::from_utf8_lossy(&self.bytes_range(0, max_len + 1)).into_owned()
    }
    fn valid_dns_host(&mut self) -> String {
        const A: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
        (0..1 + self.gen_range(3))
            .map(|_| {
                let len = 1 + self.gen_range(10);
                let first = char::from(b'a' + (self.next_u8() % 26));
                std::iter::once(first)
                    .chain((1..len).map(|_| char::from(*self.pick(A))))
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join(".")
    }
}

fn paired_row(label: String, peer: PeerId, role: Role, grants: Grants, attested: bool) -> Paired {
    Paired {
        label,
        endpoint_id: peer.to_string(),
        role,
        grants,
        attestation: attested.then(|| Attestation {
            kind: AttestKind::Ed25519,
            public_key: hex(&[0x11; 32]),
            signature: hex(&[0x22; 64]),
            attested_at: 10,
        }),
        passkey: None,
        pre_custody: false,
        paired_at: 1,
        last_seen: 2,
    }
}

#[test]
fn prop_hex_and_peer_id_roundtrip_and_fail_closed() {
    let mut rng = Rng::new(0x01_A5_5A_01);
    for _ in 0..512 {
        let raw = rng.bytes_range(0, 128);
        let encoded = hex(&raw);
        assert_eq!(encoded.len(), raw.len() * 2);
        assert!(encoded
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_eq!(unhex(&encoded), Some(raw.clone()));
        assert_eq!(unhex(&encoded.to_ascii_uppercase()), Some(raw));
        assert_eq!(unhex(&format!("{encoded}a")), None);

        let noise = rng.arbitrary_string(96);
        if let Some(decoded) = unhex(&noise) {
            assert_eq!(decoded.len() * 2, noise.len());
            assert_eq!(hex(&decoded), noise.to_ascii_lowercase());
        }

        let peer = rng.peer_id();
        let text = peer.to_string();
        assert_eq!(text.len(), 64);
        assert_eq!(text.parse::<PeerId>(), Ok(peer));
        assert_eq!(text.to_ascii_uppercase().parse::<PeerId>(), Ok(peer));
        let tag = peer.tag();
        assert!(tag_ok(&tag));
        assert!(!tag_ok(&tag.to_ascii_uppercase()) || tag.bytes().all(|b| b.is_ascii_digit()));
        let dbg = format!("{peer:?}");
        assert!(!dbg.contains(&text) && dbg.contains(&tag));
        if noise.len() != 64 || unhex(&noise).is_none() {
            assert!(noise.parse::<PeerId>().is_err());
        }
    }
}

#[test]
fn prop_alpn_proto_and_service_header_bounds() {
    let mut rng = Rng::new(0x02_B6_6B_02);
    let prefix = WS_ALPN.split(|&b| b == b'/').next().unwrap();
    let mut words = BTreeSet::new();
    let mut wires = BTreeSet::new();
    for (word, wire) in alpn::ALL {
        assert!(words.insert(word) && wires.insert(wire));
        assert_eq!(alpn::word_of(wire), Some(word));
        assert_eq!(alpn::of_word(word), Some(wire));
        let parts: Vec<&[u8]> = wire.split(|&b| b == b'/').collect();
        assert_eq!(parts, [prefix, word.as_bytes(), b"1"]);
        assert!(word.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'));
    }
    let proto_alpns: BTreeSet<&[u8]> = Proto::ALL.into_iter().map(Proto::alpn).collect();
    assert_eq!(proto_alpns.len(), Proto::ALL.len());
    assert!(proto_alpns.iter().all(|w| alpn::word_of(w).is_some()));

    for _ in 0..512 {
        let mut cand = rng.bytes_range(0, 40);
        if let Some(word) = alpn::word_of(&cand) {
            assert_eq!(alpn::of_word(word), Some(cand.as_slice()));
        }
        let (_, base) = *rng.pick(&alpn::ALL);
        cand = base.to_vec();
        let idx = rng.gen_range(cand.len());
        cand[idx] ^= 1 + (rng.next_u8() % 127);
        assert!(
            alpn::ALL.iter().any(|(_, w)| *w == cand.as_slice()) || alpn::word_of(&cand).is_none()
        );
        let mut bad_ver = base.to_vec();
        *bad_ver.last_mut().unwrap() = b'2';
        assert_eq!(alpn::word_of(&bad_ver), None);

        let name = rng.valid_service();
        let hdr = service_header(&name).unwrap();
        assert_eq!(hdr[0] as usize, name.len());
        assert_eq!(decode_header(&hdr), Ok(name.as_str()));
        let mut extra = hdr.clone();
        extra.push(b'x');
        assert_eq!(decode_header(&extra), Err(ServiceNameError));
        assert_eq!(decode_header(&hdr[..hdr.len() - 1]), Err(ServiceNameError));

        let fuzz_hdr = rng.bytes_range(0, 96);
        if let Ok(decoded) = decode_header(&fuzz_hdr) {
            assert_eq!(service_header(decoded).unwrap(), fuzz_hdr);
        }

        let port = rng.next_u16().max(1);
        for raw in [
            port.to_string(),
            format!("--port={port}"),
            format!("127.0.0.1:{port}"),
            format!("localhost:{port}"),
            format!("[::1]:{port}"),
            format!("ws:{port}"),
            format!("tcp:{port}"),
            format!("quic:{port}"),
            format!("ssh=127.0.0.1:{port}"),
            format!("http://127.0.0.1:{port}"),
        ] {
            let refused = |e: Option<ServiceLookupError>| {
                matches!(e, Some(ServiceLookupError::RawPortRefused(_)))
            };
            assert!(
                refused(reject_if_port_like(&raw).err())
                    && refused(parse_client_request(&raw).err())
            );
        }

        let non_loop = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(
                10 + (rng.next_u8() % 110),
                rng.next_u8(),
                rng.next_u8(),
                1 + (rng.next_u8() % 254),
            )),
            port,
        );
        let mapped = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), port);
        for bad in [non_loop, mapped] {
            assert!(matches!(
                resolve_target("ws", None, Some(bad)),
                Err(ServiceLookupError::NonLoopbackTarget(a)) if a == bad
            ));
        }
        assert!(resolve_target(
            "ws",
            None,
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port))
        )
        .is_ok());

        let any_str = rng.arbitrary_string(80);
        let _ = service::resolve(&any_str);
        let _ = parse_client_request(&any_str);
    }
}

#[test]
fn prop_path_report_line_parse_roundtrip_and_totality() {
    let mut rng = Rng::new(0x03_C7_7C_03);
    for _ in 0..512 {
        let report = PathReport {
            via: rng.gen_bool().then(|| *rng.pick(&via::ALL)),
            rtt_ms: Some(rng.next_u64() % 100_000),
            punch_ms: rng.gen_bool().then(|| rng.next_u64() % 100_000),
        };
        let encoded = path::line(&report);
        assert_eq!(path::parse(&encoded, &via::ALL), report);
        let allow = [via::DIRECT, via::RELAY];
        assert!(path::parse(&encoded, &allow)
            .via
            .is_none_or(|w| allow.contains(&w)));
        let noise = format!(
            "{} | reach_path via={} rtt_ms={} punch_ms={}",
            rng.arbitrary_string(24),
            rng.arbitrary_string(16),
            rng.arbitrary_string(12),
            rng.arbitrary_string(12),
        );
        assert!(path::parse(&noise, &via::ALL)
            .via
            .is_none_or(|w| via::ALL.contains(&w)));
    }
}

#[test]
fn prop_roles_and_grants_prevent_privilege_escalation() {
    let mut rng = Rng::new(0x04_D8_8D_04);
    let pool: Vec<&str> = "ws relay quic quic:echo quic:docs acp voice avatar blobs tcp:ssh tcp:git hop:phone hop:* door brain delegate mcp tcp tcp:* hop bogus"
        .split_whitespace()
        .collect();
    let non_delegable = [
        VOICE_ALPN,
        AVATAR_ALPN,
        BLOBS_ALPN,
        HOP_ALPN,
        DOOR_ALPN,
        BRAIN_ALPN,
        DELEGATE_ALPN,
    ];

    for _ in 0..512 {
        let role = *rng.pick(&Role::ALL);
        let words: Vec<&str> = (0..rng.gen_range(6)).map(|_| *rng.pick(&pool)).collect();
        if let Ok(g) = Grants::from_words(role, &words) {
            assert_eq!(g.check(role), Ok(()));
            let total = g.alpns.len() + g.services.len() + g.may_delegate.len() + g.peers.len();
            assert!(total <= MAX_GRANTS);
            for a in &g.alpns {
                assert!(role.alpns().contains(&a.as_bytes()) && a.as_bytes() != MCP_ALPN);
            }
            if g.relays_doors() {
                assert_eq!((total, g.alpns.len()), (1, 1));
            }
            assert_eq!(g.carries_any(), !g.peers.is_empty());
            assert!(!g.services.iter().any(|s| s == "tcp:*"));
            for other in Role::ALL {
                if other != role && !g.alpns.is_empty() {
                    assert_eq!(g.check(other), Err(GrantError::OutsideRole));
                }
            }
            let json = serde_json::to_string(&g).unwrap();
            assert_eq!(serde_json::from_str::<Grants>(&json).unwrap(), g);
        }

        let del_words: Vec<&str> = (0..rng.gen_range(5)).map(|_| *rng.pick(&pool)).collect();
        if let Ok(del) = Grants::for_role(role).delegating(role, &del_words) {
            assert!(del_words.is_empty() || role == Role::AgentSigner);
            for b in non_delegable {
                assert!(
                    !del.may_delegate_covers(b, None) && !del.may_delegate_covers(b, Some("x"))
                );
            }
            assert!(!del.may_delegate.iter().any(|g| g == "tcp" || g == "tcp:*"));
            assert!(!del.may_delegate_covers(TCP_ALPN, None));
            assert!(!del.may_delegate_covers(QUIC_ALPN, None));
            assert!(!del.may_delegate_covers(MCP_ALPN, None));
            assert!(!del.may_delegate_covers(WS_ALPN, Some("x")));
            assert!(!del.may_delegate_covers(RELAY_ALPN, Some("x")));
            assert!(!del.may_delegate_covers(ACP_ALPN, Some("x")));
        }
    }

    let mut forged = Grants::for_role(Role::AgentSigner);
    forged.may_delegate.push(format!("tcp:{ANY_SERVICE}"));
    assert_eq!(forged.check(Role::AgentSigner), Err(GrantError::Delegation));
    assert!(!forged.may_delegate_covers(TCP_ALPN, Some("ssh")));
}

#[test]
fn prop_accept_rule_fail_closed_custody_and_monotonicity() {
    let mut rng = Rng::new(0x05_E9_9E_05);
    let cg = |w: &[&str]| (Role::Client, Grants::from_words(Role::Client, w).unwrap());
    let profiles = [
        (Role::Client, Grants::for_role(Role::Client)),
        (Role::Client, Grants::legacy_client()),
        cg(&["ws", "tcp:ssh"]),
        cg(&["hop:phone"]),
        cg(&["door"]),
        (Role::Brain, Grants::for_role(Role::Brain)),
        (Role::AgentSigner, Grants::for_role(Role::AgentSigner)),
    ];

    for _ in 0..512 {
        let mode = if rng.gen_bool() {
            AttestMode::Sensitive
        } else {
            AttestMode::Off
        };
        let alpn_bytes = if rng.gen_bool() {
            rng.pick(&alpn::ALL).1.to_vec()
        } else {
            rng.bytes_range(0, 32)
        };
        assert_eq!(
            open_to_any(&alpn_bytes),
            alpn_bytes == PAIR_ALPN || alpn_bytes == DELEGATE_ALPN
        );

        let delegated_flag = rng.gen_bool();
        if rng.gen_bool() {
            let (role, grants) = rng.pick(&profiles).clone();
            let attested = rng.gen_bool();
            let row = paired_row(rng.valid_label(), rng.peer_id(), role, grants, attested);
            let mut called = false;
            let got = admit(Some(&row), &alpn_bytes, mode, || {
                called = true;
                delegated_flag
            });
            assert!(!called);
            let expected = if mode == AttestMode::Sensitive
                && needs_attestation(row.role, &row.grants)
                && !attested
            {
                Admission::Custody
            } else if alpn_bytes == MCP_ALPN {
                Admission::Role
            } else if row.grants.allows_alpn(&alpn_bytes)
                || alpn_bytes == PRESENCE_ALPN
                || alpn_bytes == FORWARDERS_ALPN
            {
                Admission::Admit
            } else {
                Admission::Role
            };
            assert_eq!(got, expected);
            let expected_refusal = match expected {
                Admission::Admit => None,
                Admission::Unpaired => Some((close::UNPAIRED, &b"unpaired"[..])),
                Admission::Role => Some((close::ROLE, &b"role"[..])),
                Admission::Custody | Admission::Unpinned => Some((close::CUSTODY, &b"attest"[..])),
            };
            assert_eq!(got.refusal(), expected_refusal);
        } else {
            let mut calls = 0usize;
            let got = admit(None, &alpn_bytes, mode, || {
                calls += 1;
                delegated_flag
            });
            assert_eq!(calls, 1);
            assert_eq!(
                got,
                if delegated_flag {
                    Admission::Admit
                } else {
                    Admission::Unpaired
                }
            );
        }
    }
}

#[test]
fn prop_pairing_labels_schemes_and_public_read_redaction() {
    let mut rng = Rng::new(0x06_FA_AF_06);
    for refusal in Refusal::ALL {
        assert_eq!(Refusal::from_word(refusal.word()), Some(refusal));
    }
    for _ in 0..512 {
        let good = rng.valid_label();
        assert!(valid_label(&good));
        assert!(!valid_label(&format!(" {good}")) && !valid_label(&format!("{good} ")));

        let noise = rng.arbitrary_string(80);
        if valid_label(&noise) {
            assert!(!noise.is_empty() && noise.len() <= MAX_LABEL && noise.trim() == noise);
        }

        let host = rng.valid_dns_host();
        assert!(relay_scheme_ok("https", Some(&host)) && relay_scheme_ok("HTTPS", Some(&host)));
        if !host.eq_ignore_ascii_case("localhost") {
            assert!(!relay_scheme_ok("http", Some(&host)));
        }
        assert!(!relay_scheme_ok("http", Some("127.0.0.2")));
        assert!(!relay_scheme_ok("ws", Some("localhost")));
        assert!(!relay_scheme_ok("https", None) && !relay_scheme_ok("https", Some("")));

        let row = paired_row(
            good,
            rng.peer_id(),
            Role::Client,
            Grants::for_role(Role::Client),
            rng.gen_bool(),
        );
        let json = serde_json::to_string(&PairedRow::from(&row)).unwrap();
        assert!(!json.contains(&row.endpoint_id));
    }
}

#[test]
fn prop_hop_and_door_relay_frames_datagrams_and_lane_bounds() {
    let mut rng = Rng::new(0x07_1B_B1_07);
    for _ in 0..512 {
        let flow = rng.next_u32();
        let hop_frame = match rng.gen_range(6) {
            0 => hop::Frame::Open {
                gateway: rng.peer_id(),
            },
            1 => hop::Frame::Ready,
            2 => hop::Frame::Ask {
                flow,
                key: rng.peer_id(),
            },
            3 => hop::Frame::Answer {
                flow,
                verdict: *rng.pick(&[hop::Verdict::Yes, hop::Verdict::No, hop::Verdict::Busy]),
            },
            4 => hop::Frame::Gone { flow },
            _ => hop::Frame::Packet {
                flow,
                bytes: rng.bytes_range(1, hop::STREAM_PACKET_MAX),
            },
        };
        let wire = hop_frame.encode().unwrap();
        assert_eq!(hop::Frame::take(&wire), Ok(Some((hop_frame, wire.len()))));
        if wire.len() > 2 {
            let cut = 2 + rng.gen_range(wire.len() - 2);
            assert_eq!(hop::Frame::take(&wire[..cut]), Ok(None));
        }

        let fuzz = rng.bytes_range(0, 96);
        let _ = hop::Frame::take(&fuzz);
        let _ = door_relay::Frame::take(&fuzz);

        let payload = rng.bytes_range(1, 128);
        let dgram = hop::datagram(flow, &payload);
        assert_eq!(hop::split(&dgram), Some((flow, payload.as_slice())));
        assert_eq!(hop::split(&dgram[..rng.gen_range(5)]), None);

        let dr_frame = match rng.gen_range(4) {
            0 => door_relay::Frame::Open {
                flow,
                kind: *rng.pick(&door_relay::Kind::ALL),
            },
            1 => door_relay::Frame::Gone { flow },
            2 => door_relay::Frame::Admitted {
                flow,
                on: rng.gen_bool(),
            },
            _ => door_relay::Frame::Packet {
                flow,
                bytes: rng.bytes_range(1, door_relay::PACKET_MAX),
            },
        };
        let dr_wire = dr_frame.encode().unwrap();
        assert_eq!(
            door_relay::Frame::take(&dr_wire),
            Ok(Some((dr_frame, dr_wire.len())))
        );

        let len = rng.gen_range(2000);
        let dmax = rng.gen_bool().then(|| rng.gen_range(2000));
        let expected_hop = if len == 0 {
            hop::Lane::Drop
        } else if dmax.is_some_and(|m| len + hop::FLOW_BYTES <= m) {
            hop::Lane::Datagram
        } else if len <= hop::STREAM_PACKET_MAX {
            hop::Lane::Stream
        } else {
            hop::Lane::Drop
        };
        assert_eq!(hop::lane(len, dmax), expected_hop);
        let expected_dr = if len == 0 || len > door_relay::PACKET_MAX {
            door_relay::Lane::Drop
        } else if dmax.is_some_and(|m| len + door_relay::FLOW_BYTES <= m) {
            door_relay::Lane::Datagram
        } else {
            door_relay::Lane::Stream
        };
        assert_eq!(door_relay::lane(len, dmax), expected_dr);

        let fwd_count = rng.gen_range(hop::FORWARDERS_MAX + 4);
        let keys: Vec<PeerId> = (0..fwd_count).map(|_| rng.peer_id()).collect();
        let enc_fwd = hop::encode_forwarders(&keys);
        assert_eq!(
            hop::decode_forwarders(&enc_fwd).unwrap(),
            keys[..fwd_count.min(hop::FORWARDERS_MAX)]
        );
        let _ = hop::decode_forwarders(&fuzz);

        let port = rng.next_u16().max(1);
        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let mapped = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), port);
        let relayed = door_relay::Relayed::default();
        relayed.add(&v4);
        assert!(relayed.contains(&mapped));
        relayed.remove(&mapped);
        assert!(!relayed.contains(&v4));
    }

    for huge in [usize::MAX, usize::MAX - 1, usize::MAX - 2, usize::MAX - 3] {
        for max in [None, Some(0), Some(1200), Some(usize::MAX)] {
            assert_eq!(
                (hop::lane(huge, max), door_relay::lane(huge, max)),
                (hop::Lane::Drop, door_relay::Lane::Drop)
            );
        }
    }
    assert_eq!(
        (
            hop::lane(usize::MAX - 4, Some(1200)),
            hop::lane(usize::MAX - 4, Some(usize::MAX))
        ),
        (hop::Lane::Drop, hop::Lane::Datagram)
    );

    let mk = |rng: &mut Rng, l: &str, r: Role, g: Grants, a: bool| {
        paired_row(l.into(), rng.peer_id(), r, g, a)
    };
    let gw = |w: &[&str]| Grants::from_words(Role::Client, w).unwrap();
    let fwd_unatt = mk(&mut rng, "mac", Role::Client, gw(&["hop:*"]), false);
    let fwd_att = mk(&mut rng, "mac", Role::Client, gw(&["hop:phone"]), true);
    let phone = mk(
        &mut rng,
        "phone",
        Role::Client,
        Grants::for_role(Role::Client),
        false,
    );
    let brain = mk(
        &mut rng,
        "brain",
        Role::Brain,
        Grants::for_role(Role::Brain),
        true,
    );
    let sens = AttestMode::Sensitive;
    for (a, b, exp) in [
        (&fwd_unatt, &phone, hop::Verdict::No),
        (&fwd_att, &phone, hop::Verdict::Yes),
        (&fwd_att, &brain, hop::Verdict::No),
        (&fwd_att, &fwd_att, hop::Verdict::No),
    ] {
        assert_eq!(hop::may_carry(Some(a), Some(b), sens), exp);
    }
    assert!(hop::forwarders_for(&[fwd_unatt, fwd_att.clone()], &brain, sens).is_empty());
    assert_eq!(hop::forwarders_for(&[fwd_att], &phone, sens).len(), 1);
}

#[test]
fn prop_door_rtc_frames_and_stream_id_bijection() {
    use door_rtc::{by_door, one_way, ordinal, stream_id, Frame};
    let mut rng = Rng::new(0x08_2C_C2_08);
    for _ in 0..512 {
        let raw_id = rng.next_u32();
        assert_eq!(
            stream_id(ordinal(raw_id), one_way(raw_id), by_door(raw_id)),
            raw_id
        );
        let (ord, ow, bd) = (rng.next_u32() & 0x3FFF_FFFF, rng.gen_bool(), rng.gen_bool());
        let id = stream_id(ord, ow, bd);
        assert_eq!((ordinal(id), one_way(id), by_door(id)), (ord, ow, bd));
        let data = rng.bytes_range(0, 256);
        let reason = rng.wire_word(0, door_rtc::REASON_MAX);
        let (c1, c2, c3) = (rng.next_u32(), rng.next_u32(), rng.next_u32());
        for frame in [
            Frame::Data {
                stream: id,
                bytes: &data,
            },
            Frame::Fin { stream: id },
            Frame::Reset {
                stream: id,
                code: c1,
            },
            Frame::Stop {
                stream: id,
                code: c2,
            },
            Frame::Close {
                code: c3,
                reason: &reason,
            },
        ] {
            assert_eq!(Frame::decode(&frame.encode().unwrap()), Some(frame));
        }
        let fuzz = rng.bytes_range(0, 160);
        if let Some(decoded) = Frame::decode(&fuzz) {
            assert_eq!(decoded.encode().as_deref(), Some(fuzz.as_slice()));
        }
    }
    assert_eq!(Frame::decode(&[4, 0, 0, 0, 1, 0xFF, 0xFE]), None);
}

#[test]
fn prop_door_hello_pins_and_door_link_roundtrip_and_expiry() {
    let mut rng = Rng::new(0x09_3D_D3_09);
    for _ in 0..512 {
        let challenge = Challenge {
            nonce: rng.array::<NONCE_BYTES>(),
            fingerprint: rng.array::<FINGERPRINT_BYTES>(),
        };
        let c_wire = challenge.encode();
        assert_eq!(Challenge::decode(&c_wire), Ok(challenge.clone()));
        let mut c_bad = c_wire.clone();
        c_bad[0] = door::VERSION.wrapping_add(1);
        assert_eq!(Challenge::decode(&c_bad), Err(HelloError::Version));

        let answer = Answer {
            peer: rng.peer_id(),
            alpn: rng.wire_word(1, 24),
            service: rng.wire_word(0, 24),
            kind: if rng.gen_bool() {
                door::proof::ED25519
            } else {
                door::proof::WEBAUTHN
            },
            proof: rng.bytes_range(0, 200),
        };
        let a_wire = answer.encode().unwrap();
        assert_eq!(Answer::decode(&a_wire), Ok(answer.clone()));
        assert_eq!(
            Answer::decode(&a_wire[..rng.gen_range(a_wire.len())]),
            Err(HelloError::Shape)
        );
        let mut extra = a_wire;
        extra.push(0);
        assert_eq!(Answer::decode(&extra), Err(HelloError::Shape));
        if answer.proof.len() >= 16 {
            assert!(!format!("{answer:?}").contains(&hex(&answer.proof[..16])));
        }

        let stmt = door::statement(&challenge, &answer.peer, &answer.alpn, &answer.service);
        let mut flipped = challenge;
        flipped.nonce[rng.gen_range(NONCE_BYTES)] ^= 1;
        assert_ne!(
            door::statement(&flipped, &answer.peer, &answer.alpn, &answer.service),
            stmt
        );

        let verdict = if rng.gen_bool() {
            Verdict::admitted()
        } else {
            Verdict::refused(rng.next_u32(), &rng.wire_word(0, WORD_MAX))
        };
        assert_eq!(Verdict::decode(&verdict.encode()), Ok(verdict));

        let fuzz = rng.bytes_range(0, 160);
        let _ = (
            Challenge::decode(&fuzz),
            Answer::decode(&fuzz),
            Verdict::decode(&fuzz),
        );

        let pin_count = 1 + rng.gen_range(PINS_MAX);
        let pins = Pins {
            gateway: rng.peer_id(),
            port: rng.next_u16().max(1),
            pins: (0..pin_count)
                .map(|_| Pin {
                    sha256: rng.array::<FINGERPRINT_BYTES>(),
                    not_after: rng.next_u64() % 10_000,
                })
                .collect(),
        };
        assert!(pins.statement().is_some());
        let t1 = rng.next_u64() % 10_000;
        let t2 = t1 + (rng.next_u64() % 5_000);
        let v1 = pins.valid_at(t1);
        assert!(pins.valid_at(t2).len() <= v1.len());
        for pin in &pins.pins {
            let live = pins
                .pins
                .iter()
                .any(|p| p.sha256 == pin.sha256 && p.not_after > t1);
            assert_eq!(v1.contains(&pin.sha256), live);
        }

        let sig = rng.bytes(64);
        let mut file = PinsFile::new(&pins, &sig);
        assert_eq!((file.v, file.pins()), (PINS_VERSION, Some(pins.clone())));
        file.v = PINS_VERSION + 1;
        assert_eq!(file.pins(), None);

        let hosts: Vec<String> = (0..1 + rng.gen_range(HOSTS_MAX))
            .map(|_| rng.valid_dns_host())
            .collect();
        let token = rng.gen_bool().then(|| rng.array::<TOKEN_BYTES>());
        let passkey = token.and_then(|_| rng.gen_bool().then(|| rng.gen_bool()));
        let relay = rng.gen_bool().then(|| Relay {
            host: rng.valid_dns_host(),
            port: rng.next_u16().max(1),
            rtc_port: rng.gen_bool().then(|| rng.next_u16().max(1)),
        });
        let link = Link {
            pins,
            signature: sig,
            hosts,
            rtc_port: rng.gen_bool().then(|| rng.next_u16().max(1)),
            token,
            passkey,
            relay,
        };
        let frag = link.fragment().unwrap();
        assert_eq!(Link::parse(&frag), Some(link.clone()));
        assert_eq!(Link::parse(&format!("#{frag}")), Some(link.clone()));
        let mut zero_port = link;
        zero_port.pins.port = 0;
        assert_eq!(zero_port.fragment(), None);
        if let Some(parsed) = Link::parse(&rng.arbitrary_string(180)) {
            assert!(parsed.fragment().is_some());
        }
    }
}

#[test]
fn prop_passkey_wire_site_and_wake_domain_separation() {
    let mut rng = Rng::new(0x0A_4E_E4_0A);
    let domains: [&[u8]; 5] = [
        door::DOMAIN,
        door::PINS_DOMAIN,
        wake::DOMAIN,
        wake_bind::PROVE_DOMAIN,
        wake_bind::BIND_DOMAIN,
    ];
    for (i, a) in domains.iter().enumerate() {
        assert!(domains
            .iter()
            .enumerate()
            .all(|(j, b)| i == j || !a.starts_with(b)));
    }

    for _ in 0..512 {
        let mut point = rng.array::<POINT_BYTES>();
        point[0] = 4;
        assert_eq!(point_of_spki(&spki_of_point(&point)), Some(point));

        let block = PairBlock {
            point,
            credential_id: rng.bytes_range(1, 128.min(CREDENTIAL_ID_MAX)),
        };
        assert_eq!(
            PairBlock::decode(&block.encode().unwrap()),
            Some(block.clone())
        );

        let mut bad_point = point;
        bad_point[0] = 2 + (rng.next_u8() % 2);
        let bad_block = PairBlock {
            point: bad_point,
            credential_id: block.credential_id.clone(),
        };
        assert_eq!(bad_block.encode(), None);

        let assertion = Assertion {
            point,
            auth_data: rng.bytes_range(AUTH_DATA_MIN, AUTH_DATA_MAX - AUTH_DATA_MIN + 1),
            client_data: rng.bytes_range(1, CLIENT_DATA_MAX.min(256)),
            signature: rng.bytes_range(8, 65),
        };
        assert_eq!(
            Assertion::decode(&assertion.encode().unwrap()),
            Some(assertion)
        );

        let raw = rng.bytes_range(0, 160);
        let _ = (
            point_of_spki(&raw),
            PairBlock::decode(&raw),
            Assertion::decode(&raw),
        );
        assert!(base64url(&raw)
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));

        let host = rng.valid_dns_host();
        let site = Site::of_page(&format!("https://{host}/door.html")).unwrap();
        assert_eq!(
            (site.rp_id.as_str(), site.origin.as_str()),
            (host.as_str(), format!("https://{host}").as_str())
        );
        if host != "localhost" {
            assert_eq!(Site::of_page(&format!("http://{host}/")), None);
        }
        let stored_pk = Passkey::new(&block, &site, rng.gen_bool());
        assert!(stored_pk.rule().is_some());
        let mut injected = stored_pk;
        injected.origin.push('"');
        assert!(injected.rule().is_none());

        let ask = Ask {
            kind: (*rng.pick(&KINDS)).into(),
            sent_at_ms: rng.next_u64(),
            keep_s: rng.next_u32() % (KEEP_MAX_S + 1),
            token: rng.lower_hex_range(16, 64),
            environment: rng.gen_bool().then(|| (*rng.pick(&ENVIRONMENTS)).into()),
            bundle_id: rng
                .gen_bool()
                .then(|| format!("com.{}.app", rng.valid_dns_host())),
        };
        if ask.bundle_id.as_ref().is_none_or(|b| b.len() <= BUNDLE_MAX) {
            let s1 = ask.statement().unwrap();
            assert!(s1.starts_with(wake::DOMAIN));
            let mut ask2 = ask.clone();
            ask2.sent_at_ms = ask2.sent_at_ms.wrapping_add(1);
            assert_ne!(ask2.statement().unwrap(), s1);
            assert!(!format!("{ask:?}").contains(&ask.token));
        }
        let mut bad_keep = ask;
        bad_keep.keep_s = KEEP_MAX_S + 1;
        assert_eq!(bad_keep.check(), Err(AskError::Keep));

        let prove = Prove {
            sent_at_ms: rng.next_u64(),
            alert_token: rng.lower_hex_range(16, 32),
            environment: Some("production".into()),
            bundle_id: Some("com.example.reach".into()),
        };
        let p_stmt = prove.statement().unwrap();
        assert!(p_stmt.starts_with(wake_bind::PROVE_DOMAIN));
        assert!(!format!("{prove:?}").contains(&prove.alert_token));

        let (n, mut gateways) = (rng.gen_range(GATEWAYS_MAX + 1), Vec::new());
        while gateways.len() < n {
            let g = rng.peer_id().to_string();
            if !gateways.contains(&g) {
                gateways.push(g);
            }
        }
        let bind = Bind {
            sent_at_ms: rng.next_u64(),
            proof: rng.gen_bool().then(|| Proof {
                alert_token: rng.lower_hex(32),
                nonce: rng.lower_hex(NONCE_HEX / 2),
                issued_at_s: rng.next_u64(),
            }),
            token: rng.gen_bool().then(|| rng.lower_hex(32)),
            gateways: gateways.clone(),
        };
        let b_stmt = bind.statement().unwrap();
        assert!(b_stmt.starts_with(wake_bind::BIND_DOMAIN) && b_stmt != p_stmt);
        if let Some(first_gw) = gateways.first().cloned() {
            let mut dup = bind.clone();
            dup.gateways.push(first_gw);
            assert_eq!(dup.check(), Err(BindError::Gateways));
        }

        let phone = rng.peer_id().to_string();
        let signature = rng.lower_hex(64);
        let pr = ProveRequest {
            v: wake::VERSION,
            phone: phone.clone(),
            signature: signature.clone(),
            prove,
        };
        let br = BindRequest {
            v: wake::VERSION,
            phone,
            signature,
            bind,
        };
        assert!(pr.shaped() && br.shaped());
        assert!(!format!("{pr:?} {br:?}").contains(&pr.signature));
    }
}
