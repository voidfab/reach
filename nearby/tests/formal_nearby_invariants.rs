//! Formal randomized adversarial invariants for `reach_nearby`.

use std::time::Duration;

use reach_nearby::nearby::{
    nearby, Advertisement, BrowseError, Browser, NearbyGateway, Resolved, NEARBY_MAX,
};
use reach_nearby::txt::{
    address_shaped, gateway_id_ok, parse_rdata, secret_shaped, ws_port_of, ServiceTxt, TxtError,
    TxtRecord, KEYS, VALUE_MAX,
};

/// A host name: `label` under the mDNS domain (RFC 6762), without the trailing dot.
fn mdns_name(label: &str) -> String {
    format!("{label}.local")
}

/// The same host name with the trailing dot, as a responder names it.
fn mdns_host(label: &str) -> String {
    format!("{}.", mdns_name(label))
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn range(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.range(items.len())]
    }

    fn bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.range(max_len + 1);
        (0..len).map(|_| (self.next_u64() & 0xff) as u8).collect()
    }

    fn gateway_id(&mut self) -> String {
        const ALPH: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
        loop {
            let id: String = (0..10)
                .map(|_| char::from(ALPH[self.range(ALPH.len())]))
                .collect();
            if !secret_shaped(&id) && !address_shaped(&id) {
                return id;
            }
        }
    }
}

#[test]
fn formal_txt_record_secret_address_and_rdata_fuzz_invariants() {
    let mut rng = SplitMix64::new(0x7BBB_8CCC_9DDD_AEEE);

    // 512 arbitrary raw byte buffers to parse_rdata: never panic, at most 32 pairs, keys lowercased
    for _ in 0..512 {
        let raw = rng.bytes(512);
        let pairs = parse_rdata(&raw);
        assert!(pairs.len() <= 32);
        for (k, _) in &pairs {
            assert!(!k.is_empty());
            assert_eq!(k, &k.to_ascii_lowercase());
        }
        let _ = ServiceTxt::from_pairs(&pairs);
        if let Some(p) = ws_port_of(&pairs) {
            assert!(p >= 1);
        }
    }

    // 256 valid ServiceTxt round-trips through to_rdata -> parse_rdata -> from_pairs
    for _ in 0..256 {
        let txt = ServiceTxt {
            gateway_id: rng.gateway_id(),
            protocol_version: 1 + (rng.range(100) as u32),
            pairing: rng.range(2) == 0,
        };
        assert!(gateway_id_ok(&txt.gateway_id));
        let rec = txt.record().expect("valid txt record");
        let port = 1 + (rng.range(65534) as u16);
        let with_ws = rec.with("ws", &port.to_string()).unwrap();
        let pairs = parse_rdata(&with_ws.to_rdata());
        assert_eq!(ServiceTxt::from_pairs(&pairs), Some(txt));
        assert_eq!(ws_port_of(&pairs), Some(port));
    }

    // Regression pins: bracketed IPv6, IPv4:port, URLs, .local MUST be rejected as AddressShaped
    let mdns = [mdns_name("gateway"), mdns_host("gateway")];
    for addr in [
        "192.0.2.20",
        "192.0.2.20:8080",
        "198.51.100.1:443",
        "fe80::1",
        "[::1]",
        "[::1]:8080",
        "[fe80::1]:9000",
        "http://a",
        "ws://a",
    ]
    .into_iter()
    .chain(mdns.iter().map(String::as_str))
    {
        assert!(address_shaped(addr), "address_shaped missed {addr:?}");
        assert_eq!(
            TxtRecord::build(&[("id", addr)]),
            Err(TxtError::AddressShaped("id".into())),
            "addr={addr:?}"
        );
    }

    // Secret-shaped values & unknown keys & oversized values always refused
    for secret in [
        "sk-1234",
        "ghp_abcd",
        "eyJabc",
        "vulpine-reach:2:x",
        "0123456789abcdef",
        "abcdefghijklmnopqrst",
    ] {
        assert!(secret_shaped(secret), "secret_shaped missed {secret:?}");
        assert_eq!(
            TxtRecord::build(&[("id", secret)]),
            Err(TxtError::SecretShaped("id".into()))
        );
    }
    assert_eq!(
        TxtRecord::build(&[("id", &"a".repeat(VALUE_MAX + 1))]),
        Err(TxtError::Shape("id".into()))
    );
    for key in ["token", "secret", "host", "ip", ""] {
        assert!(!KEYS.contains(&key));
        assert_eq!(
            TxtRecord::build(&[(key, "1")]),
            Err(TxtError::UnknownKey(key.into()))
        );
    }
}

#[test]
fn formal_nearby_host_injection_and_bounded_list_invariants() {
    let mut rng = SplitMix64::new(0x8CCC_9DDD_AEEE_BFFF);

    // Regression pins: crafted Bonjour hostnames with URL/header injection or port 0 -> ws_url() == None
    let on_gateway = |rest: &str| format!("{}{rest}", mdns_name("gateway"));
    let malicious_hosts = [
        String::new(),
        "evil.com:9999/hijack#".to_string(),
        "user@evil.example".to_string(),
        on_gateway("/path"),
        on_gateway("?q=1"),
        on_gateway("#frag"),
        on_gateway("\r\nX-Injected: 1"),
        on_gateway(" bad"),
        mdns_name("-bad"),
        mdns_name("bad-"),
        mdns_name("a..b"),
        "[::1]".to_string(),
        "a".repeat(254),
    ];
    for host in malicious_hosts {
        let gw = NearbyGateway {
            name: "gw".into(),
            host: host.clone(),
            port: 8780,
            gateway_id: "abcdefgh23".into(),
            protocol_version: 5,
            pairing: true,
            ws_port: Some(28780),
        };
        assert_eq!(gw.ws_url(), None, "ws_url accepted malicious host {host:?}");
    }
    let zero_port_gw = NearbyGateway {
        name: "gw".into(),
        host: mdns_name("gateway"),
        port: 8780,
        gateway_id: "abcdefgh23".into(),
        protocol_version: 5,
        pairing: true,
        ws_port: Some(0),
    };
    assert_eq!(zero_port_gw.ws_url(), None);

    // 256 randomized host injection fuzz trials
    let bad_chars = [':', '/', '?', '#', '@', ' ', '\r', '\n', '\0', '\\'];
    for _ in 0..256 {
        let ch = *rng.pick(&bad_chars);
        let host = format!("gateway{ch}local");
        let gw = NearbyGateway {
            name: "gw".into(),
            host,
            port: 8780,
            gateway_id: "abcdefgh23".into(),
            protocol_version: 5,
            pairing: false,
            ws_port: Some(28780),
        };
        assert_eq!(gw.ws_url(), None);
    }

    // Flooded browser with 300 distinct gateways -> strictly bounded <= NEARBY_MAX, deduped, sorted
    struct FloodBrowser(Vec<Resolved>);
    impl Browser for FloodBrowser {
        fn browse(&self, _window: Duration) -> Result<Vec<Resolved>, BrowseError> {
            Ok(self.0.clone())
        }
    }
    let mut records = Vec::new();
    for i in 0..300usize {
        let id = rng.gateway_id();
        let ad = Advertisement::gateway(
            8780,
            &ServiceTxt {
                gateway_id: id,
                protocol_version: 5,
                pairing: i % 2 == 0,
            },
        )
        .unwrap()
        .with_ws_port(28780)
        .unwrap();
        let pairs = parse_rdata(&ad.txt.to_rdata());
        let resolved = Resolved {
            instance: format!("GW-{:03}", 300 - i),
            host: format!("host-{i}.local."),
            port: 8780,
            txt: pairs,
        };
        records.push(resolved.clone());
        // Duplicate entry to verify deduplication
        if i % 5 == 0 {
            records.push(resolved);
        }
    }
    let rows = nearby(&FloodBrowser(records), Duration::from_millis(10), 5).unwrap();
    assert_eq!(rows.len(), NEARBY_MAX);
    for w in rows.windows(2) {
        assert!((&w[0].name, &w[0].host) <= (&w[1].name, &w[1].host));
    }
    for row in &rows {
        assert!(row.ws_url().is_some());
    }
}

#[cfg(feature = "door")]
#[test]
fn formal_door_crypto_sas_commitment_and_wire_bounds_invariants() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use base64::Engine as _;
    use reach_nearby::door::{
        code_ok, code_tag, decode_client, decode_server, label_ok, request_id_ok, Ask,
        ClientHandshake, ClientLine, DoorFailure, Kind, Refusal, ServerHandshake, ServerLine,
        DOOR_VERSION, LINE_MAX, NONCE_LEN,
    };

    let mut rng = SplitMix64::new(0x9DDD_AEEE_BFFF_C000);

    // 256 arbitrary JSON / oversized wire lines to decode_client & decode_server
    for _ in 0..256 {
        let len = rng.range(LINE_MAX + 128);
        let raw: String = (0..len)
            .map(|_| (b' ' + (rng.range(95) as u8)) as char)
            .collect();
        if raw.len() > LINE_MAX {
            assert_eq!(decode_client(&raw), Err(Refusal::Shape));
            assert_eq!(decode_server(&raw), Err(DoorFailure::Shape));
        } else {
            let _ = decode_client(&raw);
            let _ = decode_server(&raw);
        }
    }

    // label_ok & code_ok invariants
    for bad in ["", " leading", "trailing ", "a\nb", "a/b", &"x".repeat(33)] {
        assert!(!label_ok(bad), "label_ok accepted {bad:?}");
    }
    assert!(label_ok("Desk Mac-1_2.3"));

    // 32 full X25519 + HKDF + ChaCha20-Poly1305 handshakes + tamper rejection + low-order key rejection
    for i in 0..32usize {
        let gw_id = rng.gateway_id();
        let kind = if i % 2 == 0 {
            Kind::Computer
        } else {
            Kind::Phone
        };
        let inv = format!("vulpine-reach:2:secret-token-{i}");
        let (client, ask) = ClientHandshake::new(&gw_id, "DeskMac", kind).unwrap();
        let (door, held) = ServerHandshake::start(&gw_id, ask).unwrap();
        if let ServerLine::Held { ref request, .. } = held {
            assert!(request_id_ok(request));
        }
        let (client_agreed, reveal) = client.held(held).unwrap();
        let door_agreed = door.reveal(reveal).unwrap();
        assert_eq!(door_agreed.code, client_agreed.code);
        assert!(code_ok(&door_agreed.code));
        assert_eq!(code_tag(&door_agreed.code).len(), 4);
        assert!(door_agreed.code_matches(&client_agreed.code));

        let sealed = door_agreed.seal(&inv).unwrap();
        // Tampered ciphertext must fail authentication
        if let ServerLine::Sealed { sealed: ref b64 } = sealed {
            let mut raw = B64.decode(b64).unwrap();
            raw[0] ^= 0xff;
            let tampered = ServerLine::Sealed {
                sealed: B64.encode(raw),
            };
            let (c2, ask2) = ClientHandshake::new(&gw_id, "DeskMac", kind).unwrap();
            let (d2, held2) = ServerHandshake::start(&gw_id, ask2).unwrap();
            let (ca2, rev2) = c2.held(held2).unwrap();
            let _ = d2.reveal(rev2).unwrap();
            assert_eq!(ca2.open(tampered), Err(DoorFailure::Crypto));
        }
        assert_eq!(client_agreed.open(sealed).unwrap(), inv);
    }

    // Low-order all-zero X25519 public key must fail seal_key with DoorFailure::Crypto
    let zero_nonce = [9u8; NONCE_LEN];
    let commit = reach_nearby::door::commitment(&zero_nonce);
    let zero_ask = ClientLine::Ask(Ask {
        v: DOOR_VERSION,
        label: "ZeroKey".into(),
        kind: Kind::Computer,
        key: B64.encode([0u8; 32]),
        commit: B64.encode(commit),
    });
    let (door, _held) = ServerHandshake::start("abcdefgh23", zero_ask).unwrap();
    let agreed = door
        .reveal(ClientLine::Reveal {
            nonce: B64.encode(zero_nonce),
        })
        .unwrap();
    assert_eq!(
        agreed.seal("vulpine-reach:2:secret"),
        Err(DoorFailure::Crypto)
    );
}

#[cfg(feature = "pair")]
#[test]
fn formal_pair_invitation_and_answer_sanitization_invariants() {
    use reach_nearby::pair::{looks_like_invitation, parse_answer, Refused, INVITATION_MAX};

    // Empty payload after prefix, whitespace, controls, oversized -> rejected
    for bad in [
        "",
        "vulpine-reach:1:",
        "vulpine-reach:2:",
        "vulpine-reach:3:abc",
        "vulpine-reach:2:a b",
        "vulpine-reach:2:a\x07b",
        &format!("vulpine-reach:2:{}", "a".repeat(INVITATION_MAX)),
    ] {
        assert!(!looks_like_invitation(bad), "accepted {bad:?}");
    }
    assert!(looks_like_invitation("vulpine-reach:2:abc123"));

    // Control chars / whitespace-only labels in helper JSON must fail cleanly
    for bad_label in [
        "",
        "   ",
        "mac\nbook",
        "mac\rbook",
        "mac\x1b[31m",
        &"x".repeat(65),
    ] {
        let json = serde_json::json!({
            "paired": true,
            "label": bad_label,
            "route": "direct",
            "rtt_ms": 5
        })
        .to_string();
        assert_eq!(
            parse_answer(Some(0), &json),
            Err(Refused::HelperFailed),
            "label={bad_label:?}"
        );
    }
}
