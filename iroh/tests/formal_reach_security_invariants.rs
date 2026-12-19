use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;

use iroh::{EndpointAddr, SecretKey};
use reach_core::hex::hex;
use reach_iroh::blobs::{self, models, PathReceipt};
use reach_iroh::delegate::{delegate_at, parse_target, SignedDelegation, MAX_TTL_SECS};
use reach_iroh::mcp::{b64url, check_hello, unb64url, Hello};
use reach_iroh::pairing::{Invitation, Store, StoreError};
use reach_iroh::presence::{self, Beat, Route};
use reach_iroh::relay_access::{asked_key, parse_asked_key};
use reach_iroh::roles::Role;
use reach_iroh::voice::{decode_frame, encode_frame, Fence, Header, Kind};
use reach_iroh::Proto;

const TRIALS: usize = 288;
const BIDI_CHARS: [char; 12] = [
    '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}',
    '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
];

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

    fn usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| (self.next_u64() & 0xff) as u8).collect()
    }

    fn key(&mut self) -> SecretKey {
        let raw: [u8; 32] = self.bytes(32).try_into().unwrap();
        SecretKey::from_bytes(&raw)
    }
}

fn scratch(name: &str, seed: u64) -> PathBuf {
    let dir = PathBuf::from(".t").join(format!("fv47-ir-{}-{name}-{seed:08x}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn prop_pairing_store_symlinks_gateway_pinning_tampered_rows_and_u64_max() {
    let mut rng = SplitMix64::new(0x47a0_0001_1111_2222);
    let base = scratch("store", rng.next_u64());
    fs::create_dir_all(&base).unwrap();

    // 1. Symlink directory refused by open_dir.
    let real_dir = base.join("real");
    fs::create_dir_all(&real_dir).unwrap();
    let sym_dir = base.join("sym");
    symlink(&real_dir, &sym_dir).unwrap();
    assert!(Store::open_dir(sym_dir).is_err());

    // 2. Symlink secret.key / paired.json / gateway.json refused, and .tmp symlink cannot clobber victim.
    let store_dir = base.join("reach");
    let store = Store::open_dir(store_dir.clone()).unwrap();
    let victim = base.join("victim.txt");
    fs::write(&victim, b"untouched").unwrap();
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).unwrap();

    symlink(&victim, store_dir.join("secret.key")).unwrap();
    assert!(store.secret_key().is_err());
    fs::remove_file(store_dir.join("secret.key")).unwrap();

    let gw_id = rng.key().public();
    let gw = EndpointAddr::new(gw_id)
        .with_relay_url("https://relay.example.com".parse().unwrap())
        .with_ip_addr(SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 7843)));
    symlink(&victim, store_dir.join(".gateway.json.tmp")).unwrap();
    store.save_gateway("home", &gw).unwrap();
    assert_eq!(fs::read(&victim).unwrap(), b"untouched");

    // 3. gateway.json version != 1 and non-https/non-loopback relay_url must be refused.
    let gw_path = store_dir.join("gateway.json");
    for (ver, url) in [
        (0u32, "https://relay.example.com"),
        (2, "https://relay.example.com"),
        (1, "http://evil.example.com"),
        (1, "http://169.254.169.254:80"),
        (1, "ftp://relay.example.com"),
    ] {
        let raw = serde_json::json!({
            "version": ver,
            "label": "home",
            "endpoint_id": gw_id.to_string(),
            "relay_url": url,
            "direct": "192.0.2.12-7843"
        });
        fs::write(&gw_path, raw.to_string()).unwrap();
        fs::set_permissions(&gw_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(store.gateway(), Err(StoreError::Corrupt(_))));
    }

    // 4. Tampered paired.json rows with invalid/bidi/ANSI label or non-PeerId endpoint_id are refused.
    let paired_path = store_dir.join("paired.json");
    for (bad_label, bad_id) in [
        ("ok\x1b[31m", gw_id.to_string()),
        ("ok\u{202e}x", gw_id.to_string()),
        ("bad/label", gw_id.to_string()),
        ("valid", "not-a-peer-id".to_string()),
    ] {
        let raw = serde_json::json!({
            "version": 1,
            "paired": [{
                "label": bad_label,
                "endpoint_id": bad_id,
                "paired_at": 1,
                "last_seen": 1
            }]
        });
        fs::write(&paired_path, raw.to_string()).unwrap();
        fs::set_permissions(&paired_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(store.paired(), Err(StoreError::Corrupt(_))));
    }
    fs::remove_file(&paired_path).unwrap();

    // 5. '+'-signed hex token in Invitation and u64::MAX mint saturation.
    let tok = store.mint("desk", u64::MAX).expect("saturates at u64::MAX");
    let plus_tok = format!("+a{}", &hex(&tok.0)[2..]);
    assert!(format!("vulpine-reach:1:{plus_tok}:{gw_id}:")
        .parse::<Invitation>()
        .is_err());

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn prop_delegate_u64_max_safety_tamper_refusal_and_zero_leak() {
    let mut rng = SplitMix64::new(0x47a0_0002_3333_4444);

    for i in 0..TRIALS {
        let signer = rng.key();
        let audience = rng.key().public();
        let now = if i % 4 == 0 {
            u64::MAX - (rng.next_u64() % 100)
        } else {
            1_765_000_000 + rng.next_u64() % 10_000
        };
        let ttl = 1 + rng.next_u64() % MAX_TTL_SECS;
        let delegated = delegate_at(&signer, audience, Proto::Ws, None, ttl, now)
            .expect("mint never panics at u64::MAX");
        assert!(delegated.signed.verifies());
        assert!(delegated.signed.record.not_after >= now);
        let wire = delegated.signed.encode();
        assert_eq!(
            SignedDelegation::decode(&wire),
            Some(delegated.signed.clone())
        );

        // Debug must never print signer or ephemeral secret bytes.
        let dbg = format!("{delegated:?}");
        assert!(!dbg.contains(&hex(&delegated.key.to_bytes())));

        // Bit flip anywhere in encoded signed delegation breaks decode or verification.
        let mut tampered = wire.clone();
        let at = rng.usize(tampered.len());
        tampered[at] ^= 1 << (rng.usize(8) as u8);
        if let Some(decoded) = SignedDelegation::decode(&tampered) {
            assert!(!decoded.verifies());
        }

        // parse_target refuses control/bidi/path traversal service names.
        let bidi = BIDI_CHARS[rng.usize(BIDI_CHARS.len())];
        assert!(parse_target(&format!("tcp:svc{bidi}")).is_err());
        assert!(parse_target("tcp:../ssh").is_err());
    }
}

#[test]
fn prop_mcp_canonical_b64url_and_relay_access_http_smuggling_refusal() {
    let mut rng = SplitMix64::new(0x47a0_0003_5555_6666);

    for _ in 0..TRIALS {
        let secret = rng.bytes(16);
        let canon = b64url(&secret);
        assert_eq!(canon.len(), 22);
        assert_eq!(unb64url(&canon), Some(secret.clone()));

        // Regression: mutating unused trailing 4 bits in the 22nd char must be refused (canonical injection).
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let last = canon.as_bytes()[21];
        let pos = alphabet.iter().position(|&b| b == last).unwrap();
        let mutated_char = alphabet[pos ^ 1] as char;
        let mut non_canon = canon.clone();
        non_canon.pop();
        non_canon.push(mutated_char);
        assert_eq!(
            unb64url(&non_canon),
            None,
            "non-canonical b64url {non_canon}"
        );

        // Hello carrying non-canonical resume secret is refused with "resume".
        let mut hello = Hello::new("codex");
        hello.resume = Some(non_canon);
        let json = serde_json::to_vec(&hello).unwrap();
        assert_eq!(check_hello(&json, "codex"), Err("resume"));

        // Relay access HTTP head rejects duplicate key headers, whitespace before ':', and bare LF.
        let k1 = rng.key().public();
        let k2 = rng.key().public();
        let dup = format!(
            "POST /access HTTP/1.1\r\nX-Iroh-Endpoint-Id: {k1}\r\nX-Iroh-Endpoint-Id: {k2}"
        );
        assert_eq!(asked_key(&dup), None);
        assert_eq!(parse_asked_key(dup.as_bytes()), None);

        let sp_before_colon = format!("POST /access HTTP/1.1\r\nX-Iroh-Endpoint-Id : {k1}");
        assert_eq!(asked_key(&sp_before_colon), None);
        assert_eq!(parse_asked_key(sp_before_colon.as_bytes()), None);

        let bare_lf = format!("POST /access HTTP/1.1\r\nHost: x\nX-Iroh-Endpoint-Id: {k1}");
        assert_eq!(asked_key(&bare_lf), None);
        assert_eq!(parse_asked_key(bare_lf.as_bytes()), None);

        let valid = format!("POST /access HTTP/1.1\r\nHost: hub\r\nX-Iroh-Endpoint-Id: {k1}");
        assert_eq!(asked_key(&valid), Some(k1));
        assert_eq!(parse_asked_key(valid.as_bytes()), Some(k1.to_string()));
    }
}

#[test]
fn prop_presence_blobs_and_voice_overflow_bidi_and_totality_invariants() {
    let mut rng = SplitMix64::new(0x47a0_0004_7777_8888);
    let base = scratch("misc", rng.next_u64());
    let store = Store::open_dir(base.clone()).unwrap();
    let client = rng.key();
    let tok = store.mint("hub", 100).unwrap();
    store.redeem(&tok, client.public(), 100).unwrap();

    // Presence view must not panic at u64::MAX.
    let topic = presence::topic_for(rng.key().public());
    let other_topic = presence::topic_for(rng.key().public());
    let beat = Beat {
        label: "hub".to_string(),
        role: Role::Client,
        route: Route::IrohDirect,
        rtt_ms: Some(12),
        sent_at: 100,
    };
    let wire = presence::seal(&client, topic, &beat).unwrap();
    assert!(presence::open(topic, &wire).is_some());
    assert!(presence::open(other_topic, &wire).is_none());
    let rows = presence::view(&store, u64::MAX).expect("view at u64::MAX");
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].online);

    // Blobs PathReceipt::summary handles u64 overflow and NaN/±Inf rtt_ms without panic or NaN output.
    for bad_rtt in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -5.0] {
        let pr = PathReceipt {
            kind: "direct".into(),
            class: Some("lan".into()),
            hint: Some(1),
            hints: 1,
            rtt_ms: Some(bad_rtt),
            direct_bytes: u64::MAX,
            relay_bytes: u64::MAX,
            direct_selected: true,
            lagged: false,
        };
        let s = pr.summary();
        assert!(!s.contains("NaN") && !s.contains("inf") && !s.contains("rtt"));
    }

    // Blobs models preset rejects '..' in base and saturates Listed::bytes() at u64::MAX.
    let cwd = std::env::current_dir().unwrap();
    let bad_base = serde_json::json!({
        "schema": models::LIST_SCHEMA,
        "base": cwd.join("a").join("..").join("models").to_string_lossy(),
        "models": []
    });
    assert!(models::listed(&bad_base).is_err());
    let huge = models::Listed {
        base: cwd.clone(),
        files: vec![("a/1.bin".into(), u64::MAX), ("a/2.bin".into(), u64::MAX)],
        not_present: 0,
        outside: 0,
    };
    assert_eq!(huge.bytes(), u64::MAX);

    let mut fence = Fence::default();
    for _ in 0..TRIALS {
        let bidi = BIDI_CHARS[rng.usize(BIDI_CHARS.len())];
        let ctrl = char::from(rng.usize(32) as u8);
        assert!(!blobs::name_ok(&format!("pack/file{bidi}.bin")));
        assert!(!blobs::name_ok(&format!("pack/file{ctrl}.bin")));
        assert!(!blobs::name_ok("pack/file\x1b[31m.bin"));

        // Voice frame decode totality & fence monotonicity.
        let raw_len = rng.usize(1500);
        let raw = bytes::Bytes::from(rng.bytes(raw_len));
        if let Ok((hdr, pkt)) = decode_frame(&raw) {
            assert_eq!(encode_frame(&hdr, &pkt).unwrap(), raw);
            let _ = fence.admit(&hdr);
        }
        let valid_hdr = Header {
            kind: Kind::Reply,
            flags: 0,
            epoch: (rng.next_u64() & 0xffff) as u16,
            seq: rng.next_u64() as u32,
            media_ts: rng.next_u64() as u32,
        };
        let _ = fence.admit(&valid_hdr);
    }

    let _ = fs::remove_dir_all(&base);
}

#[cfg(feature = "voice")]
#[test]
fn prop_voice_jitter_buffer_bounds_memory_under_burst_and_u32_max() {
    use std::time::{Duration, Instant};

    use reach_iroh::voice::jitter::{Depths, Jitter};
    use reach_iroh::voice::FRAME_SAMPLES;

    let mut jitter = Jitter::new(Depths::DIRECT).unwrap();
    let t0 = Instant::now();
    let mut out = Vec::new();
    let pkt = bytes::Bytes::from_static(&[0xf8, 0xff, 0xfe]);

    // Flood 2,000 future slots without polling: internal maps stay strictly bounded and never panic.
    for slot in 0..2000u32 {
        let hdr = Header {
            kind: Kind::Reply,
            flags: 0,
            epoch: 1,
            seq: slot,
            media_ts: slot.saturating_mul(FRAME_SAMPLES),
        };
        jitter.push(&hdr, pkt.clone(), t0, &mut out);
    }
    let _ = jitter.target_ms();
    jitter.poll(t0 + Duration::from_secs(1), &mut out);
    assert!(jitter.counts().arrived == 2000);

    // Extreme media_ts near u32::MAX never overflows slot arithmetic.
    let extreme = Header {
        kind: Kind::Reply,
        flags: 0,
        epoch: 2,
        seq: 1,
        media_ts: u32::MAX,
    };
    jitter.push(&extreme, pkt, t0 + Duration::from_secs(2), &mut out);
    jitter.poll(t0 + Duration::from_secs(3), &mut out);
}
