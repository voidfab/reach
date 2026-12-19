use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use reach_core::accept::Admission;
use reach_core::door::{
    self, proof, Answer, Challenge, HelloError, Verdict, NONCE_BYTES, WORD_MAX,
};
use reach_core::frame::{read_len32, write_len32, FrameError, FrameReader};
use reach_core::session::{
    BoxFuture, Bytes, DatagramError, Ended, Listener, RecvPipe, Route, SendPipe,
};
use reach_core::{alpn, close, PeerId};
use reach_webtransport::{
    Admit, CertError, CertParts, Door, DoorCert, DoorOptions, DoorRoute, Sign, BACKDATE, PATH,
    ROUTE, VALIDITY,
};
use ring::digest;
use ring::signature::{Ed25519KeyPair, KeyPair};

const CASES: usize = 256;
const BASE_NOW: u64 = 1_763_337_600;
const GATEWAY: PeerId = PeerId::from_bytes([0x5A; 32]);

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

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.fill_bytes(&mut out);
        out
    }

    fn ascii_word(&mut self, min_len: usize, max_len: usize) -> String {
        let len = min_len + self.next_usize(max_len - min_len + 1);
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            let b = 0x21 + (self.next_u64() % (0x7e - 0x21 + 1)) as u8;
            out.push(b as char);
        }
        out
    }

    fn random_str(&mut self, max_len: usize) -> String {
        let len = self.next_usize(max_len + 1);
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            let b = (self.next_u64() % 128) as u8;
            out.push(b as char);
        }
        out
    }
}

struct MemSend(Vec<u8>);

impl SendPipe for MemSend {
    fn write_all<'a>(&'a mut self, bytes: &'a [u8]) -> BoxFuture<'a, Result<(), Ended>> {
        self.0.extend_from_slice(bytes);
        Box::pin(std::future::ready(Ok(())))
    }

    fn finish(&mut self) -> Result<(), Ended> {
        Ok(())
    }

    fn reset(&mut self, _code: u32) {}
}

struct MemRecv {
    buf: VecDeque<u8>,
    chunk_max: usize,
}

impl MemRecv {
    fn new(bytes: &[u8], chunk_max: usize) -> Self {
        Self {
            buf: bytes.iter().copied().collect(),
            chunk_max: chunk_max.max(1),
        }
    }
}

impl RecvPipe for MemRecv {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<Option<usize>, Ended>> {
        if self.buf.is_empty() {
            return Box::pin(std::future::ready(Ok(None)));
        }
        let take = buf.len().min(self.buf.len()).min(self.chunk_max);
        for slot in buf.iter_mut().take(take) {
            *slot = self.buf.pop_front().unwrap();
        }
        Box::pin(std::future::ready(Ok(Some(take))))
    }

    fn stop(&mut self, _code: u32) {}
}

fn dummy_sign() -> Sign {
    Arc::new(|_| vec![0u8; 64])
}

struct AllowOne {
    peer: PeerId,
    alpn: &'static [u8],
}

impl Admit for AllowOne {
    fn admit(&self, peer: &PeerId, alpn_in: &[u8], _service: &str) -> Admission {
        if *peer != self.peer {
            Admission::Unpaired
        } else if alpn_in == self.alpn {
            Admission::Admit
        } else {
            Admission::Role
        }
    }
}

#[tokio::test]
async fn frame_and_door_hello_roundtrip_oversize_and_truncation_invariants() {
    let mut rng = SplitMix64::new(0x20bb_7001);

    for _ in 0..CASES {
        let max = rng.next_usize(512);
        let len = rng.next_usize(max + 1);
        let mut payload = vec![0u8; len];
        rng.fill_bytes(&mut payload);

        let mut sink = MemSend(Vec::new());
        write_len32(&mut sink, &payload, max).await.unwrap();
        let chunk_max = 1 + rng.next_usize(17);
        let mut src = MemRecv::new(&sink.0, chunk_max);
        assert_eq!(read_len32(&mut src, max).await, Ok(Some(payload.clone())));
        assert_eq!(read_len32(&mut src, max).await, Ok(None));

        let mut reader = FrameReader::new(Box::new(MemRecv::new(&sink.0, chunk_max)));
        assert_eq!(reader.read_len32(max).await, Ok(Some(payload.clone())));
        assert_eq!(reader.read_len32(max).await, Ok(None));

        let too_big = vec![0u8; max + 1];
        assert_eq!(
            write_len32(&mut MemSend(Vec::new()), &too_big, max).await,
            Err(FrameError::TooLarge(max + 1))
        );

        let huge_hdr = u32::MAX.to_be_bytes();
        let mut huge_src = MemRecv::new(&huge_hdr, 2);
        assert_eq!(
            read_len32(&mut huge_src, max).await,
            Err(FrameError::TooLarge(u32::MAX as usize))
        );

        if sink.0.len() > 1 {
            let cut = 1 + rng.next_usize(sink.0.len() - 1);
            let mut cut_src = MemRecv::new(&sink.0[..cut], chunk_max);
            assert_eq!(read_len32(&mut cut_src, max).await, Err(FrameError::Cut));
        }

        let challenge = Challenge {
            nonce: rng.bytes32(),
            fingerprint: rng.bytes32(),
        };
        let encoded_c = challenge.encode();
        assert_eq!(Challenge::decode(&encoded_c), Ok(challenge.clone()));
        let mut extra = encoded_c.clone();
        extra.push(0);
        assert_eq!(Challenge::decode(&extra), Err(HelloError::Shape));
        let mut bad_ver = encoded_c.clone();
        bad_ver[0] = 2;
        assert_eq!(Challenge::decode(&bad_ver), Err(HelloError::Version));

        let answer = Answer {
            peer: PeerId::from_bytes(rng.bytes32()),
            alpn: rng.ascii_word(1, 16),
            service: rng.ascii_word(0, 16),
            kind: (rng.next_u64() & 0xff) as u8,
            proof: payload,
        };
        let encoded_a = answer.encode().unwrap();
        assert_eq!(Answer::decode(&encoded_a), Ok(answer));

        let verdict = if rng.next_u64() & 1 == 0 {
            Verdict::admitted()
        } else {
            Verdict::refused(rng.next_u64() as u32, &rng.ascii_word(1, 20))
        };
        let encoded_v = verdict.encode();
        assert_eq!(Verdict::decode(&encoded_v), Ok(verdict));

        let mut fuzz = vec![0u8; rng.next_usize(96)];
        rng.fill_bytes(&mut fuzz);
        let _ = Challenge::decode(&fuzz);
        let _ = Answer::decode(&fuzz);
        let _ = Verdict::decode(&fuzz);
    }

    let empty_zero = Vec::<u8>::new();
    let mut zsink = MemSend(Vec::new());
    write_len32(&mut zsink, &empty_zero, 0).await.unwrap();
    let mut zsrc = MemRecv::new(&zsink.0, 1);
    assert_eq!(read_len32(&mut zsrc, 0).await, Ok(Some(Vec::new())));
    assert_eq!(read_len32(&mut zsrc, 0).await, Ok(None));

    let long_word = "a".repeat(WORD_MAX + 1);
    assert!(Answer {
        peer: GATEWAY,
        alpn: long_word,
        service: String::new(),
        kind: proof::ED25519,
        proof: vec![0u8; 64],
    }
    .encode()
    .is_none());

    let seed = [0x33u8; 32];
    let pair = Ed25519KeyPair::from_seed_unchecked(&seed).unwrap();
    let peer = PeerId::from_bytes(pair.public_key().as_ref().try_into().unwrap());
    let admit = AllowOne {
        peer,
        alpn: alpn::VOICE_ALPN,
    };
    for _ in 0..CASES {
        let mut nonce = [0u8; NONCE_BYTES];
        rng.fill_bytes(&mut nonce);
        let challenge = Challenge {
            nonce,
            fingerprint: rng.bytes32(),
        };
        let stmt = door::statement(&challenge, &peer, "voice", "");
        let mut sig = pair.sign(&stmt).as_ref().to_vec();
        let good = Answer {
            peer,
            alpn: "voice".to_string(),
            service: String::new(),
            kind: proof::ED25519,
            proof: sig.clone(),
        };
        assert_eq!(
            door::decide(&admit, &[alpn::VOICE_ALPN], &challenge, &good),
            Ok(alpn::VOICE_ALPN)
        );
        let flip = rng.next_usize(sig.len());
        sig[flip] ^= 1 << (rng.next_usize(8));
        let forged = Answer { proof: sig, ..good };
        assert_eq!(
            door::decide(&admit, &[alpn::VOICE_ALPN], &challenge, &forged),
            Err(Verdict::refused(close::REFUSED, "proof"))
        );
    }
}

#[test]
fn cert_generation_parts_and_u64_max_boundary_totality() {
    let mut rng = SplitMix64::new(0x20bb_7002);

    for _ in 0..CASES {
        let der_len = rng.next_usize(64);
        let key_len = rng.next_usize(64);
        let mut der = vec![0u8; der_len];
        let mut key = vec![0u8; key_len];
        rng.fill_bytes(&mut der);
        rng.fill_bytes(&mut key);
        let not_before = match rng.next_usize(6) {
            0 => 0,
            1 => u64::MAX,
            2 => u64::MAX - 1,
            3 => i64::MAX as u64,
            _ => rng.next_u64(),
        };
        let not_after = match rng.next_usize(6) {
            0 => 0,
            1 => u64::MAX,
            2 => not_before,
            3 => not_before.saturating_add(1),
            _ => rng.next_u64(),
        };
        let parts = CertParts {
            der: der.clone(),
            key: key.clone(),
            not_before,
            not_after,
        };
        let dbg_parts = format!("{parts:?}");
        assert!(dbg_parts.starts_with("CertParts("));
        let res = DoorCert::from_parts(parts.clone());
        if der.is_empty() || key.is_empty() {
            assert_eq!(res.unwrap_err(), CertError::Generate);
        } else if not_before >= not_after {
            assert_eq!(res.unwrap_err(), CertError::Time);
        } else {
            let cert = res.unwrap();
            let expected = digest::digest(&digest::SHA256, &der);
            assert_eq!(cert.fingerprint().as_slice(), expected.as_ref());
            assert_eq!(cert.not_before(), not_before);
            assert_eq!(cert.not_after(), not_after);
            assert_eq!(cert.to_parts(), parts);
            let dbg = format!("{cert:?}");
            assert!(dbg.starts_with("DoorCert(") && dbg.len() < 64);
        }
    }

    for bad_now in [
        u64::MAX,
        u64::MAX - VALIDITY.as_secs() + 1,
        i64::MAX as u64,
        (i64::MAX as u64) - 10,
    ] {
        assert_eq!(
            DoorCert::generate(&["localhost"], bad_now).unwrap_err(),
            CertError::Time
        );
    }

    for edge_now in [
        0u64,
        1,
        BACKDATE.as_secs() - 1,
        BACKDATE.as_secs(),
        BASE_NOW,
    ] {
        let cert = DoorCert::generate(&["localhost", "127.0.0.1"], edge_now).unwrap();
        assert_eq!(
            cert.not_before(),
            edge_now.saturating_sub(BACKDATE.as_secs())
        );
        assert_eq!(cert.not_after() - cert.not_before(), VALIDITY.as_secs());
        assert!(cert.not_after() - cert.not_before() < 14 * 24 * 60 * 60);
        let back = DoorCert::from_parts(cert.to_parts()).unwrap();
        assert_eq!(back.fingerprint(), cert.fingerprint());
    }

    for _ in 0..CASES {
        let name = rng.random_str(280);
        let res = DoorCert::generate(&[name.as_str()], BASE_NOW);
        if name.is_empty()
            || name.len() > 253
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':'))
        {
            assert_eq!(res.unwrap_err(), CertError::Name);
        } else if let Ok(cert) = res {
            assert_eq!(cert.not_after() - cert.not_before(), VALIDITY.as_secs());
        }
    }
}

#[tokio::test]
async fn door_route_url_origin_and_pin_validation_totality() {
    let mut rng = SplitMix64::new(0x20bb_7003);
    let pin = rng.bytes32();
    let peer = PeerId::from_bytes(rng.bytes32());

    assert!(DoorRoute::new(
        "https://127.0.0.1:28844/reach/1",
        &[],
        GATEWAY,
        peer,
        dummy_sign()
    )
    .is_err());

    for bad_url in [
        "",
        "http://127.0.0.1:28844/reach/1",
        "ws://127.0.0.1:28844/reach/1",
        "https://127.0.0.1/reach/1",
        "https://127.0.0.1:0/reach/1",
        "https://0.0.0.0:28844/reach/1",
        "https://[::]:28844/reach/1",
        "https://127.0.0.1:28844/",
        "https://127.0.0.1:28844/reach/1/",
        "https://127.0.0.1:28844/reach/2",
        "https://127.0.0.1:28844/reach/1/../1",
        "https://user:pass@127.0.0.1:28844/reach/1",
        "https://user@127.0.0.1:28844/reach/1",
        "https://127.0.0.1:28844/reach/1?token=secret",
        "https://127.0.0.1:28844/reach/1#frag",
        "https://:28844/reach/1",
    ] {
        let err = DoorRoute::new(bad_url, &[pin], GATEWAY, peer, dummy_sign())
            .err()
            .unwrap_or_else(|| panic!("expected refusal for {bad_url}"));
        let msg = err.to_string();
        assert!(!msg.contains("secret") && !msg.contains("pass"), "{msg}");
    }

    for _ in 0..CASES {
        let fuzz = rng.random_str(96);
        let _ = DoorRoute::new(&fuzz, &[pin], GATEWAY, peer, dummy_sign());
        let port = 1 + (rng.next_u64() % 65535) as u16;
        if port == 443 {
            continue;
        }
        let pins: Vec<[u8; 32]> = (0..1 + rng.next_usize(4)).map(|_| rng.bytes32()).collect();
        let url = format!("https://127.0.0.1:{port}{PATH}");
        let route = DoorRoute::new(&url, &pins, GATEWAY, peer, dummy_sign()).unwrap();
        assert_eq!(route.kind(), ROUTE);
        assert_eq!(route.path().via, None);
    }

    let route = DoorRoute::new(
        "https://127.0.0.1:28844/reach/1",
        &[pin],
        GATEWAY,
        peer,
        dummy_sign(),
    )
    .unwrap();
    assert!(route.connect(b"vulpine/unknown/99").await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn door_bind_rotate_and_session_datagram_zero_and_oversize_bounds() {
    let mut rng = SplitMix64::new(0x20bb_7004);
    let cert = DoorCert::generate(&["localhost", "127.0.0.1"], BASE_NOW).unwrap();
    let pair = Arc::new(Ed25519KeyPair::from_seed_unchecked(&[0x77; 32]).unwrap());
    let peer = PeerId::from_bytes(pair.public_key().as_ref().try_into().unwrap());
    let admit: Arc<dyn Admit> = Arc::new(AllowOne {
        peer,
        alpn: alpn::VOICE_ALPN,
    });

    let mut bad_opts = DoorOptions::serving(&[alpn::VOICE_ALPN]);
    bad_opts.idle_timeout = Duration::MAX;
    assert!(Door::bind(
        "127.0.0.1:0".parse().unwrap(),
        &cert,
        Arc::clone(&admit),
        bad_opts
    )
    .is_err());

    let garbage_cert = DoorCert::from_parts(CertParts {
        der: vec![1, 2, 3, 4],
        key: vec![5, 6, 7, 8],
        not_before: 1,
        not_after: 100,
    })
    .unwrap();
    assert!(Door::bind(
        "127.0.0.1:0".parse().unwrap(),
        &garbage_cert,
        Arc::clone(&admit),
        DoorOptions::serving(&[alpn::VOICE_ALPN])
    )
    .is_err());

    let door = Door::bind(
        "127.0.0.1:0".parse().unwrap(),
        &cert,
        Arc::clone(&admit),
        DoorOptions::serving(&[alpn::VOICE_ALPN]),
    )
    .unwrap();
    let orig_fp = door.fingerprint();
    assert!(door.rotate(&garbage_cert).is_err());
    assert_eq!(door.fingerprint(), orig_fp);
    assert_eq!(door.recheck(), 0);
    for _ in 0..CASES {
        door.revoke(&PeerId::from_bytes(rng.bytes32()));
    }

    let port = door.local_addr().unwrap().port();
    let url = format!("https://127.0.0.1:{port}{PATH}");
    let sign_pair = Arc::clone(&pair);
    let sign: Sign = Arc::new(move |stmt| sign_pair.sign(stmt).as_ref().to_vec());
    let route = DoorRoute::new(&url, &[orig_fp], GATEWAY, peer, sign).unwrap();

    let client = route.connect(alpn::VOICE_ALPN).await.unwrap();
    let server = door.accept().await.unwrap().admit().await.unwrap();
    let max_dg = client.caps().datagram_max.expect("datagrams enabled");
    assert_eq!(
        client.send_datagram(Bytes::from(vec![0u8; max_dg + 1])),
        Err(DatagramError::TooLarge)
    );
    client.send_datagram(Bytes::new()).unwrap();
    let got_zero = tokio::time::timeout(Duration::from_secs(3), server.recv_datagram())
        .await
        .unwrap()
        .unwrap();
    assert!(got_zero.is_empty());

    let rotated = DoorCert::generate(&["localhost", "127.0.0.1"], BASE_NOW).unwrap();
    door.rotate(&rotated).unwrap();
    assert_eq!(door.fingerprint(), rotated.fingerprint());
    client.close(close::DONE, b"done");
}
