#![forbid(unsafe_code)]

use std::time::Duration;

use reach_core::alpn::{self, TCP_ALPN, VOICE_ALPN};
use reach_core::close;
use reach_core::door::{self, Challenge, HelloError, Verdict, FINGERPRINT_BYTES, NONCE_BYTES};
use reach_core::frame::{read_len32, write_len32, write_line, FrameError, FrameReader};
use reach_core::session::{Bytes, DatagramError, Session};
use reach_core::PeerId;
use reach_kit::fault::{ppm, Fate, Outage, Profile, Rate, Why, MILLION};
use reach_kit::mem::{block_on, pair, MemCarrier};
use reach_kit::Carrier;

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
        let mut out = [0u8; N];
        for slot in &mut out {
            *slot = self.next_u8();
        }
        out
    }
}

#[test]
fn prop_frame_len32_and_line_roundtrip_and_adversarial_streams() {
    let mut rng = Rng::new(0x11_22_33_44);
    for _ in 0..256 {
        let (dialer, listener) = pair(
            PeerId::from_bytes(rng.array::<32>()),
            PeerId::from_bytes(rng.array::<32>()),
            VOICE_ALPN,
            None,
        );
        let frame_a = rng.bytes_range(0, 256);
        let line_b: Vec<u8> = rng
            .bytes_range(0, 128)
            .into_iter()
            .map(|b| if b == b'\n' { b'_' } else { b })
            .collect();
        let frame_c = rng.bytes_range(0, 256);

        block_on(async {
            let mut send = dialer.open_uni().await.unwrap();
            let recv = listener.accept_uni().await.unwrap();
            write_len32(send.as_mut(), &frame_a, 256).await.unwrap();
            write_line(send.as_mut(), &line_b).await.unwrap();
            write_len32(send.as_mut(), &frame_c, 256).await.unwrap();
            send.finish().unwrap();

            let mut reader = FrameReader::new(recv);
            assert_eq!(reader.read_len32(256).await.unwrap(), Some(frame_a));
            assert_eq!(reader.read_line(128).await.unwrap(), Some(line_b));
            assert_eq!(reader.read_len32(256).await.unwrap(), Some(frame_c));
            assert_eq!(reader.read_len32(256).await.unwrap(), None);
        });

        // Adversarial raw bytes never panic on FrameReader or standalone read_len32.
        let noise = rng.bytes_range(0, 96);
        let cap = rng.gen_range(64);
        let (d2, l2) = pair(
            PeerId::from_bytes([1; 32]),
            PeerId::from_bytes([2; 32]),
            VOICE_ALPN,
            None,
        );
        block_on(async {
            let mut s1 = d2.open_uni().await.unwrap();
            let r1 = l2.accept_uni().await.unwrap();
            s1.write_all(&noise).await.unwrap();
            s1.finish().unwrap();
            let mut reader = FrameReader::new(r1);
            if rng.gen_bool() {
                if let Ok(Some(f)) = reader.read_len32(cap).await {
                    assert!(f.len() <= cap);
                }
            } else if let Ok(Some(l)) = reader.read_line(cap).await {
                assert!(l.len() <= cap);
                assert!(!l.contains(&b'\n'));
            }

            let mut s2 = d2.open_uni().await.unwrap();
            let mut r2 = l2.accept_uni().await.unwrap();
            s2.write_all(&noise).await.unwrap();
            s2.finish().unwrap();
            if let Ok(Some(f)) = read_len32(r2.as_mut(), cap).await {
                assert!(f.len() <= cap);
            }
        });
    }

    // Oversized write rejected before touching pipe.
    let (d, _l) = pair(
        PeerId::from_bytes([3; 32]),
        PeerId::from_bytes([4; 32]),
        VOICE_ALPN,
        None,
    );
    block_on(async {
        let mut s = d.open_uni().await.unwrap();
        assert_eq!(
            write_len32(s.as_mut(), &[0u8; 17], 16).await,
            Err(FrameError::TooLarge(17))
        );
    });
}

#[test]
fn prop_door_hello_exchange_state_machine_over_mem_pipe() {
    let mut rng = Rng::new(0x22_33_44_55);
    for _ in 0..256 {
        let peer = PeerId::from_bytes(rng.array::<32>());
        let challenge = Challenge {
            nonce: rng.array::<NONCE_BYTES>(),
            fingerprint: rng.array::<FINGERPRINT_BYTES>(),
        };
        let (dialer, listener) = pair(peer, PeerId::from_bytes([9; 32]), VOICE_ALPN, None);

        // Pin mismatch aborts client-side with HelloError::Fingerprint before answering.
        block_on(async {
            let mut door_pipe = listener.open_bi().await.unwrap();
            let mut client_pipe = dialer.accept_bi().await.unwrap();
            write_len32(
                door_pipe.send.as_mut(),
                &challenge.encode(),
                door::FRAME_MAX,
            )
            .await
            .unwrap();
            let res = door::knock(
                &mut client_pipe,
                peer,
                "voice",
                "",
                door::proof::ED25519,
                |_| false,
                |_| vec![0u8; 64],
            )
            .await;
            assert_eq!(res, Err(HelloError::Fingerprint));
        });

        // Happy-path exchange roundtrips Challenge -> Answer -> Verdict cleanly.
        let verdict = if rng.gen_bool() {
            Verdict::admitted()
        } else {
            Verdict::refused(close::ROLE, "role")
        };
        let proof_bytes = rng.bytes(64);
        block_on(async {
            let mut door_pipe = listener.open_bi().await.unwrap();
            let mut client_pipe = dialer.accept_bi().await.unwrap();
            let expected_fp = challenge.fingerprint;
            let proof_clone = proof_bytes.clone();
            let mut client_signed = Vec::new();

            // Interleave door send, client send, door verdict, client receive.
            write_len32(
                door_pipe.send.as_mut(),
                &challenge.encode(),
                door::FRAME_MAX,
            )
            .await
            .unwrap();
            let seen_ch = Challenge::decode(
                &read_len32(client_pipe.recv.as_mut(), door::FRAME_MAX)
                    .await
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(seen_ch.fingerprint, expected_fp);
            client_signed.extend_from_slice(&door::statement(&seen_ch, &peer, "voice", ""));
            let answer = door::Answer {
                peer,
                alpn: "voice".to_string(),
                service: String::new(),
                kind: door::proof::ED25519,
                proof: proof_clone,
            };
            write_len32(
                client_pipe.send.as_mut(),
                &answer.encode().unwrap(),
                door::FRAME_MAX,
            )
            .await
            .unwrap();
            let got_ans = door::Answer::decode(
                &read_len32(door_pipe.recv.as_mut(), door::FRAME_MAX)
                    .await
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(got_ans, answer);
            door::rule(&mut door_pipe, &verdict).await.unwrap();
            let got_verdict = Verdict::decode(
                &read_len32(client_pipe.recv.as_mut(), door::FRAME_MAX)
                    .await
                    .unwrap()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(got_verdict, verdict);
            assert!(!client_signed.is_empty());
        });

        // Adversarial raw bytes from client never panic offer().
        let junk = rng.bytes_range(0, 96);
        block_on(async {
            let mut door_pipe = listener.open_bi().await.unwrap();
            let mut client_pipe = dialer.accept_bi().await.unwrap();
            let _ = write_len32(client_pipe.send.as_mut(), &junk, door::FRAME_MAX).await;
            let _ = client_pipe.send.finish();
            let _ = door::offer(&mut door_pipe, &challenge).await;
        });
    }
}

#[test]
fn prop_mem_carrier_security_and_session_close_monotonicity() {
    let mut rng = Rng::new(0x33_44_55_66);
    let carrier = MemCarrier::new(Some(256));
    let paired = block_on(carrier.paired_client());
    let unpaired = block_on(carrier.unpaired_client());

    for _ in 0..256 {
        let (_, alpn_wire) = alpn::ALL[rng.gen_range(alpn::ALL.len())];
        let before = carrier.admitted();
        let sess = block_on(unpaired.route.connect(alpn_wire)).unwrap();
        let ended = sess
            .ended()
            .expect("unpaired session must close immediately");
        assert_eq!(ended.code, Some(close::UNPAIRED));
        assert_eq!(carrier.admitted(), before);

        // Close idempotence: repeated closes never overwrite the original close code.
        sess.close(close::DONE, b"late");
        assert_eq!(sess.ended().unwrap().code, Some(close::UNPAIRED));
        assert_eq!(
            sess.send_datagram(Bytes::from_static(b"x")),
            Err(DatagramError::Closed)
        );
        assert!(block_on(sess.open_bi()).is_err());
        assert!(block_on(sess.open_uni()).is_err());
    }

    // Paired client denied ungranted TCP_ALPN, admitted on VOICE_ALPN, then revoked cleanly.
    let before = carrier.admitted();
    let denied = block_on(paired.route.connect(TCP_ALPN)).unwrap();
    assert_eq!(denied.ended().unwrap().code, Some(close::ROLE));
    assert_eq!(carrier.admitted(), before);

    let live = block_on(paired.route.connect(VOICE_ALPN)).unwrap();
    let served = block_on(carrier.served()).unwrap();
    assert_eq!(
        live.send_datagram(Bytes::from(vec![0u8; 257])),
        Err(DatagramError::TooLarge)
    );
    let payload = Bytes::from(rng.bytes(64));
    live.send_datagram(payload.clone()).unwrap();
    assert_eq!(block_on(served.recv_datagram()).unwrap(), payload);

    block_on(carrier.revoke(paired.peer));
    assert_eq!(live.ended().unwrap().code, Some(close::REVOKED));
    assert_eq!(served.ended().unwrap().code, Some(close::REVOKED));
    let after_revoke = block_on(paired.route.connect(VOICE_ALPN)).unwrap();
    assert_eq!(after_revoke.ended().unwrap().code, Some(close::UNPAIRED));
}

#[test]
fn prop_fault_model_determinism_conservation_and_extreme_bounds() {
    let mut rng = Rng::new(0x44_55_66_77);
    for _ in 0..256 {
        let seed = rng.next_u64();
        let profile = Profile {
            seed,
            loss_ppm: rng.next_u32() % (MILLION + 1),
            duplicate_ppm: rng.next_u32() % (MILLION + 1),
            reorder_ppm: rng.next_u32() % (MILLION + 1),
            reorder_by: Duration::from_millis(u64::from(rng.next_u8())),
            delay: Duration::from_millis(u64::from(rng.next_u8())),
            jitter: Duration::from_millis(u64::from(rng.next_u8())),
            rate: rng.gen_bool().then(|| Rate {
                bytes_per_sec: rng.next_u32() % 100_000,
                queue: Duration::from_millis(u64::from(rng.next_u8()) * 4),
            }),
            outages: vec![Outage {
                from: Duration::from_millis(u64::from(rng.next_u8()) * 10),
                len: Duration::from_millis(u64::from(rng.next_u8()) * 5),
            }],
        };
        let mut a = profile.link(0);
        let mut b = profile.link(0);
        let mut t_ms = 0u64;
        for _ in 0..32 {
            t_ms += u64::from(rng.next_u8());
            let at = Duration::from_millis(t_ms);
            let len = rng.gen_range(1500);
            let fa = a.fate(at, len);
            let fb = b.fate(at, len);
            assert_eq!(fa, fb, "fault model must be deterministic for one seed");
            if let Fate::Arrives { copies, .. } = fa {
                assert!(copies == 1 || copies == 2);
            }
        }
        let c = a.counts();
        assert_eq!(c.sent, 32);
        assert_eq!(
            c.arrived() + c.lost + c.lost_in_outage + c.lost_to_rate,
            c.sent
        );
    }

    // Regression: extreme Duration::MAX, u64::MAX jitter, usize::MAX len, and NaN/Inf ppm never panic.
    for pct in [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        -10.0,
        0.0,
        100.0,
        250.0,
    ] {
        assert!(ppm(pct) <= MILLION);
    }
    let extreme = Profile {
        seed: 7,
        loss_ppm: 0,
        duplicate_ppm: MILLION,
        reorder_ppm: MILLION,
        reorder_by: Duration::MAX,
        delay: Duration::MAX,
        jitter: Duration::from_nanos(u64::MAX),
        rate: Some(Rate {
            bytes_per_sec: 0,
            queue: Duration::MAX,
        }),
        outages: vec![
            Outage {
                from: Duration::MAX,
                len: Duration::from_secs(10),
            },
            Outage {
                from: Duration::MAX - Duration::from_secs(5),
                len: Duration::from_secs(10),
            },
        ],
    };
    let mut link = extreme.link(1);
    let _ = link.fate(Duration::ZERO, usize::MAX);
    let _ = link.fate(Duration::MAX, 10);
    assert_eq!(
        link.fate(Duration::MAX - Duration::from_secs(1), 10),
        Fate::Lost(Why::Outage)
    );
}
