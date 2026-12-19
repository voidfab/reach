use std::sync::Arc;
use std::time::Instant;

use reach_core::close;
use reach_core::door_rtc::{self, Frame, CHUNK_MAX, DATAGRAM_MAX, REASON_MAX};
use reach_core::session::{Bytes, DatagramError, Ended};
use str0m::config::DtlsVersion;
use tokio::sync::Notify;

use super::{
    Link, BUFFER_MAX, DATAGRAMS_QUEUED, EARLY_BUFFER_MAX, STREAMS_AHEAD_MAX, STREAMS_OPEN_MAX,
};
use crate::cert::Cert;
use crate::crypto;

const CASES: usize = 256;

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

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

#[test]
fn mux_state_machine_monotonicity_and_bounds() {
    let mut rng = SplitMix64::new(0x30cc_8001);

    for case in 0..CASES {
        let by_door = (case & 1) == 0;
        let wake = Arc::new(Notify::new());
        let (link, mut queued) = Link::new(by_door, wake);

        let mut first_end: Option<Ended> = None;
        let mut admitted = !by_door;
        let mut peer_max_bi = 0u32;
        let mut peer_max_uni = 0u32;

        for _ in 0..64 {
            match rng.next_usize(10) {
                0 => {
                    link.set_ready();
                }
                1 => {
                    link.admit();
                    admitted = true;
                }
                2 => {
                    let one_way = rng.next_bool();
                    let res = link.open(one_way);
                    if first_end.is_some() {
                        assert!(res.is_err());
                    } else if let Ok(id) = res {
                        assert_eq!(door_rtc::by_door(id), by_door);
                        assert_eq!(door_rtc::one_way(id), one_way);
                    }
                }
                3 => {
                    let one_way = rng.next_bool();
                    let cur = if one_way { peer_max_uni } else { peer_max_bi };
                    let delta = rng.next_usize(8) as u32;
                    let ord = cur.saturating_add(delta);
                    let id = door_rtc::stream_id(ord, one_way, !by_door);
                    let len = rng.next_usize(128);
                    let payload = vec![0x42u8; len];
                    let res = link.on_frame(Frame::Data {
                        stream: id,
                        bytes: &payload,
                    });
                    if !admitted && ord >= cur {
                        assert_eq!(res, Err((close::REFUSED, "early stream")));
                    } else if res.is_ok() && ord >= cur {
                        if one_way {
                            peer_max_uni = ord + 1;
                        } else {
                            peer_max_bi = ord + 1;
                        }
                    }
                }
                4 => {
                    let id = rng.next_u64() as u32;
                    let _ = link.on_frame(Frame::Fin { stream: id });
                }
                5 => {
                    let id = rng.next_u64() as u32;
                    let code = rng.next_u64() as u32;
                    let _ = link.on_frame(Frame::Reset { stream: id, code });
                }
                6 => {
                    let id = rng.next_u64() as u32;
                    let code = rng.next_u64() as u32;
                    let _ = link.on_frame(Frame::Stop { stream: id, code });
                }
                7 => {
                    let len = rng.next_usize(DATAGRAM_MAX + 64);
                    let mut dg = vec![0u8; len];
                    rng.fill_bytes(&mut dg);
                    link.on_datagram(dg);
                }
                8 => {
                    let len = rng.next_usize(DATAGRAM_MAX + 64);
                    let dg = Bytes::from(vec![0x11u8; len]);
                    let res = link.send_datagram(dg);
                    if len > DATAGRAM_MAX {
                        assert_eq!(res, Err(DatagramError::TooLarge));
                    } else if first_end.is_some() {
                        assert_eq!(res, Err(DatagramError::Closed));
                    } else {
                        assert_eq!(res, Ok(()));
                    }
                }
                _ => {
                    let code = rng.next_u64() as u32;
                    let mut reason = vec![0u8; rng.next_usize(REASON_MAX + 32)];
                    rng.fill_bytes(&mut reason);
                    link.close(code, &reason);
                    if first_end.is_none() {
                        first_end = link.ended();
                        assert!(first_end.is_some());
                    }
                }
            }

            let state = link.state();
            let cap = if admitted {
                BUFFER_MAX
            } else {
                EARLY_BUFFER_MAX
            };
            assert!(state.streams.len() <= STREAMS_OPEN_MAX);
            assert!(state.unread <= cap);
            assert!(state.datagrams_in.len() <= DATAGRAMS_QUEUED);
            assert!(state.datagrams_out.len() <= DATAGRAMS_QUEUED);
            if !admitted {
                assert!(state.datagrams_in.is_empty());
            }
            drop(state);

            if let Some(ref ended) = first_end {
                assert_eq!(link.ended().as_ref(), Some(ended));
            }
        }

        while let Ok(out) = queued.try_recv() {
            assert!(
                Frame::decode(&out.bytes).is_some(),
                "every queued outbound frame must decode cleanly"
            );
        }
    }
}

#[test]
fn regression_streams_open_max_cannot_be_bypassed_by_ahead_gap() {
    let (link, _queued) = Link::new(false, Arc::new(Notify::new()));
    let mut opened = 0usize;
    while opened < STREAMS_OPEN_MAX - 1 {
        link.open(false).unwrap();
        opened += 1;
    }
    assert_eq!(link.state().streams.len(), STREAMS_OPEN_MAX - 1);

    let gap = STREAMS_AHEAD_MAX - 1;
    let jump_id = door_rtc::stream_id(gap, false, true);
    let err = link.on_frame(Frame::Fin { stream: jump_id });
    assert_eq!(err, Err((close::LIMIT, "streams")));
    assert_eq!(link.state().streams.len(), STREAMS_OPEN_MAX - 1);

    let exact_id = door_rtc::stream_id(0, false, true);
    assert_eq!(link.on_frame(Frame::Fin { stream: exact_id }), Ok(()));
    assert_eq!(link.state().streams.len(), STREAMS_OPEN_MAX);
}

#[tokio::test]
async fn regression_data_after_reset_is_ignored_and_read_still_returns_reset() {
    let (link, _queued) = Link::new(false, Arc::new(Notify::new()));
    let stream = door_rtc::stream_id(0, false, true);
    link.on_frame(Frame::Data {
        stream,
        bytes: b"before",
    })
    .unwrap();
    link.on_frame(Frame::Reset { stream, code: 42 }).unwrap();
    assert_eq!(link.state().unread, 0);

    link.on_frame(Frame::Data {
        stream,
        bytes: b"injected-after-reset",
    })
    .unwrap();
    assert_eq!(link.state().unread, 0);

    let mut recv = link.recv_half(stream);
    let mut buf = [0u8; 32];
    let ended = recv.read(&mut buf).await.unwrap_err();
    assert_eq!(ended.code, Some(42));
}

#[test]
fn regression_unread_overflow_rejected_without_exceeding_cap() {
    let (link, _queued) = Link::new(true, Arc::new(Notify::new()));
    let stream = link.open(false).unwrap();
    let chunk = vec![0xaa; CHUNK_MAX];
    link.on_frame(Frame::Data {
        stream,
        bytes: &chunk,
    })
    .unwrap();
    assert_eq!(link.state().unread, EARLY_BUFFER_MAX);

    let err = link.on_frame(Frame::Data {
        stream,
        bytes: &[1],
    });
    assert_eq!(err, Err((close::LIMIT, "unread")));
    assert_eq!(link.state().unread, EARLY_BUFFER_MAX);
}

#[test]
fn regression_failed_open_does_not_burn_ordinal_and_30bit_cap_never_wraps() {
    let (link, _queued) = Link::new(false, Arc::new(Notify::new()));
    let mut ids = Vec::with_capacity(STREAMS_OPEN_MAX);
    for _ in 0..STREAMS_OPEN_MAX {
        ids.push(link.open(false).unwrap());
    }
    let next_before = link.state().next_bi;
    for _ in 0..16 {
        assert!(link.open(false).is_err());
    }
    assert_eq!(link.state().next_bi, next_before);

    link.leave(ids[0], true);
    link.leave(ids[0], false);
    let reopened = link.open(false).unwrap();
    assert_eq!(door_rtc::ordinal(reopened), next_before);

    let (wrap_link, _q2) = Link::new(false, Arc::new(Notify::new()));
    wrap_link.state().next_bi = (u32::MAX >> 2) + 1;
    assert!(wrap_link.open(false).is_err());
}

#[test]
fn crypto_provider_refuses_all_srtp_and_hashes_totally() {
    let mut rng = SplitMix64::new(0x30cc_8002);
    let prov = crypto::provider();
    assert!(prov.dtls_provider.generate_certificate().is_none());

    let mut c1 = prov
        .srtp_provider
        .aes_128_cm_sha1_80()
        .create_cipher([1u8; 16], true);
    let mut c2 = prov
        .srtp_provider
        .aead_aes_128_gcm()
        .create_cipher([2u8; 16], true);
    let mut c3 = prov
        .srtp_provider
        .aead_aes_256_gcm()
        .create_cipher([3u8; 32], true);
    let mut out = [0xffu8; 64];

    for _ in 0..CASES {
        let len = rng.next_usize(64);
        let mut key = vec![0u8; rng.next_usize(48)];
        let mut msg = vec![0u8; len];
        rng.fill_bytes(&mut key);
        rng.fill_bytes(&mut msg);

        let h1 = crypto::sha256(&msg);
        let h2 = prov.sha256_provider.sha256(&msg);
        assert_eq!(h1, h2);

        let split = rng.next_usize(msg.len() + 1);
        let mac_whole = crypto::sha1_hmac(&key, &[&msg]);
        let mac_split = prov
            .sha1_hmac_provider
            .sha1_hmac(&key, &[&msg[..split], &msg[split..]]);
        assert_eq!(mac_whole, mac_split);

        assert!(c1.encrypt(&[0u8; 16], &msg, &mut out).is_err());
        assert!(c1.decrypt(&[0u8; 16], &msg, &mut out).is_err());
        assert!(c2.encrypt(&[0u8; 12], &key, &msg, &mut out).is_err());
        assert!(c2.decrypt(&[0u8; 12], &[&key], &msg, &mut out).is_err());
        assert!(c3.encrypt(&[0u8; 12], &key, &msg, &mut out).is_err());
        assert!(c3.decrypt(&[0u8; 12], &[&key], &msg, &mut out).is_err());

        out.fill(0xaa);
        prov.srtp_provider
            .srtp_aes_128_ecb_round(&key, &msg, &mut out);
        assert!(out.iter().all(|&b| b == 0));
        out.fill(0xbb);
        prov.srtp_provider
            .srtp_aes_256_ecb_round(&key, &msg, &mut out);
        assert!(out.iter().all(|&b| b == 0));
    }

    let valid = Cert::generate().unwrap();
    assert!(prov
        .dtls_provider
        .new_dtls(&valid.dtls(), Instant::now(), DtlsVersion::Auto, Some(1200))
        .is_ok());
}
