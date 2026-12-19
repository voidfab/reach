#![forbid(unsafe_code)]
//! Property tests for the contract's encoders and decoders, the unbounded companions of the Kani
//! harnesses in `src/proofs.rs` (which prove the same properties for every input up to a few bytes). A fixed SplitMix64
//! seed per property, so a failure reruns as it failed; `CASES` cases each.
//!
//! - a stream of hop frames, written whole and cut anywhere, reads back frame by frame and never claims a byte it was
//!   not given;
//! - `len32` frames and lines read through `FrameReader` from any chunking are the frames written, and a frame over the
//!   cap is refused from its header;
//! - a service header reads back as its name, and a client request never names a raw port;
//! - grant words an invitation is minted with keep the load rule and read back from their own words.

use reach_core::hop::{self, Frame, Verdict, STREAM_PACKET_MAX};
use reach_core::roles::{Grants, Role, MAX_GRANTS};
use reach_core::service::{decode_header, parse_client_request};
use reach_core::{service_header, PeerId, MAX_SERVICE_NAME};

const CASES: usize = 512;

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next_u64() % bound.max(1) as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64() as u8).collect()
    }

    fn pick<'a, T>(&mut self, from: &'a [T]) -> &'a T {
        &from[self.below(from.len())]
    }
}

fn any_frame(rng: &mut SplitMix64) -> Frame {
    let flow = rng.next_u64() as u32;
    let mut key = [0u8; 32];
    key.copy_from_slice(&rng.bytes(32));
    let key = PeerId::from_bytes(key);
    match rng.below(6) {
        0 => Frame::Open { gateway: key },
        1 => Frame::Ready,
        2 => Frame::Ask { flow, key },
        3 => Frame::Answer {
            flow,
            verdict: *rng.pick(&[Verdict::Yes, Verdict::No, Verdict::Busy]),
        },
        4 => Frame::Gone { flow },
        _ => {
            let len = 1 + rng.below(STREAM_PACKET_MAX);
            Frame::Packet {
                flow,
                bytes: rng.bytes(len),
            }
        }
    }
}

#[test]
fn prop_hop_streams_read_back_frame_by_frame_from_any_cut() {
    let mut rng = SplitMix64(0x5eed_0001_2026_1210);
    for _ in 0..CASES {
        let frames: Vec<Frame> = (0..1 + rng.below(6)).map(|_| any_frame(&mut rng)).collect();
        let wire: Vec<u8> = frames
            .iter()
            .flat_map(|f| f.encode().expect("a frame under the cap encodes"))
            .collect();
        // Any prefix reads as whole frames and then "not yet": never a frame past the cut, never an error.
        let cut = rng.below(wire.len() + 1);
        let mut at = 0;
        let mut read = Vec::new();
        while let Some((frame, used)) =
            Frame::take(&wire[at..cut]).expect("a written stream is frames")
        {
            assert!(used <= cut - at);
            at += used;
            read.push(frame);
        }
        assert_eq!(read[..], frames[..read.len()]);
        if cut == wire.len() {
            assert_eq!(read, frames);
        }
    }
    // A packet over the stream's cap is never written.
    let big = Frame::Packet {
        flow: 1,
        bytes: vec![0; STREAM_PACKET_MAX + 1],
    };
    assert_eq!(big.encode(), None);
}

#[test]
fn prop_forwarder_lists_and_datagrams_round_trip() {
    let mut rng = SplitMix64(0x5eed_0002_2026_1210);
    for _ in 0..CASES {
        let keys: Vec<PeerId> = (0..rng.below(12))
            .map(|_| {
                let mut raw = [0u8; 32];
                raw.copy_from_slice(&rng.bytes(32));
                PeerId::from_bytes(raw)
            })
            .collect();
        let wire = hop::encode_forwarders(&keys);
        let back = hop::decode_forwarders(&wire).expect("an encoded list decodes");
        assert_eq!(back[..], keys[..keys.len().min(hop::FORWARDERS_MAX)]);
        let flow = rng.next_u64() as u32;
        let len = 1 + rng.below(64);
        let packet = rng.bytes(len);
        let datagram = hop::datagram(flow, &packet);
        assert_eq!(hop::split(&datagram), Some((flow, &packet[..])));
    }
}

#[test]
fn prop_service_headers_round_trip_and_requests_never_name_a_port() {
    let mut rng = SplitMix64(0x5eed_0003_2026_1210);
    const NAME: &[u8] = b"abcxyzABC019-_";
    const NOISE: &[u8] = b"abc019:-_ ./=[]:tcpquicws\t";
    for _ in 0..CASES {
        let len = 1 + rng.below(MAX_SERVICE_NAME);
        let name: String = (0..len).map(|_| *rng.pick(NAME) as char).collect();
        let header = service_header(&name).expect("a name of name bytes is a name");
        assert_eq!(decode_header(&header), Ok(name.as_str()));
        let mut long = header.clone();
        long.push(b'a');
        assert!(
            decode_header(&long).is_err(),
            "a header with a byte after the name is refused"
        );
        let text: String = (0..rng.below(24))
            .map(|_| *rng.pick(NOISE) as char)
            .collect();
        if let Ok(request) = parse_client_request(&text) {
            assert!(!request.service_word.bytes().all(|b| b.is_ascii_digit()));
            assert!(!request.service_word.contains(['=', '/', ' ']));
        }
    }
    assert!(service_header(&"a".repeat(MAX_SERVICE_NAME + 1)).is_err());
    assert!(service_header("").is_err());
}

const GRANT_WORDS: [&str; 22] = [
    "ws",
    "relay",
    "quic",
    "quic:echo",
    "quic:*",
    "acp",
    "voice",
    "avatar",
    "tcp",
    "tcp:*",
    "tcp:ssh",
    "tcp:22",
    "hop",
    "hop:*",
    "hop:den",
    "hop:",
    "door",
    "brain",
    "delegate",
    "mcp",
    "blobs",
    "nope",
];

#[test]
fn prop_grant_words_keep_the_load_rule_and_read_back() {
    let mut rng = SplitMix64(0x5eed_0004_2026_1210);
    let mut taken = 0;
    for _ in 0..CASES * 4 {
        let role = *rng.pick(&Role::ALL);
        let words: Vec<&str> = (0..rng.below(5)).map(|_| *rng.pick(&GRANT_WORDS)).collect();
        let Ok(grants) = Grants::from_words(role, &words) else {
            continue;
        };
        taken += 1;
        assert_eq!(grants.check(role), Ok(()), "{role:?} {words:?}");
        let total = grants.alpns.len() + grants.services.len() + grants.peers.len();
        assert!(total <= MAX_GRANTS);
        assert!(!grants.services.iter().any(|s| s == "tcp:*"), "{words:?}");
        for alpn in &grants.alpns {
            assert!(
                role.alpns().contains(&alpn.as_bytes()),
                "{role:?} {words:?}"
            );
        }
        let read = grants.words();
        let again: Vec<&str> = read.iter().map(String::as_str).collect();
        let reread = Grants::from_words(role, &again).expect("a row's own words are taken");
        assert_eq!(reread.words(), read, "{role:?} {words:?}");
    }
    assert!(
        taken > CASES / 4,
        "the vocabulary reaches taken grant sets ({taken})"
    );
}

#[cfg(feature = "session")]
mod frames {
    use super::{SplitMix64, CASES};
    use reach_core::frame::{FrameError, FrameReader};
    use reach_core::session::{BoxFuture, Ended, RecvPipe};
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    struct Chunks {
        stream: Vec<u8>,
        at: usize,
        steps: Vec<usize>,
    }

    impl RecvPipe for Chunks {
        fn read<'a>(
            &'a mut self,
            buf: &'a mut [u8],
        ) -> BoxFuture<'a, Result<Option<usize>, Ended>> {
            let step = self.steps[self.at % self.steps.len()];
            let n = step.min(buf.len()).min(self.stream.len() - self.at);
            buf[..n].copy_from_slice(&self.stream[self.at..self.at + n]);
            self.at += n;
            Box::pin(std::future::ready(Ok((n > 0).then_some(n))))
        }

        fn stop(&mut self, _code: u32) {}
    }

    fn now<F: Future>(future: F) -> F::Output {
        let mut future = std::pin::pin!(future);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("a ready pipe never leaves a read pending"),
        }
    }

    fn chunked(rng: &mut SplitMix64, stream: Vec<u8>) -> FrameReader {
        let steps = (0..1 + rng.below(4)).map(|_| 1 + rng.below(9000)).collect();
        FrameReader::new(Box::new(Chunks {
            stream,
            at: 0,
            steps,
        }))
    }

    #[test]
    fn prop_len32_frames_read_back_from_any_chunking_and_the_cap_holds() {
        let mut rng = SplitMix64(0x5eed_0005_2026_1210);
        for _ in 0..CASES {
            let max = 1 + rng.below(4096);
            let frames: Vec<Vec<u8>> = (0..1 + rng.below(5))
                .map(|_| {
                    let len = rng.below(max + 1);
                    rng.bytes(len)
                })
                .collect();
            let mut stream = Vec::new();
            for frame in &frames {
                stream.extend_from_slice(&(frame.len() as u32).to_be_bytes());
                stream.extend_from_slice(frame);
            }
            let mut reader = chunked(&mut rng, stream.clone());
            for frame in &frames {
                assert_eq!(now(reader.read_len32(max)), Ok(Some(frame.clone())));
            }
            assert_eq!(now(reader.read_len32(max)), Ok(None));
            // The same stream under a cap one below its largest frame is refused at that frame's header.
            let largest = frames.iter().map(Vec::len).max().unwrap_or(0);
            if largest > 0 {
                let mut reader = chunked(&mut rng, stream.clone());
                let refused = frames
                    .iter()
                    .map(|_| now(reader.read_len32(largest - 1)))
                    .find(Result::is_err);
                assert_eq!(refused, Some(Err(FrameError::TooLarge(largest))));
            }
            // Cut inside the last frame (its header or its body): the frames before it, then Cut.
            let last = stream.len() - 4 - frames.last().map_or(0, Vec::len);
            let cut = last + 1 + rng.below(stream.len() - last - 1);
            let mut reader = chunked(&mut rng, stream[..cut].to_vec());
            let mut results = Vec::new();
            loop {
                match now(reader.read_len32(max)) {
                    Ok(Some(frame)) => results.push(frame),
                    Ok(None) => panic!("a cut stream does not end at a frame boundary"),
                    Err(err) => {
                        assert_eq!(err, FrameError::Cut);
                        break;
                    }
                }
            }
            assert_eq!(results[..], frames[..results.len()]);
        }
    }

    #[test]
    fn prop_lines_read_back_from_any_chunking_and_the_cap_holds() {
        let mut rng = SplitMix64(0x5eed_0006_2026_1210);
        for _ in 0..CASES {
            let max = 1 + rng.below(2048);
            let lines: Vec<Vec<u8>> = (0..1 + rng.below(5))
                .map(|_| {
                    let len = rng.below(max + 1);
                    rng.bytes(len)
                        .into_iter()
                        .map(|b| if b == b'\n' { b'x' } else { b })
                        .collect()
                })
                .collect();
            let stream: Vec<u8> = lines
                .iter()
                .flat_map(|l| l.iter().copied().chain([b'\n']))
                .collect();
            let mut reader = chunked(&mut rng, stream);
            for line in &lines {
                assert_eq!(now(reader.read_line(max)), Ok(Some(line.clone())));
            }
            assert_eq!(now(reader.read_line(max)), Ok(None));
            // A line longer than the cap is refused and never held whole.
            let long = vec![b'a'; max + 1 + rng.below(64)];
            let mut reader = chunked(&mut rng, long);
            assert!(matches!(now(reader.read_line(max)), Err(FrameError::TooLarge(n)) if n > max));
        }
    }
}
