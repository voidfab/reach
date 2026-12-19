#![no_main]
//! The voice rider's media, as a peer sends it: Opus packets in any order, with any
//! header, at any pace. The helper's uplink (`voice::bridge::Uplink`) and the client's jitter buffer
//! (`voice::jitter::Jitter`) each take a run of frames built from the input, and hand the bytes to the Opus decoder.
//! Nothing panics, whatever the packets hold, and every frame of audio handed on is exactly 20 ms.
//!
//! One record of the input is: kind, flags, epoch, how far the sequence number moves, how far the timestamp is off
//! its slot, how many milliseconds pass, the packet's length, then the packet.

use std::time::{Duration, Instant};

use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use reach_iroh::voice::bridge::Uplink;
use reach_iroh::voice::jitter::{Depths, Jitter};
use reach_iroh::voice::opus::FRAME;
use reach_iroh::voice::{Header, Kind, ServeStats, FRAME_SAMPLES};

/// The most frames one input feeds: a unit stays well inside libFuzzer's timeout.
const RECORDS_MAX: usize = 128;

struct Record {
    header: Header,
    packet: Bytes,
    after: Duration,
}

fn records(mut data: &[u8], kind: Kind) -> Vec<Record> {
    let mut out = Vec::new();
    let mut seq: u32 = 0;
    while out.len() < RECORDS_MAX {
        let [k, flags, epoch, step, skew, wait, len, rest @ ..] = data else {
            break;
        };
        let len = usize::from(*len).min(rest.len());
        let (packet, rest) = rest.split_at(len);
        data = rest;
        // Mostly forward by one, sometimes back or far ahead: reordering, repeats and gaps.
        seq = seq.wrapping_add(u32::from(*step % 8)).wrapping_sub(2);
        let far = if *step >= 250 { 1000 } else { 0 };
        let seq_now = seq.wrapping_add(far);
        out.push(Record {
            header: Header {
                // One record in sixteen carries another kind: each side ignores what is not its own.
                kind: match k % 16 {
                    0 => Kind::Reference,
                    1 if kind == Kind::Mic => Kind::Reply,
                    1 => Kind::Mic,
                    _ => kind,
                },
                flags: flags & 7,
                epoch: u16::from(*epoch % 4),
                seq: seq_now,
                media_ts: seq_now
                    .wrapping_mul(FRAME_SAMPLES)
                    .wrapping_add(u32::from(*skew % 4) * 120),
            },
            packet: Bytes::copy_from_slice(packet),
            after: Duration::from_millis(u64::from(*wait % 64)),
        });
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    let mut now = Instant::now();
    if pick % 2 == 0 {
        let Ok(mut uplink) = Uplink::new(ServeStats::default()) else {
            return;
        };
        if pick & 2 != 0 {
            uplink.expect_from(0);
        }
        for record in records(rest, Kind::Mic) {
            now += record.after;
            for pcm in uplink.on_deadline(now) {
                assert_eq!(pcm.len(), FRAME, "the uplink hands on 20 ms frames");
            }
            for pcm in uplink.push(&record.header, record.packet, now) {
                assert_eq!(pcm.len(), FRAME, "the uplink hands on 20 ms frames");
            }
        }
    } else {
        let depths = if pick & 2 != 0 {
            Depths::RELAYED
        } else {
            Depths::DIRECT
        };
        let Ok(mut jitter) = Jitter::new(depths) else {
            return;
        };
        let mut out = Vec::new();
        for record in records(rest, Kind::Reply) {
            now += record.after;
            jitter.poll(now, &mut out);
            jitter.push(&record.header, record.packet, now, &mut out);
            for released in out.drain(..) {
                assert_eq!(
                    released.pcm.len(),
                    FRAME,
                    "the jitter buffer releases 20 ms frames"
                );
            }
        }
        jitter.poll(now + Duration::from_secs(1), &mut out);
        for released in out.drain(..) {
            assert_eq!(
                released.pcm.len(),
                FRAME,
                "the jitter buffer releases 20 ms frames"
            );
        }
    }
});
