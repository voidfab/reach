//! The jitter buffer, driven by a synthetic clock (no sleeping): the jitter rule's start depth, the fill at the
//! deadline (FEC
//! first), the late frame that grows the depth, the epoch fence and flush, the last frame and the shrink rate.

use std::time::{Duration, Instant};

use bytes::Bytes;

use super::super::opus::{VoiceEncoder, FRAME};
use super::super::{Header, Kind, FLAG_LAST, FRAME_SAMPLES};
use super::{Depths, Jitter, Released};

const MS: Duration = Duration::from_millis(1);

/// Speech-like 20 ms frames (a voiced tone under a syllable envelope), encoded as the helper's reply encoder does.
fn packets(n: usize) -> Vec<Bytes> {
    let mut encoder = Box::new(VoiceEncoder::reply().unwrap());
    (0..n)
        .map(|i| {
            let pcm: Vec<i16> = (0..FRAME)
                .map(|j| {
                    let t = (i * FRAME + j) as f32 / 24_000.0;
                    let env = (std::f32::consts::PI * 4.0 * t).sin().abs();
                    ((std::f32::consts::TAU * 150.0 * t).sin() * env * 8_000.0) as i16
                })
                .collect();
            Bytes::from(encoder.encode(&pcm).unwrap().to_vec())
        })
        .collect()
}

fn reply(epoch: u16, slot: u32, flags: u8) -> Header {
    Header {
        kind: Kind::Reply,
        flags,
        epoch,
        seq: slot,
        media_ts: slot * FRAME_SAMPLES,
    }
}

fn slots(out: &[Released]) -> Vec<u32> {
    out.iter().map(|r| r.slot).collect()
}

#[test]
fn nothing_goes_out_before_the_start_depth_then_frames_go_as_they_come() {
    let p = packets(4);
    let mut j = Jitter::new(Depths::DIRECT).unwrap();
    let t0 = Instant::now();
    let mut out = Vec::new();
    for (k, packet) in p.iter().enumerate() {
        j.push(&reply(0, k as u32, 0), packet.clone(), t0, &mut out);
    }
    j.poll(t0 + 39 * MS, &mut out);
    assert!(out.is_empty(), "slot 0 is due 40 ms after it came");
    j.poll(t0 + 40 * MS, &mut out);
    assert_eq!(
        slots(&out),
        [0, 1, 2, 3],
        "early frames go at once, in order"
    );
    assert_eq!(j.counts().decoded, 4);
    assert_eq!(j.counts().depth_at_first_ms, 40);
    assert_eq!(Depths::for_via(Some("relay")), Depths::RELAYED);
    assert_eq!(Depths::for_via(Some("local")), Depths::DIRECT);
    assert_eq!(Depths::for_via(None).start_ms, 60);
}

#[test]
fn a_missing_slot_is_filled_at_its_deadline_from_the_next_frames_fec() {
    let p = packets(30);
    let mut j = Jitter::new(Depths::DIRECT).unwrap();
    let t0 = Instant::now();
    let mut out = Vec::new();
    for k in 0..30u32 {
        if k != 20 {
            j.push(
                &reply(0, k, 0),
                p[k as usize].clone(),
                t0 + 20 * MS * k,
                &mut out,
            );
        }
        j.poll(t0 + 20 * MS * k, &mut out);
    }
    // Slot 20 was due at 40 + 400 ms and slot 21 was here (t0 + 420 ms): rebuilt, not waited for longer.
    j.poll(t0 + 440 * MS, &mut out);
    assert!(slots(&out).contains(&20));
    let c = j.counts();
    assert_eq!(c.fec_recovered + c.concealed, 1, "{c:?}");
    assert_eq!(c.longest_fill_run, 1);
}

#[test]
fn a_late_frame_is_dropped_and_grows_the_depth_at_once_up_to_the_ceiling() {
    let p = packets(3);
    let mut j = Jitter::new(Depths::DIRECT).unwrap();
    let t0 = Instant::now();
    let mut out = Vec::new();
    j.push(&reply(0, 0, 0), p[0].clone(), t0, &mut out);
    j.poll(t0 + 90 * MS, &mut out);
    assert_eq!(
        slots(&out),
        [0, 1, 2],
        "slots 1 and 2 were filled at 60 and 80 ms"
    );
    j.push(&reply(0, 1, 0), p[1].clone(), t0 + 101 * MS, &mut out);
    assert_eq!(j.counts().late, 1);
    assert_eq!(j.depth_ms(), 60);
    for _ in 0..10 {
        j.push(&reply(0, 1, 0), p[1].clone(), t0 + 102 * MS, &mut out);
    }
    assert_eq!(
        j.depth_ms(),
        Depths::DIRECT.ceiling_ms,
        "never over 120 ms direct"
    );
    assert_eq!(slots(&out), [0, 1, 2], "a late frame is never played late");
}

#[test]
fn an_older_epoch_is_dropped_and_a_newer_one_flushes_the_tail_first() {
    let p = packets(6);
    let mut j = Jitter::new(Depths::RELAYED).unwrap();
    let t0 = Instant::now();
    let mut out = Vec::new();
    for k in [0u32, 1, 3] {
        j.push(&reply(4, k, 0), p[k as usize].clone(), t0, &mut out);
    }
    j.push(&reply(5, 0, 0), p[4].clone(), t0 + MS, &mut out);
    assert_eq!(
        out.iter().map(|r| (r.epoch, r.slot)).collect::<Vec<_>>(),
        [(4, 0), (4, 1), (4, 2), (4, 3)],
        "epoch 4's tail went out in order, its gap filled, before epoch 5 started"
    );
    j.push(&reply(4, 4, 0), p[5].clone(), t0 + 2 * MS, &mut out);
    assert_eq!(j.counts().stale, 1);
    let mut later = Vec::new();
    assert!(j.live());
    j.advance(3, t0 + 3 * MS, &mut later);
    assert_eq!(j.epoch(), Some(5), "advance never lowers the epoch");
    j.advance(6, t0 + 4 * MS, &mut later);
    assert_eq!(later.len(), 1, "epoch 5's one frame flushed on the reset");
    assert_eq!(j.epoch(), Some(6));
    assert!(
        !j.live(),
        "an announced epoch is not live before its first frame"
    );
}

#[test]
fn the_last_frame_ends_the_epoch_and_a_resend_is_a_duplicate() {
    let p = packets(3);
    let mut j = Jitter::new(Depths::DIRECT).unwrap();
    let t0 = Instant::now();
    let mut out = Vec::new();
    j.push(&reply(0, 0, 0), p[0].clone(), t0, &mut out);
    j.push(&reply(0, 0, 0), p[0].clone(), t0, &mut out);
    assert!(j.awaiting());
    j.push(&reply(0, 1, FLAG_LAST), p[1].clone(), t0, &mut out);
    assert!(
        j.live() && !j.awaiting(),
        "the last frame is here: nothing more to wait for"
    );
    j.poll(t0 + 40 * MS, &mut out);
    assert_eq!(slots(&out), [0, 1]);
    assert!(out[1].last && !j.live());
    assert_eq!(
        j.next_deadline(),
        None,
        "nothing after the last frame is waited for"
    );
    j.push(&reply(0, 2, 0), p[2].clone(), t0 + 50 * MS, &mut out);
    assert_eq!(j.counts().duplicate, 2);
}

#[test]
fn the_depth_shrinks_at_most_one_frame_per_second_on_a_filled_slot() {
    let p = packets(1);
    let mut j = Jitter::new(Depths::RELAYED).unwrap();
    let t0 = Instant::now();
    let mut out = Vec::new();
    j.push(&reply(0, 0, 0), p[0].clone(), t0, &mut out);
    // Nothing else arrives: every slot is filled at its deadline, the target is the floor's one frame plus no jitter.
    j.poll(t0 + 1_500 * MS, &mut out);
    assert_eq!(j.counts().shrank, 1, "one shrink in the first 1.5 s");
    assert_eq!(j.depth_ms(), 40);
    assert!(j.counts().longest_fill_run >= 20);
}

#[test]
fn a_chunk_that_is_due_fills_its_missing_frames_at_once() {
    let p = packets(6);
    let mut j = Jitter::new(Depths::RELAYED).unwrap();
    let t0 = Instant::now();
    let mut out = Vec::new();
    for k in [0u32, 1, 2, 3, 5] {
        j.push(&reply(0, k, 0), p[k as usize].clone(), t0, &mut out);
    }
    j.poll(t0 + 60 * MS, &mut out);
    assert_eq!(slots(&out), [0, 1, 2, 3], "slot 4 is not due until 140 ms");
    j.fill_through(5, t0 + 60 * MS, &mut out);
    assert_eq!(
        slots(&out),
        [0, 1, 2, 3, 4, 5],
        "the chunk's slot 4 is filled now"
    );
    let c = j.counts();
    assert_eq!(c.fec_recovered + c.concealed, 1, "{c:?}");
    assert_eq!(j.due_at(1), Some(t0 + 80 * MS));
}

#[test]
fn the_stall_watch_waits_only_while_frames_are_still_to_come() {
    let p = packets(4);
    let mut j = Jitter::new(Depths::DIRECT).unwrap();
    let t0 = Instant::now();
    let mut out = Vec::new();
    assert!(!j.awaiting(), "nothing has started");
    j.end_at(0, 3);
    j.push(&reply(0, 0, 0), p[0].clone(), t0, &mut out);
    assert!(j.awaiting(), "slots 1 to 3 are still to come");
    j.push(&reply(0, 2, 0), p[2].clone(), t0, &mut out);
    assert!(
        !j.awaiting(),
        "only the last frame is missing: a lost datagram, not a stall"
    );
    j.push(&reply(0, 3, 0), p[3].clone(), t0, &mut out);
    assert!(j.live() && !j.awaiting(), "the end slot is here");
}

/// Found by the fuzz target `reach_voice_media` (this crate's `fuzz` folder): one frame stamped far ahead, then a newer
/// epoch, made the flush fill every slot before it (a frame at the top of `media_ts` is 8.9 million slots, 8 GB of
/// silence). A hole of over a second is skipped, as the helper's uplink skips one; a hole of a second or less is
/// still filled.
#[test]
fn a_flush_skips_a_hole_of_over_a_second_and_still_fills_a_shorter_one() {
    let p = packets(6);
    let mut j = Jitter::new(Depths::DIRECT).unwrap();
    let t0 = Instant::now();
    let mut out = Vec::new();
    // Holes of 1 slot, 4,997 slots, exactly 50 slots and 51 slots.
    for (i, slot) in [0u32, 2, 5_000, 5_051, 5_103].into_iter().enumerate() {
        j.push(&reply(0, slot, 0), p[i].clone(), t0, &mut out);
    }
    j.push(&reply(1, 0, 0), p[5].clone(), t0 + MS, &mut out);
    let mut want = vec![0u32, 1, 2];
    want.extend(5_000..=5_051);
    want.push(5_103);
    assert_eq!(
        slots(&out),
        want,
        "the holes of 1 and of 50 slots are filled; the holes of 4,997 and of 51 are not"
    );
    let c = j.counts();
    assert_eq!((c.decoded, c.released), (5, 56), "{c:?}");
    assert_eq!(j.epoch(), Some(1));
}

/// The same hole met by the clock: an epoch whose first frame is stamped an hour in. Every slot before it is due at
/// once (the epoch's clock is its first arrival less its slot's offset), and none of them is filled.
#[test]
fn an_epoch_that_starts_far_in_is_played_from_its_first_frame() {
    let p = packets(2);
    let mut j = Jitter::new(Depths::DIRECT).unwrap();
    let t0 = Instant::now();
    let mut out = Vec::new();
    j.push(&reply(0, 180_000, 0), p[0].clone(), t0, &mut out);
    j.push(&reply(0, 180_001, 0), p[1].clone(), t0, &mut out);
    j.poll(t0 + 40 * MS, &mut out);
    // Where the host's clock cannot name a time an hour before `t0`, the epoch's clock is `t0` and nothing is due yet.
    assert!(
        slots(&out) == [180_000, 180_001] || out.is_empty(),
        "nothing before the first frame is filled: {} slots came out",
        out.len()
    );
    assert_eq!(j.counts().concealed, 0);
}
