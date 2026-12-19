//! Unit tests for `voice_bridge.rs`: the voice wire's pacing rule, the jitter rule's uplink gap wait and the reply
//! framer's epochs. The
//! audio is a generated tone, never a recording.

use super::*;

fn tone(frames: usize) -> Vec<i16> {
    (0..frames * FRAME)
        .map(|n| {
            let t = n as f32 / 24_000.0;
            // A gliding voice with a slow level swing, so SILK's VAD reads it as speech.
            let f0 = 140.0 + 30.0 * (std::f32::consts::TAU * 0.8 * t).sin();
            let phase = std::f32::consts::TAU * f0 * t;
            let voice: f32 = (1..=4).map(|h| (phase * h as f32).sin() / h as f32).sum();
            let level = 0.6 + 0.4 * (std::f32::consts::TAU * 3.0 * t).sin();
            (voice * level * 5_000.0) as i16
        })
        .collect()
}

fn packets(frames: usize) -> Vec<Bytes> {
    let pcm = tone(frames);
    let mut enc = VoiceEncoder::uplink().unwrap();
    pcm.as_chunks::<FRAME>()
        .0
        .iter()
        .map(|f| Bytes::copy_from_slice(enc.encode(f).unwrap()))
        .collect()
}

fn mic(epoch: u16, seq: u32) -> Header {
    Header {
        kind: Kind::Mic,
        flags: 0,
        epoch,
        seq,
        media_ts: seq.wrapping_mul(FRAME as u32),
    }
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

#[test]
fn pacing_prefills_200_ms_then_runs_at_1_25_times_and_never_400_ms_ahead() {
    // Frames 0..=10 (the first 200 ms and the frame that starts at 200 ms) go at once.
    for k in 0..=10 {
        assert_eq!(pace_offset(k), Duration::ZERO, "frame {k}");
    }
    // Then 1.25 times real time: frame 20 (400 ms of audio) is due 160 ms in.
    assert_eq!(pace_offset(20), ms(160));
    // 400 ms ahead is reached at 800 ms; from there real time, 400 ms ahead.
    assert_eq!(pace_offset(60), ms(800));
    assert_eq!(pace_offset(100), ms(1_600));
    for k in 0..500u64 {
        let ahead = Duration::from_millis(k * 20).saturating_sub(pace_offset(k));
        assert!(ahead <= AHEAD_MAX, "frame {k} is {ahead:?} ahead");
    }
}

#[test]
fn in_order_frames_go_through_at_once() {
    let stats = ServeStats::default();
    let mut up = Uplink::new(stats.clone()).unwrap();
    let now = Instant::now();
    for (seq, packet) in packets(10).into_iter().enumerate() {
        let out = up.push(&mic(0, seq as u32), packet, now);
        assert_eq!(out.len(), 1, "seq {seq} is forwarded the moment it arrives");
        assert_eq!(out[0].len(), FRAME);
        assert_eq!(up.deadline(), None, "no gap, no wait");
    }
    let counts = stats.counts();
    assert_eq!(
        (counts.up_frames, counts.fec_up, counts.concealed_up),
        (10, 0, 0)
    );
}

#[test]
fn a_gap_waits_one_frame_then_is_filled_and_what_follows_goes_on() {
    let stats = ServeStats::default();
    let mut up = Uplink::new(stats.clone()).unwrap();
    let p = packets(6);
    let t0 = Instant::now();
    for seq in 0..3u32 {
        assert_eq!(up.push(&mic(0, seq), p[seq as usize].clone(), t0).len(), 1);
    }
    // seq 3 is lost: seq 4 arrives and is held, the wait is at most one frame.
    let t4 = t0 + ms(20);
    assert!(up.push(&mic(0, 4), p[4].clone(), t4).is_empty());
    assert_eq!(up.deadline(), Some(t4 + GAP_WAIT));
    assert!(
        up.on_deadline(t4 + ms(19)).is_empty(),
        "not before the wait ends"
    );
    let out = up.on_deadline(t4 + GAP_WAIT);
    assert_eq!(out.len(), 2, "seq 3 filled, then seq 4");
    assert_eq!(up.deadline(), None);
    let counts = stats.counts();
    assert_eq!(counts.fec_up + counts.concealed_up, 1);
    assert_eq!(counts.up_frames, 5);
    // seq 3 arriving now is late: dropped, never played late.
    assert!(up.push(&mic(0, 3), p[3].clone(), t4 + ms(25)).is_empty());
    assert_eq!(stats.counts().late_up, 1);
    assert_eq!(up.push(&mic(0, 5), p[5].clone(), t4 + ms(30)).len(), 1);
}

/// A session's burst whose first frames never came shows as a gap at its head (the uplink
/// expects seq 0), and while the helper waits for the resend it asked for, the frames behind the gap are held, more
/// than HOLD_MAX of them, then go on in order once the head arrives.
#[test]
fn a_burst_whose_head_was_lost_waits_for_the_resend_and_keeps_its_order() {
    let stats = ServeStats::default();
    let mut up = Uplink::new(stats.clone()).unwrap();
    up.expect_from(0);
    let p = packets(100);
    let t0 = Instant::now();
    assert!(!up.resend_gap());
    // Frames 0..30 were lost; 30..100 arrive.
    for seq in 30..100u32 {
        assert!(up
            .push(&mic(0, seq), p[seq as usize].clone(), t0)
            .is_empty());
    }
    // 70 held, past HOLD_MAX: nothing was filled before the helper could ask.
    assert!(up.resend_gap(), "the first frames never came");
    assert_eq!(up.deadline(), Some(t0 + GAP_WAIT));
    up.wait_for_resend(t0 + crate::voice::order::RESEND_WAIT);
    assert!(!up.resend_gap(), "asked once");
    assert_eq!(up.deadline(), Some(t0 + crate::voice::order::RESEND_WAIT));
    assert!(
        up.on_deadline(t0 + GAP_WAIT).is_empty(),
        "no fill while the resend is awaited"
    );
    assert_eq!(up.next_seq(), Some(0));
    let mut out = 0;
    for seq in 0..30u32 {
        out += up
            .push(&mic(0, seq), p[seq as usize].clone(), t0 + ms(40))
            .len();
    }
    assert_eq!(
        out, 100,
        "the resent head, then the 70 held frames, in order"
    );
    assert_eq!(up.deadline(), None);
    let counts = stats.counts();
    assert_eq!(
        (counts.up_frames, counts.concealed_up, counts.late_up),
        (100, 0, 0)
    );
}

#[test]
fn a_head_gap_whose_resend_never_comes_resyncs_as_before() {
    let stats = ServeStats::default();
    let mut up = Uplink::new(stats.clone()).unwrap();
    up.expect_from(0);
    let p = packets(80);
    let t0 = Instant::now();
    for seq in 60..80u32 {
        up.push(&mic(0, seq), p[seq as usize].clone(), t0);
    }
    up.wait_for_resend(t0 + crate::voice::order::RESEND_WAIT);
    assert_eq!(
        up.on_deadline(t0 + crate::voice::order::RESEND_WAIT).len(),
        20,
        "60 missing: over FILL_MAX, resynced, not filled"
    );
    assert_eq!(up.next_seq(), Some(80));
}

#[test]
fn a_hole_over_fill_max_after_the_head_is_resent_not_skipped() {
    let stats = ServeStats::default();
    let mut up = Uplink::new(stats.clone()).unwrap();
    up.expect_from(0);
    let p = packets(130);
    let t0 = Instant::now();
    for seq in 0..20u32 {
        assert_eq!(up.push(&mic(0, seq), p[seq as usize].clone(), t0).len(), 1);
    }
    // 20..71 lost (51 frames, over FILL_MAX); the other 59 arrive and are held, past HOLD_MAX's resync.
    for seq in 71..130u32 {
        assert!(up
            .push(&mic(0, seq), p[seq as usize].clone(), t0)
            .is_empty());
    }
    assert!(up.resend_gap());
    up.wait_for_resend(t0 + crate::voice::order::RESEND_WAIT);
    let mut out = 0;
    for seq in 20..71u32 {
        out += up
            .push(&mic(0, seq), p[seq as usize].clone(), t0 + ms(40))
            .len();
    }
    assert_eq!(out, 110, "the resent hole, then the held 59");
    assert_eq!(stats.counts().concealed_up, 0);
}

#[test]
fn a_gap_after_the_head_is_m4s_and_never_a_head_gap() {
    let stats = ServeStats::default();
    let mut up = Uplink::new(stats.clone()).unwrap();
    up.expect_from(0);
    let p = packets(4);
    let t0 = Instant::now();
    assert_eq!(up.push(&mic(0, 0), p[0].clone(), t0).len(), 1);
    assert!(up.push(&mic(0, 2), p[2].clone(), t0).is_empty());
    assert!(!up.resend_gap());
    assert_eq!(up.deadline(), Some(t0 + GAP_WAIT));
}

#[test]
fn a_reordered_frame_inside_the_wait_fills_its_own_slot() {
    let stats = ServeStats::default();
    let mut up = Uplink::new(stats.clone()).unwrap();
    let p = packets(4);
    let t0 = Instant::now();
    assert_eq!(up.push(&mic(0, 0), p[0].clone(), t0).len(), 1);
    assert!(up.push(&mic(0, 2), p[2].clone(), t0).is_empty());
    let out = up.push(&mic(0, 1), p[1].clone(), t0 + ms(5));
    assert_eq!(out.len(), 2, "seq 1 then the held seq 2");
    assert_eq!(up.deadline(), None);
    let counts = stats.counts();
    assert_eq!(counts.fec_up + counts.concealed_up, 0);
    assert_eq!(counts.up_frames, 3);
}

#[test]
fn a_lost_frame_is_rebuilt_from_the_next_frames_fec() {
    let stats = ServeStats::default();
    let mut up = Uplink::new(stats.clone()).unwrap();
    let p = packets(50);
    // The first packet past the encoder's warm-up that carries FEC for the frame before it.
    let with_fec = (5..p.len())
        .find(|i| carries_fec(&p[*i]))
        .expect("the voice is voiced: SILK codes LBRR");
    let lost = with_fec - 1;
    let t0 = Instant::now();
    for (seq, packet) in p.iter().enumerate().take(lost) {
        up.push(&mic(0, seq as u32), packet.clone(), t0);
    }
    up.push(&mic(0, with_fec as u32), p[with_fec].clone(), t0);
    assert_eq!(up.on_deadline(t0 + GAP_WAIT).len(), 2);
    assert_eq!(stats.counts().fec_up, 1);
    assert_eq!(stats.counts().concealed_up, 0);
}

#[test]
fn a_stale_mic_frame_is_dropped_and_is_no_gap() {
    let stats = ServeStats::default();
    let mut up = Uplink::new(stats.clone()).unwrap();
    let p = packets(9);
    let t0 = Instant::now();
    for seq in 0..3u32 {
        assert_eq!(up.push(&mic(3, seq), p[seq as usize].clone(), t0).len(), 1);
    }
    for seq in 3..6u32 {
        assert!(up
            .push(&mic(2, seq), p[seq as usize].clone(), t0)
            .is_empty());
    }
    assert_eq!(
        up.deadline(),
        None,
        "a stale slot is consumed, not waited for"
    );
    for seq in 6..9u32 {
        assert_eq!(up.push(&mic(3, seq), p[seq as usize].clone(), t0).len(), 1);
    }
    let counts = stats.counts();
    assert_eq!(counts.stale, 3);
    assert_eq!(counts.up_frames, 6);
    assert_eq!(counts.fec_up + counts.concealed_up, 0);
}

#[test]
fn a_newer_mic_epoch_starts_clean_without_filling_the_older_one() {
    let stats = ServeStats::default();
    let mut up = Uplink::new(stats.clone()).unwrap();
    let p = packets(8);
    let t0 = Instant::now();
    up.push(&mic(0, 0), p[0].clone(), t0);
    assert!(
        up.push(&mic(0, 2), p[2].clone(), t0).is_empty(),
        "seq 1 is a gap"
    );
    // A barge-in bumps the mic epoch: the older epoch's gap and held frame are dropped.
    assert_eq!(up.push(&mic(1, 5), p[5].clone(), t0).len(), 1);
    assert_eq!(up.deadline(), None);
    assert_eq!(up.push(&mic(1, 6), p[6].clone(), t0).len(), 1);
    assert_eq!(stats.counts().concealed_up + stats.counts().fec_up, 0);
}

#[test]
fn a_long_hole_resyncs_without_filling_a_second_of_audio() {
    let stats = ServeStats::default();
    let mut up = Uplink::new(stats.clone()).unwrap();
    let p = packets(2);
    let t0 = Instant::now();
    up.push(&mic(0, 0), p[0].clone(), t0);
    up.push(&mic(0, FILL_MAX + 2), p[1].clone(), t0);
    assert_eq!(
        up.on_deadline(t0 + GAP_WAIT).len(),
        1,
        "no fill past FILL_MAX"
    );
    assert_eq!(stats.counts().concealed_up, 0);
}

fn chunk(samples: usize) -> String {
    format!(
        r#"{{"type":"audio_chunk","turn_id":"t","index":"0","byte_len":{},"sample_rate_hz":24000,"channels":1}}"#,
        samples * 2
    )
}

fn bytes_of(pcm: &[i16]) -> Vec<u8> {
    pcm.iter().flat_map(|s| s.to_le_bytes()).collect()
}

#[test]
fn reply_audio_is_cut_into_20_ms_frames_and_the_end_carries_the_lookahead_out() {
    let stats = ServeStats::default();
    let mut down = Downlink::new(0, stats.clone()).unwrap();
    let now = Instant::now();
    // 2.5 frames, then 1 more: three whole frames and half a frame of residual.
    let pcm = tone(4);
    down.on_text(&chunk(1_200), now);
    down.on_binary(&bytes_of(&pcm[..1_200]), now);
    down.on_text(&chunk(600), now);
    down.on_binary(&bytes_of(&pcm[1_200..1_800]), now);
    assert_eq!(down.queued(), 3);
    down.on_text(
        r#"{"type":"turn_audio_completed","turn_id":"t","asked_question":false}"#,
        now,
    );
    let frames = down.due(now);
    assert_eq!(
        frames.len(),
        5,
        "3 whole, the padded half, the lookahead flush"
    );
    for (i, (h, packet)) in frames.iter().enumerate() {
        assert_eq!(h.kind, Kind::Reply);
        assert_eq!(h.epoch, 0);
        assert_eq!(h.seq, i as u32);
        assert_eq!(h.media_ts, i as u32 * FRAME as u32);
        assert!(!packet.is_empty());
    }
    assert!(frames[4].0.flags & FLAG_LAST != 0);
    assert!(frames[..4].iter().all(|(h, _)| h.flags & FLAG_LAST == 0));
    // A second completion with nothing new adds nothing.
    down.on_text(r#"{"type":"turn_completed","turn_id":"t"}"#, now);
    assert_eq!(down.queued(), 0);
}

/// A backlog of due frames leaves one encoded frame at a time, so the session sends the first
/// before the rest are encoded (a debug build's 5-9 ms encodes once held a whole backlog's datagrams back).
#[test]
fn a_due_backlog_is_encoded_one_frame_at_a_time() {
    let stats = ServeStats::default();
    let mut down = Downlink::new(0, stats.clone()).unwrap();
    let t0 = Instant::now();
    let pcm = tone(100);
    down.on_text(&chunk(pcm.len()), t0);
    down.on_binary(&bytes_of(&pcm), t0);
    let late = t0 + ms(2_000);
    let first = down.next_frame(late).expect("a frame is due");
    assert_eq!(first.0.seq, 0);
    assert_eq!(down.queued(), 99, "the rest wait, not yet encoded");
    let encoded_once = stats.counts().encode_ns;
    assert!(encoded_once > 0);
    let second = down.next_frame(late).expect("the next is due");
    assert_eq!(second.0.seq, 1);
    assert!(stats.counts().encode_ns > encoded_once);
    assert_eq!(down.due(late).len(), 98, "due() still drains what is due");
    assert!(down.next_frame(late).is_none());
}

#[test]
fn audio_reset_drops_every_queued_frame_and_bumps_the_epoch() {
    let stats = ServeStats::default();
    let mut down = Downlink::new(0, stats.clone()).unwrap();
    let t0 = Instant::now();
    // 2 s of reply at once: the prefill is due now, the rest paced.
    let pcm = tone(100);
    down.on_text(&chunk(pcm.len()), t0);
    down.on_binary(&bytes_of(&pcm), t0);
    assert_eq!(
        down.due(t0).len(),
        11,
        "the first 200 ms and the frame at 200 ms"
    );
    assert_eq!(down.due(t0 + ms(160)).len(), 10, "1.25 times real time");
    down.on_text(
        r#"{"type":"audio_reset","reason":"barge_in"}"#,
        t0 + ms(170),
    );
    assert_eq!(down.queued(), 0);
    assert_eq!(down.epoch(), 1);
    assert_eq!(stats.counts().dropped_down, 79);
    // The next reply starts its own epoch's clock and media_ts.
    let t1 = t0 + ms(200);
    down.on_text(&chunk(FRAME), t1);
    down.on_binary(&bytes_of(&pcm[..FRAME]), t1);
    let next = down.due(t1);
    assert_eq!(next.len(), 1);
    assert_eq!((next[0].0.epoch, next[0].0.media_ts), (1, 0));
    assert_eq!(next[0].0.seq, 100, "seq never resets within a connection");
}

#[test]
fn turn_started_bumps_the_epoch_after_the_older_tail_is_queued() {
    let stats = ServeStats::default();
    let mut down = Downlink::new(0, stats.clone()).unwrap();
    let t0 = Instant::now();
    let pcm = tone(2);
    down.on_text(&chunk(700), t0);
    down.on_binary(&bytes_of(&pcm[..700]), t0);
    down.on_text(r#"{"type":"turn_started","turn_id":"t-2"}"#, t0);
    assert_eq!(down.epoch(), 1);
    down.on_text(&chunk(FRAME), t0);
    down.on_binary(&bytes_of(&pcm[..FRAME]), t0);
    let epochs: Vec<u16> = down.due(t0).iter().map(|(h, _)| h.epoch).collect();
    assert_eq!(
        epochs,
        [0, 0, 0, 1],
        "the older tail (whole, padded, flush) goes first"
    );
}

#[test]
fn audio_the_bridge_cannot_carry_is_counted_not_sent() {
    let stats = ServeStats::default();
    let mut down = Downlink::new(0, stats.clone()).unwrap();
    let now = Instant::now();
    down.on_binary(&[0u8; 960], now);
    down.on_text(
        r#"{"type":"audio_chunk","turn_id":"t","index":"0","byte_len":882,"sample_rate_hz":22050,"channels":1}"#,
        now,
    );
    down.on_binary(&[0u8; 882], now);
    down.on_text(&chunk(480), now);
    down.on_binary(&[0u8; 100], now);
    assert_eq!(stats.counts().unbridged, 3);
    assert_eq!(down.queued(), 0);
}

#[test]
fn text_completion_does_not_end_reply_audio() {
    let mut down = Downlink::new(0, ServeStats::default()).unwrap();
    let now = Instant::now();
    let pcm = tone(4);
    down.on_text(&chunk(700), now);
    down.on_binary(&bytes_of(&pcm[..700]), now);
    down.on_text(r#"{"type":"turn_completed","turn_id":"t"}"#, now);
    let mut frames = down.due(now + ms(100));
    assert!(
        frames
            .iter()
            .all(|(header, _)| header.flags & FLAG_LAST == 0),
        "text completion must not terminate an epoch while TTS still has audio"
    );
    assert_eq!(
        frames.len(),
        1,
        "keep the partial PCM frame for later audio"
    );

    down.on_text(&chunk(740), now + ms(100));
    down.on_binary(&bytes_of(&pcm[700..1_440]), now + ms(100));
    down.on_text(
        r#"{"type":"turn_audio_completed","turn_id":"t","asked_question":false}"#,
        now + ms(100),
    );
    frames.extend(down.due(now + ms(200)));
    assert_eq!(frames.len(), 4, "three PCM frames and one lookahead flush");
    assert!(frames[..3]
        .iter()
        .all(|(header, _)| header.flags & FLAG_LAST == 0));
    assert!(frames[3].0.flags & FLAG_LAST != 0);
}

/// The hole in front of the frames the uplink holds is the range a resend ask names, and the
/// session's own counts (the helper's `ended` line) say what the burst cost.
#[test]
fn the_hole_in_front_of_held_frames_is_the_range_a_resend_names_and_the_counts_say_what_it_cost() {
    let stats = ServeStats::default();
    let mut up = Uplink::new(stats.clone()).unwrap();
    up.expect_from(0);
    let p = packets(40);
    let t0 = Instant::now();
    assert_eq!(up.hole(), None, "nothing held");
    for seq in 30..40u32 {
        up.push(&mic(0, seq), p[seq as usize].clone(), t0);
    }
    assert_eq!(
        up.hole(),
        Some((0, 30)),
        "frames 0 to 30 are the hole, the 10 held are not asked for"
    );
    assert_eq!(
        up.held_through(),
        Some(40),
        "a mark naming frames past 40 has a tail the range would not cover"
    );
    for seq in 0..30u32 {
        up.push(&mic(0, seq), p[seq as usize].clone(), t0 + ms(40));
    }
    assert_eq!(up.hole(), None, "filled");
    assert_eq!(up.held_through(), None);
    // A copy of a frame already handed on is late, and counted as such.
    up.push(&mic(0, 35), p[35].clone(), t0 + ms(50));
    assert_eq!(
        up.mic,
        MicCounts {
            fresh: 41,
            late_up: 1,
            ..MicCounts::default()
        }
    );
    // The same counts go to the shared stats.
    assert_eq!(stats.counts().fresh, 41);
    assert_eq!(stats.counts().late_up, 1);
}

#[test]
fn a_session_that_concealed_frames_says_so_in_its_ended_line_fields() {
    let stats = ServeStats::default();
    let mut up = Uplink::new(stats.clone()).unwrap();
    let p = packets(6);
    let t0 = Instant::now();
    for seq in [0u32, 1, 2, 4, 5] {
        up.push(&mic(0, seq), p[seq as usize].clone(), t0);
    }
    up.on_deadline(t0 + GAP_WAIT);
    up.mic.stream_up = 3;
    up.mic.switched_up = 1;
    up.mic.resends = 1;
    let fields = up.mic.fields();
    let named: Vec<(&str, u64)> = fields
        .iter()
        .map(|(name, value)| match value {
            crate::helper_log::Value::Number(n) => (*name, *n),
            crate::helper_log::Value::Word(_) => (*name, u64::MAX),
        })
        .collect();
    assert_eq!(
        named,
        [
            ("fresh", 5),
            ("concealed_up", up.mic.concealed_up),
            ("late_up", 0),
            ("stream_up", 3),
            ("switched_up", 1),
            ("resends", 1),
        ]
    );
    assert_eq!(
        up.mic.concealed_up + up.mic.late_up + stats.counts().fec_up,
        1,
        "seq 3 was rebuilt from FEC or concealed"
    );
}
