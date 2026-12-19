//! The relay pieces that need no network: the injected loss rate, the `audio_chunk` reader, the end-of-reply slot
//! and the trace rows' words.

use super::super::jitter::JitterCounts;
use super::super::{Dir, Media};
use super::{frame_kind, media_mode_row, Chunker, Inject, RelayReport, ReplyStart, Switch};

fn losing(seed: u64, loss_pct: f64) -> Inject {
    Inject {
        loss_pct,
        seed,
        ..Inject::default()
    }
}

#[test]
fn the_injected_loss_is_seeded_and_near_its_rate() {
    let inject = losing(7, 2.0);
    for dir in [Dir::Up, Dir::Down] {
        let dropped = (0..10_000).filter(|seq| inject.drops(dir, *seq)).count();
        assert!((150..=250).contains(&dropped), "{dropped} of 10000 at 2 %");
    }
    assert!(
        !(0..1_000).any(|seq| losing(7, 0.0).drops(Dir::Up, seq)),
        "0 % never drops"
    );
    assert!(
        (0..1_000).all(|seq| losing(7, 100.0).drops(Dir::Down, seq)),
        "100 % always does"
    );
}

/// Which frames are lost is settled by the seed, the direction and the frame's number alone, so it
/// is the same whatever order the two directions are asked in (one running coin made it depend on that order).
#[test]
fn the_frames_lost_do_not_depend_on_how_the_two_directions_interleave() {
    let inject = losing(0x5eed_0001, 2.0);
    let lost = |dir| -> Vec<u32> { (0..2_000).filter(|seq| inject.drops(dir, *seq)).collect() };
    let (up, down) = (lost(Dir::Up), lost(Dir::Down));
    // Asked again backwards, the reply before the mic and the mic twice over.
    let (mut up_again, mut down_again) = (Vec::new(), Vec::new());
    for seq in (0..2_000u32).rev() {
        if inject.drops(Dir::Down, seq) {
            down_again.push(seq);
        }
        let asked = [inject.drops(Dir::Up, seq), inject.drops(Dir::Up, seq)];
        assert_eq!(asked[0], asked[1], "frame {seq}");
        if asked[0] {
            up_again.push(seq);
        }
    }
    up_again.reverse();
    down_again.reverse();
    assert_eq!((&up_again, &down_again), (&up, &down));
    assert_ne!(up, down, "each direction loses its own frames");
    let other = losing(0x5eed_0000, 2.0);
    let other_up: Vec<u32> = (0..2_000)
        .filter(|seq| other.drops(Dir::Up, *seq))
        .collect();
    assert_ne!(up, other_up, "and each seed its own");
    // The lossy runs' seeds (tests/voice_relay.rs): each loses mic frames inside the 1 s utterance (50 frames)
    // and reply frames inside the 3 s reply (150), and never two reply frames in a row, which one frame's FEC
    // could not rebuild.
    for seed in [0x5eed_0000u64, 0x5eed_0001] {
        let run = losing(seed, 2.0);
        assert!((0..50).any(|seq| run.drops(Dir::Up, seq)), "{seed:#x} up");
        let down: Vec<u32> = (0..150).filter(|seq| run.drops(Dir::Down, *seq)).collect();
        assert!(!down.is_empty(), "{seed:#x} down");
        assert!(
            down.windows(2).all(|pair| pair[1] - pair[0] > 1),
            "{seed:#x}: {down:?}"
        );
    }
}

#[test]
fn an_audio_chunk_is_read_only_at_24_khz_mono() {
    let ok = r#"{"type":"audio_chunk","byte_len":4800,"sample_rate_hz":24000,"channels":1}"#;
    assert_eq!(frame_kind(ok), (Some("audio_chunk".into()), Some(2_400)));
    let other = r#"{"type":"audio_chunk","byte_len":4800,"sample_rate_hz":16000,"channels":1}"#;
    assert_eq!(frame_kind(other).1, None);
    assert_eq!(frame_kind("not json"), (None, None));
}

#[test]
fn the_reply_ends_on_the_frame_after_the_padded_partial_one() {
    let mut chunker = Chunker::new(0);
    assert_eq!(
        chunker.end_slot(),
        None,
        "an epoch without audio sends no frame"
    );
    chunker.offset = 960;
    assert_eq!(
        chunker.end_slot(),
        Some(2),
        "two whole frames, then the lookahead frame"
    );
    chunker.offset = 1_000;
    assert_eq!(
        chunker.end_slot(),
        Some(3),
        "a padded third frame, then the lookahead frame"
    );
    chunker.bump();
    assert_eq!((chunker.epoch, chunker.offset), (1, 0));
}

#[test]
fn text_completion_does_not_end_reply_audio() {
    use std::time::{Duration, Instant};

    use bytes::Bytes;

    use super::super::jitter::{Depths, Jitter};
    use super::super::opus::{VoiceEncoder, FRAME};
    use super::super::{Header, Kind, FLAG_LAST};
    use super::on_control;

    let mut chunker = Chunker::new(0);
    let mut jitter = Jitter::new(Depths::DIRECT).unwrap();
    let mut released = Vec::new();
    let mut report = RelayReport::new(Some("direct"), Media::Datagram);
    let audio = |samples| {
        format!(
            r#"{{"type":"audio_chunk","byte_len":{},"sample_rate_hz":24000,"channels":1}}"#,
            samples * 2
        )
    };
    on_control(
        audio(2 * FRAME),
        &mut chunker,
        &mut jitter,
        &mut released,
        &mut report,
    );
    on_control(
        r#"{"type":"turn_completed","turn_id":"t"}"#.into(),
        &mut chunker,
        &mut jitter,
        &mut released,
        &mut report,
    );
    on_control(
        audio(4 * FRAME),
        &mut chunker,
        &mut jitter,
        &mut released,
        &mut report,
    );

    let now = Instant::now();
    let mut encoder = Box::new(VoiceEncoder::reply().unwrap());
    for seq in 0..6 {
        let header = Header {
            kind: Kind::Reply,
            flags: 0,
            epoch: 0,
            seq,
            media_ts: seq * FRAME as u32,
        };
        let packet = Bytes::from(encoder.encode(&vec![4_000; FRAME]).unwrap().to_vec());
        jitter.push(&header, packet, now, &mut released);
    }
    jitter.poll(now + Duration::from_millis(40), &mut released);
    assert_eq!(
        jitter.counts().decoded,
        6,
        "PCM after text completion must still decode"
    );
    assert!(
        !jitter.finished(),
        "only audio completion can end the reply epoch"
    );

    on_control(
        r#"{"type":"turn_audio_completed","turn_id":"t"}"#.into(),
        &mut chunker,
        &mut jitter,
        &mut released,
        &mut report,
    );
    let tail = Header {
        kind: Kind::Reply,
        flags: FLAG_LAST,
        epoch: 0,
        seq: 6,
        media_ts: 6 * FRAME as u32,
    };
    let packet = Bytes::from(encoder.encode(&vec![0; FRAME]).unwrap().to_vec());
    jitter.push(
        &tail,
        packet,
        now + Duration::from_millis(40),
        &mut released,
    );
    jitter.poll(now + Duration::from_millis(160), &mut released);
    assert!(jitter.finished());
    assert_eq!(
        jitter.counts().decoded,
        7,
        "the real final frame flushes the reply"
    );
}

#[test]
fn the_trace_rows_carry_closed_words_and_counts_only() {
    let mut report = RelayReport::new(Some("relay"), Media::Datagram);
    report.jitter = JitterCounts {
        released: 200,
        fec_recovered: 3,
        concealed: 1,
        late: 2,
        depth_ms: 80,
        depth_at_first_ms: 60,
        ..JitterCounts::default()
    };
    let switch = Switch {
        dir: Dir::Down,
        to: Media::Stream,
    };
    report.switches.push(switch);
    report.down_mode = Media::Stream;
    assert_eq!(
        report.voice_media_row(),
        "voice_media route=iroh via=relay frame_ms=20 mode=stream loss_pct=2 late_pct=1 fec_recovered=3 \
         concealed=1 depth_ms=80 first_depth_ms=60 switches=1"
    );
    assert_eq!(media_mode_row(switch), "media_mode dir=down to=stream");
}

/// The reply start row carries closed numbers and reads back; the start depth counts the lost first slots.
#[test]
fn a_reply_start_row_reads_back_and_says_whether_the_start_depth_held() {
    let start = ReplyStart {
        epoch: 3,
        depth_ms: 60,
        first_slot: 0,
        held_us: 61_250,
    };
    assert_eq!(
        start.row(),
        "reply_start epoch=3 depth_ms=60 first_slot=0 held_us=61250"
    );
    assert_eq!(ReplyStart::parse(&start.row()), Some(start));
    assert!(start.honored());
    let early = ReplyStart {
        held_us: 11,
        ..start
    };
    assert!(
        !early.honored(),
        "a first chunk sent on arrival skips the depth"
    );
    let lost_first = ReplyStart {
        first_slot: 2,
        held_us: 20_000,
        ..start
    };
    assert!(
        lost_first.honored(),
        "slot 0 was due two frames before the first arrival"
    );
    assert_eq!(ReplyStart::parse("media_mode dir=down to=stream"), None);
    assert_eq!(ReplyStart::parse("reply_start epoch=1 depth_ms=40"), None);
}
