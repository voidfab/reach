//! Unit tests for `voice.rs`: the 12-byte header, the hello and its answer, and the epoch fence.

use super::*;

fn header(kind: Kind, epoch: u16, seq: u32) -> Header {
    Header {
        kind,
        flags: 0,
        epoch,
        seq,
        media_ts: seq.wrapping_mul(FRAME_SAMPLES),
    }
}

#[test]
fn the_header_is_twelve_big_endian_bytes() {
    let h = Header {
        kind: Kind::Reply,
        flags: FLAG_LAST | FLAG_FEC,
        epoch: 0x0102,
        seq: 0x0304_0506,
        media_ts: 0x0708_090a,
    };
    assert_eq!(
        h.encode(),
        [3, 3, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
        "kind, flags, epoch, seq, media_ts"
    );
    assert_eq!(Header::decode(&h.encode()).unwrap(), h);
    assert_eq!(FRAME_SAMPLES, 480);
}

#[test]
fn a_frame_is_a_header_and_one_packet() {
    let h = header(Kind::Mic, 7, 42);
    let frame = encode_frame(&h, &[9u8; 80]).unwrap();
    assert_eq!(frame.len(), HEADER_LEN + 80);
    let (back, packet) = decode_frame(&frame).unwrap();
    assert_eq!(back, h);
    assert_eq!(packet.as_ref(), &[9u8; 80]);
    assert_eq!(encode_frame(&h, &[]), Err(FrameError::Short));
    assert_eq!(
        encode_frame(&h, &vec![0; MAX_PACKET + 1]),
        Err(FrameError::TooLarge(MAX_PACKET + 1))
    );
    assert!(encode_frame(&h, &vec![0; MAX_PACKET]).is_ok());
}

#[test]
fn a_datagram_that_is_not_a_frame_is_refused() {
    let good = header(Kind::Mic, 0, 0).encode();
    assert_eq!(
        decode_frame(&Bytes::copy_from_slice(&good[..11])),
        Err(FrameError::Short)
    );
    assert_eq!(
        decode_frame(&Bytes::copy_from_slice(&good)),
        Err(FrameError::Short),
        "a header alone carries no packet"
    );
    for (byte, err) in [(0u8, FrameError::Kind(0)), (4, FrameError::Kind(4))] {
        let mut bad = good.to_vec();
        bad[0] = byte;
        bad.push(1);
        assert_eq!(decode_frame(&Bytes::from(bad)), Err(err));
    }
    let mut bad = good.to_vec();
    bad[1] = 0x08;
    bad.push(1);
    assert_eq!(
        decode_frame(&Bytes::from(bad)),
        Err(FrameError::Flags(0x08))
    );
}

#[test]
fn epochs_compare_across_the_wrap() {
    assert!(epoch_after(1, 0));
    assert!(!epoch_after(0, 1));
    assert!(!epoch_after(5, 5));
    assert!(epoch_after(0, u16::MAX), "0 follows 65535");
    assert!(epoch_after(3, u16::MAX - 2));
    assert!(!epoch_after(u16::MAX, 0));
}

#[test]
fn the_fence_drops_an_older_epoch_and_follows_a_newer_one() {
    let mut fence = Fence::default();
    assert_eq!(fence.admit(&header(Kind::Reply, 4, 0)), Verdict::Fresh);
    assert_eq!(fence.admit(&header(Kind::Reply, 3, 1)), Verdict::Stale);
    // The first frame of a new epoch may beat the control frame that announces it.
    assert_eq!(fence.admit(&header(Kind::Reply, 5, 2)), Verdict::Fresh);
    assert_eq!(fence.epoch(Kind::Reply), Some(5));
    assert_eq!(fence.admit(&header(Kind::Reply, 4, 3)), Verdict::Stale);
    // An audio_reset raises the fence before any frame of the new epoch arrives; it never lowers it.
    fence.advance(Kind::Reply, 6);
    fence.advance(Kind::Reply, 2);
    assert_eq!(fence.epoch(Kind::Reply), Some(6));
    assert_eq!(fence.admit(&header(Kind::Reply, 5, 4)), Verdict::Stale);
    // Each kind keeps its own epoch.
    assert_eq!(fence.admit(&header(Kind::Mic, 0, 0)), Verdict::Fresh);
    assert_eq!(fence.counts().stale, 3);
    assert_eq!(fence.counts().fresh, 3);
}

#[test]
fn the_fence_counts_holes_and_reordering() {
    let mut fence = Fence::default();
    for seq in [0, 1, 3, 4, 2, 7] {
        assert_eq!(fence.admit(&header(Kind::Mic, 0, seq)), Verdict::Fresh);
    }
    let counts = fence.counts();
    assert_eq!(counts.fresh, 6);
    assert_eq!(counts.reordered, 1, "seq 2 came after 4");
    assert_eq!(counts.lost, 2, "5 and 6 never came; 2's hole was filled");
    // seq never resets within a connection, but it wraps.
    let mut wrap = Fence::default();
    wrap.admit(&header(Kind::Mic, 0, u32::MAX));
    wrap.admit(&header(Kind::Mic, 0, 0));
    assert_eq!(wrap.counts().lost, 0);
    assert_eq!(wrap.counts().reordered, 0);
}

#[test]
fn a_good_hello_is_accepted_at_20_ms_with_datagrams() {
    let hello = serde_json::to_vec(&Hello::default()).unwrap();
    let Answer::Accept(accept) = answer(&hello, Some(1200)) else {
        panic!("refused");
    };
    assert_eq!(accept.codec, "opus");
    assert_eq!(accept.frame_ms, 20);
    assert_eq!((accept.uplink_kbps, accept.reply_kbps), (24, 32));
    assert!(accept.fec);
    assert_eq!(accept.media, Media::Datagram);
    let json = String::from_utf8(Answer::Accept(accept.clone()).to_json()).unwrap();
    assert_eq!(
        json,
        r#"{"v":1,"codec":"opus","frame_ms":20,"uplink_kbps":24,"reply_kbps":32,"fec":true,"epoch":0,"media":"datagram"}"#
    );
    assert_eq!(
        Answer::parse(json.as_bytes()).unwrap(),
        Answer::Accept(accept)
    );
}

#[test]
fn a_connection_without_datagrams_is_accepted_in_stream_mode() {
    let hello = serde_json::to_vec(&Hello::default()).unwrap();
    for max in [None, Some(MIN_DATAGRAM - 1)] {
        let Answer::Accept(accept) = answer(&hello, max) else {
            panic!("refused");
        };
        assert_eq!(accept.media, Media::Stream, "{max:?}");
    }
}

#[test]
fn a_hello_is_refused_with_its_word() {
    let no_opus = Hello {
        codecs: vec!["pcm16".into()],
        ..Hello::default()
    };
    let stereo = Hello {
        channels: 2,
        ..Hello::default()
    };
    let only_10 = Hello {
        frame_ms: vec![10],
        ..Hello::default()
    };
    let cases: [(Vec<u8>, &str); 6] = [
        (serde_json::to_vec(&no_opus).unwrap(), "audio-codec"),
        (serde_json::to_vec(&stereo).unwrap(), "audio-codec"),
        (serde_json::to_vec(&only_10).unwrap(), "frame"),
        (br#"{"v":2,"codecs":["opus"]}"#.to_vec(), "version"),
        (br#"{"v":1}"#.to_vec(), "hello"),
        (b"not json".to_vec(), "hello"),
    ];
    for (hello, word) in cases {
        let refused = answer(&hello, Some(1200));
        assert_eq!(refused, Answer::Refuse(word.to_string()));
        let json = refused.to_json();
        assert_eq!(
            String::from_utf8(json.clone()).unwrap(),
            format!(r#"{{"v":1,"refuse":"{word}"}}"#)
        );
        assert_eq!(Answer::parse(&json).unwrap(), refused);
    }
    assert!(Answer::parse(br#"{"v":2,"refuse":"frame"}"#).is_err());
}

/// Protocol v5's `start_session` carries a top-level `voice` (the TTS voice, or null), and the
/// Client Core and the satellite always send it. A frame with a top-level `type` is protocol v5 (the voice layer's own
/// frames never carry `type`), so it is carried, never taken for an unknown voice-layer frame and dropped.
#[test]
fn a_session_frame_naming_a_voice_is_carried_not_taken_for_the_voice_layer() {
    let frames: [&[u8]; 4] = [
        br#"{"type":"start_session","interaction_mode":"voice","voice":null}"#,
        br#"{"type":"start_session","agent":"fox","voice":"ryan","model":null}"#,
        br#"{"voice":"ryan","type":"start_session"}"#,
        br#"{"type":"session_started","session_id":"s-1","voice":"ryan"}"#,
    ];
    for frame in frames {
        assert_eq!(
            classify(frame),
            ControlFrame::Session,
            "{}",
            String::from_utf8_lossy(frame)
        );
    }
    let mode = MediaMode::new(Dir::Down, Media::Stream, 7);
    assert_eq!(classify(&mode.to_json()), ControlFrame::MediaMode(mode));
    assert_eq!(
        classify(br#"{"voice":"later_word","seq":1}"#),
        ControlFrame::Unknown
    );
    assert_eq!(classify(br#"{"type":"ping"}"#), ControlFrame::Session);
}

/// A resend ask may name where the hole ends. Without `until` the frame is the one every older
/// peer writes and reads, byte for byte; an older reader ignores the key and resends from `seq`; this reader reads an
/// older writer's frame as "from `seq` on".
#[test]
fn a_resend_ask_may_name_the_end_of_its_range_and_stays_readable_without_it() {
    let whole = MediaMode::new(Dir::Up, Media::Stream, 0);
    assert_eq!(
        whole.to_json(),
        br#"{"voice":"media_mode","dir":"up","to":"stream","seq":0}"#,
        "no `until`: the frame older peers write"
    );
    let ranged = whole.up_to(40);
    assert_eq!(
        ranged.to_json(),
        br#"{"voice":"media_mode","dir":"up","to":"stream","seq":0,"until":40}"#
    );
    assert_eq!(classify(&ranged.to_json()), ControlFrame::MediaMode(ranged));
    assert_eq!(classify(&whole.to_json()), ControlFrame::MediaMode(whole));
    assert!(ranged.wants(0) && ranged.wants(39));
    assert!(!ranged.wants(40) && !ranged.wants(130), "past the hole");
    assert!(whole.wants(0) && whole.wants(130), "no end: all from seq");
    // Across the seq wrap.
    let wrapped = MediaMode::new(Dir::Up, Media::Stream, u32::MAX - 1).up_to(2);
    assert!(wrapped.wants(u32::MAX) && wrapped.wants(1));
    assert!(!wrapped.wants(u32::MAX - 2) && !wrapped.wants(2));
}
