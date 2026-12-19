//! Open Media Transport frames: OMT 1.0's little-endian frame layout written and read back, a TCP
//! reader told the length before it allocates, malformed frames refused, and an OMT frame carried verbatim across a
//! reach session inside `video-frames`.

use reach_core::PeerId;
use reach_kit::mem::{block_on, pair};
use reach_media::link::MediaLink;
use reach_media::omt::{
    self, Audio, Ext, Frame, OmtError, Video, AUDIO_FPA1, FRAME_TAG, HEADER_LEN, MAX_FRAME,
    VIDEO_EXT_LEN,
};
use reach_media::rider::{Format, Registry};
use reach_media::video::{Fragmenter, Reassembler, VideoFormat};

const META: &[u8] = b"<OMTInfo ProductName=\"test\" />\0";

fn video_frame(data: &[u8]) -> Frame<'_> {
    Frame {
        timestamp: 10_000_000,
        ext: Ext::Video(Video {
            codec: *b"VMX1",
            width: 1920,
            height: 1080,
            rate_num: 60,
            rate_den: 1,
            aspect: 16.0 / 9.0,
            flags: 2,
            color_space: 709,
        }),
        data,
        metadata: META,
    }
}

#[test]
fn a_video_frame_has_the_layout_protocol_1_0_gives_it() {
    let data = vec![0xAB; 100];
    let bytes = video_frame(&data).write().unwrap();
    assert_eq!(bytes.len(), HEADER_LEN + VIDEO_EXT_LEN + 100 + META.len());
    assert_eq!(&bytes[..2], &[1, 2], "version 1, frame type video");
    assert_eq!(
        &bytes[2..10],
        &10_000_000i64.to_le_bytes(),
        "timestamp, little-endian"
    );
    assert_eq!(&bytes[10..12], &(META.len() as u16).to_le_bytes());
    let data_len = (VIDEO_EXT_LEN + 100 + META.len()) as i32;
    assert_eq!(
        &bytes[12..16],
        &data_len.to_le_bytes(),
        "extended header, data and metadata"
    );
    assert_eq!(&bytes[16..20], b"VMX1");
    assert_eq!(&bytes[20..24], &1920i32.to_le_bytes());
    assert_eq!(omt::frame_len(&bytes), Ok(bytes.len()));
    assert_eq!(omt::parse(&bytes), Ok(video_frame(&data)));
}

#[test]
fn audio_and_metadata_frames_round_trip() {
    let samples = vec![0u8; 4 * 2 * 480];
    let audio = Frame {
        timestamp: -5,
        ext: Ext::Audio(Audio {
            codec: AUDIO_FPA1,
            sample_rate: 48_000,
            samples_per_channel: 480,
            channels: 2,
            active: 0b11,
        }),
        data: &samples,
        metadata: &[],
    };
    let bytes = audio.write().unwrap();
    assert_eq!(bytes[1], 4);
    assert_eq!(omt::parse(&bytes), Ok(audio));
    let tally = Frame {
        timestamp: 0,
        ext: Ext::None,
        data: &[],
        metadata: b"<OMTTally Preview=\"true\" Program==\"false\" />\0",
    };
    let bytes = tally.write().unwrap();
    assert_eq!(bytes[1], 1);
    assert_eq!(omt::parse(&bytes), Ok(tally));
}

#[test]
fn a_reader_is_told_the_length_and_malformed_frames_are_refused() {
    let data = vec![1u8; 10];
    let good = video_frame(&data).write().unwrap();
    assert_eq!(omt::frame_len(&good[..15]), Err(OmtError::Short));
    assert_eq!(omt::parse(&good[..good.len() - 1]), Err(OmtError::Short));
    let mut extra = good.clone();
    extra.push(0);
    assert_eq!(omt::parse(&extra), Err(OmtError::Trailing));
    let mut version = good.clone();
    version[0] = 2;
    assert_eq!(omt::parse(&version), Err(OmtError::Version(2)));
    let mut kind = good.clone();
    kind[1] = 3;
    assert_eq!(omt::parse(&kind), Err(OmtError::Type(3)));
    let mut negative = good.clone();
    negative[12..16].copy_from_slice(&(-1i32).to_le_bytes());
    assert_eq!(omt::frame_len(&negative), Err(OmtError::Length));
    let mut huge = good.clone();
    huge[12..16].copy_from_slice(&(MAX_FRAME as i32).to_le_bytes());
    assert_eq!(
        omt::frame_len(&huge),
        Err(OmtError::Length),
        "refused before a reader allocates"
    );
    let mut no_room = good.clone();
    no_room[12..16].copy_from_slice(&8i32.to_le_bytes());
    assert_eq!(
        omt::frame_len(&no_room),
        Err(OmtError::Length),
        "less than the video extended header"
    );
    let mut unterminated = good.clone();
    let last = unterminated.len() - 1;
    unterminated[last] = b'>';
    assert_eq!(omt::parse(&unterminated), Err(OmtError::Metadata));
    let bad = Frame {
        metadata: b"<x/>",
        ..video_frame(&data)
    };
    assert_eq!(bad.write(), Err(OmtError::Metadata));
}

#[test]
fn omt_time_maps_to_the_90k_video_clock() {
    assert_eq!(omt::to_90k(0), 0);
    assert_eq!(omt::to_90k(10_000_000), 90_000);
    assert_eq!(omt::to_90k(166_833), 1501, "one 59.94 fps frame");
}

#[test]
fn an_omt_frame_crosses_a_reach_session_verbatim_inside_video_frames() {
    let format = VideoFormat {
        fourcc: FRAME_TAG,
        width: 1920,
        height: 1080,
        rate_num: 60,
        rate_den: 1,
        max_frame: 1 << 20,
    };
    let mut registry = Registry::new();
    registry.declare(0, Format::Video(format)).unwrap();
    let (a, b) = pair(
        PeerId::from_bytes([1; 32]),
        PeerId::from_bytes([2; 32]),
        b"test/omt",
        Some(1200),
    );
    let tx = MediaLink::new(&a, registry.clone()).unwrap();
    let rx = MediaLink::new(&b, registry).unwrap();
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let sent = video_frame(&data).write().unwrap();
    let mut cut = Fragmenter::new(format, tx.room()).unwrap();
    let pieces = cut.cut(omt::to_90k(10_000_000), true, &sent).unwrap();
    for piece in &pieces {
        tx.send(0, piece).unwrap();
    }
    let mut glue = Reassembler::new(format).unwrap();
    let mut got = None;
    for _ in 0..pieces.len() {
        let received = block_on(rx.recv()).unwrap();
        if let Some(frame) = glue.push(&received.body).unwrap() {
            got = Some(frame);
        }
    }
    let got = got.unwrap();
    assert_eq!(got.data, sent, "the OMT bytes arrive as they were written");
    assert_eq!(omt::parse(&got.data), Ok(video_frame(&data)));
}

#[test]
fn garbage_is_refused_and_never_panics() {
    let mut state: u64 = 0x0A11_CE5E_ED00_0001;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut parsed = 0;
    for round in 0..20_000 {
        let len = (next() % 120) as usize;
        let mut bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        if len >= HEADER_LEN && round % 2 == 0 {
            bytes[0] = 1;
            bytes[1] = [1, 2, 4][round % 3];
            bytes[10] = (next() % 8) as u8;
            bytes[11] = 0;
            let data_len = (len - HEADER_LEN) as i32;
            bytes[12..16].copy_from_slice(&data_len.to_le_bytes());
        }
        let _ = omt::frame_len(&bytes);
        if omt::parse(&bytes).is_ok() {
            parsed += 1;
        }
    }
    assert!(parsed > 0);
}
