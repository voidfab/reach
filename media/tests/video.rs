//! The video-frame rider: a frame cut to the carrier's datagrams comes back whole in any fragment order,
//! a frame missing a piece is dropped whole and counted, and nothing a peer sends makes the receiver hold more than
//! the stream's cap.

use reach_media::video::{
    FragmentHeader, Fragmenter, Reassembler, VideoError, VideoFormat, FRAGMENT_HEADER_LEN,
    MAX_PENDING,
};

const ROOM: usize = 1198; // a 1200-byte datagram less the two-byte envelope

fn format(max_frame: usize) -> VideoFormat {
    VideoFormat {
        fourcc: *b"UYVY",
        width: 320,
        height: 180,
        rate_num: 30_000,
        rate_den: 1001,
        max_frame,
    }
}

fn picture(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

#[test]
fn a_uyvy_frame_round_trips_through_1200_byte_datagrams() {
    let frame = picture(320 * 180 * 2, 7);
    let mut cut = Fragmenter::new(format(1 << 20), ROOM).unwrap();
    let pieces = cut.cut(3003, true, &frame).unwrap();
    assert_eq!(
        pieces.len(),
        frame.len().div_ceil(ROOM - FRAGMENT_HEADER_LEN)
    );
    assert!(pieces.iter().all(|p| p.len() <= ROOM));
    let mut glue = Reassembler::new(format(1 << 20)).unwrap();
    let (last, rest) = pieces.split_last().unwrap();
    for piece in rest {
        assert_eq!(glue.push(piece), Ok(None));
    }
    let got = glue.push(last).unwrap().unwrap();
    assert_eq!((got.frame, got.timestamp, got.keyframe), (0, 3003, true));
    assert_eq!(got.data, frame);
    assert_eq!(glue.stats().frames, 1);
}

#[test]
fn fragments_in_any_order_make_the_same_frame() {
    let frame = picture(10_000, 1);
    let mut cut = Fragmenter::new(format(1 << 20), 500).unwrap();
    let mut pieces = cut.cut(0, false, &frame).unwrap();
    pieces.reverse();
    pieces.swap(1, 7);
    let mut glue = Reassembler::new(format(1 << 20)).unwrap();
    let mut out = None;
    for piece in &pieces {
        if let Some(frame) = glue.push(piece).unwrap() {
            out = Some(frame);
        }
    }
    assert_eq!(out.unwrap().data, frame);
}

#[test]
fn a_frame_missing_a_piece_is_dropped_whole_and_a_frame_never_seen_is_counted() {
    let mut cut = Fragmenter::new(format(1 << 20), 500).unwrap();
    let a = cut.cut(0, true, &picture(2000, 1)).unwrap();
    let b = cut.cut(3003, false, &picture(2000, 2)).unwrap();
    let _c = cut.cut(6006, false, &picture(2000, 3)).unwrap(); // never sent
    let d = cut.cut(9009, false, &picture(2000, 4)).unwrap();
    let mut glue = Reassembler::new(format(1 << 20)).unwrap();
    let mut frames = Vec::new();
    for piece in a.iter().chain(&b[1..]).chain(&d) {
        if let Some(frame) = glue.push(piece).unwrap() {
            frames.push(frame.frame);
        }
    }
    assert_eq!(frames, [0, 3]);
    let stats = glue.stats();
    assert_eq!((stats.frames, stats.dropped, stats.unseen), (2, 1, 1));
    // The missing piece of frame 1 arriving now is stale: frame 3 was delivered.
    assert_eq!(glue.push(&b[0]), Ok(None));
    assert_eq!(glue.stats().stale, 1);
}

#[test]
fn duplicates_are_counted_once_and_do_not_finish_a_frame() {
    let mut cut = Fragmenter::new(format(1 << 20), 500).unwrap();
    let pieces = cut.cut(0, false, &picture(1000, 9)).unwrap();
    assert_eq!(pieces.len(), 3);
    let mut glue = Reassembler::new(format(1 << 20)).unwrap();
    assert_eq!(glue.push(&pieces[0]), Ok(None));
    assert_eq!(glue.push(&pieces[0]), Ok(None));
    assert_eq!(glue.push(&pieces[1]), Ok(None));
    assert!(glue.push(&pieces[2]).unwrap().is_some());
    assert_eq!(glue.stats().duplicates, 1);
}

#[test]
fn a_peer_cannot_make_the_receiver_hold_more_than_the_cap() {
    let cap = 4096;
    let mut glue = Reassembler::new(format(cap)).unwrap();
    // A frame that claims 8192 fragments of 1000 bytes: refused at the byte that passes the cap.
    let mut refused = 0;
    for index in 0..8u16 {
        let mut piece = Vec::new();
        FragmentHeader {
            frame: 1,
            timestamp: 0,
            index,
            count: 8192,
            keyframe: false,
        }
        .write(&mut piece);
        piece.extend_from_slice(&[0; 1000]);
        if glue.push(&piece) == Err(VideoError::TooLarge) {
            refused += 1;
        }
    }
    assert!(refused >= 1);
    // Frames held incomplete are capped: the oldest goes when a fifth starts.
    for frame in 10..10 + MAX_PENDING as u32 + 1 {
        let mut piece = Vec::new();
        FragmentHeader {
            frame,
            timestamp: 0,
            index: 0,
            count: 2,
            keyframe: false,
        }
        .write(&mut piece);
        piece.push(0);
        assert_eq!(glue.push(&piece), Ok(None));
    }
    assert!(glue.stats().dropped >= 2, "{:?}", glue.stats());
    // A frame larger than the stream's cap is refused before it is cut.
    let mut cut = Fragmenter::new(format(cap), 500).unwrap();
    assert_eq!(cut.cut(0, false, &[0; 4097]), Err(VideoError::TooLarge));
    assert_eq!(cut.cut(0, false, &[]), Err(VideoError::TooLarge));
}

#[test]
fn malformed_fragments_are_refused() {
    let mut glue = Reassembler::new(format(1 << 20)).unwrap();
    let header = |index: u16, count: u16, flags: u8| {
        let mut piece = Vec::new();
        FragmentHeader {
            frame: 5,
            timestamp: 1,
            index,
            count,
            keyframe: false,
        }
        .write(&mut piece);
        piece[12] = flags;
        piece.push(0xAB);
        piece
    };
    assert_eq!(glue.push(&header(0, 0, 0)), Err(VideoError::Index));
    assert_eq!(glue.push(&header(2, 2, 0)), Err(VideoError::Index));
    assert_eq!(glue.push(&header(0, 9000, 0)), Err(VideoError::Index));
    assert_eq!(glue.push(&header(0, 2, 0x80)), Err(VideoError::Flags(0x80)));
    assert_eq!(
        glue.push(&header(0, 2, 0)[..FRAGMENT_HEADER_LEN]),
        Err(VideoError::Short)
    );
    assert_eq!(glue.push(&header(0, 2, 0)), Ok(None));
    assert_eq!(glue.push(&header(1, 3, 0)), Err(VideoError::Mismatch));
    assert_eq!(glue.stats().refused, 6);
    assert_eq!(
        Fragmenter::new(format(1 << 20), FRAGMENT_HEADER_LEN).err(),
        Some(VideoError::NoRoom)
    );
    assert!(Reassembler::new(VideoFormat {
        width: 0,
        ..format(1)
    })
    .is_err());
    assert!(Reassembler::new(format(64 << 20)).is_err());
}

#[test]
fn garbage_is_refused_or_counted_and_never_panics() {
    let mut glue = Reassembler::new(format(1 << 16)).unwrap();
    let mut state: u64 = 0xD1B5_4A32_D192_ED03;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..20_000 {
        let len = (next() % 64) as usize;
        let mut bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        if bytes.len() > FRAGMENT_HEADER_LEN {
            // Keep counts small and flags clean, so frames start, collide and finish.
            bytes[0..3].fill(0);
            bytes[3] &= 7;
            bytes[8] = 0;
            bytes[9] &= 3;
            bytes[10] = 0;
            bytes[11] = (bytes[11] & 3) + 1;
            bytes[12] &= 1;
        }
        let _ = glue.push(&bytes);
    }
    let stats = glue.stats();
    assert!(stats.fragments > 0 && stats.refused > 0, "{stats:?}");
}
