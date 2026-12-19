#![no_main]
//! The voice rider's control frames (`voice::answer` for a client's hello,
//! `voice::Answer::parse` for the helper's answer, `voice::classify` for every later control frame, and
//! `voice::client::ReplyStart::parse` for a trace row; the first byte picks one). Nothing panics; whatever the helper
//! answers a hello with, a client reads back as the same answer; a voice-layer frame that is recognized is recognized
//! again from its own encoding.

use libfuzzer_sys::fuzz_target;
use reach_iroh::voice::client::ReplyStart;
use reach_iroh::voice::{answer, classify, Answer, ControlFrame};

fuzz_target!(|data: &[u8]| {
    let Some((&pick, frame)) = data.split_first() else {
        return;
    };
    match pick % 4 {
        0 => {
            // The connection's datagram limit as the helper would see it: none, too small, or enough.
            let limit = match pick >> 2 & 3 {
                0 => None,
                1 => Some(64),
                _ => Some(1200),
            };
            let said = answer(frame, limit);
            assert_eq!(
                Answer::parse(&said.to_json()).ok(),
                Some(said),
                "a client reads the helper's answer as it was written"
            );
        }
        1 => {
            if let Ok(read) = Answer::parse(frame) {
                assert_eq!(
                    Answer::parse(&read.to_json()).ok(),
                    Some(read),
                    "an answer survives its own encoding"
                );
            }
        }
        2 => match classify(frame) {
            ControlFrame::MicMark(mark) => {
                assert_eq!(classify(&mark.to_json()), ControlFrame::MicMark(mark));
            }
            ControlFrame::MediaMode(mode) => {
                assert_eq!(classify(&mode.to_json()), ControlFrame::MediaMode(mode));
            }
            ControlFrame::Session | ControlFrame::Unknown => {}
        },
        _ => {
            if let Some(start) = std::str::from_utf8(frame).ok().and_then(ReplyStart::parse) {
                assert_eq!(ReplyStart::parse(&start.row()), Some(start));
            }
        }
    }
});
