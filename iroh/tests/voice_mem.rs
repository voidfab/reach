//! `vulpine/voice/1` runs on a reach session, not on iroh's connection.
//!
//! The helper's bridge ([`VoiceHandler::serve`]) and the client's session ([`VoiceSession::open`]) are driven here
//! over `reach_kit`'s in-memory carrier: no iroh endpoint, no relay, no socket but the fake gateway's loopback
//! WebSocket. Two carriers:
//!
//! - one with datagrams, where mic and reply frames ride datagrams as they do over iroh;
//! - one with none (what a tunnel route is: headscale, cloudflared), where the hello reports a datagram limit of 0,
//!   the helper answers `stream`, and both directions ride media streams (the fallback).
#![cfg(feature = "voice")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use reach_core::session::Session;
use reach_core::PeerId;
use reach_iroh::voice::bridge::VoiceHandler;
use reach_iroh::voice::opus::{VoiceDecoder, VoiceEncoder, FRAME};
use reach_iroh::voice::{
    encode_frame, read_media, write_media, Fence, Header, Hello, Kind, Media, Verdict,
    VoiceSession, FRAME_SAMPLES, VOICE_ALPN,
};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

const FRAMES: u32 = 50;
const FRAME_MS: Duration = Duration::from_millis(20);
const QUIET: Duration = Duration::from_secs(3);
const DEADLINE: Duration = Duration::from_secs(60);

/// A loopback WebSocket server standing in for the gateway: every PCM frame it hears comes straight back as an
/// `audio_chunk` event and its binary frame.
async fn echo_gateway() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
        let mut index = 0usize;
        while let Some(Ok(message)) = ws.next().await {
            match message {
                Message::Binary(bytes) => {
                    let event = format!(
                        r#"{{"type":"audio_chunk","turn_id":"t-1","index":"{index}","byte_len":{},"sample_rate_hz":24000,"channels":1}}"#,
                        bytes.len()
                    );
                    if ws.send(Message::Text(event.into())).await.is_err()
                        || ws.send(Message::Binary(bytes)).await.is_err()
                    {
                        break;
                    }
                    index += 1;
                }
                Message::Close(_) => break,
                _ => {}
            }
        }
    });
    addr
}

/// A voiced, syllabic signal (a harmonic stack under a slow envelope): something Opus treats as speech.
fn speech_like(samples: usize) -> Vec<i16> {
    (0..samples)
        .map(|i| {
            let t = i as f32 / 24_000.0;
            let phase = std::f32::consts::TAU * 150.0 * t;
            let voice: f32 = (1..=5).map(|h| (phase * h as f32).sin() / h as f32).sum();
            let syllable = (std::f32::consts::PI * 4.0 * t).sin().abs();
            (voice * syllable * 6_000.0) as i16
        })
        .collect()
}

fn mic(seq: u32) -> Header {
    Header {
        kind: Kind::Mic,
        flags: 0,
        epoch: 0,
        seq,
        media_ts: seq.wrapping_mul(FRAME_SAMPLES),
    }
}

fn rms(pcm: &[i16]) -> f64 {
    (pcm.iter().map(|s| f64::from(*s).powi(2)).sum::<f64>() / pcm.len().max(1) as f64).sqrt()
}

/// One turn's worth of mic frames up and the gateway's echo back down, over an in-memory session whose carrier has
/// datagrams up to `datagram_max` bytes (None: none at all). Returns the media mode the helper answered, how many
/// fresh reply frames the client decoded and their loudness.
async fn turn_over_mem(datagram_max: Option<usize>) -> (Media, usize, f64) {
    let gateway = echo_gateway().await;
    let (dialer, listener) = reach_kit::mem::pair(
        PeerId::from_bytes([1; 32]),
        PeerId::from_bytes([9; 32]),
        VOICE_ALPN,
        datagram_max,
    );
    let handler = VoiceHandler::new(gateway);
    let stats = handler.stats();
    let serving = tokio::spawn(async move { handler.serve(Arc::new(listener)).await });

    let conn: Arc<dyn Session> = Arc::new(dialer);
    let session = VoiceSession::open(Arc::clone(&conn), &Hello::default())
        .await
        .expect("the helper accepts the hello");
    let media = session.accept().media;

    // The reply's reader: datagrams, or the media stream the helper opens.
    let reader = {
        let (session, conn) = (session.clone(), Arc::clone(&conn));
        tokio::spawn(async move {
            let mut fence = Fence::default();
            let mut decoder = Box::new(VoiceDecoder::new().unwrap());
            let mut pcm = vec![0i16; FRAME];
            let mut decoded = Vec::new();
            let mut frames = 0usize;
            let mut stream = None;
            while frames < FRAMES as usize {
                let next = async {
                    match media {
                        Media::Datagram => session.recv().await.ok(),
                        Media::Stream => {
                            if stream.is_none() {
                                stream = conn.accept_uni().await.ok();
                            }
                            read_media(stream.as_mut()?.as_mut()).await.ok().flatten()
                        }
                    }
                };
                let Ok(Some((header, packet))) = tokio::time::timeout(QUIET, next).await else {
                    break;
                };
                assert_eq!(header.kind, Kind::Reply);
                if fence.admit(&header) != Verdict::Fresh {
                    continue;
                }
                decoder.decode(&packet, &mut pcm).unwrap();
                decoded.extend_from_slice(&pcm);
                frames += 1;
            }
            (frames, decoded)
        })
    };

    let signal = speech_like(FRAMES as usize * FRAME);
    let mut encoder = Box::new(VoiceEncoder::uplink().unwrap());
    let mut up = match media {
        Media::Datagram => None,
        Media::Stream => Some(conn.open_uni().await.expect("the mic's media stream")),
    };
    let mut tick = tokio::time::interval(FRAME_MS);
    for seq in 0..FRAMES {
        tick.tick().await;
        let frame = &signal[seq as usize * FRAME..(seq as usize + 1) * FRAME];
        let packet = encoder.encode(frame).unwrap().to_vec();
        match up.as_mut() {
            None => session.send(&mic(seq), &packet).expect("a mic datagram"),
            Some(stream) => {
                let framed = encode_frame(&mic(seq), &packet).unwrap();
                write_media(stream.as_mut(), &framed)
                    .await
                    .expect("a mic frame on the stream");
            }
        }
    }
    let (frames, decoded) = reader.await.unwrap();
    session.close();
    tokio::time::timeout(QUIET, serving)
        .await
        .expect("the bridge ends when the session closes")
        .unwrap();
    let counts = stats.counts();
    assert_eq!(counts.sessions, 1);
    assert_eq!(counts.refused, 0);
    println!(
        "reach-r3-mem: {{\"media\":\"{media:?}\",\"mic_frames\":{FRAMES},\"reply_frames\":{frames},\"up_frames\":{},\"down_frames\":{},\"stream_up\":{},\"stream_down\":{}}}",
        counts.up_frames, counts.down_frames, counts.stream_up, counts.stream_down
    );
    (media, frames, rms(&decoded))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_voice_turn_rides_an_in_memory_session_on_datagrams() {
    let (media, frames, loudness) = tokio::time::timeout(DEADLINE, turn_over_mem(Some(1200)))
        .await
        .expect("finished within the deadline");
    assert_eq!(media, Media::Datagram);
    assert!(
        frames >= FRAMES as usize - 2,
        "{frames} of {FRAMES} reply frames"
    );
    assert!(
        loudness > 100.0,
        "the reply is audio, not silence: rms {loudness}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_carrier_with_no_datagrams_carries_the_turn_on_media_streams() {
    let (media, frames, loudness) = tokio::time::timeout(DEADLINE, turn_over_mem(None))
        .await
        .expect("finished within the deadline");
    assert_eq!(
        media,
        Media::Stream,
        "a datagram limit of 0 starts in stream mode"
    );
    assert!(
        frames >= FRAMES as usize - 2,
        "{frames} of {FRAMES} reply frames"
    );
    assert!(
        loudness > 100.0,
        "the reply is audio, not silence: rms {loudness}"
    );
}
