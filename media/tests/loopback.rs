//! Media riders over a reach session's datagrams: 48 kHz audio paced in real time over the in-memory
//! carrier with its one-way latency and jitter measured, the loss a faulty link makes counted exactly, video beside
//! audio on one session, and every datagram the registration does not allow dropped before a decoder reads it.
//!
//! The in-memory carrier has no network: the latency measured here is the rider's own cost (packetize, envelope,
//! the session seam, a thread wake, admit, depacketize), the floor under any real carrier. Each test prints one
//! `MEDIA-RECEIPT` JSON line with what it measured.

use std::thread;
use std::time::{Duration, Instant};

use reach_core::session::{Bytes, Session};
use reach_core::PeerId;
use reach_kit::fault::{Lossy, Profile};
use reach_kit::mem::{block_on, pair, MemSession};
use reach_media::audio::{AudioFormat, Depacketizer, Packetizer, Push};
use reach_media::link::{Envelope, LinkError, MediaLink};
use reach_media::rider::{Format, Registry, RTP_AUDIO, VIDEO_FRAMES};
use reach_media::video::{Fragmenter, Reassembler, VideoFormat};

/// Not a reach protocol name: the in-memory carrier takes any ALPN, and these tests serve no protocol.
const ALPN: &[u8] = b"test/media-loopback";
const DATAGRAM_MAX: usize = 1200;
const SSRC: u32 = 0xA0E5_0067;
const AUDIO: u8 = 0;
const VIDEO: u8 = 1;

fn sessions(datagram_max: Option<usize>) -> (MemSession, MemSession) {
    pair(
        PeerId::from_bytes([1; 32]),
        PeerId::from_bytes([2; 32]),
        ALPN,
        datagram_max,
    )
}

fn audio_registry(format: AudioFormat) -> Registry {
    let mut registry = Registry::new();
    registry.declare(AUDIO, Format::Audio(format)).unwrap();
    registry
}

/// One packet's worth of interleaved samples, different for every packet and channel.
fn period_block(n: u32, format: &AudioFormat) -> Vec<i32> {
    let len = format.samples_per_packet() * u32::from(format.channels);
    (0..len)
        .map(|i| ((n.wrapping_mul(7919).wrapping_add(i * 104_729)) % (1 << 24)) as i32 - (1 << 23))
        .collect()
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    let at = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[at]
}

#[test]
fn audio_at_48k_paced_in_real_time_arrives_whole_and_its_latency_is_measured() {
    const PACKETS: u32 = 2000; // two seconds of 1 ms packets
    let format = AudioFormat::aes67(2);
    let (a, b) = sessions(Some(DATAGRAM_MAX));
    let tx = MediaLink::new(&a, audio_registry(format)).unwrap();
    let rx = MediaLink::new(&b, audio_registry(format)).unwrap();
    let start = Instant::now();
    let (sent_at, arrivals, depacketizer) = thread::scope(|scope| {
        let receiver = scope.spawn(|| {
            let mut depacketizer = Depacketizer::new(format).unwrap();
            let mut arrivals: Vec<(u64, Instant, Vec<i32>)> = Vec::new();
            while arrivals.len() < PACKETS as usize {
                let received = block_on(rx.recv()).expect("the session stays open");
                assert_eq!(received.rider, &RTP_AUDIO);
                let now = start.elapsed();
                let clock = (now.as_nanos() * 48_000 / 1_000_000_000) as u32;
                match depacketizer.push(&received.body, clock).unwrap() {
                    Push::Fresh { packet, .. } | Push::Late(packet) => {
                        arrivals.push((packet.ext_seq, Instant::now(), packet.samples))
                    }
                    Push::Duplicate => panic!("a duplicate on a perfect carrier"),
                }
            }
            (arrivals, depacketizer)
        });
        let mut packetizer = Packetizer::new(format, SSRC, 0, 0).unwrap();
        let mut sent_at = Vec::with_capacity(PACKETS as usize);
        for n in 0..PACKETS {
            let due = start + Duration::from_millis(u64::from(n));
            if let Some(wait) = due.checked_duration_since(Instant::now()) {
                thread::sleep(wait);
            }
            let packets = packetizer.push(&period_block(n, &format));
            assert_eq!(packets.len(), 1);
            sent_at.push(Instant::now());
            tx.send(AUDIO, &packets[0]).unwrap();
        }
        let (arrivals, depacketizer) = receiver.join().unwrap();
        (sent_at, arrivals, depacketizer)
    });
    let mut latency_us: Vec<u64> = Vec::with_capacity(arrivals.len());
    for (ext_seq, at, samples) in &arrivals {
        let n = *ext_seq as u32;
        assert_eq!(
            samples,
            &period_block(n, &format),
            "packet {n} changed on the way"
        );
        latency_us.push(at.duration_since(sent_at[n as usize]).as_micros() as u64);
    }
    let stats = depacketizer.stats();
    assert_eq!(
        (stats.received, stats.lost, stats.duplicates),
        (u64::from(PACKETS), 0, 0)
    );
    assert_eq!((stats.reordered, stats.timestamp_jumps), (0, 0));
    let mut sorted = latency_us.clone();
    sorted.sort_unstable();
    let mean = sorted.iter().sum::<u64>() as f64 / sorted.len() as f64;
    let wall = start.elapsed();
    // Sanity only: a loaded host may wake a thread late. The measured numbers go in the receipt.
    assert!(
        percentile(&sorted, 0.5) < 50_000,
        "p50 {} us",
        percentile(&sorted, 0.5)
    );
    println!(
        "MEDIA-RECEIPT {{\"test\":\"loopback_48k_stereo_l24_1ms\",\"packets\":{},\"payload_bytes\":{},\"datagram_bytes\":{},\
\"wall_ms\":{},\"latency_us\":{{\"min\":{},\"p50\":{},\"p90\":{},\"p99\":{},\"max\":{},\"mean\":{:.1}}},\
\"rfc3550_jitter_periods\":{},\"rfc3550_jitter_us\":{:.1},\"lost\":{},\"reordered\":{}}}",
        PACKETS,
        format.payload_len(),
        format.packet_len() + reach_media::link::ENVELOPE_LEN,
        wall.as_millis(),
        sorted[0],
        percentile(&sorted, 0.5),
        percentile(&sorted, 0.9),
        percentile(&sorted, 0.99),
        sorted[sorted.len() - 1],
        mean,
        stats.jitter,
        f64::from(stats.jitter) * 1_000_000.0 / 48_000.0,
        stats.lost,
        stats.reordered,
    );
}

#[test]
fn the_loss_a_faulty_link_makes_is_the_loss_the_receiver_counts() {
    const PACKETS: u32 = 5000;
    let format = AudioFormat::aes67(2);
    let (a, b) = sessions(Some(DATAGRAM_MAX));
    let lossy = Lossy::new(Box::new(a), Profile::lossy(0x004D_4544_4941, 5.0).link(0));
    let tx = MediaLink::new(&lossy, audio_registry(format)).unwrap();
    let rx = MediaLink::new(&b, audio_registry(format)).unwrap();
    let mut packetizer = Packetizer::new(format, SSRC, 65_000, 0).unwrap();
    for n in 0..PACKETS {
        for packet in packetizer.push(&period_block(n, &format)) {
            tx.send(AUDIO, &packet).unwrap();
        }
    }
    lossy.close(0, b"done");
    let mut depacketizer = Depacketizer::new(format).unwrap();
    let mut n = 0u32;
    let mut first_arrived = None;
    while let Ok(received) = block_on(rx.recv()) {
        if let Push::Fresh { packet, .. } = depacketizer.push(&received.body, n).unwrap() {
            first_arrived.get_or_insert(packet.ext_seq);
        }
        n += 48;
    }
    let link = lossy.counts();
    let stats = depacketizer.stats();
    let report = depacketizer.report();
    // Packets lost before the first that arrived, or after the last, are invisible to any receiver; everything
    // between is counted.
    let first = 65_000u64;
    let leading = first_arrived.unwrap() - first;
    let highest = u64::from(report.highest_seq);
    let trailing = (first + u64::from(PACKETS) - 1) - highest;
    assert!(link.lost > 150, "5 % of 5000 is about 250: {link:?}");
    assert_eq!(stats.received, link.arrived());
    assert_eq!(stats.lost as u64 + leading + trailing, link.lost);
    assert_eq!(i64::from(report.cumulative_lost), stats.lost);
    let fraction = f64::from(report.fraction_lost) / 256.0;
    assert!((0.03..0.07).contains(&fraction), "fraction lost {fraction}");
    println!(
        "MEDIA-RECEIPT {{\"test\":\"loss_accounting_5pct\",\"sent\":{},\"link_lost\":{},\"counted_lost\":{},\"leading\":{},\"trailing\":{},\"fraction_lost_256\":{}}}",
        link.sent, link.lost, stats.lost, leading, trailing, report.fraction_lost
    );
}

#[test]
fn video_and_audio_share_one_session_and_each_comes_back_on_its_stream() {
    let audio = AudioFormat::aes67(2);
    let video = VideoFormat {
        fourcc: *b"BGRA",
        width: 64,
        height: 36,
        rate_num: 30,
        rate_den: 1,
        max_frame: 64 * 36 * 4,
    };
    let mut registry = audio_registry(audio);
    registry.declare(VIDEO, Format::Video(video)).unwrap();
    let (a, b) = sessions(Some(DATAGRAM_MAX));
    let tx = MediaLink::new(&a, registry.clone()).unwrap();
    let rx = MediaLink::new(&b, registry).unwrap();
    let mut packetizer = Packetizer::new(audio, SSRC, 0, 0).unwrap();
    let mut fragmenter = Fragmenter::new(video, tx.room()).unwrap();
    let frames: Vec<Vec<u8>> = (0..3u8).map(|f| vec![f; 64 * 36 * 4]).collect();
    for (f, frame) in frames.iter().enumerate() {
        for piece in fragmenter.cut(f as u32 * 3000, f == 0, frame).unwrap() {
            tx.send(VIDEO, &piece).unwrap();
            for packet in packetizer.push(&period_block(f as u32, &audio)) {
                tx.send(AUDIO, &packet).unwrap();
            }
        }
    }
    a.close(0, b"done");
    let mut glue = Reassembler::new(video).unwrap();
    let mut depacketizer = Depacketizer::new(audio).unwrap();
    let mut got = Vec::new();
    while let Ok(received) = block_on(rx.recv()) {
        match received.stream {
            VIDEO => {
                assert_eq!(received.rider, &VIDEO_FRAMES);
                if let Some(frame) = glue.push(&received.body).unwrap() {
                    got.push(frame.data);
                }
            }
            AUDIO => {
                depacketizer.push(&received.body, 0).unwrap();
            }
            other => panic!("stream {other} was never declared"),
        }
    }
    assert_eq!(got, frames);
    assert_eq!(depacketizer.stats().lost, 0);
    assert!(depacketizer.stats().received > 0);
}

#[test]
fn a_link_refuses_a_carrier_it_cannot_ride_and_streams_nobody_declared() {
    let format = AudioFormat::aes67(2);
    let (stream_only, _) = sessions(None);
    assert_eq!(
        MediaLink::new(&stream_only, audio_registry(format)).err(),
        Some(LinkError::NoDatagrams)
    );
    let (small, _) = sessions(Some(200));
    assert_eq!(
        MediaLink::new(&small, audio_registry(format)).err(),
        Some(LinkError::TooSmall {
            stream: AUDIO,
            needs: 302,
            cap: 200
        })
    );
    let (a, b) = sessions(Some(DATAGRAM_MAX));
    let tx = MediaLink::new(&a, audio_registry(format)).unwrap();
    assert_eq!(tx.send(7, b"x"), Err(LinkError::Undeclared(7)));
    // The far side sends what the registration does not allow, then one good packet.
    let raw = |kind: u8, stream: u8| Envelope { kind, stream }.wrap(b"not a packet");
    a.send_datagram(Bytes::from_static(b"x")).unwrap();
    a.send_datagram(raw(RTP_AUDIO.kind, 9)).unwrap();
    a.send_datagram(raw(VIDEO_FRAMES.kind, AUDIO)).unwrap();
    a.send_datagram(raw(0xEE, AUDIO)).unwrap();
    let mut packetizer = Packetizer::new(format, SSRC, 0, 0).unwrap();
    let good = packetizer.push(&period_block(0, &format)).remove(0);
    tx.send(AUDIO, &good).unwrap();
    let rx = MediaLink::new(&b, audio_registry(format)).unwrap();
    let received = block_on(rx.recv()).unwrap();
    assert_eq!(received.stream, AUDIO);
    assert_eq!(&received.body[..], &good[..]);
    let dropped = rx.dropped();
    assert_eq!((dropped.short, dropped.undeclared, dropped.kind), (1, 1, 2));
    // A registration refuses a second stream under one id.
    let mut registry = audio_registry(format);
    assert!(registry.declare(AUDIO, Format::Audio(format)).is_err());
}
