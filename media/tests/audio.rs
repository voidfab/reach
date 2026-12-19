//! The RTP audio rider: L24 and L16 survive a round trip bit for bit, the sequence and the timestamp
//! wrap without a count moving, and every loss, duplicate and reordering a link makes is counted as RFC 3550 counts
//! it.

use reach_media::audio::{
    AudioFormat, DepacketError, Depacketizer, Encoding, FormatError, PacketTime, Packetizer, Push,
    Report, ReportError,
};
use reach_media::clock::ClockDomain;
use reach_media::rtp::{self, HEADER_LEN};

const SSRC: u32 = 0x5EED_0001;

/// `periods` sample periods of `channels` channels: a ramp through the whole 24-bit range, both ends included.
fn signal(periods: usize, channels: usize) -> Vec<i32> {
    let lo = -(1 << 23);
    let hi = (1 << 23) - 1;
    (0..periods * channels)
        .map(|i| match i % 1009 {
            0 => lo,
            1 => hi,
            n => lo + ((n as i64 * 16_631) % (1 << 24)) as i32,
        })
        .collect()
}

/// Push every packet in order, arriving exactly on time; the samples read back.
fn read_all(depacketizer: &mut Depacketizer, packets: &[Vec<u8>]) -> Vec<i32> {
    let spp = depacketizer.format().samples_per_packet();
    let mut out = Vec::new();
    for (n, packet) in packets.iter().enumerate() {
        match depacketizer.push(packet, n as u32 * spp).unwrap() {
            Push::Fresh { packet, .. } | Push::Late(packet) => out.extend(packet.samples),
            Push::Duplicate => panic!("packet {n} read as a duplicate"),
        }
    }
    out
}

#[test]
fn one_second_of_48k_stereo_l24_round_trips_bit_for_bit() {
    let format = AudioFormat::aes67(2);
    assert_eq!(format.samples_per_packet(), 48);
    assert_eq!(
        format.payload_len(),
        288,
        "AES67: 48 periods x 2 channels x 3 bytes"
    );
    let input = signal(48_000, 2);
    let mut packetizer = Packetizer::new(format, SSRC, 1, 0).unwrap();
    let packets = packetizer.push(&input);
    assert_eq!(packets.len(), 1000, "1 ms packets for one second");
    assert!(packets.iter().all(|p| p.len() == HEADER_LEN + 288));
    assert_eq!(packetizer.pending(), 0);
    assert_eq!(packetizer.clipped(), 0);
    let mut depacketizer = Depacketizer::new(format).unwrap();
    assert_eq!(read_all(&mut depacketizer, &packets), input);
    let stats = depacketizer.stats();
    assert_eq!(
        (stats.received, stats.lost, stats.timestamp_jumps),
        (1000, 0, 0)
    );
    assert_eq!(
        stats.jitter, 0,
        "packets that arrive on time have no jitter"
    );
    assert_eq!(depacketizer.ssrc(), Some(SSRC));
}

#[test]
fn l16_round_trips_and_out_of_range_samples_are_clipped_and_counted() {
    let format = AudioFormat {
        encoding: Encoding::L16,
        rate: 44_100,
        channels: 1,
        ptime: PacketTime::Us250,
        payload_type: 97,
    };
    let mut input: Vec<i32> = (0..1200).map(|n| (n * 53 % 65_536) - 32_768).collect();
    input[5] = 40_000;
    input[6] = -40_000;
    let mut packetizer = Packetizer::new(format, SSRC, 0, 0).unwrap();
    let packets = packetizer.push(&input);
    assert_eq!(packets.len(), 100, "12 periods a packet at 250 us");
    assert_eq!(packetizer.clipped(), 2);
    let mut depacketizer = Depacketizer::new(format).unwrap();
    let out = read_all(&mut depacketizer, &packets);
    let mut want = input.clone();
    want[5] = 32_767;
    want[6] = -32_768;
    assert_eq!(out, want);
}

#[test]
fn pushes_that_split_a_packet_are_held_until_it_is_whole() {
    let format = AudioFormat::aes67(2);
    let input = signal(480, 2);
    let mut whole = Packetizer::new(format, SSRC, 9, 9).unwrap();
    let want = whole.push(&input);
    let mut split = Packetizer::new(format, SSRC, 9, 9).unwrap();
    let mut got = Vec::new();
    for chunk in input.chunks(37) {
        got.extend(split.push(chunk));
    }
    assert_eq!(got, want);
    assert_eq!(split.pending(), 0);
    assert!(split.push(&input[..10]).is_empty());
    assert_eq!(split.pending(), 10);
}

#[test]
fn the_sequence_and_the_timestamp_wrap_without_a_count_moving() {
    let format = AudioFormat::aes67(1);
    let mut packetizer = Packetizer::new(format, SSRC, 65_530, u32::MAX - 100).unwrap();
    let packets = packetizer.push(&signal(48 * 20, 1));
    assert_eq!(packetizer.seq(), 65_530u16.wrapping_add(20));
    let mut depacketizer = Depacketizer::new(format).unwrap();
    let mut ext = Vec::new();
    let mut stamps = Vec::new();
    for (n, packet) in packets.iter().enumerate() {
        let Push::Fresh { packet, missing } = depacketizer.push(packet, n as u32 * 48).unwrap()
        else {
            panic!("packet {n} not fresh");
        };
        assert_eq!(missing, 0);
        ext.push(packet.ext_seq);
        stamps.push(packet.timestamp);
    }
    let want: Vec<u64> = (65_530..65_550).collect();
    assert_eq!(ext, want, "the extended sequence keeps counting past 65535");
    for pair in stamps.windows(2) {
        assert_eq!(pair[1], pair[0].wrapping_add(48));
    }
    assert!(
        stamps.contains(&(u32::MAX - 4)) && stamps.contains(&43),
        "the timestamp wrapped"
    );
    let stats = depacketizer.stats();
    assert_eq!(
        (stats.lost, stats.timestamp_jumps, stats.restarts),
        (0, 0, 0)
    );
}

#[test]
fn a_timestamp_that_does_not_follow_the_sequence_is_counted_as_a_jump() {
    let format = AudioFormat::aes67(1);
    let mut a = Packetizer::new(format, SSRC, 100, 0).unwrap();
    let mut packets = a.push(&signal(48 * 5, 1));
    // A sender that skipped a second of silence: the sequence goes on, the timestamp leaps.
    let mut b = Packetizer::new(format, SSRC, 105, 48 * 5 + 48_000).unwrap();
    packets.extend(b.push(&signal(48 * 5, 1)));
    let mut depacketizer = Depacketizer::new(format).unwrap();
    read_all(&mut depacketizer, &packets);
    let stats = depacketizer.stats();
    assert_eq!(
        (stats.timestamp_jumps, stats.lost, stats.received),
        (1, 0, 10)
    );
}

#[test]
fn every_tenth_packet_lost_is_counted_lost_and_reported_as_a_tenth() {
    let format = AudioFormat::aes67(2);
    let mut packetizer = Packetizer::new(format, SSRC, 40_000, 7).unwrap();
    let packets = packetizer.push(&signal(48_000, 2));
    let mut depacketizer = Depacketizer::new(format).unwrap();
    let mut missing_total = 0;
    for (n, packet) in packets.iter().enumerate() {
        if n % 10 == 5 {
            continue;
        }
        if let Push::Fresh { missing, .. } = depacketizer.push(packet, n as u32 * 48).unwrap() {
            missing_total += missing;
        }
    }
    let stats = depacketizer.stats();
    assert_eq!(stats.received, 900);
    assert_eq!(stats.lost, 100);
    assert_eq!(missing_total, 100);
    assert_eq!(
        stats.timestamp_jumps, 0,
        "a gap in the sequence is not a timestamp jump"
    );
    let report = depacketizer.report();
    assert_eq!(report.cumulative_lost, 100);
    assert_eq!(
        report.fraction_lost, 25,
        "100 of 1000 is 25.6/256, truncated"
    );
    assert_eq!(report.ssrc, SSRC);
    // The next interval had nothing: nothing lost in it.
    assert_eq!(depacketizer.report().fraction_lost, 0);
}

#[test]
fn a_late_packet_uncounts_its_loss_and_a_duplicate_counts_nothing() {
    let format = AudioFormat::aes67(1);
    let mut packetizer = Packetizer::new(format, SSRC, 65_534, 0).unwrap();
    let p = packetizer.push(&signal(48 * 6, 1));
    let mut d = Depacketizer::new(format).unwrap();
    let mut push = |i: usize| d.push(&p[i], i as u32 * 48).unwrap();
    assert!(matches!(push(0), Push::Fresh { missing: 0, .. }));
    assert!(matches!(push(2), Push::Fresh { missing: 1, .. }));
    assert!(matches!(push(3), Push::Fresh { missing: 0, .. }));
    let Push::Late(late) = push(1) else {
        panic!("packet 1 was not read as late");
    };
    assert_eq!(late.ext_seq, 65_535);
    assert_eq!(push(1), Push::Duplicate);
    assert_eq!(push(3), Push::Duplicate);
    assert!(matches!(push(5), Push::Fresh { missing: 1, .. }));
    let stats = d.stats();
    assert_eq!(
        (
            stats.received,
            stats.lost,
            stats.reordered,
            stats.duplicates
        ),
        (5, 1, 1, 2)
    );
}

#[test]
fn a_jump_past_the_dropout_limit_is_a_restart_not_a_loss() {
    let format = AudioFormat::aes67(1);
    let mut a = Packetizer::new(format, SSRC, 10, 0).unwrap();
    let mut packets = a.push(&signal(48 * 3, 1));
    let mut b = Packetizer::new(format, SSRC, 10 + 3 + 20_000, 999).unwrap();
    packets.extend(b.push(&signal(48 * 3, 1)));
    let mut d = Depacketizer::new(format).unwrap();
    read_all(&mut d, &packets);
    let stats = d.stats();
    assert_eq!((stats.restarts, stats.lost, stats.received), (1, 0, 6));
}

#[test]
fn a_packet_from_another_source_type_or_length_is_refused_and_counted() {
    let format = AudioFormat::aes67(2);
    let mut good = Packetizer::new(format, SSRC, 0, 0).unwrap();
    let packets = good.push(&signal(96, 2));
    let mut d = Depacketizer::new(format).unwrap();
    d.push(&packets[0], 0).unwrap();
    let mut other = Packetizer::new(format, SSRC + 1, 1, 48).unwrap();
    let stranger = other.push(&signal(48, 2)).remove(0);
    assert_eq!(d.push(&stranger, 48), Err(DepacketError::Ssrc(SSRC + 1)));
    let mut wrong_pt = packets[1].clone();
    wrong_pt[1] = 97;
    assert_eq!(d.push(&wrong_pt, 48), Err(DepacketError::PayloadType(97)));
    let short = &packets[1][..packets[1].len() - 3];
    assert_eq!(d.push(short, 48), Err(DepacketError::Length(285)));
    assert!(matches!(
        d.push(&packets[1][..5], 48),
        Err(DepacketError::Rtp(_))
    ));
    assert_eq!(d.stats().refused, 4);
    assert_eq!(d.stats().received, 1);
    assert!(matches!(
        d.push(&packets[1], 48).unwrap(),
        Push::Fresh { missing: 0, .. }
    ));
}

#[test]
fn jitter_follows_rfc_3550_a8() {
    let format = AudioFormat::aes67(1);
    let mut packetizer = Packetizer::new(format, SSRC, 0, 0).unwrap();
    let packets = packetizer.push(&signal(48 * 200, 1));
    let mut d = Depacketizer::new(format).unwrap();
    // Every other packet arrives 24 periods (0.5 ms) late: |D| is 24 on every packet after the first.
    for (n, packet) in packets.iter().enumerate() {
        let late = if n % 2 == 1 { 24 } else { 0 };
        d.push(packet, n as u32 * 48 + late).unwrap();
    }
    let jitter = d.stats().jitter;
    assert!(
        (22..=24).contains(&jitter),
        "J converges on |D| = 24, got {jitter}"
    );
}

#[test]
fn formats_aes67_does_not_name_are_refused() {
    let ok = AudioFormat::aes67(8);
    assert_eq!(ok.validate(), Ok(()));
    assert_eq!(
        AudioFormat { rate: 32_000, ..ok }.validate(),
        Err(FormatError::Rate(32_000))
    );
    assert_eq!(
        AudioFormat { channels: 0, ..ok }.validate(),
        Err(FormatError::Channels(0))
    );
    assert_eq!(
        AudioFormat {
            payload_type: 10,
            ..ok
        }
        .validate(),
        Err(FormatError::PayloadType(10))
    );
    // 4 ms of 8 channels of L24 at 48 kHz is 4608 bytes: AES67 caps a payload at 1440.
    assert_eq!(
        AudioFormat {
            ptime: PacketTime::Ms4,
            ..ok
        }
        .validate(),
        Err(FormatError::TooLong(4608))
    );
    assert!(Packetizer::new(AudioFormat { channels: 65, ..ok }, SSRC, 0, 0).is_err());
}

#[test]
fn packet_times_hold_aes67s_sample_counts() {
    let periods = |rate| {
        [
            PacketTime::Us125,
            PacketTime::Us250,
            PacketTime::Us333,
            PacketTime::Ms1,
            PacketTime::Ms4,
        ]
        .map(|p| p.samples(rate))
    };
    assert_eq!(periods(48_000), [6, 12, 16, 48, 192]);
    assert_eq!(periods(44_100), [6, 12, 16, 48, 192]);
    assert_eq!(periods(96_000), [12, 24, 32, 96, 384]);
}

#[test]
fn the_sdp_media_section_is_what_an_aes67_receiver_reads() {
    let sdp = AudioFormat::aes67(2).sdp_media(5004, &ClockDomain::Sender);
    assert_eq!(
        sdp,
        "m=audio 5004 RTP/AVP 96\r\na=rtpmap:96 L24/48000/2\r\na=ptime:1\r\na=ts-refclk:local\r\na=mediaclk:sender\r\n"
    );
}

#[test]
fn a_report_round_trips_and_a_malformed_one_is_refused() {
    let report = Report {
        ssrc: SSRC,
        fraction_lost: 25,
        cumulative_lost: -3,
        highest_seq: 70_000,
        jitter: 12,
    };
    let bytes = report.encode();
    assert_eq!(Report::decode(&bytes), Ok(report));
    assert_eq!(Report::decode(&bytes[..19]), Err(ReportError::Length(19)));
    let mut version = bytes;
    version[0] = 2;
    assert_eq!(Report::decode(&version), Err(ReportError::Version(2)));
    let mut reserved = bytes;
    reserved[3] = 1;
    assert_eq!(Report::decode(&reserved), Err(ReportError::Reserved));
}

/// A small deterministic generator: the same garbage every run, no dependency.
fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn garbage_is_refused_or_counted_and_never_panics() {
    let format = AudioFormat::aes67(2);
    let mut d = Depacketizer::new(format).unwrap();
    let mut state = 0x9E37_79B9_7F4A_7C15;
    let mut packetizer = Packetizer::new(format, SSRC, 0, 0).unwrap();
    let template = packetizer.push(&signal(48, 2)).remove(0);
    for round in 0..20_000u32 {
        let len = (xorshift(&mut state) % 400) as usize;
        let mut bytes: Vec<u8> = (0..len).map(|_| xorshift(&mut state) as u8).collect();
        if round % 3 == 0 && len >= HEADER_LEN {
            // Mostly well-formed: a real header with random sequence and timestamp, so the counting paths run.
            bytes = template.clone();
            bytes[2..8].copy_from_slice(&xorshift(&mut state).to_be_bytes()[..6]);
        }
        let _ = rtp::parse(&bytes);
        let _ = d.push(&bytes, round);
        let _ = Report::decode(&bytes);
    }
    let stats = d.stats();
    assert!(stats.received > 0 && stats.refused > 0);
}
