//! The codec's tests. The audio is a generated, speech-like fixture (a gliding pulse train through
//! vowel formants, noise bursts and pauses): no recorded voice, no PCM in git. Loss is injected with a seeded RNG.
//! `opus_loss_and_cpu_report` prints the receipt's table; run it with `--release -- --nocapture` for CPU numbers.

use std::time::Instant;

use super::*;
use crate::voice::RATE_HZ;

const FS: f32 = RATE_HZ as f32;

/// xorshift64*: seeded, so every run injects the same losses.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed.max(1))
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniform in [0, 1).
    fn unit(&mut self) -> f32 {
        (self.next_u64() >> 40) as f32 / (1u64 << 24) as f32
    }

    fn range(&mut self, lo: f32, hi: f32) -> f32 {
        lo + (hi - lo) * self.unit()
    }
}

/// A two-pole resonator at `freq` Hz with bandwidth `bw` Hz, unity gain at its peak (roughly).
struct Resonator {
    a1: f32,
    a2: f32,
    gain: f32,
    y1: f32,
    y2: f32,
}

impl Resonator {
    fn new(freq: f32, bw: f32) -> Self {
        let r = (-std::f32::consts::PI * bw / FS).exp();
        let theta = 2.0 * std::f32::consts::PI * freq / FS;
        Resonator {
            a1: 2.0 * r * theta.cos(),
            a2: -r * r,
            gain: 1.0 - r,
            y1: 0.0,
            y2: 0.0,
        }
    }

    fn tune(&mut self, freq: f32, bw: f32) {
        let fresh = Resonator::new(freq, bw);
        self.a1 = fresh.a1;
        self.a2 = fresh.a2;
        self.gain = fresh.gain;
    }

    fn step(&mut self, x: f32) -> f32 {
        let y = self.gain * x + self.a1 * self.y1 + self.a2 * self.y2;
        self.y2 = self.y1;
        self.y1 = y;
        y
    }
}

/// Five vowels' first three formants (Hz).
const VOWELS: [[f32; 3]; 5] = [
    [700.0, 1220.0, 2600.0],
    [270.0, 2290.0, 3010.0],
    [300.0, 870.0, 2240.0],
    [530.0, 1840.0, 2480.0],
    [570.0, 840.0, 2410.0],
];

/// `frames` 20 ms frames of a speech-like signal: syllables (a voiced vowel, sometimes led by a fricative), then a
/// pause, with the pitch gliding between 90 and 220 Hz. Each vowel sits at about -20 to -25 dBFS RMS and each
/// fricative about 12 dB under it, over a room-noise floor near -65 dBFS.
fn speech_like(frames: usize, seed: u64) -> Vec<i16> {
    let total = frames * FRAME;
    let mut rng = Rng::new(seed);
    let mut out: Vec<f32> = (0..total).map(|_| rng.range(-30.0, 30.0)).collect();
    let mut formants = [
        Resonator::new(700.0, 90.0),
        Resonator::new(1220.0, 110.0),
        Resonator::new(2600.0, 160.0),
    ];
    let mut hiss = Resonator::new(4500.0, 2000.0);
    let mut phase = 0f32;
    let mut i = 0usize;
    while i < total {
        // A fricative onset on some syllables.
        if rng.unit() < 0.4 {
            let len = (rng.range(0.04, 0.10) * FS) as usize;
            let segment: Vec<f32> = (0..len)
                .map(|n| envelope(n, len) * hiss.step(rng.range(-1.0, 1.0)))
                .collect();
            let level = rng.range(600.0, 1_000.0);
            place(&mut out, i, &segment, level);
            i += len;
        }
        // The vowel.
        let vowel = VOWELS[(rng.next_u64() % VOWELS.len() as u64) as usize];
        for (k, r) in formants.iter_mut().enumerate() {
            r.tune(vowel[k], 70.0 + 45.0 * k as f32);
        }
        let len = (rng.range(0.12, 0.28) * FS) as usize;
        let (f0_start, f0_end) = (rng.range(110.0, 200.0), rng.range(90.0, 220.0));
        let segment: Vec<f32> = (0..len)
            .map(|n| {
                let t = n as f32 / len as f32;
                let f0 = f0_start + (f0_end - f0_start) * t + rng.range(-1.5, 1.5);
                phase += f0 / FS;
                // A glottal-like source: one sharp pulse per period, plus a little aspiration.
                let pulse = if phase >= 1.0 {
                    phase -= 1.0;
                    1.0
                } else {
                    0.0
                };
                let mut y = pulse + rng.range(-0.02, 0.02);
                for r in formants.iter_mut() {
                    y = r.step(y);
                }
                envelope(n, len) * y
            })
            .collect();
        let level = rng.range(1_800.0, 3_300.0);
        place(&mut out, i, &segment, level);
        i += len;
        // The pause between syllables (sometimes a longer one).
        let pause = if rng.unit() < 0.2 {
            rng.range(0.25, 0.5)
        } else {
            rng.range(0.04, 0.12)
        };
        i += (pause * FS) as usize;
    }
    out.iter()
        .map(|s| s.round().clamp(-32_767.0, 32_767.0) as i16)
        .collect()
}

/// Add `segment` into `out` at `start`, scaled to `rms` (in PCM16 units), cut at the end of `out`.
fn place(out: &mut [f32], start: usize, segment: &[f32], rms: f32) {
    let own = (segment.iter().map(|s| s * s).sum::<f32>() / segment.len().max(1) as f32).sqrt();
    let gain = if own > 0.0 { rms / own } else { 0.0 };
    for (o, s) in out.iter_mut().skip(start).zip(segment) {
        *o += s * gain;
    }
}

/// A raised-cosine attack and decay of 15 ms.
fn envelope(n: usize, len: usize) -> f32 {
    let edge = (0.015 * FS) as usize;
    let edge = edge.min(len / 2).max(1);
    let ramp = |k: usize| 0.5 - 0.5 * (std::f32::consts::PI * k as f32 / edge as f32).cos();
    if n < edge {
        ramp(n)
    } else if n + edge > len {
        ramp(len - n)
    } else {
        1.0
    }
}

fn snr_db(reference: &[i16], test: &[i16]) -> f64 {
    let (mut signal, mut noise) = (0f64, 0f64);
    for (r, t) in reference.iter().zip(test) {
        let r = f64::from(*r);
        signal += r * r;
        noise += (r - f64::from(*t)).powi(2);
    }
    if noise == 0.0 {
        return 99.0;
    }
    10.0 * (signal.max(1e-9) / noise).log10()
}

/// The SNR of the Hann-windowed magnitude spectra (0-12 kHz) of one frame: blind to phase and to a shift of a few
/// samples, which a waveform SNR punishes although the ear does not.
fn spectral_snr_db(reference: &[i16], test: &[i16]) -> f64 {
    let n = reference.len().min(test.len());
    let magnitudes = |x: &[i16]| -> Vec<f64> {
        (0..n / 2)
            .map(|k| {
                let (mut re, mut im) = (0f64, 0f64);
                for (i, s) in x[..n].iter().enumerate() {
                    let w = 0.5 - 0.5 * (2.0 * std::f64::consts::PI * i as f64 / n as f64).cos();
                    let a = -2.0 * std::f64::consts::PI * (k * i) as f64 / n as f64;
                    re += w * f64::from(*s) * a.cos();
                    im += w * f64::from(*s) * a.sin();
                }
                (re * re + im * im).sqrt()
            })
            .collect()
    };
    let (r, t) = (magnitudes(reference), magnitudes(test));
    let signal: f64 = r.iter().map(|m| m * m).sum();
    let noise: f64 = r.iter().zip(&t).map(|(a, b)| (a - b).powi(2)).sum();
    if noise == 0.0 {
        return 99.0;
    }
    10.0 * (signal.max(1e-9) / noise).log10()
}

fn energy(frame: &[i16]) -> f64 {
    frame.iter().map(|s| f64::from(*s).powi(2)).sum()
}

fn encode_all(enc: &mut VoiceEncoder, pcm: &[i16]) -> Vec<Vec<u8>> {
    pcm.as_chunks::<FRAME>()
        .0
        .iter()
        .map(|frame| enc.encode(frame).expect("encode").to_vec())
        .collect()
}

fn decode_all(packets: &[Vec<u8>]) -> Vec<Vec<i16>> {
    let mut dec = VoiceDecoder::new().expect("decoder");
    packets
        .iter()
        .map(|p| {
            let mut pcm = vec![0i16; FRAME];
            dec.decode(p, &mut pcm).expect("decode");
            pcm
        })
        .collect()
}

#[test]
fn opus_fec_rebuilds_one_lost_frame() {
    let pcm = speech_like(150, 0x5eed_0001);
    let mut enc = VoiceEncoder::uplink().expect("encoder");
    let packets = encode_all(&mut enc, &pcm);
    let reference = decode_all(&packets);

    // The loudest frame past the first second: mid-vowel, where losing it is heard.
    let k = (50..140)
        .max_by(|a, b| energy(&reference[*a]).total_cmp(&energy(&reference[*b])))
        .expect("a frame");
    assert!(
        OpusDecoder::packet_has_lbrr(&packets[k + 1]).expect("parse"),
        "frame {}'s packet carries no FEC for frame {k}",
        k + 1
    );

    let run = |use_next: bool| {
        let mut dec = VoiceDecoder::new().expect("decoder");
        let mut out = vec![vec![0i16; FRAME]; packets.len()];
        let mut filled = None;
        for (i, packet) in packets.iter().enumerate() {
            if i == k {
                let next = use_next.then(|| packets[k + 1].as_slice());
                filled = Some(dec.fill_missing(next, &mut out[i]).expect("fill"));
            } else {
                dec.decode(packet, &mut out[i]).expect("decode");
            }
        }
        (out, filled.expect("frame k was filled"), dec.counts())
    };
    let (fec_out, fec_how, fec_counts) = run(true);
    let (plc_out, plc_how, plc_counts) = run(false);

    assert_eq!(fec_how, Filled::Fec);
    assert_eq!(plc_how, Filled::Concealed);
    assert_eq!(fec_counts.fec_recovered, 1);
    assert_eq!(fec_counts.decoded, packets.len() as u64 - 1);
    assert_eq!(plc_counts.concealed, 1);

    let fec_snr = spectral_snr_db(&reference[k], &fec_out[k]);
    let plc_snr = spectral_snr_db(&reference[k], &plc_out[k]);
    eprintln!(
        "frame {k}: FEC rebuilt {fec_snr:.1} dB, PLC {plc_snr:.1} dB (spectral SNR against the lossless decode; \
         waveform {:.1} / {:.1} dB)",
        snr_db(&reference[k], &fec_out[k]),
        snr_db(&reference[k], &plc_out[k])
    );
    assert!(
        energy(&fec_out[k]) > 0.1 * energy(&reference[k]),
        "the rebuilt frame is near silent"
    );
    assert!(
        fec_snr > 10.0 && fec_snr > plc_snr + 6.0,
        "FEC ({fec_snr:.1} dB) is not clearly better than PLC ({plc_snr:.1} dB)"
    );
    // The frame after the loss decodes from its own packet either way, and FEC leaves it closer to the lossless one.
    assert!(
        spectral_snr_db(&reference[k + 1], &fec_out[k + 1])
            >= spectral_snr_db(&reference[k + 1], &plc_out[k + 1]) - 1.0
    );
}

#[test]
fn the_fixture_round_trips_and_packets_fit_the_budget() {
    let pcm = speech_like(250, 0x5eed_0002);
    for (direction, lo, hi) in [("uplink", 30.0, 90.0), ("reply", 45.0, 115.0)] {
        let mut enc = encoder(direction);
        let packets = encode_all(&mut enc, &pcm);
        let mean = packets.iter().map(Vec::len).sum::<usize>() as f64 / packets.len() as f64;
        let max = packets.iter().map(Vec::len).max().unwrap_or(0);
        assert!(
            max + crate::voice::HEADER_LEN <= 1200,
            "a {max}-byte packet"
        );
        // The decode lags the input by about the lookahead; at the best lag it follows the waveform.
        let decoded: Vec<i16> = decode_all(&packets).concat();
        let (lag, snr) = (0..=FRAME)
            .map(|lag| (lag, snr_db(&pcm[..pcm.len() - lag], &decoded[lag..])))
            .max_by(|a, b| a.1.total_cmp(&b.1))
            .expect("a lag");
        let (silk, hybrid, celt, lbrr) = modes(&packets);
        eprintln!(
            "{direction}: mean {mean:.1} B, max {max} B, best lag {lag} samples, SNR {snr:.1} dB; \
             SILK {silk} / hybrid {hybrid} / CELT {celt}, {lbrr} with FEC"
        );
        // Which frames carry FEC, by the frame's level (SILK codes LBRR only where its VAD reads speech).
        let mut by_level = [(0usize, 0usize); 5];
        let frames = pcm.as_chunks::<FRAME>().0.iter();
        for (i, frame) in frames.enumerate().take(packets.len() - 1) {
            let rms = (energy(frame) / FRAME as f64).sqrt().max(1.0);
            let dbfs = 20.0 * (rms / 32_768.0).log10();
            let bucket = match dbfs {
                d if d < -50.0 => 0,
                d if d < -40.0 => 1,
                d if d < -30.0 => 2,
                d if d < -20.0 => 3,
                _ => 4,
            };
            by_level[bucket].0 += 1;
            if OpusDecoder::packet_has_lbrr(&packets[i + 1]).unwrap_or(false) {
                by_level[bucket].1 += 1;
            }
        }
        eprintln!("{direction}: frames / with FEC by level (<-50, -50..-40, -40..-30, -30..-20, >-20 dBFS): {by_level:?}");
        assert!(
            (lo..=hi).contains(&mean),
            "{direction}: mean packet {mean:.1} bytes"
        );
        assert!(snr > 6.0, "{direction}: SNR {snr:.1} dB at lag {lag}");
        // The decode's lag is the lookahead, give or take the SILK resampler's few samples.
        assert!(
            lag.abs_diff(LOOKAHEAD_SAMPLES as usize) <= 8,
            "{direction}: lag {lag}"
        );
        // Every frame louder than -40 dBFS carries FEC for itself in the next packet.
        for (bucket, (frames, with_fec)) in by_level.iter().enumerate().skip(2) {
            assert_eq!(frames, with_fec, "{direction}: level bucket {bucket}");
        }
        assert_eq!(
            celt, 0,
            "{direction}: speech went to CELT, which carries no FEC"
        );
    }
}

#[test]
fn the_lookahead_is_6_5_ms_at_24_khz() {
    let enc = VoiceEncoder::uplink().expect("encoder");
    assert_eq!(enc.lookahead_samples(), LOOKAHEAD_SAMPLES);
    assert_eq!(
        LOOKAHEAD_SAMPLES * 1000 * 10 / RATE_HZ,
        65,
        "156 samples at 24 kHz is 6.5 ms"
    );
}

#[test]
fn expected_loss_clamps_to_the_floor_and_ceiling() {
    let mut enc = VoiceEncoder::reply().expect("encoder");
    assert_eq!(enc.expected_loss(), LOSS_FLOOR_PCT);
    assert_eq!(enc.set_expected_loss(0.0), 2);
    assert_eq!(enc.set_expected_loss(7.2), 8);
    assert_eq!(enc.set_expected_loss(55.0), 20);
    assert_eq!(enc.set_expected_loss(f32::NAN), 2);
}

#[test]
fn a_frame_is_480_samples() {
    let mut enc = VoiceEncoder::uplink().expect("encoder");
    assert_eq!(
        enc.encode(&[0i16; 479]).err(),
        Some(OpusError::FrameLength(479))
    );
    let mut dec = VoiceDecoder::new().expect("decoder");
    let mut short = [0i16; 240];
    assert_eq!(
        dec.fill_missing(None, &mut short).err(),
        Some(OpusError::FrameLength(240))
    );
}

#[test]
fn concealment_fades_to_silence_after_three_frames() {
    let pcm = speech_like(60, 0x5eed_0003);
    let mut enc = VoiceEncoder::uplink().expect("encoder");
    let packets = encode_all(&mut enc, &pcm);
    let mut dec = VoiceDecoder::new().expect("decoder");
    let mut frame = vec![0i16; FRAME];
    // Decode up to the loudest frame, then lose everything after it.
    let loud = (10..55)
        .max_by(|a, b| {
            energy(&pcm[a * FRAME..(a + 1) * FRAME])
                .total_cmp(&energy(&pcm[b * FRAME..(b + 1) * FRAME]))
        })
        .expect("a frame");
    for packet in &packets[..=loud] {
        dec.decode(packet, &mut frame).expect("decode");
    }
    let mut how = Vec::new();
    for _ in 0..5 {
        how.push(dec.fill_missing(None, &mut frame).expect("fill"));
        if how.len() == 3 {
            assert_eq!(
                frame[FRAME - 1],
                0,
                "the third concealed frame ends faded out"
            );
        }
    }
    assert_eq!(
        how,
        [
            Filled::Concealed,
            Filled::Concealed,
            Filled::Concealed,
            Filled::Silence,
            Filled::Silence
        ]
    );
    assert!(frame.iter().all(|s| *s == 0));
    assert_eq!(dec.counts().concealed, 3);
    assert_eq!(dec.counts().silenced, 2);
    // A frame that arrives ends the run: the next loss is concealed again, not silence.
    dec.decode(&packets[loud + 6], &mut frame).expect("decode");
    assert_eq!(
        dec.fill_missing(None, &mut frame).expect("fill"),
        Filled::Concealed
    );
}

fn encoder(direction: &str) -> VoiceEncoder {
    match direction {
        "uplink" => VoiceEncoder::uplink(),
        _ => VoiceEncoder::reply(),
    }
    .expect("encoder")
}

/// Packets per Opus mode (from the TOC byte's config: 0-11 SILK, 12-15 hybrid, 16-31 CELT) and those carrying LBRR.
fn modes(packets: &[Vec<u8>]) -> (usize, usize, usize, usize) {
    let (mut silk, mut hybrid, mut celt, mut lbrr) = (0, 0, 0, 0);
    for p in packets {
        match p[0] >> 3 {
            0..=11 => silk += 1,
            12..=15 => hybrid += 1,
            _ => celt += 1,
        }
        if OpusDecoder::packet_has_lbrr(p).unwrap_or(false) {
            lbrr += 1;
        }
    }
    (silk, hybrid, celt, lbrr)
}

/// One loss condition's outcome.
struct Row {
    kbps: u32,
    lbrr: usize,
    single: u64,
    fec_spectral_db: f64,
    concealed_spectral_db: f64,
    loss_pct: f32,
    frames: usize,
    lost: u64,
    counts: DecodeCounts,
    snr_db: f64,
    encode_us: (f64, f64),
    decode_us: (f64, f64),
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn run_condition(pcm: &[i16], direction: &str, loss_pct: f32, seed: u64) -> Row {
    let mut enc = encoder(direction);
    enc.set_expected_loss(loss_pct);
    let mut encode_us = Vec::new();
    let mut packets = Vec::new();
    for frame in pcm.as_chunks::<FRAME>().0 {
        let t = Instant::now();
        let packet = enc.encode(frame).expect("encode").to_vec();
        encode_us.push(t.elapsed().as_secs_f64() * 1e6);
        packets.push(packet);
    }
    let reference = decode_all(&packets).concat();

    let mut rng = Rng::new(seed);
    let lost: Vec<bool> = packets
        .iter()
        .map(|_| rng.unit() * 100.0 < loss_pct)
        .collect();
    let mut dec = VoiceDecoder::new().expect("decoder");
    let mut decode_us = Vec::new();
    let mut out = vec![0i16; pcm.len()];
    let (mut fec_db, mut plc_db) = (Vec::new(), Vec::new());
    for (i, packet) in packets.iter().enumerate() {
        let frame = &mut out[i * FRAME..(i + 1) * FRAME];
        let t = Instant::now();
        if lost[i] {
            // The receiver holds one frame of depth: the next frame is here when it was not lost too.
            let next = packets
                .get(i + 1)
                .filter(|_| !lost.get(i + 1).copied().unwrap_or(true));
            let how = dec
                .fill_missing(next.map(Vec::as_slice), frame)
                .expect("fill");
            decode_us.push(t.elapsed().as_secs_f64() * 1e6);
            let wanted = &reference[i * FRAME..(i + 1) * FRAME];
            if energy(wanted) > 0.0 {
                let db = spectral_snr_db(wanted, frame);
                match how {
                    Filled::Fec => fec_db.push(db),
                    Filled::Concealed => plc_db.push(db),
                    Filled::Silence => {}
                }
            }
        } else {
            dec.decode(packet, frame).expect("decode");
            decode_us.push(t.elapsed().as_secs_f64() * 1e6);
        }
    }
    let mean = |v: &[f64]| {
        if v.is_empty() {
            f64::NAN
        } else {
            v.iter().sum::<f64>() / v.len() as f64
        }
    };
    encode_us.sort_by(f64::total_cmp);
    decode_us.sort_by(f64::total_cmp);
    // A single loss: the next frame arrived, so FEC can rebuild it when that frame carries LBRR.
    let single = (0..packets.len())
        .filter(|i| lost[*i] && !lost.get(i + 1).copied().unwrap_or(true))
        .count() as u64;
    Row {
        kbps: if direction == "uplink" {
            UPLINK_KBPS
        } else {
            REPLY_KBPS
        },
        lbrr: modes(&packets).3,
        single,
        fec_spectral_db: mean(&fec_db),
        concealed_spectral_db: mean(&plc_db),
        loss_pct,
        frames: packets.len(),
        lost: lost.iter().filter(|l| **l).count() as u64,
        counts: dec.counts(),
        snr_db: snr_db(&reference, &out),
        encode_us: (percentile(&encode_us, 0.5), percentile(&encode_us, 0.95)),
        decode_us: (percentile(&decode_us, 0.5), percentile(&decode_us, 0.95)),
    }
}

#[test]
fn opus_loss_and_cpu_report() {
    // 2,500 frames: 50 s of the fixture per condition.
    let pcm = speech_like(2_500, 0x5eed_0010);
    let build = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    eprintln!("| direction | kbit/s | loss | frames | packets with FEC | lost | single losses | FEC-rebuilt | concealed | silenced | spectral SNR rebuilt / concealed | SNR vs lossless | encode p50/p95 | decode p50/p95 |");
    eprintln!(
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"
    );
    for direction in ["uplink", "reply"] {
        for (loss_pct, seed) in [(0.0, 11), (2.0, 12), (10.0, 13)] {
            let row = run_condition(&pcm, direction, loss_pct, seed);
            let c = row.counts;
            eprintln!(
                "| {direction} | {} | {} % | {} | {} | {} | {} | {} | {} | {} | {:.1} / {:.1} dB | {:.1} dB | {:.0} / {:.0} us | {:.0} / {:.0} us |",
                row.kbps,
                row.loss_pct,
                row.frames,
                row.lbrr,
                row.lost,
                row.single,
                c.fec_recovered,
                c.concealed,
                c.silenced,
                row.fec_spectral_db,
                row.concealed_spectral_db,
                row.snr_db,
                row.encode_us.0,
                row.encode_us.1,
                row.decode_us.0,
                row.decode_us.1
            );
            // Every frame is accounted for exactly once.
            assert_eq!(
                c.decoded + c.fec_recovered + c.concealed + c.silenced,
                row.frames as u64
            );
            assert_eq!(c.fec_recovered + c.concealed + c.silenced, row.lost);
            if loss_pct == 0.0 {
                assert_eq!(row.lost, 0);
                assert!(
                    row.snr_db >= 99.0,
                    "no loss decodes exactly as the lossless reference"
                );
            } else {
                assert!(row.lost > 0);
                // Single losses in speech are rebuilt; a loss in a pause has no FEC to use (SILK's VAD reads no speech).
                assert!(
                    c.fec_recovered > 0,
                    "{direction} at {loss_pct} %: no frame was rebuilt"
                );
                // A rebuilt frame is far closer to the lossless one than a concealed one.
                assert!(
                    row.fec_spectral_db > row.concealed_spectral_db + 6.0,
                    "{direction} at {loss_pct} %: rebuilt {:.1} dB, concealed {:.1} dB",
                    row.fec_spectral_db,
                    row.concealed_spectral_db
                );
            }
        }
    }
    eprintln!("build: {build}; lookahead {LOOKAHEAD_SAMPLES} samples (6.5 ms)");
}
