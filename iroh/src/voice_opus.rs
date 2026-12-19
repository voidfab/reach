//! The Opus pair of
//! `vulpine/voice/1`, behind this crate's `voice` feature.
//!
//! - **One encoder per direction** ([`VoiceEncoder`]): 24 kHz mono, application VOIP, 20 ms frames, VBR, complexity
//!   [`COMPLEXITY`], signal voice, in-band FEC (LBRR) on, DTX off (the gateway's segmenter reads silence to end a
//!   turn). [`VoiceEncoder::uplink`] runs at [`UPLINK_KBPS`] (speech to STT) capped at wideband, [`VoiceEncoder::reply`]
//!   at [`REPLY_KBPS`] (TTS) up to super-wideband. The expected-loss input follows the measured loss, clamped to the
//!   codec's
//!   floor and ceiling ([`VoiceEncoder::set_expected_loss`]).
//! - **Why the uplink is capped at wideband** (LBRR's bitrate floor, read at the pin): opurs's
//!   `decide_fec` (`src/opus/opus_encoder.rs` lines 1275-1320, thresholds `FEC_THRESHOLDS` at line 154) turns LBRR on
//!   only when the encoder's equivalent rate (`compute_equiv_rate`, line 1377: 24 kbit/s at complexity 8 and 2 % loss
//!   is about 21.4 kbit/s) beats the bandwidth's threshold scaled by `(125 - loss) / 100`: 20.9 kbit/s for wideband,
//!   25.8 kbit/s for super-wideband. At or under 5 % loss it never steps the bandwidth down to find one, so a 24 kbit/s
//!   super-wideband uplink carried no FEC at all (measured: 0 of 69 losses rebuilt). Wideband is an 8 kHz passband, and
//!   the speech-to-text decoder reads 16 kHz audio, so the cap removes nothing STT hears. The
//!   reply keeps super-wideband: at 32 kbit/s its equivalent rate (about 28.5 kbit/s) clears that threshold.
//! - **One decoder per direction** ([`VoiceDecoder`]): a frame that arrives decodes; a lost frame is rebuilt from the
//!   next frame's FEC when the next frame is already here and carries it, else concealed by the decoder (PLC); the
//!   [`FADE_AFTER`]th concealed frame in a row fades out and every later one is silence (60 ms then silence). A
//!   frame that arrives after its playout time is the jitter buffer's to drop, never this decoder's to play.
//! - **The lookahead** read from opurs at the pin (`src/opus/opus_encoder.rs`): `lookahead()` (lines 691-699) returns
//!   `fs / 400` plus `delay_compensation` outside the restricted-low-delay and restricted-CELT applications, and
//!   `new()` sets `delay_compensation: fs / 250` (line 219). At 24 kHz that is 60 + 96 = 156 samples, 6.5 ms, so a
//!   20 ms frame carries 26.5 ms of algorithmic delay. [`LOOKAHEAD_SAMPLES`] holds the number and a test reads it back.
//!
//! The bridge itself (Opus to PCM16 up, PCM16 to Opus down, the epochs and pacing) is [`super::bridge`]. Nothing
//! here touches the network or the gateway.

use std::fmt;

use opurs::{
    Application, Bandwidth, Bitrate, Channels, ErrorCode, OpusDecoder, OpusEncoder, SampleRate,
    Signal,
};

use super::{FRAME_SAMPLES, MAX_PACKET, REPLY_KBPS, UPLINK_KBPS};

/// One 20 ms frame of 24 kHz mono PCM16: 480 samples.
pub const FRAME: usize = FRAME_SAMPLES as usize;
/// Complexity 8 off a phone (5 on a phone, when a phone client exists).
pub const COMPLEXITY: i32 = 8;
/// The expected-loss input never goes under 2 % (FEC stays in every packet) ...
pub const LOSS_FLOOR_PCT: u8 = 2;
/// ... nor over 20 % (LBRR's bit cost stops paying past that).
pub const LOSS_CEILING_PCT: u8 = 20;
/// The third concealed frame in a row fades out; every later one is silence.
pub const FADE_AFTER: u32 = 3;
/// The encoder's lookahead at 24 kHz in VOIP (`fs / 400 + fs / 250`, read from opurs; see the module notes).
pub const LOOKAHEAD_SAMPLES: u32 = 156;

/// Why the codec refused a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpusError {
    /// A PCM frame that is not [`FRAME`] samples long.
    FrameLength(usize),
    /// opurs refused (its error code).
    Refused(ErrorCode),
}

impl fmt::Display for OpusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpusError::FrameLength(n) => write!(f, "a frame is {FRAME} samples, not {n}"),
            OpusError::Refused(code) => write!(f, "opus refused: {code:?}"),
        }
    }
}

impl std::error::Error for OpusError {}

impl From<ErrorCode> for OpusError {
    fn from(code: ErrorCode) -> Self {
        OpusError::Refused(code)
    }
}

fn check_frame(len: usize) -> Result<(), OpusError> {
    if len == FRAME {
        Ok(())
    } else {
        Err(OpusError::FrameLength(len))
    }
}

/// The Opus encoder of one direction (the codec's settings).
pub struct VoiceEncoder {
    enc: OpusEncoder,
    packet: Box<[u8; MAX_PACKET]>,
    loss_pct: u8,
}

impl VoiceEncoder {
    /// An encoder at `kbps` with the passband capped at `max_bandwidth`, the codec's settings and the loss floor as its
    /// expected loss.
    pub fn new(kbps: u32, max_bandwidth: Bandwidth) -> Result<Self, OpusError> {
        let mut enc = OpusEncoder::new(SampleRate::Hz24000, Channels::Mono, Application::Voip)?;
        let bits = i32::try_from(kbps.saturating_mul(1000)).unwrap_or(i32::MAX);
        enc.set_bitrate(Bitrate::Bits(bits));
        enc.set_max_bandwidth(max_bandwidth);
        enc.set_vbr(true);
        enc.set_complexity(COMPLEXITY)?;
        enc.set_signal(Some(Signal::Voice));
        enc.set_inband_fec(1)?;
        enc.set_dtx(false);
        enc.set_packet_loss_perc(i32::from(LOSS_FLOOR_PCT))?;
        Ok(VoiceEncoder {
            enc,
            packet: Box::new([0u8; MAX_PACKET]),
            loss_pct: LOSS_FLOOR_PCT,
        })
    }

    /// The client's mic encoder: [`UPLINK_KBPS`], wideband (see the module notes: FEC needs it at this rate).
    pub fn uplink() -> Result<Self, OpusError> {
        VoiceEncoder::new(UPLINK_KBPS, Bandwidth::Wideband)
    }

    /// The helper's reply encoder: [`REPLY_KBPS`], up to super-wideband (a 24 kHz stream's ceiling).
    pub fn reply() -> Result<Self, OpusError> {
        VoiceEncoder::new(REPLY_KBPS, Bandwidth::Superwideband)
    }

    /// Feed the measured loss of the last window (percent); the encoder's expected-loss input is it rounded up and
    /// clamped to [`LOSS_FLOOR_PCT`]..=[`LOSS_CEILING_PCT`]. Returns the value set.
    pub fn set_expected_loss(&mut self, measured_pct: f32) -> u8 {
        let pct = if measured_pct.is_finite() {
            measured_pct
                .ceil()
                .clamp(f32::from(LOSS_FLOOR_PCT), f32::from(LOSS_CEILING_PCT)) as u8
        } else {
            LOSS_FLOOR_PCT
        };
        if pct != self.loss_pct && self.enc.set_packet_loss_perc(i32::from(pct)).is_ok() {
            self.loss_pct = pct;
        }
        self.loss_pct
    }

    /// The expected-loss input in force.
    pub fn expected_loss(&self) -> u8 {
        self.loss_pct
    }

    /// Encode one 20 ms frame; the packet borrows the encoder's buffer until the next call.
    pub fn encode(&mut self, pcm: &[i16]) -> Result<&[u8], OpusError> {
        check_frame(pcm.len())?;
        let n = self.enc.encode(pcm, &mut self.packet[..])?;
        Ok(&self.packet[..n])
    }

    /// The encoder's lookahead in samples at 24 kHz, as opurs reports it.
    pub fn lookahead_samples(&self) -> u32 {
        u32::try_from(self.enc.lookahead()).unwrap_or(0)
    }
}

/// True when `packet` carries in-band FEC for the frame before it (the header's `FLAG_FEC`).
pub fn carries_fec(packet: &[u8]) -> bool {
    !packet.is_empty() && OpusDecoder::packet_has_lbrr(packet).unwrap_or(false)
}

/// How a missing frame was filled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filled {
    /// Rebuilt from the next frame's in-band FEC.
    Fec,
    /// Concealed by the decoder (PLC); the [`FADE_AFTER`]th in a row fades out.
    Concealed,
    /// Past [`FADE_AFTER`] concealed frames in a row: silence.
    Silence,
}

/// What a decoder has done, for the `voice_media` trace row (counts only).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct DecodeCounts {
    pub decoded: u64,
    pub fec_recovered: u64,
    pub concealed: u64,
    pub silenced: u64,
}

/// The Opus decoder of one direction, with the codec's FEC-then-PLC-then-silence rule for a missing frame.
pub struct VoiceDecoder {
    dec: OpusDecoder,
    concealed_run: u32,
    counts: DecodeCounts,
}

impl VoiceDecoder {
    pub fn new() -> Result<Self, OpusError> {
        Ok(VoiceDecoder {
            dec: OpusDecoder::new(SampleRate::Hz24000, Channels::Mono)?,
            concealed_run: 0,
            counts: DecodeCounts::default(),
        })
    }

    /// Decode a frame that arrived into `pcm` ([`FRAME`] samples).
    pub fn decode(&mut self, packet: &[u8], pcm: &mut [i16]) -> Result<(), OpusError> {
        check_frame(pcm.len())?;
        let n = self.dec.decode(packet, pcm, FRAME as i32, false)?;
        pcm[n..].fill(0);
        self.concealed_run = 0;
        self.counts.decoded += 1;
        Ok(())
    }

    /// Fill a missing frame into `pcm`. `next` is the following frame when it is already here: its FEC rebuilds the
    /// missing one when it carries LBRR. Else the decoder conceals it, and past [`FADE_AFTER`] in a row it is silence.
    pub fn fill_missing(
        &mut self,
        next: Option<&[u8]>,
        pcm: &mut [i16],
    ) -> Result<Filled, OpusError> {
        check_frame(pcm.len())?;
        let fec = next.filter(|p| carries_fec(p));
        if let Some(next) = fec {
            self.dec.decode(next, pcm, FRAME as i32, true)?;
            self.concealed_run = 0;
            self.counts.fec_recovered += 1;
            return Ok(Filled::Fec);
        }
        // The decoder conceals on every missing frame, past the fade too, so its state follows the stream's timeline.
        self.dec.decode(&[], pcm, FRAME as i32, false)?;
        self.concealed_run = self.concealed_run.saturating_add(1);
        if self.concealed_run > FADE_AFTER {
            pcm.fill(0);
            self.counts.silenced += 1;
            return Ok(Filled::Silence);
        }
        if self.concealed_run == FADE_AFTER {
            // A linear ramp from full to exactly zero at the frame's last sample.
            let last = pcm.len() as i32 - 1;
            for (i, s) in pcm.iter_mut().enumerate() {
                *s = (i32::from(*s) * (last - i as i32) / last.max(1)) as i16;
            }
        }
        self.counts.concealed += 1;
        Ok(Filled::Concealed)
    }

    pub fn counts(&self) -> DecodeCounts {
        self.counts
    }
}

#[cfg(test)]
#[path = "voice_opus_tests.rs"]
mod tests;
