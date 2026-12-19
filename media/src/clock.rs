//! The clock a stream's timestamps count in, and how PTP time becomes an RTP timestamp.
//!
//! AES67 and SMPTE ST 2110-10 count media time from PTP (IEEE 1588) with the 1970 TAI epoch: an RTP timestamp is
//! the PTP time in sample periods plus a fixed offset, signalled in SDP as `a=ts-refclk:ptp=...` and
//! `a=mediaclk:direct=<offset>` (RFC 7273). A node with no PTP signals `a=ts-refclk:local` and `a=mediaclk:sender`:
//! its timestamps are self-consistent and nothing more.
//!
//! Reach joins two nodes that do not share a PTP network, so a timestamp is never compared with the receiver's own
//! clock as if it were. A bridge that has PTP on its side says so in its offer (a [`ClockDomain::Ptp`]); the far side
//! maps that time onto its own clock by the offset it measures across the session ("PTP across a reach
//! path"). This module is the arithmetic; it reads no clock.

use std::fmt;

/// Where a stream's timestamps come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClockDomain {
    /// A free-running clock of the sender's own: `a=ts-refclk:local`, `a=mediaclk:sender`.
    #[default]
    Sender,
    /// PTP: the grandmaster's EUI-64 and the PTP domain number, with the RFC 7273 `direct` offset.
    Ptp {
        /// IEEE 1588 edition: 2008 (PTPv2, AES67-2013 to 2018) or 2019 (AES67-2023 allows it).
        edition: u16,
        grandmaster: [u8; 8],
        domain: u8,
        /// `a=mediaclk:direct=<offset>`: the RTP timestamp at the PTP epoch, modulo 2^32.
        offset: u32,
    },
}

impl ClockDomain {
    /// The SDP clock lines (RFC 7273) for this domain, each ending in CRLF.
    pub fn sdp_lines(&self) -> String {
        match self {
            ClockDomain::Sender => "a=ts-refclk:local\r\na=mediaclk:sender\r\n".to_string(),
            ClockDomain::Ptp {
                edition,
                grandmaster,
                domain,
                offset,
            } => format!(
                "a=ts-refclk:ptp=IEEE1588-{edition}:{}:{domain}\r\na=mediaclk:direct={offset}\r\n",
                Eui64(grandmaster)
            ),
        }
    }
}

/// An EUI-64 written the way RFC 7273 writes a grandmaster: eight upper-case hex pairs joined by `-`.
struct Eui64<'a>(&'a [u8; 8]);

impl fmt::Display for Eui64<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, b) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str("-")?;
            }
            write!(f, "{b:02X}")?;
        }
        Ok(())
    }
}

const NANOS: u128 = 1_000_000_000;

/// A media clock: the sample rate and the RFC 7273 `direct` offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaClock {
    pub rate: u32,
    pub offset: u32,
}

impl MediaClock {
    /// The RTP timestamp at PTP time `ptp_ns` (nanoseconds since the PTP epoch): whole sample periods since the
    /// epoch, plus the offset, modulo 2^32.
    pub fn rtp_at(&self, ptp_ns: u128) -> u32 {
        let periods = ptp_ns * u128::from(self.rate) / NANOS;
        // Modulo 2^32 is the RTP timestamp's own wrap.
        (periods as u32).wrapping_add(self.offset)
    }

    /// How far `later` is after `earlier`, in nanoseconds, reading the 32-bit difference as signed (so a wrap in
    /// between is a short step forward, and a timestamp up to 2^31 periods older reads as negative).
    pub fn nanos_between(&self, earlier: u32, later: u32) -> i64 {
        let periods = i64::from(later.wrapping_sub(earlier) as i32);
        periods * 1_000_000_000 / i64::from(self.rate.max(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ptp_time_maps_to_whole_sample_periods_plus_the_offset() {
        let clock = MediaClock {
            rate: 48_000,
            offset: 1000,
        };
        assert_eq!(clock.rtp_at(0), 1000);
        assert_eq!(clock.rtp_at(1_000_000_000), 49_000);
        // One period is 20833.3 ns: a time inside it is the period it started.
        assert_eq!(clock.rtp_at(20_833), 1000);
        assert_eq!(clock.rtp_at(20_834), 1001);
        // 2^32 periods later the timestamp has wrapped back to the offset.
        let wrap_ns = (1u128 << 32) * NANOS / 48_000;
        assert_eq!(clock.rtp_at(wrap_ns + 1), 1000);
    }

    #[test]
    fn the_distance_between_two_timestamps_survives_a_wrap() {
        let clock = MediaClock {
            rate: 48_000,
            offset: 0,
        };
        assert_eq!(clock.nanos_between(u32::MAX - 23, 24), 1_000_000);
        assert_eq!(clock.nanos_between(48, 0), -1_000_000);
    }

    #[test]
    fn the_sdp_lines_name_the_grandmaster_and_the_offset() {
        let ptp = ClockDomain::Ptp {
            edition: 2008,
            grandmaster: [0x00, 0x1D, 0xC1, 0xFF, 0xFE, 0x12, 0x34, 0x56],
            domain: 0,
            offset: 963_214_424,
        };
        assert_eq!(
            ptp.sdp_lines(),
            "a=ts-refclk:ptp=IEEE1588-2008:00-1D-C1-FF-FE-12-34-56:0\r\na=mediaclk:direct=963214424\r\n"
        );
        assert_eq!(
            ClockDomain::Sender.sdp_lines(),
            "a=ts-refclk:local\r\na=mediaclk:sender\r\n"
        );
    }
}
