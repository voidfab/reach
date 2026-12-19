//! The RTP fixed header (RFC 3550 §5.1), written and read.
//!
//! What this side writes is always the 12-byte fixed header: version 2, no padding, no extension, no CSRC. What it
//! reads is any well-formed RTP packet, because an AES67 sender on the far side of a bridge may add CSRCs, a header
//! extension or padding: those are stepped over and the payload is returned. Every length is checked against the
//! packet before it is used, so a peer's bytes can make [`parse`] refuse but never read out of bounds.

use std::fmt;

/// The fixed header's length.
pub const HEADER_LEN: usize = 12;
/// RTP version 2, the only one there is.
pub const VERSION: u8 = 2;

/// The fields of the fixed header this library uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub marker: bool,
    /// 7 bits.
    pub payload_type: u8,
    pub seq: u16,
    pub timestamp: u32,
    pub ssrc: u32,
}

/// Why a packet was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtpError {
    /// Shorter than its own header says.
    Short,
    /// Not version 2.
    Version(u8),
    /// The padding count is zero or longer than the payload.
    Padding,
}

impl fmt::Display for RtpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RtpError::Short => f.write_str("rtp: the packet is shorter than its header"),
            RtpError::Version(v) => write!(f, "rtp: version {v}, not 2"),
            RtpError::Padding => f.write_str("rtp: the padding does not fit the packet"),
        }
    }
}

impl std::error::Error for RtpError {}

impl Header {
    /// Append the 12-byte fixed header to `out`.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.push(VERSION << 6);
        out.push((u8::from(self.marker) << 7) | (self.payload_type & 0x7F));
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.timestamp.to_be_bytes());
        out.extend_from_slice(&self.ssrc.to_be_bytes());
    }
}

/// Read one RTP packet: its header and its payload, with CSRCs, a header extension and padding stepped over.
pub fn parse(packet: &[u8]) -> Result<(Header, &[u8]), RtpError> {
    if packet.len() < HEADER_LEN {
        return Err(RtpError::Short);
    }
    let version = packet[0] >> 6;
    if version != VERSION {
        return Err(RtpError::Version(version));
    }
    let padding = packet[0] & 0x20 != 0;
    let extension = packet[0] & 0x10 != 0;
    let csrc_count = usize::from(packet[0] & 0x0F);
    let header = Header {
        marker: packet[1] & 0x80 != 0,
        payload_type: packet[1] & 0x7F,
        seq: u16::from_be_bytes([packet[2], packet[3]]),
        timestamp: u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]),
        ssrc: u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]),
    };
    let mut start = HEADER_LEN + 4 * csrc_count;
    if extension {
        // The extension's own header: 16 bits of profile data, then its length in 32-bit words.
        let ext = packet.get(start..start + 4).ok_or(RtpError::Short)?;
        let words = usize::from(u16::from_be_bytes([ext[2], ext[3]]));
        start += 4 + 4 * words;
    }
    if start > packet.len() {
        return Err(RtpError::Short);
    }
    let mut end = packet.len();
    if padding {
        let pad = usize::from(packet[end - 1]);
        if pad == 0 || pad > end - start {
            return Err(RtpError::Padding);
        }
        end -= pad;
    }
    Ok((header, &packet[start..end]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_written_header_reads_back() {
        let header = Header {
            marker: true,
            payload_type: 96,
            seq: 0xFFFE,
            timestamp: 0xDEAD_BEEF,
            ssrc: 7,
        };
        let mut out = Vec::new();
        header.write(&mut out);
        out.extend_from_slice(b"abc");
        assert_eq!(out.len(), HEADER_LEN + 3);
        assert_eq!(parse(&out), Ok((header, &b"abc"[..])));
    }

    #[test]
    fn csrcs_an_extension_and_padding_are_stepped_over() {
        let mut packet = vec![0x80 | 0x20 | 0x10 | 2, 96];
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&2u32.to_be_bytes());
        packet.extend_from_slice(&3u32.to_be_bytes());
        packet.extend_from_slice(&[0; 8]); // two CSRCs
        packet.extend_from_slice(&[0xBE, 0xDE, 0, 1, 9, 9, 9, 9]); // one extension word
        packet.extend_from_slice(b"pcm");
        packet.extend_from_slice(&[0, 0, 3]); // three bytes of padding
        let (header, payload) = parse(&packet).unwrap();
        assert_eq!(header.seq, 1);
        assert_eq!(header.timestamp, 2);
        assert_eq!(header.ssrc, 3);
        assert_eq!(payload, b"pcm");
    }

    #[test]
    fn a_header_that_overruns_its_packet_is_refused() {
        assert_eq!(parse(&[0x80; 11]), Err(RtpError::Short));
        assert_eq!(parse(&[0x40; 12]), Err(RtpError::Version(1)));
        let mut csrcs = vec![0x8F, 96];
        csrcs.extend_from_slice(&[0; 10]);
        assert_eq!(parse(&csrcs), Err(RtpError::Short));
        let mut ext = vec![0x90, 96];
        ext.extend_from_slice(&[0; 10]);
        ext.extend_from_slice(&[0, 0, 0xFF, 0xFF]);
        assert_eq!(parse(&ext), Err(RtpError::Short));
        let mut pad = vec![0xA0, 96];
        pad.extend_from_slice(&[0; 10]);
        pad.push(5);
        assert_eq!(parse(&pad), Err(RtpError::Padding));
        let mut zero_pad = vec![0xA0, 96];
        zero_pad.extend_from_slice(&[0; 10]);
        zero_pad.push(0);
        assert_eq!(parse(&zero_pad), Err(RtpError::Padding));
    }
}
