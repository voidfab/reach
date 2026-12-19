//! The one framer of reach's message streams (the voice control stream, the avatar side ALPN and
//! `vulpine/mcp/1`).
//!
//! - **`len32`**: each frame is a `u32 BE length` and that many bytes. The reader refuses a frame longer than its
//!   cap from the 4-byte header alone, **before it allocates or reads a byte of the body** ([`read_len32`]).
//! - **`ndjson`** (the MCP specification's own framing, 2026-07-28, "Transports: Custom Transports" and "stdio": one
//!   newline-delimited JSON-RPC message per line, no embedded newline): [`read_line`] reads one line and refuses it as
//!   soon as it has buffered more than the cap without a newline, so it never holds more than `max + 1` bytes.
//!   `vulpine/mcp/1` may negotiate it beside `len32`; the size check stays before any allocation past
//!   the cap.
//!
//! Both readers are generic over tokio's IO traits, so the same code reads an iroh stream, a child's pipe or a test's
//! in-memory buffer.

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
};

/// Why a frame could not be read or written: the contract crate's, so this framer and the one on the
/// seam's pipes ([`reach_core::frame`]) fail with one type.
pub use reach_core::frame::FrameError;

/// Read one `len32` frame of at most `max` bytes; None when the peer finished the stream at a frame boundary. The
/// length is checked against `max` from the header, before the body is allocated or read.
pub async fn read_len32<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
    max: usize,
) -> Result<Option<Vec<u8>>, FrameError> {
    let mut header = [0u8; 4];
    let first = reader
        .read(&mut header[..1])
        .await
        .map_err(|err| FrameError::Io(err.to_string()))?;
    if first == 0 {
        return Ok(None);
    }
    reader
        .read_exact(&mut header[1..])
        .await
        .map_err(|_| FrameError::Cut)?;
    let len = u32::from_be_bytes(header) as usize;
    if len > max {
        return Err(FrameError::TooLarge(len));
    }
    let mut frame = vec![0u8; len];
    reader
        .read_exact(&mut frame)
        .await
        .map_err(|_| FrameError::Cut)?;
    Ok(Some(frame))
}

/// Write one `len32` frame (refused over `max`).
pub async fn write_len32<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    frame: &[u8],
    max: usize,
) -> Result<(), FrameError> {
    if frame.len() > max {
        return Err(FrameError::TooLarge(frame.len()));
    }
    let len = u32::try_from(frame.len()).map_err(|_| FrameError::TooLarge(frame.len()))?;
    let mut out = Vec::with_capacity(4 + frame.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(frame);
    writer
        .write_all(&out)
        .await
        .map_err(|err| FrameError::Io(err.to_string()))
}

/// Read one newline-terminated line of at most `max` bytes (the newline excluded, a trailing `\r` kept as data); None
/// at a clean end of stream. A line still open past `max` bytes is refused without reading further, and a stream that
/// ends inside a line is [`FrameError::Cut`].
pub async fn read_line<R: AsyncBufRead + Unpin + ?Sized>(
    reader: &mut R,
    max: usize,
) -> Result<Option<Vec<u8>>, FrameError> {
    let mut line = Vec::new();
    loop {
        let buf = reader
            .fill_buf()
            .await
            .map_err(|err| FrameError::Io(err.to_string()))?;
        if buf.is_empty() {
            return if line.is_empty() {
                Ok(None)
            } else {
                Err(FrameError::Cut)
            };
        }
        let (take, done) = match buf.iter().position(|b| *b == b'\n') {
            Some(at) => (at, true),
            None => (buf.len(), false),
        };
        if line.len() + take > max {
            return Err(FrameError::TooLarge(line.len() + take));
        }
        line.extend_from_slice(&buf[..take]);
        reader.consume(take + usize::from(done));
        if done {
            return Ok(Some(line));
        }
    }
}

/// Write one line: the bytes and a newline. The caller has checked the bytes hold no newline.
pub async fn write_line<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    line: &[u8],
) -> Result<(), FrameError> {
    let mut out = Vec::with_capacity(line.len() + 1);
    out.extend_from_slice(line);
    out.push(b'\n');
    writer
        .write_all(&out)
        .await
        .map_err(|err| FrameError::Io(err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn len32_round_trips_and_ends_cleanly_at_a_boundary() {
        let mut wire = Vec::new();
        write_len32(&mut wire, b"{\"a\":1}", 64).await.unwrap();
        write_len32(&mut wire, b"", 64).await.unwrap();
        let mut reader = wire.as_slice();
        assert_eq!(
            read_len32(&mut reader, 64).await.unwrap(),
            Some(b"{\"a\":1}".to_vec())
        );
        assert_eq!(read_len32(&mut reader, 64).await.unwrap(), Some(Vec::new()));
        assert_eq!(read_len32(&mut reader, 64).await.unwrap(), None);
        assert_eq!(
            write_len32(&mut Vec::new(), &[0u8; 65], 64).await,
            Err(FrameError::TooLarge(65))
        );
    }

    /// The header alone decides: a 4 GiB claim with no body behind it is refused as too large, never read as a frame
    /// cut short (which is what a reader that allocated and read first would report).
    #[tokio::test]
    async fn len32_refuses_from_the_header_before_reading_the_body() {
        let wire = u32::MAX.to_be_bytes();
        let mut reader = wire.as_slice();
        assert_eq!(
            read_len32(&mut reader, 65_536).await,
            Err(FrameError::TooLarge(u32::MAX as usize))
        );
        let mut cut = [0u8, 0, 0, 9, b'x'].as_slice();
        assert_eq!(read_len32(&mut cut, 64).await, Err(FrameError::Cut));
        let mut half_header = [0u8, 0].as_slice();
        assert_eq!(read_len32(&mut half_header, 64).await, Err(FrameError::Cut));
    }

    #[tokio::test]
    async fn lines_are_bounded_before_the_newline_arrives() {
        let mut reader = tokio::io::BufReader::with_capacity(4, b"ab\ncdef\n\n".as_slice());
        assert_eq!(
            read_line(&mut reader, 4).await.unwrap(),
            Some(b"ab".to_vec())
        );
        assert_eq!(
            read_line(&mut reader, 4).await.unwrap(),
            Some(b"cdef".to_vec())
        );
        assert_eq!(read_line(&mut reader, 4).await.unwrap(), Some(Vec::new()));
        assert_eq!(read_line(&mut reader, 4).await.unwrap(), None);
        let mut long = tokio::io::BufReader::with_capacity(2, b"abcdef".as_slice());
        assert_eq!(read_line(&mut long, 4).await, Err(FrameError::TooLarge(6)));
        let mut cut = b"abc".as_slice();
        assert_eq!(read_line(&mut cut, 4).await, Err(FrameError::Cut));
        let mut wire = Vec::new();
        write_line(&mut wire, b"{}").await.unwrap();
        assert_eq!(wire, b"{}\n");
    }

    /// Random frames and lines, written then read back through buffers of 1 to 8 bytes (so every
    /// cut of a header, a body and a line is met), under fixed SplitMix64 seeds: each reads back whole, a frame or a
    /// line over the cap is refused, and the stream ends cleanly at the boundary.
    #[tokio::test]
    async fn prop_frames_and_lines_read_back_through_any_buffer() {
        let mut state = 0x5eed_0041_2026_1210u64;
        let mut next = move || {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        for _ in 0..512 {
            let max = (next() % 24) as usize;
            let cap = 1 + (next() % 8) as usize;
            let frames: Vec<Vec<u8>> = (0..next() % 5)
                .map(|_| (0..next() % 32).map(|_| next() as u8).collect())
                .collect();
            let mut wire = Vec::new();
            for frame in &frames {
                let len = u32::try_from(frame.len()).unwrap();
                wire.extend_from_slice(&len.to_be_bytes());
                wire.extend_from_slice(frame);
            }
            let mut reader = tokio::io::BufReader::with_capacity(cap, wire.as_slice());
            let mut refused = false;
            for frame in &frames {
                match read_len32(&mut reader, max).await {
                    Ok(Some(got)) => assert_eq!(&got, frame),
                    Err(FrameError::TooLarge(n)) => {
                        assert!(n == frame.len() && n > max);
                        refused = true;
                        break;
                    }
                    other => panic!("len32 {max} {cap}: {other:?}"),
                }
            }
            if !refused {
                assert_eq!(read_len32(&mut reader, max).await, Ok(None));
            }

            let lines: Vec<Vec<u8>> = (0..next() % 5)
                .map(|_| {
                    (0..next() % 32)
                        .map(|_| match next() as u8 {
                            b'\n' => b'.',
                            b => b,
                        })
                        .collect()
                })
                .collect();
            let mut wire = Vec::new();
            for line in &lines {
                wire.extend_from_slice(line);
                wire.push(b'\n');
            }
            let mut reader = tokio::io::BufReader::with_capacity(cap, wire.as_slice());
            let mut refused = false;
            for line in &lines {
                match read_line(&mut reader, max).await {
                    Ok(Some(got)) => assert_eq!(&got, line),
                    Err(FrameError::TooLarge(n)) => {
                        assert!(line.len() > max && n > max && n <= line.len());
                        refused = true;
                        break;
                    }
                    other => panic!("line {max} {cap}: {other:?}"),
                }
            }
            if !refused {
                assert_eq!(read_line(&mut reader, max).await, Ok(None));
            }
        }
    }
}
