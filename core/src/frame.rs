//! Frames on a stream (feature `session`), written on the seam's pipes so they run on any carrier.
//!
//! - `len32`: a `u32` big-endian length, then the bytes. The framing the reach protocols share for control frames.
//! - lines: the bytes, then a newline (newline-delimited JSON).
//!
//! [`read_len32`] and [`write_len32`] work on a bare pipe. [`FrameReader`] keeps a buffer over a receiving pipe, which
//! reading lines needs, and reads either framing; nothing it has buffered is lost when a read is cancelled.

use std::fmt;

use crate::session::{read_exact, Ended, RecvPipe, SendPipe};

/// Why a frame could not be read or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    /// The frame is longer than the cap (read from its header, before the body is allocated).
    TooLarge(usize),
    /// The stream ended inside a frame.
    Cut,
    /// The stream failed (the carrier's own words).
    Io(String),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::TooLarge(len) => write!(f, "frame of {len} bytes over the cap"),
            FrameError::Cut => f.write_str("frame cut short"),
            FrameError::Io(detail) => write!(f, "frame: {detail}"),
        }
    }
}

impl std::error::Error for FrameError {}

/// Read one frame of at most `max` bytes; None when the far side finished the stream at a frame boundary. The
/// length is checked against `max` from the header, before the body is allocated or read.
pub async fn read_len32(
    recv: &mut dyn RecvPipe,
    max: usize,
) -> Result<Option<Vec<u8>>, FrameError> {
    let mut header = [0u8; 4];
    match recv.read(&mut header[..1]).await {
        Ok(Some(n)) if n > 0 => {}
        Ok(_) => return Ok(None),
        Err(err) => return Err(FrameError::Io(err.to_string())),
    }
    if !matches!(read_exact(&mut *recv, &mut header[1..]).await, Ok(true)) {
        return Err(FrameError::Cut);
    }
    let len = u32::from_be_bytes(header) as usize;
    if len > max {
        return Err(FrameError::TooLarge(len));
    }
    let mut frame = vec![0u8; len];
    if len > 0 && !matches!(read_exact(&mut *recv, &mut frame).await, Ok(true)) {
        return Err(FrameError::Cut);
    }
    Ok(Some(frame))
}

/// Write one frame (refused over `max`).
pub async fn write_len32(
    send: &mut dyn SendPipe,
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
    send.write_all(&out)
        .await
        .map_err(|err| FrameError::Io(err.to_string()))
}

/// Write one line: the bytes and a newline. The caller has checked the bytes hold no newline.
pub async fn write_line(send: &mut dyn SendPipe, line: &[u8]) -> Result<(), FrameError> {
    let mut out = Vec::with_capacity(line.len() + 1);
    out.extend_from_slice(line);
    out.push(b'\n');
    send.write_all(&out)
        .await
        .map_err(|err| FrameError::Io(err.to_string()))
}

/// How much a [`FrameReader`] asks its pipe for at a time.
#[cfg(not(kani))]
const CHUNK: usize = 8 * 1024;
/// Under Kani a read hands out a few bytes at a time anyway; an 8 KiB scratch only makes every proof copy it.
#[cfg(kani)]
const CHUNK: usize = 8;

/// A receiving pipe with a buffer: reads `len32` frames or lines. Dropping a read that is waiting loses nothing; the
/// next read carries on from the bytes already buffered.
pub struct FrameReader {
    recv: Box<dyn RecvPipe>,
    buf: Vec<u8>,
    /// Where the unread bytes start in `buf`.
    start: usize,
    /// Where the pipe reads into; only what a finished read returned is moved to `buf`, so a cancelled read leaves
    /// `buf` as it was.
    scratch: Box<[u8]>,
    ended: bool,
}

impl FrameReader {
    pub fn new(recv: Box<dyn RecvPipe>) -> Self {
        FrameReader {
            recv,
            buf: Vec::new(),
            start: 0,
            scratch: vec![0u8; CHUNK].into_boxed_slice(),
            ended: false,
        }
    }

    /// Tell the far side to stop sending, with an application code.
    pub fn stop(&mut self, code: u32) {
        self.recv.stop(code);
    }

    fn available(&self) -> usize {
        self.buf.len() - self.start
    }

    fn take(&mut self, n: usize) -> Vec<u8> {
        let out = self.buf[self.start..self.start + n].to_vec();
        self.start += n;
        if self.start == self.buf.len() {
            self.buf.clear();
            self.start = 0;
        }
        out
    }

    /// Read more from the pipe. `Ok(false)`: the far side finished the stream.
    async fn fill(&mut self) -> Result<bool, Ended> {
        if self.ended {
            return Ok(false);
        }
        match self.recv.read(&mut self.scratch).await? {
            Some(n) if n > 0 => {
                if self.start > 0 {
                    self.buf.drain(..self.start);
                    self.start = 0;
                }
                self.buf.extend_from_slice(&self.scratch[..n]);
                Ok(true)
            }
            _ => {
                self.ended = true;
                Ok(false)
            }
        }
    }

    /// Read one `len32` frame of at most `max` bytes; None when the far side finished the stream at a frame
    /// boundary. The length is checked against `max` from the header, before the body is read.
    pub async fn read_len32(&mut self, max: usize) -> Result<Option<Vec<u8>>, FrameError> {
        while self.available() < 4 {
            match self.fill().await {
                Ok(true) => {}
                Ok(false) if self.available() == 0 => return Ok(None),
                Ok(false) => return Err(FrameError::Cut),
                Err(err) if self.available() == 0 => return Err(FrameError::Io(err.to_string())),
                Err(_) => return Err(FrameError::Cut),
            }
        }
        let header = &self.buf[self.start..self.start + 4];
        let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        if len > max {
            return Err(FrameError::TooLarge(len));
        }
        while self.available() < 4 + len {
            if !matches!(self.fill().await, Ok(true)) {
                return Err(FrameError::Cut);
            }
        }
        self.start += 4;
        Ok(Some(self.take(len)))
    }

    /// Read one newline-terminated line of at most `max` bytes (the newline excluded, a trailing `\r` kept as data);
    /// None at a clean end of stream. A line still open past `max` bytes is refused, and a stream that ends inside a
    /// line is [`FrameError::Cut`].
    pub async fn read_line(&mut self, max: usize) -> Result<Option<Vec<u8>>, FrameError> {
        let mut searched = 0;
        loop {
            let unread = &self.buf[self.start..];
            if let Some(at) = unread[searched..].iter().position(|b| *b == b'\n') {
                let at = searched + at;
                if at > max {
                    return Err(FrameError::TooLarge(at));
                }
                let line = self.take(at + 1);
                return Ok(Some(line[..at].to_vec()));
            }
            searched = unread.len();
            if searched > max {
                return Err(FrameError::TooLarge(searched));
            }
            match self.fill().await {
                Ok(true) => {}
                Ok(false) if self.available() == 0 => return Ok(None),
                Ok(false) => return Err(FrameError::Cut),
                Err(err) => return Err(FrameError::Io(err.to_string())),
            }
        }
    }
}

/// Kani harnesses for the buffered reader (`cargo kani`, see `crate::proofs`): `take` keeps the
/// unread start inside the buffer, and a `len32` frame or a line is read whole, under its cap, from any short stream cut
/// into any chunk sizes.
#[cfg(kani)]
mod proofs {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    use super::{FrameError, FrameReader};
    use crate::session::{BoxFuture, Ended, RecvPipe};

    /// A pipe over a fixed stream that hands out at most `step` bytes a read, then its end.
    struct Chunks {
        stream: Vec<u8>,
        at: usize,
        step: usize,
    }

    impl RecvPipe for Chunks {
        fn read<'a>(
            &'a mut self,
            buf: &'a mut [u8],
        ) -> BoxFuture<'a, Result<Option<usize>, Ended>> {
            let n = self.step.min(buf.len()).min(self.stream.len() - self.at);
            buf[..n].copy_from_slice(&self.stream[self.at..self.at + n]);
            self.at += n;
            Box::pin(std::future::ready(Ok((n > 0).then_some(n))))
        }

        fn stop(&mut self, _code: u32) {}
    }

    /// Poll once: the pipe is always ready, so a read finishes on its first poll.
    fn now<F: Future>(future: F) -> F::Output {
        let mut future = std::pin::pin!(future);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("a ready pipe never leaves a read pending"),
        }
    }

    fn reader(stream: &[u8]) -> FrameReader {
        let step: usize = kani::any();
        kani::assume((1..=3).contains(&step));
        FrameReader::new(Box::new(Chunks {
            stream: stream.to_vec(),
            at: 0,
            step,
        }))
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn take_keeps_the_start_inside_the_buffer() {
        let len: usize = kani::any();
        kani::assume(len <= 6);
        let mut reader = reader(&[]);
        reader.buf = vec![0xA5; len];
        let start: usize = kani::any();
        kani::assume(start <= len);
        reader.start = start;
        let n: usize = kani::any();
        kani::assume(n <= reader.available());
        assert!(reader.take(n).len() == n);
        assert!(reader.start <= reader.buf.len());
        assert!(reader.start < reader.buf.len() || reader.buf.is_empty());
    }

    #[kani::proof]
    #[kani::unwind(12)]
    fn len32_reads_a_whole_frame_under_its_cap() {
        let bytes: [u8; 6] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let max: usize = kani::any();
        kani::assume(max <= 2);
        let mut reader = reader(&bytes[..len]);
        let declared = (len >= 4)
            .then(|| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize);
        match now(reader.read_len32(max)) {
            Ok(Some(frame)) => {
                assert!(Some(frame.len()) == declared && frame.len() <= max);
                assert!(frame[..] == bytes[4..4 + frame.len()]);
            }
            Ok(None) => assert!(len == 0),
            Err(FrameError::TooLarge(n)) => assert!(Some(n) == declared && n > max),
            Err(FrameError::Cut) => assert!(declared.is_none_or(|d| len < 4 + d)),
            Err(FrameError::Io(_)) => panic!("the pipe never fails"),
        }
        assert!(reader.start <= reader.buf.len());
    }

    #[kani::proof]
    #[kani::unwind(12)]
    fn a_line_is_read_whole_under_its_cap() {
        let bytes: [u8; 4] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let max: usize = kani::any();
        kani::assume(max <= 3);
        let mut reader = reader(&bytes[..len]);
        let newline = bytes[..len].iter().position(|b| *b == b'\n');
        match now(reader.read_line(max)) {
            Ok(Some(line)) => {
                assert!(Some(line.len()) == newline && line.len() <= max);
                assert!(line[..] == bytes[..line.len()]);
            }
            Ok(None) => assert!(len == 0),
            Err(FrameError::TooLarge(n)) => assert!(n > max),
            Err(FrameError::Cut) => assert!(newline.is_none() && len > 0 && len <= max),
            Err(FrameError::Io(_)) => panic!("the pipe never fails"),
        }
        assert!(reader.start <= reader.buf.len());
    }
}
