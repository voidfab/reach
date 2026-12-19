//! A receiving pipe over a byte slice, handed out a few bytes at a time, and a way to run a future that never waits.

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use reach_core::session::{BoxFuture, Ended, RecvPipe};

/// The bytes of one stream, read at most `step` at a time: a frame split across reads is the common case on a wire.
pub struct Chunks {
    bytes: Vec<u8>,
    at: usize,
    step: usize,
}

impl Chunks {
    pub fn new(bytes: &[u8], step: u8) -> Chunks {
        Chunks {
            bytes: bytes.to_vec(),
            at: 0,
            step: usize::from(step % 61) + 1,
        }
    }
}

impl RecvPipe for Chunks {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<Option<usize>, Ended>> {
        Box::pin(async move {
            let left = self.bytes.len() - self.at;
            if left == 0 {
                return Ok(None);
            }
            let n = left.min(self.step).min(buf.len());
            buf[..n].copy_from_slice(&self.bytes[self.at..self.at + n]);
            self.at += n;
            Ok(Some(n))
        })
    }

    fn stop(&mut self, _code: u32) {}
}

/// Run a future whose every read is ready at once. A future that waits here is a bug in the target, so it panics.
pub fn now_or_never<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..1_000_000 {
        if let Poll::Ready(out) = future.as_mut().poll(&mut cx) {
            return out;
        }
    }
    panic!("a read over bytes in memory never finished");
}
