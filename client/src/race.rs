//! The staggered route race, over futures: no runtime, no thread.
//!
//! - The first route is dialed at once.
//! - A route with a stagger joins that long after the race began, or as soon as every route before it has failed.
//! - A route with no stagger waits for every route before it to fail.
//! - The first route whose proof succeeds wins. The others are dropped where they stand: a dial in flight is
//!   abandoned and a session already open is dropped, which closes it.

use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::task::Poll;
use std::time::{Duration, Instant};

use crate::Sleep;

enum Leg<L> {
    Waiting,
    Running(Pin<Box<L>>, Instant),
    Down,
}

/// How a race ended: the winner's index, its value and how long its own leg took; or every leg's failure in the
/// order they ended.
pub(crate) type Raced<V, D> = Result<(usize, V, Duration), Vec<(usize, D)>>;

/// Race the legs `start` makes, one per entry of `after` (each leg's stagger). `stop` says whether a leg's failure
/// ends the whole race at once.
pub(crate) async fn race<V, D, L>(
    after: &[Option<Duration>],
    sleep: &dyn Sleep,
    start: impl Fn(usize) -> L,
    stop: impl Fn(&D) -> bool,
) -> Raced<V, D>
where
    L: Future<Output = Result<V, D>>,
{
    let began = Instant::now();
    let mut legs: Vec<Leg<L>> = after.iter().map(|_| Leg::Waiting).collect();
    let mut down: Vec<(usize, D)> = Vec::new();
    loop {
        let mut next_due: Option<Duration> = None;
        for at in 0..legs.len() {
            if !matches!(legs[at], Leg::Waiting) {
                continue;
            }
            let earlier_all_down = legs[..at].iter().all(|leg| matches!(leg, Leg::Down));
            let left = after[at].map(|stagger| stagger.saturating_sub(began.elapsed()));
            if earlier_all_down || left == Some(Duration::ZERO) {
                legs[at] = Leg::Running(Box::pin(start(at)), Instant::now());
            } else if let Some(left) = left {
                next_due = Some(next_due.map_or(left, |due| due.min(left)));
            }
        }
        // A waiting leg whose earlier legs are all down was started above, so no leg running means none is left.
        if !legs.iter().any(|leg| matches!(leg, Leg::Running(..))) {
            return Err(down);
        }
        let mut timer = next_due.map(|left| sleep.sleep(left));
        let ended = poll_fn(|cx| {
            for (at, leg) in legs.iter_mut().enumerate() {
                if let Leg::Running(dial, started) = leg {
                    if let Poll::Ready(ended) = dial.as_mut().poll(cx) {
                        return Poll::Ready(Some((at, ended, started.elapsed())));
                    }
                }
            }
            match timer.as_mut().map(|timer| timer.as_mut().poll(cx)) {
                Some(Poll::Ready(())) => Poll::Ready(None),
                _ => Poll::Pending,
            }
        })
        .await;
        match ended {
            // a stagger passed: the loop starts what is due
            None => {}
            Some((at, Ok(value), took)) => return Ok((at, value, took)),
            Some((at, Err(failure), _)) => {
                legs[at] = Leg::Down;
                let last = stop(&failure);
                down.push((at, failure));
                if last {
                    return Err(down);
                }
            }
        }
    }
}
