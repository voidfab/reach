//! `reach_client::connect_remembered`. The route that won last is dialed alone,
//! and the race runs only when it fails. Scripted routes, no runtime: the futures run on the kit's `block_on`.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::Duration;

use reach_client::alpn::VOICE_ALPN;
use reach_client::{
    connect_remembered, BoxFuture, Lost, OpenError, Route, Routes, Session, Sleep, Tried,
};
use reach_core::PeerId;
use reach_kit::mem::{block_on, pair};

/// A timer on a thread.
struct ThreadSleep;

#[derive(Default)]
struct Timer {
    done: bool,
    waker: Option<Waker>,
}

struct Slept(Arc<Mutex<Timer>>);

impl Future for Slept {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut timer = self.0.lock().unwrap();
        if timer.done {
            return Poll::Ready(());
        }
        timer.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl Sleep for ThreadSleep {
    fn sleep(&self, wait: Duration) -> BoxFuture<'static, ()> {
        let timer = Arc::new(Mutex::new(Timer::default()));
        let fired = Arc::clone(&timer);
        thread::spawn(move || {
            thread::sleep(wait);
            let mut timer = fired.lock().unwrap();
            timer.done = true;
            if let Some(waker) = timer.waker.take() {
                waker.wake();
            }
        });
        Box::pin(Slept(timer))
    }
}

/// What a scripted route does on every `connect`.
#[derive(Clone, Copy)]
enum Step {
    /// The dial fails.
    Refuse,
    /// A session opens after this many milliseconds.
    Open(u64),
}

struct Scripted {
    word: &'static str,
    step: Step,
    dials: AtomicUsize,
}

fn scripted(word: &'static str, step: Step) -> Arc<Scripted> {
    Arc::new(Scripted {
        word,
        step,
        dials: AtomicUsize::new(0),
    })
}

impl Route for Scripted {
    fn kind(&self) -> &'static str {
        self.word
    }

    fn connect<'a>(&'a self, alpn: &'a [u8]) -> BoxFuture<'a, Result<Box<dyn Session>, OpenError>> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match self.step {
                Step::Refuse => Err(OpenError::new(self.word, "refused")),
                Step::Open(ms) => {
                    if ms > 0 {
                        ThreadSleep.sleep(Duration::from_millis(ms)).await;
                    }
                    let (mine, _theirs) = pair(
                        PeerId::from_bytes([1; 32]),
                        PeerId::from_bytes([9; 32]),
                        alpn,
                        None,
                    );
                    Ok(Box::new(mine) as Box<dyn Session>)
                }
            }
        })
    }
}

fn dials(route: &Scripted) -> usize {
    route.dials.load(Ordering::SeqCst)
}

/// A proof that accepts every session and names the route it came on.
async fn accept(
    _session: Box<dyn Session>,
    route: Arc<dyn Route>,
) -> Result<&'static str, Tried<&'static str>> {
    Ok(route.kind())
}

/// The route that won last is the second in the list. It is dialed alone: the first is never dialed.
#[test]
fn a_remembered_route_is_dialed_alone_and_the_first_route_is_never_dialed() {
    let (home, hop) = (
        scripted("iroh", Step::Open(0)),
        scripted("hop", Step::Open(0)),
    );
    let routes = Routes::new()
        .with(home.clone())
        .with_after(hop.clone(), Duration::from_secs(3));
    let won = block_on(connect_remembered(
        &routes,
        Some("hop"),
        VOICE_ALPN,
        &ThreadSleep,
        accept,
    ))
    .unwrap();
    assert_eq!((won.value, won.index, won.alone), ("hop", 1, true));
    assert_eq!(
        (dials(&home), dials(&hop)),
        (0, 1),
        "only the remembered route was dialed"
    );
}

/// The remembered route is slow and another would have joined the race beside it. It does not: nothing else is
/// dialed while the remembered route is tried.
#[test]
fn no_other_route_joins_while_the_remembered_route_is_tried() {
    let (home, hop) = (
        scripted("iroh", Step::Open(300)),
        scripted("hop", Step::Open(0)),
    );
    let routes = Routes::new()
        .with(home.clone())
        .with_after(hop.clone(), Duration::from_millis(20));
    let won = block_on(connect_remembered(
        &routes,
        Some("iroh"),
        VOICE_ALPN,
        &ThreadSleep,
        accept,
    ))
    .unwrap();
    assert_eq!((won.value, won.index, won.alone), ("iroh", 0, true));
    assert_eq!(
        (dials(&home), dials(&hop)),
        (1, 0),
        "the staggered route was dialed"
    );
}

/// A wrong memory: the remembered route fails, the race runs over the others, and the remembered route is not
/// dialed a second time.
#[test]
fn a_remembered_route_that_fails_is_dialed_once_and_the_race_runs_over_the_rest() {
    let (home, hop) = (
        scripted("iroh", Step::Open(0)),
        scripted("hop", Step::Refuse),
    );
    let routes = Routes::new()
        .with(home.clone())
        .with_after(hop.clone(), Duration::from_millis(20));
    let won = block_on(connect_remembered(
        &routes,
        Some("hop"),
        VOICE_ALPN,
        &ThreadSleep,
        accept,
    ))
    .unwrap();
    assert_eq!((won.value, won.index, won.alone), ("iroh", 0, false));
    assert_eq!(
        (dials(&home), dials(&hop)),
        (1, 1),
        "the remembered route was tried once, first"
    );
}

/// The gateway's refusal on the remembered route ends the connect: no other route would be answered differently.
#[test]
fn a_refusal_on_the_remembered_route_ends_the_connect() {
    let (home, hop) = (
        scripted("iroh", Step::Open(0)),
        scripted("hop", Step::Open(0)),
    );
    let routes = Routes::new().with(home.clone()).with(hop.clone());
    let refused = block_on(connect_remembered(
        &routes,
        Some("hop"),
        VOICE_ALPN,
        &ThreadSleep,
        |_session, route: Arc<dyn Route>| async move {
            if route.kind() == "hop" {
                Err(Tried::Final("unpaired"))
            } else {
                Ok(route.kind())
            }
        },
    ));
    assert_eq!(refused.err(), Some(Lost::Proof("unpaired")));
    assert_eq!((dials(&home), dials(&hop)), (0, 1));
}

/// Every route down: the remembered one was dialed once, then the rest, and the failure is the last one's.
#[test]
fn with_every_route_down_the_remembered_route_was_still_dialed_once() {
    let (home, hop) = (
        scripted("iroh", Step::Refuse),
        scripted("hop", Step::Refuse),
    );
    let routes = Routes::new().with(home.clone()).with(hop.clone());
    let lost = block_on(connect_remembered(
        &routes,
        Some("hop"),
        VOICE_ALPN,
        &ThreadSleep,
        accept,
    ));
    assert_eq!(
        lost.err(),
        Some(Lost::Open(OpenError::new("iroh", "refused")))
    );
    assert_eq!((dials(&home), dials(&hop)), (1, 1));

    // One route, remembered and down: its own failure, and it is not dialed twice.
    let only = scripted("iroh", Step::Refuse);
    let routes = Routes::single(only.clone());
    let lost = block_on(connect_remembered(
        &routes,
        Some("iroh"),
        VOICE_ALPN,
        &ThreadSleep,
        accept,
    ));
    assert_eq!(
        lost.err(),
        Some(Lost::Open(OpenError::new("iroh", "refused")))
    );
    assert_eq!(dials(&only), 1);
}

/// Nothing remembered, or a word no route carries: the plain race.
#[test]
fn with_nothing_remembered_it_is_the_plain_race() {
    for last in [None, Some("ble")] {
        let (home, hop) = (
            scripted("iroh", Step::Open(0)),
            scripted("hop", Step::Open(0)),
        );
        let routes = Routes::new()
            .with(home.clone())
            .with_after(hop.clone(), Duration::from_secs(3));
        let won = block_on(connect_remembered(
            &routes,
            last,
            VOICE_ALPN,
            &ThreadSleep,
            accept,
        ))
        .unwrap();
        assert_eq!((won.value, won.index, won.alone), ("iroh", 0, false));
        assert_eq!((dials(&home), dials(&hop)), (1, 0));
    }
}
