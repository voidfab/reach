//! `reach_client::connect` over the kit's in-memory carrier and scripted routes. No
//! runtime: the futures run on the kit's `block_on` and the staggers on a thread.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::{Duration, Instant};

use reach_client::alpn::VOICE_ALPN;
use reach_client::{connect, BoxFuture, Lost, OpenError, Route, Routes, Session, Sleep, Tried};
use reach_core::PeerId;
use reach_kit::mem::{block_on, pair, MemCarrier};
use reach_kit::Carrier;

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

/// What a scripted route does on each `connect`, in order; the last step repeats.
#[derive(Clone, Copy)]
enum Step {
    /// The dial fails.
    Refuse,
    /// The dial never finishes.
    Hang,
    /// A session opens after this many milliseconds.
    Open(u64),
}

struct Scripted {
    word: &'static str,
    steps: Vec<Step>,
    dials: AtomicUsize,
    /// How many times `again` may say yes.
    retries: AtomicUsize,
}

fn scripted(word: &'static str, steps: &[Step], retries: usize) -> Arc<Scripted> {
    Arc::new(Scripted {
        word,
        steps: steps.to_vec(),
        dials: AtomicUsize::new(0),
        retries: AtomicUsize::new(retries),
    })
}

impl Route for Scripted {
    fn kind(&self) -> &'static str {
        self.word
    }

    fn connect<'a>(&'a self, alpn: &'a [u8]) -> BoxFuture<'a, Result<Box<dyn Session>, OpenError>> {
        let dial = self.dials.fetch_add(1, Ordering::SeqCst);
        let step = self.steps[dial.min(self.steps.len() - 1)];
        Box::pin(async move {
            match step {
                Step::Refuse => Err(OpenError::new(self.word, "refused")),
                Step::Hang => std::future::pending().await,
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

    fn again(&self) -> bool {
        self.retries
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_ok()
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

#[test]
fn the_first_route_that_proves_itself_wins_and_a_later_one_is_never_dialed() {
    let (home, tunnel) = (
        scripted("iroh", &[Step::Open(0)], 0),
        scripted("tcp", &[Step::Open(0)], 0),
    );
    let routes = Routes::new()
        .with(home.clone())
        .with_after(tunnel.clone(), Duration::from_secs(3));
    assert_eq!(routes.kinds(), ["iroh", "tcp"]);
    let won = block_on(connect(&routes, VOICE_ALPN, &ThreadSleep, accept)).unwrap();
    assert_eq!(
        (won.value, won.index, won.route.kind()),
        ("iroh", 0, "iroh")
    );
    assert_eq!((dials(&home), dials(&tunnel)), (1, 0), "no dial at home");
}

/// The race's point: a first route that hangs no longer costs its whole timeout.
#[test]
fn a_staggered_route_wins_while_the_first_still_hangs() {
    let (home, tunnel) = (
        scripted("iroh", &[Step::Hang], 0),
        scripted("tcp", &[Step::Open(0)], 0),
    );
    let routes = Routes::new()
        .with(home.clone())
        .with_after(tunnel.clone(), Duration::from_millis(120));
    let started = Instant::now();
    let won = block_on(connect(&routes, VOICE_ALPN, &ThreadSleep, accept)).unwrap();
    let took = started.elapsed();
    assert_eq!((won.value, won.index), ("tcp", 1));
    assert!(
        took >= Duration::from_millis(120),
        "{took:?}: before its stagger"
    );
    assert!(took < Duration::from_secs(5), "{took:?}");
}

#[test]
fn a_route_whose_earlier_routes_all_failed_starts_at_once_and_one_with_no_stagger_waits_its_turn() {
    let (first, second, third) = (
        scripted("iroh", &[Step::Refuse], 0),
        scripted("ble", &[Step::Open(150)], 0),
        scripted("tcp", &[Step::Open(0)], 0),
    );
    let routes = Routes::new()
        .with(first.clone())
        .with_after(second.clone(), Duration::from_secs(30))
        .with(third.clone());
    let started = Instant::now();
    let won = block_on(connect(&routes, VOICE_ALPN, &ThreadSleep, accept)).unwrap();
    assert_eq!(won.value, "ble");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "it waited its stagger"
    );
    assert_eq!(dials(&third), 0, "never its turn");
}

/// The proof decides, not the open session: a route whose exchange fails goes round again while it has something
/// else to try, then the next route gets its turn.
#[test]
fn a_failed_proof_sends_the_route_round_again_then_on_to_the_next() {
    let (home, tunnel) = (
        scripted("iroh", &[Step::Open(0)], 2),
        scripted("tcp", &[Step::Open(0)], 0),
    );
    let routes = Routes::new().with(home.clone()).with(tunnel.clone());
    let proofs = AtomicUsize::new(0);
    let won = block_on(connect(
        &routes,
        VOICE_ALPN,
        &ThreadSleep,
        |_session, route: Arc<dyn Route>| {
            let n = proofs.fetch_add(1, Ordering::SeqCst);
            let kind = route.kind();
            async move {
                if kind == "iroh" {
                    Err(Tried::Again(n))
                } else {
                    Ok(kind)
                }
            }
        },
    ))
    .unwrap();
    assert_eq!(won.value, "tcp");
    assert_eq!(dials(&home), 3, "the first dial and its two retries");
    assert_eq!(proofs.load(Ordering::SeqCst), 4);
}

#[test]
fn a_refusal_ends_the_race_and_every_route_down_is_the_last_failure() {
    let (home, tunnel) = (
        scripted("iroh", &[Step::Open(0)], 5),
        scripted("tcp", &[Step::Open(0)], 0),
    );
    let routes = Routes::new().with(home.clone()).with(tunnel.clone());
    let refused = block_on(connect(
        &routes,
        VOICE_ALPN,
        &ThreadSleep,
        |_session, _route: Arc<dyn Route>| async { Err::<(), _>(Tried::Final("unpaired")) },
    ));
    assert_eq!(refused.err(), Some(Lost::Proof("unpaired")));
    assert_eq!(
        (dials(&home), dials(&tunnel)),
        (1, 0),
        "one authority: no retry, no other route"
    );

    let (first, second) = (
        scripted("iroh", &[Step::Refuse], 1),
        scripted("tcp", &[Step::Refuse], 0),
    );
    let down = Routes::new().with(first.clone()).with(second.clone());
    let lost = block_on(connect(&down, VOICE_ALPN, &ThreadSleep, accept));
    assert_eq!(
        lost.err(),
        Some(Lost::Open(OpenError::new("tcp", "refused")))
    );
    assert_eq!((dials(&first), dials(&second)), (2, 1));
    let none = block_on(connect(&Routes::new(), VOICE_ALPN, &ThreadSleep, accept));
    assert_eq!(none.err(), Some(Lost::NoRoute));
}

/// The kit's carrier as a route: the session that wins is a real one, and an unpaired key's proof fails because
/// the listener closed it.
#[test]
fn connect_runs_over_the_kits_carrier_and_an_unpaired_key_is_refused_by_it() {
    let carrier = MemCarrier::new(Some(1200));
    let paired = block_on(carrier.paired_client());
    let routes = Routes::single(Arc::from(paired.route));
    let won = block_on(connect(
        &routes,
        reach_kit::GRANTED,
        &ThreadSleep,
        |session, _route: Arc<dyn Route>| async move {
            match session.ended() {
                None => Ok(session.peer()),
                Some(ended) => Err(Tried::Final(ended.code)),
            }
        },
    ))
    .unwrap();
    assert_ne!(
        won.value, paired.peer,
        "the session names the gateway, not the dialer"
    );
    assert_eq!(carrier.admitted(), 1);

    let stranger = block_on(carrier.unpaired_client());
    let routes = Routes::single(Arc::from(stranger.route));
    let refused = block_on(connect(
        &routes,
        reach_kit::GRANTED,
        &ThreadSleep,
        |session, _route: Arc<dyn Route>| async move {
            match session.ended() {
                None => Ok(()),
                Some(ended) => Err(Tried::Final(ended.code)),
            }
        },
    ));
    assert_eq!(
        refused.err(),
        Some(Lost::Proof(Some(reach_core::close::UNPAIRED)))
    );
    assert_eq!(carrier.admitted(), 1);
}
