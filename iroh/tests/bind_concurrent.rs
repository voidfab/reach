//! Concurrent iroh binds in one process. Every `Endpoint::bind` starts a netwatch monitor whose first
//! state walks the interface list (netdev `get_interfaces`). On macOS netdev reads the interface names from
//! SystemConfiguration's plists, and when that read fails (the process is out of file descriptors: a test run under a
//! 256-descriptor soft limit, as an ssh session gets) it falls back to `SCNetworkInterfaceCopyAll` and
//! `SCNetworkInterfaceGetLocalizedDisplayName`, which is not safe to run from two threads at once: the phone's host
//! tests died with SIGSEGV in `CFNumberFormatterCreateNumberFromString` under it, two pairing binds in flight. The app
//! reaches the same walk when pairing and the voice link bind at once.
//!
//! This file is its own test binary (its own process and descriptor limit). Each round binds many endpoints from
//! many threads at once under a soft descriptor limit just above what the process already holds, so some binds' plist
//! reads fail and their walks take the SystemConfiguration path together. A bind may fail for want of a descriptor;
//! that is allowed here. The process must not crash, and every bind must finish.

use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use iroh::tls::CaTlsConfig;
use iroh::{RelayMap, SecretKey};
use reach_iroh::{bind_with_key, EndpointPlan};

/// Threads that bind at once in each round.
const THREADS: usize = 12;
/// Spare descriptors per thread above what the process holds, one round per entry: from starved to roomy, so some
/// round's plist reads fail while other binds are mid-walk.
const SPARE_PER_THREAD: [u64; 8] = [1, 2, 3, 4, 5, 6, 8, 12];

/// No relay, IP transports on: nothing leaves the machine, and the bind still starts its netwatch monitor.
fn plan() -> EndpointPlan {
    EndpointPlan {
        relays: RelayMap::empty(),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only: false,
        alpns: Vec::new(),
    }
}

fn open_descriptors() -> u64 {
    let entries = std::fs::read_dir("/dev/fd").expect("list /dev/fd");
    u64::try_from(entries.count()).expect("descriptor count fits")
}

fn soft_limit() -> libc::rlimit {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes one rlimit through a valid pointer.
    let rc = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
    assert_eq!(rc, 0, "getrlimit");
    limit
}

fn set_soft_limit(limit: libc::rlimit) {
    // SAFETY: setrlimit reads one rlimit through a valid pointer; lowering the soft limit needs no privilege.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) };
    assert_eq!(rc, 0, "setrlimit");
}

/// One round: every thread's runtime is built before the limit drops, then all bind at once. With
/// `spare_per_thread` the soft descriptor limit drops for the round. Returns how long each successful bind took.
fn round(spare_per_thread: Option<u64>) -> Vec<Duration> {
    let runtimes: Vec<_> = (0..THREADS)
        .map(|_| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
        })
        .collect();
    let start = Arc::new(Barrier::new(THREADS + 1));
    let workers: Vec<_> = runtimes
        .into_iter()
        .map(|runtime| {
            let start = Arc::clone(&start);
            thread::spawn(move || {
                let key = SecretKey::generate();
                start.wait();
                runtime.block_on(async move {
                    let began = Instant::now();
                    let bound =
                        tokio::time::timeout(Duration::from_secs(30), bind_with_key(plan(), key))
                            .await
                            .expect("bind finishes");
                    match bound {
                        Ok(endpoint) => {
                            let took = began.elapsed();
                            endpoint.close().await;
                            Some(took)
                        }
                        // Out of descriptors: allowed, the process only has to survive it.
                        Err(_starved) => None,
                    }
                })
            })
        })
        .collect();
    let roomy = soft_limit();
    if let Some(spare) = spare_per_thread {
        set_soft_limit(libc::rlimit {
            rlim_cur: open_descriptors() + spare * THREADS as u64,
            rlim_max: roomy.rlim_max,
        });
    }
    start.wait();
    let took: Vec<_> = workers
        .into_iter()
        .filter_map(|worker| worker.join().expect("a bind thread panicked"))
        .collect();
    set_soft_limit(roomy);
    took
}

/// One bind with nothing else binding: the median of five.
fn round_alone() -> Duration {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut took: Vec<_> = (0..5)
        .map(|_| {
            runtime.block_on(async {
                let began = Instant::now();
                let endpoint = bind_with_key(plan(), SecretKey::generate()).await.unwrap();
                let took = began.elapsed();
                endpoint.close().await;
                took
            })
        })
        .collect();
    took.sort();
    took[2]
}

fn ms(took: Duration) -> f64 {
    took.as_secs_f64() * 1000.0
}

#[test]
fn many_threads_bind_endpoints_at_once_without_crashing() {
    // The cost the one-at-a-time bind adds: one bind alone, then THREADS at once (each waits for those ahead of it).
    let alone = round_alone();
    let mut together = round(None);
    assert_eq!(
        together.len(),
        THREADS,
        "every bind succeeds with descriptors to spare"
    );
    together.sort();
    eprintln!(
        "bind alone {:.1} ms; {THREADS} at once: first {:.1} ms, median {:.1} ms, last {:.1} ms",
        ms(alone),
        ms(together[0]),
        ms(together[THREADS / 2]),
        ms(together[THREADS - 1]),
    );
    let mut bound = 0;
    for spare in SPARE_PER_THREAD {
        bound += round(Some(spare)).len();
    }
    // The roomy rounds bind; a run where nothing bound would prove nothing.
    assert!(bound > 0, "no bind succeeded in any round");
}
