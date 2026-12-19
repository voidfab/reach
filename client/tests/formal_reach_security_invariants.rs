use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use reach_client::backoff::{Backoff, Policy};
use reach_client::{
    connect, connect_remembered, discover, BoxFuture, Browse, Discovery, Found, Hint, Lost, Route,
    Routes, Session, Sleep, Tried,
};
use reach_core::{alpn, OpenError, PathReport, PeerId};
use reach_kit::mem::{block_on, pair};

const TRIALS: usize = 320;

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

struct InstantSleep;

impl Sleep for InstantSleep {
    fn sleep(&self, _wait: Duration) -> BoxFuture<'static, ()> {
        Box::pin(std::future::ready(()))
    }
}

struct FailingRoute {
    kind: &'static str,
    dials: Arc<AtomicUsize>,
    hints: Arc<AtomicUsize>,
}

impl Route for FailingRoute {
    fn kind(&self) -> &'static str {
        self.kind
    }

    fn connect<'a>(
        &'a self,
        _alpn: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn Session>, OpenError>> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::ready(Err(OpenError::new(self.kind, "down"))))
    }

    fn hint(&self, _hint: &Hint) -> bool {
        self.hints.fetch_add(1, Ordering::SeqCst);
        true
    }

    fn path(&self) -> PathReport {
        PathReport::default()
    }
}

struct StaticDiscovery(Vec<Found>);

impl Discovery for StaticDiscovery {
    fn kind(&self) -> &'static str {
        "static"
    }

    fn browse(&self) -> Box<dyn Browse> {
        struct Iter(std::vec::IntoIter<Found>);
        impl Browse for Iter {
            fn next(&mut self) -> BoxFuture<'_, Option<Found>> {
                Box::pin(std::future::ready(self.0.next()))
            }
        }
        Box::new(Iter(self.0.clone().into_iter()))
    }
}

#[test]
fn prop_backoff_totality_under_nan_inf_overflow_and_extreme_durations() {
    let mut rng = SplitMix64::new(0x47c1_0001_1234_5678);
    let adversarial_f64 = [
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::MAX,
        f64::MIN,
        -1e300,
        1e300,
        -0.0,
        0.0,
        0.5,
        1.0,
        1.5,
        2.0,
        100.0,
    ];

    for _ in 0..TRIALS {
        let initial = match rng.usize(5) {
            0 => Duration::ZERO,
            1 => Duration::from_nanos(1),
            2 => Duration::from_secs(1 + rng.next_u64() % 60),
            3 => Duration::MAX,
            _ => Duration::from_secs(u64::MAX / 2),
        };
        let max = match rng.usize(5) {
            0 => Duration::ZERO,
            1 => Duration::from_millis(500),
            2 => Duration::from_secs(15 + rng.next_u64() % 600),
            3 => Duration::MAX,
            _ => initial,
        };
        let factor = adversarial_f64[rng.usize(adversarial_f64.len())];
        let jitter_percent = (rng.next_u64() & 0xff) as u8;
        let policy = Policy {
            initial,
            factor,
            max,
            jitter_percent,
        };
        let mut backoff = Backoff::new(policy);

        for _ in 0..8 {
            let unit = adversarial_f64[rng.usize(adversarial_f64.len())];
            let d = backoff.next_delay(unit);
            assert!(d <= max, "delay {d:?} exceeded max {max:?} for {policy:?}");
        }
        backoff.reset();
        let after_reset = backoff.next_delay(0.0);
        assert_eq!(after_reset, initial.min(max));
    }
}

struct GoodRoute {
    client: PeerId,
    gateway: PeerId,
}

impl Route for GoodRoute {
    fn kind(&self) -> &'static str {
        "mem-good"
    }

    fn connect<'a>(
        &'a self,
        proto: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn Session>, OpenError>> {
        let (session, _peer_end) = pair(self.client, self.gateway, proto, Some(1200));
        Box::pin(std::future::ready(
            Ok(Box::new(session) as Box<dyn Session>),
        ))
    }

    fn path(&self) -> PathReport {
        PathReport::default()
    }
}

#[test]
fn prop_connect_race_final_refusal_remembered_and_discovery_tag_isolation() {
    let mut rng = SplitMix64::new(0x47c1_0002_8765_4321);
    let sleep = InstantSleep;

    for i in 0..256 {
        let client_id = PeerId::from_bytes([(i & 0xff) as u8; 32]);
        let gateway_id = PeerId::from_bytes([((i + 1) & 0xff) as u8; 32]);
        let d_fail = Arc::new(AtomicUsize::new(0));
        let h_fail = Arc::new(AtomicUsize::new(0));
        let fail_route: Arc<dyn Route> = Arc::new(FailingRoute {
            kind: "fail-route",
            dials: Arc::clone(&d_fail),
            hints: Arc::clone(&h_fail),
        });
        let good_route: Arc<dyn Route> = Arc::new(GoodRoute {
            client: client_id,
            gateway: gateway_id,
        });

        // Tried::Final on the first route aborts the whole race without dialing fallback routes.
        let routes_final = Routes::new()
            .with(Arc::clone(&good_route))
            .with(Arc::clone(&fail_route));
        let final_res: Result<reach_client::Won<()>, Lost<&'static str>> = block_on(connect(
            &routes_final,
            alpn::VOICE_ALPN,
            &sleep,
            |_session, _r| async { Err(Tried::Final("revoked")) },
        ));
        assert_eq!(final_res.err(), Some(Lost::Proof("revoked")));
        assert_eq!(d_fail.load(Ordering::SeqCst), 0);

        // Remembered route that fails falls back and is not dialed twice.
        let routes_mem = Routes::new()
            .with(Arc::clone(&fail_route))
            .with(Arc::clone(&good_route));
        let won = block_on(connect_remembered(
            &routes_mem,
            Some("fail-route"),
            alpn::VOICE_ALPN,
            &sleep,
            |session, _r| async move { Ok::<_, Tried<&'static str>>(session.peer()) },
        ))
        .expect("fallback route wins");
        assert_eq!(won.value, gateway_id);
        assert!(!won.alone);
        assert_eq!(d_fail.load(Ordering::SeqCst), 1);

        // Discovery isolates hints strictly by gateway tag and route kind.
        let target_tag = format!("{:08x}", rng.next_u64() as u32);
        let other_tag = format!("{:08x}", (rng.next_u64() as u32).wrapping_add(1));
        let disc: Arc<dyn Discovery> = Arc::new(StaticDiscovery(vec![
            Found {
                label: "other".to_string(),
                tag: other_tag,
                hints: vec![Hint {
                    route: "fail-route",
                    addr: "127.0.0.1:9".to_string(),
                }],
            },
            Found {
                label: "wrong-route".to_string(),
                tag: target_tag.clone(),
                hints: vec![Hint {
                    route: "unknown-route",
                    addr: "127.0.0.1:9".to_string(),
                }],
            },
            Found {
                label: "mine".to_string(),
                tag: target_tag.clone(),
                hints: vec![Hint {
                    route: "fail-route",
                    addr: "127.0.0.1:7843".to_string(),
                }],
            },
        ]));
        h_fail.store(0, Ordering::SeqCst);
        let kept = block_on(discover(&routes_mem, &[disc], &target_tag));
        assert_eq!(kept, 1);
        assert_eq!(h_fail.load(Ordering::SeqCst), 1);
    }

    // Empty route table always returns Lost::NoRoute.
    let empty: Result<reach_client::Won<()>, Lost<()>> = block_on(connect(
        &Routes::new(),
        alpn::VOICE_ALPN,
        &sleep,
        |_s, _r| async { Ok(()) },
    ));
    assert_eq!(empty.err(), Some(Lost::NoRoute));
}
