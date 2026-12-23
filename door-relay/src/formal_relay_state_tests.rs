use super::*;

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

fn make_inner(start_flow: u32) -> RelayInner {
    RelayInner {
        gateway: EndpointAddr::new(SecretKey::from_bytes(&[1u8; 32]).public()),
        up: Mutex::new(None),
        table: Mutex::new(Table::default()),
        changing: Mutex::new(()),
        next_flow: AtomicU32::new(start_flow),
        sockets: HashMap::new(),
        from_browsers: AtomicU64::new(0),
        to_browsers: AtomicU64::new(0),
        sessions: AtomicUsize::new(0),
    }
}

fn assert_table_bijection(relay: &RelayInner) {
    let table = relay.table();
    assert!(table.by_addr.len() <= FLOWS_MAX);
    let mut per_source: HashMap<std::net::IpAddr, usize> = HashMap::new();
    for ((_, from), entry) in &table.by_addr {
        if !entry.admitted {
            *per_source.entry(source(from)).or_default() += 1;
        }
    }
    assert!(per_source.values().all(|n| *n <= FLOWS_PER_SOURCE));
    assert_eq!(table.by_addr.len(), table.by_flow.len());
    for (key, entry) in &table.by_addr {
        assert_eq!(table.by_flow.get(&entry.flow), Some(key));
    }
    for (flow, key) in &table.by_flow {
        let entry = table.by_addr.get(key).expect("bijection");
        assert_eq!(entry.flow, *flow);
    }
}

#[test]
fn formal_flow_table_capacity_eviction_and_bijection_invariants() {
    let mut rng = SplitMix64::new(0x4242_1337_cafe_beef);
    let relay = make_inner(1);
    let mut live_flows: Vec<u32> = Vec::new();

    for step in 0..512 {
        let kind = if rng.usize(2) == 0 {
            Kind::WebTransport
        } else {
            Kind::WebRtc
        };
        let port = 10_000 + (rng.next_u64() % 120) as u16;
        // A few ports on each of forty addresses, so both the per-source cap and the relay's are reached.
        let addr = SocketAddr::from(([198, 51, 100, (port % 40) as u8 + 1], port));

        match rng.usize(11) {
            0..=5 => {
                let (known, full, vouched) = {
                    let t = relay.table();
                    let own = t
                        .by_addr
                        .iter()
                        .filter(|((_, from), entry)| !entry.admitted && from.ip() == addr.ip())
                        .count();
                    let vouched: Vec<u32> = t
                        .by_addr
                        .values()
                        .filter(|entry| entry.admitted)
                        .map(|entry| entry.flow)
                        .collect();
                    (
                        t.by_addr.contains_key(&(kind, addr)),
                        own >= FLOWS_PER_SOURCE || t.by_addr.len() >= FLOWS_MAX,
                        vouched,
                    )
                };
                match relay.place(kind, addr) {
                    Place::Known(f) => {
                        assert!(known);
                        assert!(relay.table().by_flow.contains_key(&f));
                    }
                    Place::New(f, evicted) => {
                        assert!(!known);
                        assert_eq!(
                            evicted.is_some(),
                            full,
                            "a place is given up only when one is full"
                        );
                        if let Some(ev) = evicted {
                            assert_ne!(ev, f);
                            assert!(!vouched.contains(&ev), "an admitted flow lost its place");
                            assert!(!relay.table().by_flow.contains_key(&ev));
                            live_flows.retain(|x| *x != ev);
                        }
                        live_flows.push(f);
                    }
                    Place::Full => {
                        assert!(!known);
                        assert_eq!(vouched.len(), FLOWS_MAX);
                    }
                }
            }
            6..=7 => {
                if !live_flows.is_empty() {
                    let idx = rng.usize(live_flows.len());
                    let flow = live_flows[idx];
                    relay.deliver(flow, b"sealed");
                } else {
                    relay.deliver(step as u32, b"stray");
                }
            }
            8 => {
                if !live_flows.is_empty() {
                    let idx = rng.usize(live_flows.len());
                    let flow = live_flows.swap_remove(idx);
                    relay.table().remove(flow);
                }
            }
            9 => {
                if !live_flows.is_empty() {
                    let flow = live_flows[rng.usize(live_flows.len())];
                    relay.vouched(flow, rng.usize(3) != 0);
                }
            }
            _ => {
                // Backdate a random subset past UNANSWERED_MS or IDLE_MS and verify expiry.
                let now = Instant::now();
                let mut should_expire = Vec::new();
                {
                    let mut table = relay.table();
                    for entry in table.by_addr.values_mut() {
                        match rng.usize(4) {
                            0 => {
                                entry.began = now - Duration::from_millis(UNANSWERED_MS + 25);
                                if !entry.answered {
                                    should_expire.push(entry.flow);
                                }
                            }
                            1 => {
                                entry.seen = now - Duration::from_millis(IDLE_MS + 25);
                                if entry.answered {
                                    should_expire.push(entry.flow);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                let gone = relay.expire(|_| true);
                for f in &should_expire {
                    assert!(gone.contains(f), "expected flow {f} to expire");
                }
                for f in &gone {
                    assert!(!relay.table().by_flow.contains_key(f));
                    live_flows.retain(|x| x != f);
                }
            }
        }
        assert_table_bijection(&relay);
    }
}

#[test]
fn regression_flow_id_wraparound_never_collides_with_active_flows() {
    let relay = make_inner(u32::MAX - 2);
    // Insert flows u32::MAX-2, u32::MAX-1, u32::MAX, 1, 2, 3 (0 is never a browser's) and mark all answered.
    let mut initial = Vec::new();
    for i in 0..6u16 {
        let addr = SocketAddr::from(([198, 51, 101, i as u8 + 1], 20_000 + i));
        let Place::New(f, None) = relay.place(Kind::WebTransport, addr) else {
            panic!("expected new flow");
        };
        relay.deliver(f, b"ok");
        initial.push(f);
    }
    assert!(!initial.contains(&RELAY_FLOW));
    assert!(initial.contains(&1));
    assert!(initial.contains(&u32::MAX));

    // Force next_flow back below the already-active flow ID 1 to simulate wraparound collision.
    relay.next_flow.store(0, Ordering::Relaxed);
    for i in 0..32u16 {
        let addr = SocketAddr::from(([198, 51, 102, i as u8 + 1], 30_000 + i));
        let Place::New(f, None) = relay.place(Kind::WebRtc, addr) else {
            panic!("expected new flow after wraparound");
        };
        assert!(!initial.contains(&f), "flow {f} collided with active flow");
        assert_table_bijection(&relay);
    }
}
