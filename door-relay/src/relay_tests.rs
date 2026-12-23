use super::*;

fn inner() -> RelayInner {
    RelayInner {
        gateway: EndpointAddr::new(SecretKey::generate().public()),
        up: Mutex::new(None),
        table: Mutex::new(Table::default()),
        changing: Mutex::new(()),
        next_flow: AtomicU32::new(1),
        sockets: HashMap::new(),
        from_browsers: AtomicU64::new(0),
        to_browsers: AtomicU64::new(0),
        sessions: AtomicUsize::new(0),
    }
}

/// A browser of its own address: no two share a source.
fn browser(n: u16) -> SocketAddr {
    let [high, low] = n.to_be_bytes();
    SocketAddr::from(([198, 51, high, low], 40_000 + n))
}

#[test]
fn a_flow_is_one_address_at_one_door_and_its_number_is_never_reused() {
    let relay = inner();
    let Place::New(first, None) = relay.place(Kind::WebTransport, browser(1)) else {
        panic!("a new address is a new flow");
    };
    assert!(
        matches!(relay.place(Kind::WebTransport, browser(1)), Place::Known(flow) if flow == first)
    );
    // The same address at the other door is another flow.
    let Place::New(second, None) = relay.place(Kind::WebRtc, browser(1)) else {
        panic!("another door is another flow");
    };
    assert!(second > first);
    relay.table().remove(first);
    let Place::New(third, None) = relay.place(Kind::WebTransport, browser(1)) else {
        panic!("a closed flow's address starts a new one");
    };
    assert!(third > second, "a number is never used twice");
}

#[test]
fn a_full_relay_gives_a_newcomer_the_place_of_a_flow_the_door_never_answered() {
    let relay = inner();
    let flows: Vec<u32> = (0..FLOWS_MAX as u16)
        .map(|n| match relay.place(Kind::WebTransport, browser(n)) {
            Place::New(flow, None) => flow,
            _ => panic!("room for {n}"),
        })
        .collect();
    // Every flow but the first was answered by the home door.
    for flow in &flows[1..] {
        relay.deliver(*flow, b"x");
    }
    let Place::New(_, Some(evicted)) = relay.place(Kind::WebTransport, browser(900)) else {
        panic!("the unanswered flow gives its place");
    };
    assert_eq!(evicted, flows[0]);
    assert_eq!(relay.table().by_addr.len(), FLOWS_MAX);
    // The newcomer is unanswered too, so the next one takes its place; once every flow is answered, the
    // quietest one gives its place: a newcomer is never turned away.
    let Place::New(last, Some(_)) = relay.place(Kind::WebTransport, browser(901)) else {
        panic!("the newest unanswered flow gives its place");
    };
    relay.deliver(last, b"x");
    relay
        .table()
        .by_addr
        .values_mut()
        .filter(|entry| entry.flow == flows[1])
        .for_each(|entry| entry.seen = Instant::now() - Duration::from_secs(5));
    let Place::New(_, Some(quietest)) = relay.place(Kind::WebTransport, browser(902)) else {
        panic!("the quietest flow gives its place");
    };
    assert_eq!(quietest, flows[1]);
    // A packet for a flow that is gone goes nowhere.
    relay.deliver(evicted, b"x");
    assert_eq!(relay.table().by_addr.len(), FLOWS_MAX);
}

/// One unpaired sender, its every port answered by the home door, holds a few flows at most;
/// the next browser from elsewhere still gets a flow, and a browser already carried keeps its own.
#[test]
fn one_sender_on_many_ports_never_locks_a_newcomer_out() {
    let relay = inner();
    let honest = SocketAddr::from(([203, 0, 113, 5], 50_000));
    let Place::New(kept, None) = relay.place(Kind::WebTransport, honest) else {
        panic!("the honest browser is a new flow");
    };
    relay.deliver(kept, b"x");
    let sender = |n: u16| SocketAddr::from(([198, 51, 100, 66], 20_000 + n));
    for n in 0..(FLOWS_MAX as u16 * 2) {
        if let Place::New(flow, _) = relay.place(Kind::WebRtc, sender(n)) {
            // The home door answers before any admission (a STUN success, a QUIC Initial reply).
            relay.deliver(flow, b"x");
        }
        // The honest browser keeps talking.
        assert!(relay.known(Kind::WebTransport, honest).is_some());
    }
    let held = relay
        .table()
        .by_addr
        .keys()
        .filter(|(_, from)| from.ip() == sender(0).ip())
        .count();
    assert!(held <= 4, "one source holds {held} flows");
    let newcomer = SocketAddr::from(([192, 0, 2, 9], 61_000));
    assert!(
        matches!(relay.place(Kind::WebTransport, newcomer), Place::New(..)),
        "a newcomer from elsewhere gets a flow"
    );
    assert!(
        relay.table().by_flow.contains_key(&kept),
        "the carried browser keeps its flow"
    );
}

/// Senders on many addresses fill the relay and keep every flow of theirs answered and fresh, while one flow the
/// gateway admitted is quiet. The admitted flow keeps its place; the senders only crowd one another.
#[test]
fn many_sources_never_take_the_place_of_a_quiet_admitted_flow() {
    let relay = inner();
    let honest = SocketAddr::from(([203, 0, 113, 5], 50_000));
    let Place::New(kept, None) = relay.place(Kind::WebTransport, honest) else {
        panic!("the honest browser is a new flow");
    };
    relay.vouched(kept, true);
    for n in 0..(FLOWS_MAX as u16 * 3) {
        if let Place::New(flow, evicted) = relay.place(Kind::WebRtc, browser(n)) {
            assert_ne!(evicted, Some(kept), "sender {n} ended an admitted flow");
            relay.deliver(flow, b"x");
        }
    }
    assert!(relay.table().by_flow.contains_key(&kept));
    assert_eq!(relay.table().by_addr.len(), FLOWS_MAX);
    // Its session ended: the flow is one like any other again, and the quietest.
    relay.vouched(kept, false);
    assert!(
        matches!(relay.place(Kind::WebRtc, browser(900)), Place::New(_, Some(flow)) if flow == kept)
    );
}

/// Admitted flows do not count against their source, and are not what its next arrival ends.
#[test]
fn a_source_past_its_share_never_ends_its_own_admitted_flow() {
    let relay = inner();
    let behind_one_nat = |n: u16| SocketAddr::from(([203, 0, 113, 5], 50_000 + n));
    let Place::New(kept, None) = relay.place(Kind::WebTransport, behind_one_nat(0)) else {
        panic!("new");
    };
    relay.vouched(kept, true);
    for n in 1..40 {
        let Place::New(flow, evicted) = relay.place(Kind::WebTransport, behind_one_nat(n)) else {
            panic!("a newcomer gets a flow");
        };
        assert_ne!(evicted, Some(kept));
        relay.deliver(flow, b"x");
    }
    assert!(relay.table().by_flow.contains_key(&kept));
    assert_eq!(relay.table().by_addr.len(), 1 + FLOWS_PER_SOURCE);
}

#[test]
fn a_newcomer_is_turned_away_when_every_place_is_admitted() {
    let relay = inner();
    for n in 0..FLOWS_MAX as u16 {
        let Place::New(flow, None) = relay.place(Kind::WebTransport, browser(n)) else {
            panic!("room for {n}");
        };
        relay.vouched(flow, true);
    }
    assert!(matches!(
        relay.place(Kind::WebTransport, browser(900)),
        Place::Full
    ));
    assert_eq!(relay.table().by_addr.len(), FLOWS_MAX);
    // One who is known is still carried.
    assert!(relay.known(Kind::WebTransport, browser(3)).is_some());
}

/// One sender commonly owns a whole IPv6 /64, so its addresses there are one source; the next /64 is another.
#[test]
fn an_ipv6_source_is_its_64() {
    let relay = inner();
    let at =
        |net: u16, host: u16| SocketAddr::from(([0x2001, 0xdb8, 0, net, 0, 0, host, 1], 40_000));
    for host in 0..(FLOWS_MAX as u16) {
        relay.place(Kind::WebRtc, at(1, host));
    }
    assert_eq!(relay.table().by_addr.len(), FLOWS_PER_SOURCE);
    assert!(matches!(
        relay.place(Kind::WebRtc, at(2, 1)),
        Place::New(_, None)
    ));
    // An IPv4 address written as an IPv6 one is itself, not one of a shared /64.
    let mapped = |last: u8| {
        let ip = std::net::Ipv4Addr::new(198, 51, 100, last).to_ipv6_mapped();
        SocketAddr::from((ip, 40_000))
    };
    for last in 0..(FLOWS_PER_SOURCE as u8 + 2) {
        assert!(matches!(
            relay.place(Kind::WebRtc, mapped(last)),
            Place::New(_, None)
        ));
    }
}

#[test]
fn only_a_flow_whose_time_is_over_expires() {
    let relay = inner();
    let Place::New(fresh, None) = relay.place(Kind::WebTransport, browser(1)) else {
        panic!("new");
    };
    assert!(relay.expire(|_| true).is_empty());
    // Backdate it past the unanswered limit.
    let long_ago = Instant::now() - Duration::from_millis(UNANSWERED_MS + 50);
    for entry in relay.table().by_addr.values_mut() {
        entry.began = long_ago;
    }
    // The gateway could not be told: the flow stays, or the gateway would hold one more than the relay.
    assert!(relay.expire(|_| false).is_empty());
    assert_eq!(relay.table().by_flow.len(), 1);
    assert_eq!(relay.expire(|_| true), [fresh]);
    assert_eq!(relay.table().by_flow.len(), 0);
    // An answered flow lives until it has been idle for the long limit.
    let Place::New(kept, None) = relay.place(Kind::WebTransport, browser(2)) else {
        panic!("new");
    };
    relay.deliver(kept, b"x");
    for entry in relay.table().by_addr.values_mut() {
        entry.began = long_ago;
    }
    assert!(relay.expire(|_| true).is_empty());
}

/// The control stream does not drain: once the queue is full a newcomer takes no place and ends no one's, and what
/// was queued names each flow's end before the flow that took its place.
#[test]
fn a_full_queue_turns_newcomers_away_before_they_take_a_place() {
    let relay = inner();
    let (words, mut out) = Queue::new(6);
    let sender = |n: u16| SocketAddr::from(([198, 51, 100, 66], 20_000 + n));
    for n in 0..20 {
        relay.newcomer(&words, Kind::WebTransport, sender(n), b"x");
        // The quietest is told by the clock.
        std::thread::sleep(Duration::from_millis(1));
    }
    let held: Vec<u32> = (0..20)
        .filter_map(|n| relay.known(Kind::WebTransport, sender(n)))
        .map(|known| {
            assert!(!known.opened, "nothing was written yet");
            known.flow
        })
        .collect();
    assert_eq!(held, [3, 4, 5, 6], "the seventh newcomer changed nothing");
    let queued: Vec<(u32, Option<u32>)> = std::iter::from_fn(|| out.try_recv().ok())
        .map(|(word, _shares)| match word {
            Word::Open { flow, evicted, .. } => (flow, evicted),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        queued,
        [
            (1, None),
            (2, None),
            (3, None),
            (4, None),
            (5, Some(1)),
            (6, Some(2))
        ]
    );
    // Its `open` written, a flow's packets go as datagrams; one that is gone by then is no matter.
    relay.opened(6);
    relay.opened(1);
    let known = relay.known(Kind::WebTransport, sender(5)).unwrap();
    assert_eq!((known.flow, known.opened), (6, true));
}

/// The control stream does not drain, and one source sends all it can: it never fills either queue, on however many
/// ports. Several sources can, and an admitted flow still has its share.
#[test]
fn no_one_source_fills_a_queue_and_an_admitted_flow_keeps_its_share() {
    let from = |n: u8, port: u16| SocketAddr::from(([198, 51, 100, n], port));
    let relay = inner();
    let (words, mut out) = Queue::new(WORDS_MAX);
    for port in 0..200 {
        relay.newcomer(&words, Kind::WebTransport, from(1, 20_000 + port), b"x");
    }
    relay.newcomer(&words, Kind::WebTransport, from(2, 20_000), b"x");
    let queued = std::iter::from_fn(|| out.try_recv().ok()).count();
    assert_eq!(queued, SOURCE_SHARE + 1);

    let (large, mut out) = Queue::new(LARGE_MAX);
    let mut flow = 0;
    let mut packets = |n: u8, admitted: bool| {
        flow += 1;
        let known = Known {
            flow,
            opened: true,
            admitted,
        };
        (0..100)
            .filter(|_| push_large(&large, known, from(n, 443), b"x"))
            .count()
    };
    assert_eq!(packets(1, false), FLOW_SHARE);
    let more: usize = (0..20).map(|_| packets(1, false)).sum();
    assert_eq!(FLOW_SHARE + more, SOURCE_SHARE);
    let others: usize = (2..200).map(|n| packets(n, false)).sum();
    assert_eq!(SOURCE_SHARE + others, LARGE_UNADMITTED);
    for _ in 0..FLOWS_MAX {
        assert_eq!(packets(1, true), ADMITTED_SHARE);
    }
    assert!(out.try_recv().is_ok());
}
