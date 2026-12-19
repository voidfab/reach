//! The fault model: the same seed gives the same link, each knob does what it says and no more, and
//! a session wrapped in it loses, repeats and reorders its datagrams while its streams stay whole.

use std::time::Duration;

use reach_core::alpn::VOICE_ALPN;
use reach_core::session::{Bytes, DatagramError, Session};
use reach_core::PeerId;
use reach_kit::fault::{ppm, Counts, Fate, Lossy, Outage, Profile, Rate, Why, MILLION};
use reach_kit::mem::{block_on, pair};

const PACKETS: u64 = 20_000;
const TICK: Duration = Duration::from_millis(20);

/// Every packet's fate on direction 0 of `profile`, one 100-byte packet a tick.
fn fates(profile: &Profile) -> (Vec<Fate>, Counts) {
    let mut link = profile.link(0);
    let fates = (0..PACKETS)
        .map(|n| link.fate(TICK * n as u32, 100))
        .collect();
    (fates, link.counts())
}

fn lost(fates: &[Fate]) -> Vec<usize> {
    let at = |(i, fate): (usize, &Fate)| matches!(fate, Fate::Lost(_)).then_some(i);
    fates.iter().enumerate().filter_map(at).collect()
}

#[test]
fn a_perfect_link_delivers_every_packet_once_and_at_once() {
    let (fates, counts) = fates(&Profile::default());
    let whole = Fate::Arrives {
        after: Duration::ZERO,
        copies: 1,
        late: false,
    };
    assert!(fates.iter().all(|fate| *fate == whole));
    assert_eq!(
        counts,
        Counts {
            sent: PACKETS,
            ..Counts::default()
        }
    );
    assert_eq!(counts.arrived(), PACKETS);
}

#[test]
fn the_same_seed_is_the_same_link_and_another_seed_or_direction_is_another() {
    let profile = Profile {
        loss_ppm: ppm(5.0),
        duplicate_ppm: ppm(1.0),
        reorder_ppm: ppm(2.0),
        reorder_by: Duration::from_millis(30),
        jitter: Duration::from_millis(8),
        ..Profile::lossy(7, 5.0)
    };
    assert_eq!(fates(&profile), fates(&profile));
    let other_seed = Profile {
        seed: 8,
        ..profile.clone()
    };
    assert_ne!(fates(&profile).0, fates(&other_seed).0);
    let mut up = profile.link(0);
    let mut down = profile.link(1);
    let differ = (0..200).any(|n| up.fate(TICK * n, 100) != down.fate(TICK * n, 100));
    assert!(
        differ,
        "the two directions of one seed are not one sequence"
    );
}

#[test]
fn loss_is_near_its_rate_and_the_counts_add_up() {
    for percent in [0.5, 2.0, 10.0, 30.0] {
        let (fates, counts) = fates(&Profile::lossy(0x5eed, percent));
        let got = lost(&fates).len() as f64 * 100.0 / PACKETS as f64;
        assert!(
            (got - percent).abs() < percent * 0.2 + 0.1,
            "asked {percent} %, lost {got:.2} %"
        );
        assert_eq!(counts.lost as usize, lost(&fates).len());
        assert_eq!(counts.sent, PACKETS);
        assert_eq!(counts.arrived() + counts.lost, PACKETS);
    }
    assert_eq!(ppm(100.0), MILLION);
    assert_eq!(ppm(250.0), MILLION);
    assert_eq!(ppm(-1.0), 0);
    let (fates, _) = fates(&Profile::lossy(1, 100.0));
    assert_eq!(lost(&fates).len() as u64, PACKETS);
}

#[test]
fn turning_one_knob_does_not_change_which_packets_another_picks() {
    let plain = Profile::lossy(42, 3.0);
    let busy = Profile {
        duplicate_ppm: ppm(4.0),
        reorder_ppm: ppm(4.0),
        reorder_by: Duration::from_millis(40),
        delay: Duration::from_millis(15),
        jitter: Duration::from_millis(10),
        ..plain.clone()
    };
    assert_eq!(lost(&fates(&plain).0), lost(&fates(&busy).0));
}

#[test]
fn an_outage_loses_exactly_the_packets_sent_inside_it() {
    let profile = Profile {
        outages: vec![Outage {
            from: Duration::from_millis(1000),
            len: Duration::from_millis(300),
        }],
        ..Profile::default()
    };
    let (fates, counts) = fates(&profile);
    // Packets 50..=64 leave at 1000..=1280 ms; 65 leaves at 1300 ms, the first instant after the outage.
    assert_eq!(lost(&fates), (50..65).collect::<Vec<_>>());
    assert!(fates[50..65]
        .iter()
        .all(|fate| *fate == Fate::Lost(Why::Outage)));
    assert_eq!((counts.lost_in_outage, counts.lost), (15, 0));
}

#[test]
fn an_outage_added_to_a_link_in_use_starts_when_it_says() {
    let mut link = Profile::default().link(0);
    let ms = Duration::from_millis;
    assert!(matches!(link.fate(ms(100), 100), Fate::Arrives { .. }));
    link.add_outage(Outage {
        from: ms(120),
        len: ms(300),
    });
    assert!(matches!(link.fate(ms(119), 100), Fate::Arrives { .. }));
    assert_eq!(link.fate(ms(120), 100), Fate::Lost(Why::Outage));
    assert_eq!(link.fate(ms(419), 100), Fate::Lost(Why::Outage));
    assert!(matches!(link.fate(ms(420), 100), Fate::Arrives { .. }));
    assert_eq!(link.counts().lost_in_outage, 2);
}

#[test]
fn delay_and_jitter_stay_in_their_bounds_and_jitter_varies() {
    let profile = Profile {
        seed: 3,
        delay: Duration::from_millis(40),
        jitter: Duration::from_millis(12),
        ..Profile::default()
    };
    let (fates, _) = fates(&profile);
    let waits: Vec<Duration> = fates
        .iter()
        .map(|fate| match fate {
            Fate::Arrives { after, .. } => *after,
            Fate::Lost(why) => panic!("lost to {why:?} on a link with no loss"),
        })
        .collect();
    let (least, most) = (waits.iter().min().unwrap(), waits.iter().max().unwrap());
    assert!(*least >= Duration::from_millis(40), "{least:?}");
    assert!(*most <= Duration::from_millis(52), "{most:?}");
    assert!(
        *most - *least > Duration::from_millis(10),
        "{least:?}..{most:?}"
    );
}

#[test]
fn duplicates_and_reordering_are_near_their_rates_and_marked() {
    let profile = Profile {
        seed: 11,
        duplicate_ppm: ppm(5.0),
        reorder_ppm: ppm(5.0),
        reorder_by: Duration::from_millis(50),
        ..Profile::default()
    };
    let (fates, counts) = fates(&profile);
    let mut twice = 0;
    let mut late_ones = 0;
    for fate in &fates {
        let Fate::Arrives {
            after,
            copies,
            late,
        } = *fate
        else {
            panic!("a loss on a link with none");
        };
        twice += u64::from(copies == 2);
        late_ones += u64::from(late);
        assert_eq!(late, after == Duration::from_millis(50));
    }
    assert_eq!((counts.duplicated, counts.reordered), (twice, late_ones));
    for got in [twice, late_ones] {
        let percent = got as f64 * 100.0 / PACKETS as f64;
        assert!((4.0..6.0).contains(&percent), "{percent:.2} %");
    }
}

#[test]
fn a_rate_limit_queues_what_fits_and_drops_what_would_wait_too_long() {
    // 100-byte packets every 20 ms is 5,000 bytes a second. A 10,000 B/s link carries that with no queue.
    let roomy = Profile {
        rate: Some(Rate {
            bytes_per_sec: 10_000,
            queue: Duration::from_millis(100),
        }),
        ..Profile::default()
    };
    let (fates_roomy, counts) = fates(&roomy);
    assert_eq!(counts.lost_to_rate, 0);
    let on_the_wire = Fate::Arrives {
        after: Duration::from_millis(10),
        copies: 1,
        late: false,
    };
    assert!(fates_roomy.iter().all(|fate| *fate == on_the_wire));

    // A 2,500 B/s link carries half of it: the queue fills, then every other packet is dropped.
    let tight = Profile {
        rate: Some(Rate {
            bytes_per_sec: 2_500,
            queue: Duration::from_millis(100),
        }),
        ..Profile::default()
    };
    let (fates_tight, counts) = fates(&tight);
    let share = counts.lost_to_rate as f64 / PACKETS as f64;
    assert!((0.49..0.51).contains(&share), "dropped {share:.3}");
    assert_eq!(counts.arrived() + counts.lost_to_rate, PACKETS);
    // Nothing that was delivered waited longer than the queue plus its own time on the wire.
    for fate in &fates_tight {
        if let Fate::Arrives { after, .. } = fate {
            assert!(*after <= Duration::from_millis(140), "{after:?}");
        }
    }
}

fn mem() -> (Box<dyn Session>, Box<dyn Session>) {
    let (dialer, listener) = pair(
        PeerId::from_bytes([1; 32]),
        PeerId::from_bytes([9; 32]),
        VOICE_ALPN,
        Some(1200),
    );
    (Box::new(dialer), Box::new(listener))
}

/// Send `count` numbered datagrams through `profile` and close; what the far end received, in order.
fn through(profile: &Profile, count: u32) -> (Vec<u32>, Counts) {
    let (dialer, listener) = mem();
    let lossy = Lossy::new(dialer, profile.link(0));
    for n in 0..count {
        lossy
            .send_datagram(Bytes::from(n.to_be_bytes().to_vec()))
            .expect("a datagram");
    }
    let counts = lossy.counts();
    lossy.close(reach_core::close::DONE, b"done");
    let mut got = Vec::new();
    block_on(async {
        while let Ok(bytes) = listener.recv_datagram().await {
            got.push(u32::from_be_bytes(bytes[..4].try_into().unwrap()));
        }
    });
    (got, counts)
}

#[test]
fn a_wrapped_session_loses_the_datagrams_the_link_loses_and_no_others() {
    let profile = Profile::lossy(99, 10.0);
    let (got, counts) = through(&profile, 2_000);
    let mut link = profile.link(0);
    let kept: Vec<u32> = (0..2_000)
        .filter(|_| matches!(link.fate(Duration::ZERO, 4), Fate::Arrives { .. }))
        .collect();
    assert_eq!(got, kept);
    assert_eq!(counts.arrived() as usize, got.len());
    assert!((150..250).contains(&counts.lost), "{counts:?}");
}

#[test]
fn a_wrapped_session_repeats_and_reorders_and_never_invents_a_datagram() {
    let profile = Profile {
        seed: 5,
        duplicate_ppm: ppm(10.0),
        reorder_ppm: ppm(10.0),
        reorder_by: Duration::from_millis(1),
        ..Profile::default()
    };
    let (got, counts) = through(&profile, 2_000);
    assert!(
        counts.duplicated > 100 && counts.reordered > 100,
        "{counts:?}"
    );
    let repeats = got.windows(2).filter(|pair| pair[0] == pair[1]).count();
    let backwards = got.windows(2).filter(|pair| pair[1] < pair[0]).count();
    assert!(repeats > 100, "{repeats} repeats");
    assert!(backwards > 100, "{backwards} out of order");
    // A reordered datagram moves one place and no further.
    assert!(got.windows(2).all(|pair| pair[0] <= pair[1] + 1));
    assert!(got.iter().all(|n| *n < 2_000));
    let mut seen: Vec<u32> = got.clone();
    seen.sort_unstable();
    seen.dedup();
    // Every datagram arrived but, at most, one held at the very end with none sent after it.
    assert!(seen.len() >= 1_999, "{} distinct", seen.len());
}

#[test]
fn a_wrapped_session_keeps_the_carriers_own_refusals_and_its_streams_whole() {
    let (dialer, listener) = mem();
    let lossy = Lossy::new(dialer, Profile::lossy(1, 100.0).link(0));
    // Every datagram is lost, and one over the cap is still refused, not silently lost.
    assert_eq!(
        lossy.send_datagram(Bytes::from(vec![0u8; 1201])),
        Err(DatagramError::TooLarge)
    );
    assert_eq!(lossy.send_datagram(Bytes::from_static(b"gone")), Ok(()));
    assert_eq!(lossy.caps().datagram_max, Some(1200));
    assert_eq!(lossy.peer(), PeerId::from_bytes([9; 32]));
    block_on(async {
        let mut pipe = lossy.open_bi().await.expect("a stream");
        pipe.send
            .write_all(b"streams are not faulted")
            .await
            .expect("write");
        let mut theirs = listener.accept_bi().await.expect("accept");
        let mut buf = [0u8; 23];
        let mut filled = 0;
        while filled < buf.len() {
            filled += theirs
                .recv
                .read(&mut buf[filled..])
                .await
                .expect("read")
                .expect("bytes");
        }
        assert_eq!(&buf, b"streams are not faulted");
    });
    lossy.close(reach_core::close::DONE, b"done");
    assert_eq!(
        lossy.send_datagram(Bytes::from_static(b"late")),
        Err(DatagramError::Closed)
    );
    assert!(lossy.ended().is_some());

    let (streams_only, _far) = pair(
        PeerId::from_bytes([1; 32]),
        PeerId::from_bytes([9; 32]),
        VOICE_ALPN,
        None,
    );
    let lossy = Lossy::new(Box::new(streams_only), Profile::default().link(0));
    assert_eq!(
        lossy.send_datagram(Bytes::from_static(b"x")),
        Err(DatagramError::Unsupported)
    );
}
