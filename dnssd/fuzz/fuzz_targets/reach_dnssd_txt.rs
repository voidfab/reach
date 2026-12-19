#![no_main]
//! What a browse reads from the network (`parse_rdata`, `found_of`, the SRV host check; the first
//! byte picks one). Nothing panics; the TXT reader keeps at most 16 pairs, each from bytes inside the rdata; a record
//! a helper advertises reads back as itself; a found gateway has a tag of a tag's shape, at most 8 hints, no two
//! alike, and none at an address nobody can dial.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use libfuzzer_sys::fuzz_target;
use reach_dnssd::{found_of, parse_rdata, Record, Resolved, HINTS_MAX, KEYS, TXT_VERSION};

/// Up to 12 addresses for the host, some of them ones a hint must never carry (port 0, unspecified, multicast,
/// broadcast) and some repeated.
fn addresses(seed: &[u8], port: u16) -> Vec<SocketAddr> {
    seed.iter()
        .take(12)
        .map(|b| {
            let ip = match b % 6 {
                0 => IpAddr::V4(Ipv4Addr::new(192, 0, 2, b / 6)),
                1 => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                2 => IpAddr::V4(Ipv4Addr::BROADCAST),
                3 => IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)),
                4 => IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, u16::from(*b))),
                _ => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            };
            SocketAddr::new(ip, if b & 0x80 == 0 { port } else { 0 })
        })
        .collect()
}

fn rdata_bounds(rdata: &[u8]) {
    let pairs = parse_rdata(rdata);
    assert!(pairs.len() <= 16, "at most 16 TXT strings are read");
    let used: usize = pairs.iter().map(|(k, v)| 2 + k.len() + v.len()).sum();
    assert!(used <= rdata.len(), "every pair came from inside the rdata");
}

fn record_round_trip(data: &[u8]) {
    let [hi, lo, rest @ ..] = data else {
        return;
    };
    let tag = String::from_utf8_lossy(rest.get(..8).unwrap_or(rest)).into_owned();
    let instance = String::from_utf8_lossy(rest.get(8..).unwrap_or_default()).into_owned();
    if let Ok(record) = Record::named(&instance, u16::from_be_bytes([*hi, *lo]), &tag) {
        assert_eq!(
            parse_rdata(&record.rdata()),
            vec![
                (KEYS[0].to_string(), TXT_VERSION.to_string()),
                (KEYS[1].to_string(), record.tag.clone())
            ],
            "an advertised record's TXT reads back as itself"
        );
    }
}

/// Four length-prefixed fields (the instance, the host, the TXT rdata and the address seed), then the port.
fn found(data: &[u8]) {
    let mut rest = data;
    let mut fields: [&[u8]; 4] = [&[]; 4];
    for field in &mut fields {
        let Some((&len, tail)) = rest.split_first() else {
            return;
        };
        let (head, tail) = tail.split_at(usize::from(len).min(tail.len()));
        *field = head;
        rest = tail;
    }
    let [instance, host, rdata, seed] = fields;
    let port = match rest {
        [hi, lo, ..] => u16::from_be_bytes([*hi, *lo]),
        _ => 7843,
    };
    let resolved = Resolved {
        instance: String::from_utf8_lossy(instance).into_owned(),
        host: String::from_utf8_lossy(host).into_owned(),
        port,
        txt: parse_rdata(rdata),
    };
    let _ = reach_dnssd::local_host_ok_for_fuzzing(&resolved.host);
    if let Some(found) = found_of(&resolved, |_, port| addresses(seed, port)) {
        assert!(
            reach_core::tag_ok(&found.tag),
            "a found gateway's tag has a tag's shape"
        );
        assert!(found.hints.len() <= HINTS_MAX, "at most 8 hints");
        for (at, hint) in found.hints.iter().enumerate() {
            assert!(!found.hints[..at].contains(hint), "no hint twice");
            let addr: SocketAddr = hint.addr.parse().expect("a hint is a socket address");
            assert!(
                addr.port() != 0 && !addr.ip().is_unspecified() && !addr.ip().is_multicast(),
                "no hint at an address nobody can dial"
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    match pick % 4 {
        0 => rdata_bounds(rest),
        1 => record_round_trip(rest),
        2 => found(rest),
        _ => {
            let _ = reach_dnssd::local_host_ok_for_fuzzing(&String::from_utf8_lossy(rest));
        }
    }
});
