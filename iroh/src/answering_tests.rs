//! The answering-address rule, with a faked routing table, and the real table on this host.

use super::*;

fn ip(text: &str) -> Ipv4Addr {
    text.parse().unwrap()
}

fn sa(text: &str) -> SocketAddrV4 {
    text.parse().unwrap()
}

fn local(text: &str) -> Local {
    Local {
        ip: ip(text),
        mask: ip("255.255.255.0"),
    }
}

/// A gateway's shape: ethernet .10 and wifi .11 on one /24; the route to the subnet leaves by the ethernet.
fn routes_by_ethernet(peer: Ipv4Addr) -> Option<Ipv4Addr> {
    (peer.octets()[..3] == [192, 0, 2]).then(|| ip("192.0.2.10"))
}

#[test]
fn the_address_the_route_does_not_leave_by_is_not_advertised() {
    let locals = [local("192.0.2.10"), local("192.0.2.11")];
    let out = answerable(
        vec![sa("192.0.2.10:7842"), sa("192.0.2.11:7842")],
        &locals,
        routes_by_ethernet,
    );
    assert_eq!(out, vec![sa("192.0.2.10:7842")]);
}

#[test]
fn one_address_per_subnet_is_kept_and_order_and_ports_stay() {
    let locals = [local("192.0.2.10"), local("198.51.100.5")];
    let out = answerable(
        vec![sa("198.51.100.5:99"), sa("192.0.2.10:7842")],
        &locals,
        |peer| match peer.octets()[0] {
            198 => Some(ip("198.51.100.5")),
            _ => Some(ip("192.0.2.10")),
        },
    );
    assert_eq!(out, vec![sa("198.51.100.5:99"), sa("192.0.2.10:7842")]);
}

#[test]
fn an_address_the_host_does_not_list_or_a_kernel_that_cannot_say_is_kept() {
    let locals = [local("192.0.2.11")];
    let strangers = answerable(vec![sa("203.0.113.9:5")], &locals, |_| Some(ip("1.1.1.1")));
    assert_eq!(strangers, vec![sa("203.0.113.9:5")]);
    let mute = answerable(vec![sa("192.0.2.11:5")], &locals, |_| None);
    assert_eq!(mute, vec![sa("192.0.2.11:5")]);
}

#[test]
fn the_neighbor_probe_is_never_the_address_itself_nor_the_broadcast() {
    assert_eq!(neighbor(local("192.0.2.10")), Some(ip("192.0.2.1")));
    assert_eq!(neighbor(local("192.0.2.1")), Some(ip("192.0.2.2")));
    let tiny = Local {
        ip: ip("198.51.100.1"),
        mask: ip("255.255.255.254"),
    };
    assert_eq!(neighbor(tiny), None);
    let ragged = Local {
        ip: ip("198.51.100.1"),
        mask: ip("255.0.255.0"),
    };
    assert_eq!(neighbor(ragged), None);
}

#[test]
fn this_hosts_own_table_keeps_loopback_and_never_invents_an_address() {
    let locals = local_v4();
    assert!(locals.iter().any(|l| l.ip == Ipv4Addr::LOCALHOST));
    let out = lan_answering(vec![sa("127.0.0.1:7842")]);
    assert_eq!(out, vec![sa("127.0.0.1:7842")]);
}
