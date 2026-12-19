#![no_main]
//! The words a client or an invitation hands the contract (`service::parse_client_request` and
//! `service::resolve_target` for the service a client asks for, `roles::Grants::from_words` for an invitation's
//! grants, `service::decode_header` for the header a service stream opens with; the first byte picks one). Nothing
//! panics; a request never names a raw port; a resolved target on a runtime listener is a loopback address; a grant
//! set that is taken keeps the load rule and reads back from its own words; a header reads back as itself.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use libfuzzer_sys::fuzz_target;
use reach_core::roles::{Grants, Role};
use reach_core::service::{
    decode_header, parse_client_request, resolve_target, TargetLocation, TargetSource,
};
use reach_core::service_header;

fn request(text: &str) {
    if let Ok(request) = parse_client_request(text) {
        assert!(
            !request.service_word.is_empty()
                && !request.service_word.bytes().all(|b| b.is_ascii_digit()),
            "a request names a service, never a bare port"
        );
        if let Some(wire) = &request.wire_service {
            assert!(
                service_header(wire).is_ok(),
                "a wire service is a service name"
            );
        }
    }
}

fn target(data: &[u8]) {
    let Some((&how, text)) = data.split_first() else {
        return;
    };
    let Ok(word) = std::str::from_utf8(text) else {
        return;
    };
    let listener = match how % 4 {
        0 => None,
        1 => Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7000)),
        2 => Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            7000,
        )),
        _ => Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 7000)),
    };
    let socket = (how & 0x10 != 0).then(|| std::path::PathBuf::from("s.sock"));
    if let Ok(resolved) = resolve_target(word, socket, listener) {
        if resolved.source == TargetSource::RuntimeListener {
            let TargetLocation::Loopback(addr) = resolved.location else {
                panic!("a runtime listener is an address");
            };
            assert!(
                addr.ip().is_loopback(),
                "a runtime listener is a loopback address"
            );
        }
    }
}

fn grants(data: &[u8]) {
    let Some((&role, text)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(text) else {
        return;
    };
    let role = Role::ALL[usize::from(role) % Role::ALL.len()];
    let words: Vec<&str> = text.split(' ').take(20).collect();
    if let Ok(grants) = Grants::from_words(role, &words) {
        assert!(
            grants.check(role).is_ok(),
            "taken grants keep the load rule"
        );
        let read = grants.words();
        let again: Vec<&str> = read.iter().map(String::as_str).collect();
        let reread = Grants::from_words(role, &again).expect("a row's own words are taken");
        assert_eq!(
            reread.words(),
            read,
            "grants read back from their own words"
        );
    }
}

fn header(data: &[u8]) {
    if let Ok(name) = decode_header(data) {
        let wire = service_header(name).expect("a decoded name is a name");
        assert!(
            data.starts_with(&wire),
            "a header reads back as its own encoding"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    match pick % 4 {
        0 => {
            if let Ok(text) = std::str::from_utf8(rest) {
                request(text);
            }
        }
        1 => target(rest),
        2 => grants(rest),
        _ => header(rest),
    }
});
