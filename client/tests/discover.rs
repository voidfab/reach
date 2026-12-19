//! `reach_client::discover` hands what the registered discoveries find for the client's
//! gateway to the routes that carry the hint's word, and nothing else.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use reach_client::{
    browse, discover, BoxFuture, Browse, Discovery, Found, Hint, OpenError, Route, Routes, Session,
};
use reach_kit::mem::block_on;

/// A discovery that lists what it was given.
struct Listed(Vec<Found>);

struct Reading(VecDeque<Found>);

impl Browse for Reading {
    fn next(&mut self) -> BoxFuture<'_, Option<Found>> {
        let next = self.0.pop_front();
        Box::pin(async move { next })
    }
}

impl Discovery for Listed {
    fn kind(&self) -> &'static str {
        "listed"
    }
    fn browse(&self) -> Box<dyn Browse> {
        Box::new(Reading(self.0.iter().cloned().collect()))
    }
}

/// A route that keeps every hint it is offered, unless told to keep none.
struct Keeper {
    word: &'static str,
    keeps: bool,
    offered: Mutex<Vec<String>>,
}

fn keeper(word: &'static str, keeps: bool) -> Arc<Keeper> {
    Arc::new(Keeper {
        word,
        keeps,
        offered: Mutex::new(Vec::new()),
    })
}

impl Route for Keeper {
    fn kind(&self) -> &'static str {
        self.word
    }
    fn connect<'a>(
        &'a self,
        _alpn: &'a [u8],
    ) -> BoxFuture<'a, Result<Box<dyn Session>, OpenError>> {
        Box::pin(async move { Err(OpenError::new(self.word, "not dialed in this test")) })
    }
    fn hint(&self, hint: &Hint) -> bool {
        self.offered.lock().unwrap().push(hint.addr.clone());
        self.keeps
    }
}

fn found(tag: &str, hints: &[(&'static str, &str)]) -> Found {
    Found {
        label: "Vulpine reach".to_string(),
        tag: tag.to_string(),
        hints: hints
            .iter()
            .map(|(route, addr)| Hint {
                route,
                addr: (*addr).to_string(),
            })
            .collect(),
    }
}

#[test]
fn a_hint_goes_to_the_routes_of_its_word_for_the_clients_own_gateway_alone() {
    let (iroh, tcp) = (keeper("iroh", true), keeper("tcp", true));
    let routes = Routes::new().with(iroh.clone()).with(tcp.clone());
    let mine = "abcd019f";
    let first: Arc<dyn Discovery> = Arc::new(Listed(vec![
        found("00000000", &[("iroh", "198.51.100.9:1")]),
        found(mine, &[("iroh", "192.0.2.1:7843"), ("ble", "aa:bb")]),
    ]));
    let second: Arc<dyn Discovery> =
        Arc::new(Listed(vec![found(mine, &[("tcp", "192.0.2.2:22")])]));
    let kept = block_on(discover(&routes, &[first, second], mine));
    assert_eq!(kept, 2);
    assert_eq!(*iroh.offered.lock().unwrap(), ["192.0.2.1:7843"]);
    assert_eq!(*tcp.offered.lock().unwrap(), ["192.0.2.2:22"]);
}

#[test]
fn a_hint_no_route_keeps_is_not_counted_and_no_discovery_finds_nothing() {
    let deaf = keeper("iroh", false);
    let routes = Routes::single(deaf.clone());
    let listed: Arc<dyn Discovery> = Arc::new(Listed(vec![found(
        "abcd019f",
        &[("iroh", "192.0.2.1:7843")],
    )]));
    assert_eq!(block_on(discover(&routes, &[listed], "abcd019f")), 0);
    assert_eq!(deaf.offered.lock().unwrap().len(), 1);
    assert_eq!(block_on(discover(&routes, &[], "abcd019f")), 0);
    // A route with no `hint` of its own keeps nothing (the trait's default).
    struct Plain;
    impl Route for Plain {
        fn kind(&self) -> &'static str {
            "iroh"
        }
        fn connect<'a>(
            &'a self,
            _alpn: &'a [u8],
        ) -> BoxFuture<'a, Result<Box<dyn Session>, OpenError>> {
            Box::pin(async { Err(OpenError::new("iroh", "not dialed")) })
        }
    }
    let hint = Hint {
        route: "iroh",
        addr: "192.0.2.1:7843".to_string(),
    };
    assert!(!Routes::single(Arc::new(Plain)).hint(&hint));
}

/// `browse` returns everything found, for a route that looks for a device other than the gateway.
#[test]
fn browse_returns_what_every_discovery_found_whatever_its_tag() {
    let first: Arc<dyn Discovery> = Arc::new(Listed(vec![
        found("aaaaaaaa", &[("iroh", "203.0.113.20:7843")]),
        found("bbbbbbbb", &[("iroh", "203.0.113.21:7843")]),
    ]));
    let second: Arc<dyn Discovery> = Arc::new(Listed(vec![found("cccccccc", &[])]));
    let all = block_on(browse(&[first, second]));
    let tags: Vec<&str> = all.iter().map(|one| one.tag.as_str()).collect();
    assert_eq!(tags, ["aaaaaaaa", "bbbbbbbb", "cccccccc"]);
    assert!(block_on(browse(&[])).is_empty());
}
