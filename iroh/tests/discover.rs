//! A paired client whose record names a dead address finds the helper by a DNS-SD browse
//! and dials it. Uses the machine's own responder, scoped to this machine, so it is ignored by default.

#![cfg(all(target_os = "macos", feature = "voice"))]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use reach_core::alpn::VOICE_ALPN;
use reach_core::session::{Discovery, Route};
use reach_iroh::client::stand_in::{self, Minter};
use reach_iroh::client::{pair, Invitation, Key, Mark, PairedRoute};
use reach_iroh::discover::{advertise, DnsSd, Interface};

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    let dir = PathBuf::from(".t").join(format!("dc{}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs the system's DNS-SD responder and a network interface"]
async fn a_client_with_a_stale_record_finds_its_gateway_by_the_browse_and_dials_it() {
    let ws = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let minter = Minter::open(&scratch("found")).unwrap();
    let helper = stand_in::helper(&minter, ws.local_addr().unwrap())
        .await
        .unwrap();
    let here = stand_in::gateway(&helper).expect("the helper's loopback address");
    let key = Key::generate();
    let invitation: Invitation = minter.invitation("found", &here).unwrap().parse().unwrap();
    pair(here.plan(false).unwrap(), key.clone(), &invitation)
        .await
        .expect("pair");
    reach_iroh::client::retire(&key);

    // The record the client kept names an address nothing answers on.
    let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let stale = stand_in::bare(&helper).at(&[dead]);
    let marks = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&marks);
    let mark: Mark = Arc::new(move |word| seen.lock().unwrap().push(word));
    let route = PairedRoute::new(stale.plan(false).unwrap(), key, stale.clone(), None, mark);

    let _held = advertise(helper.endpoint(), Interface::LocalOnly).expect("advertise");
    let discovery = DnsSd {
        interface: Interface::LocalOnly,
        window: Duration::from_secs(2),
    };
    let mut browsing = discovery.browse();
    let mut kept = 0;
    while let Some(found) = browsing.next().await {
        if found.tag == stale.peer().tag() {
            kept += found.hints.iter().filter(|hint| route.hint(hint)).count();
        }
    }
    assert!(kept > 0, "the browse found no address for the helper's tag");

    let first = tokio::time::timeout(Duration::from_secs(2), route.connect(VOICE_ALPN)).await;
    assert!(!matches!(first, Ok(Ok(_))), "the dead address answered");
    assert!(
        route.again(),
        "the found addresses are the next thing to try"
    );
    let session = tokio::time::timeout(Duration::from_secs(10), route.connect(VOICE_ALPN))
        .await
        .expect("the found dial timed out")
        .expect("the found dial failed");
    assert_eq!(session.peer(), stale.peer());
    assert!(marks.lock().unwrap().contains(&"found"));
    helper.shutdown().await;
}
