//! The helper homes on OUR relay and fails over to the public relays when ours
//! does not answer. The first failing test: with ours down, the helper is planned on the public relays, its invitation names
//! the public relay it homes on, and a device still pairs through it (relay-only, so the pairing cannot have gone
//! direct). Both relays are iroh's local test relays on loopback ("ours" one that is shut down first); nothing leaves
//! the machine. State roots live under the crate's short relative `.t` folder.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use iroh::tls::CaTlsConfig;
use iroh::RelayMap;
use reach_iroh::helper::{pair, Helper, Targets};
use reach_iroh::pairing::{now_secs, Invitation, Store};
use reach_iroh::relay_pick::{self, pick, Serving};
use reach_iroh::{bind_with_key, EndpointPlan};

const DEADLINE: Duration = Duration::from_secs(60);
const WAIT: Duration = Duration::from_secs(3);

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("f{}-{n}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test(flavor = "multi_thread")]
async fn ours_down_the_helper_serves_on_the_public_relay_and_a_device_pairs_through_it() {
    let (_ours_map, ours, ours_relay) = iroh::test_utils::run_relay_server().await.unwrap();
    ours_relay.shutdown().await.unwrap();
    let (public, public_url, _public_relay) = iroh::test_utils::run_relay_server().await.unwrap();
    let store = Store::open(&scratch("helper")).unwrap();
    let key = store.secret_key().unwrap();
    let ca = CaTlsConfig::insecure_skip_verify();

    let picked = tokio::time::timeout(
        DEADLINE,
        pick(
            Some(ours.clone()),
            Some(public.clone()),
            false,
            ca.clone(),
            &key,
            WAIT,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        picked.serving,
        Serving::Public,
        "ours is down: the public relay serves"
    );
    assert!(picked.plan.relays.contains(&public_url));
    assert!(!picked.plan.relays.contains(&ours));

    let mut plan = picked.plan;
    plan.relay_only = true;
    let helper = Helper::spawn(store.clone(), key, plan, Targets::default())
        .await
        .unwrap();
    let home = relay_pick::public_home(helper.endpoint(), DEADLINE).await;
    assert_eq!(home.as_ref(), Some(&public_url));
    relay_pick::write_serving(store.dir(), Serving::Public, home.as_ref(), now_secs()).unwrap();
    assert_eq!(relay_pick::read_serving(store.dir()), Some(Serving::Public));
    assert_eq!(
        relay_pick::invitation_relay(store.dir(), Some(ours)),
        Some(public_url.clone()),
        "invite names the relay the helper homes on, not the configured one that is down"
    );

    let invitation = Invitation {
        token: store.mint("phone", now_secs()).unwrap(),
        gateway: helper.dial_addr(),
    };
    assert_eq!(invitation.gateway.relay_urls().next(), Some(&public_url));
    let device = Store::open(&scratch("device")).unwrap();
    let client = bind_with_key(
        EndpointPlan {
            relays: public,
            ca,
            relay_only: true,
            alpns: Vec::new(),
        },
        device.secret_key().unwrap(),
    )
    .await
    .unwrap();
    let label = tokio::time::timeout(DEADLINE, pair(&client, &device, &invitation))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(label, "phone");
    client.close().await;
    helper.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn ours_answering_is_kept_and_no_fallback_keeps_ours_even_when_it_is_down() {
    let (_ours_map, ours, _ours_relay) = iroh::test_utils::run_relay_server().await.unwrap();
    let (public, _public_url, _public_relay) = iroh::test_utils::run_relay_server().await.unwrap();
    let key = Store::open(&scratch("ours")).unwrap().secret_key().unwrap();
    let ca = CaTlsConfig::insecure_skip_verify();
    let picked = pick(
        Some(ours.clone()),
        Some(public),
        false,
        ca.clone(),
        &key,
        DEADLINE,
    )
    .await
    .unwrap();
    assert_eq!(picked.serving, Serving::Ours);
    assert!(picked.plan.relays.contains(&ours));
    assert_eq!(picked.plan.relays.len(), 1);

    let (_m, down, down_relay) = iroh::test_utils::run_relay_server().await.unwrap();
    down_relay.shutdown().await.unwrap();
    let kept = pick(Some(down.clone()), None, false, ca.clone(), &key, WAIT)
        .await
        .unwrap();
    assert_eq!(
        kept.serving,
        Serving::Ours,
        "helper_relay_fallback = \"none\""
    );
    assert!(kept.plan.relays.contains(&down));

    let alone = pick(None, Some(RelayMap::empty()), true, ca.clone(), &key, WAIT)
        .await
        .unwrap();
    assert_eq!(alone.serving, Serving::ThisMac);
    assert!(alone.plan.relays.is_empty() && alone.plan.relay_only);
    assert!(pick(None, None, false, ca, &key, WAIT).await.is_err());
}
