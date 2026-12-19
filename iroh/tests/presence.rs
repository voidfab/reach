//! Fleet presence over iroh-gossip, end to end on one machine through
//! iroh's local test relay on loopback (relay-only, as the other wire tests). Nothing leaves the machine.
//!
//! The first failing test: a beat signed by an unpaired key is accepted, and a revoked device keeps showing online.
//! The first test: `two_paired_endpoints_see_each_others_beat` did not exist. Beats run every 300 ms here (15 s
//! in production); each state root lives under the crate's short relative `.t` folder.

use std::any::Any;
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, RelayMap, SecretKey};
use reach_iroh::attest::AttestPolicy;
use reach_iroh::helper::{pair, Delegations, Helper, Targets};
use reach_iroh::pairing::{now_secs, Invitation, Role, Store};
use reach_iroh::presence::{
    self, bind_client, seal, topic_for, view, Beacon, BeaconPlan, Beat, PresenceRow, Route,
};
use reach_iroh::EndpointPlan;

const DEADLINE: Duration = Duration::from_secs(90);
const INTERVAL: Duration = Duration::from_millis(300);

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("p{}-{n}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn plan(relays: &RelayMap) -> EndpointPlan {
    EndpointPlan {
        relays: relays.clone(),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only: true,
        alpns: Vec::new(),
    }
}

async fn within<T>(fut: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, fut)
        .await
        .expect("finished within the deadline")
}

struct Rig {
    _relay: Box<dyn Any + Send>,
    relays: RelayMap,
    helper: Helper,
    store: Store,
}

/// One beating machine: its endpoint (kept open) and its beacon.
struct Machine {
    endpoint: Endpoint,
    beacon: Beacon,
}

impl Rig {
    async fn new(name: &str) -> Rig {
        let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let store = Store::open(&scratch(name)).unwrap();
        let key = store.secret_key().unwrap();
        let helper = Helper::spawn_full(
            store.clone(),
            key,
            plan(&relays),
            Targets::default(),
            AttestPolicy::unpinned(),
            Delegations::default(),
            true,
        )
        .await
        .unwrap();
        helper.endpoint().online().await;
        Rig {
            _relay: Box::new(relay),
            relays,
            helper,
            store,
        }
    }

    fn invitation(&self, label: &str) -> Invitation {
        Invitation {
            token: self.store.mint(label, now_secs()).unwrap(),
            gateway: self.helper.dial_addr(),
        }
    }

    /// A client machine bound for presence; paired as `label` first unless `label` is None.
    async fn machine(&self, name: &str, label: Option<&str>, beat_as: &str) -> Machine {
        let store = Store::open(&scratch(name)).unwrap();
        let key = store.secret_key().unwrap();
        let gateway = self.helper.dial_addr();
        let (endpoint, link) = bind_client(plan(&self.relays), key, gateway.id)
            .await
            .unwrap();
        endpoint.online().await;
        if let Some(label) = label {
            assert_eq!(
                pair(&endpoint, &store, &self.invitation(label))
                    .await
                    .unwrap(),
                label
            );
        }
        let beacon = Beacon::spawn(
            &endpoint,
            link,
            BeaconPlan {
                gateway,
                label: beat_as.to_string(),
                role: Role::Client,
                interval: INTERVAL,
            },
        )
        .unwrap();
        Machine { endpoint, beacon }
    }

    fn row(&self, label: &str) -> Option<PresenceRow> {
        view(&self.store, now_secs())
            .unwrap()
            .into_iter()
            .find(|r| r.label == label)
    }

    /// Wait until `label` reads online over the relay with an RTT; returns how long it took.
    async fn online(&self, label: &str) -> Duration {
        let start = Instant::now();
        loop {
            if let Some(row) = self.row(label) {
                if row.online && row.route == Some("iroh-relay") && row.rtt_ms.is_some() {
                    return start.elapsed();
                }
            }
            tokio::time::sleep(INTERVAL / 3).await;
        }
    }
}

impl Machine {
    async fn stop(self) {
        self.beacon.shutdown().await;
        self.endpoint.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_paired_endpoints_see_each_others_beat() {
    within(async {
        let rig = Rig::new("two").await;
        let laptop = rig.machine("two-laptop", Some("laptop"), "laptop").await;
        let phone = rig.machine("two-phone", Some("phone"), "phone").await;
        let first = rig.online("laptop").await;
        let second = rig.online("phone").await;
        eprintln!(
            "presence: laptop online after {} ms, phone after {} more ms",
            first.as_millis(),
            second.as_millis()
        );
        // Once joined, beats keep landing. `sent_at` is in seconds, so at this test's 300 ms beat only the first beat
        // of each second is newer than the one kept: wait past a second boundary (15 s apart in production).
        let kept = rig.helper.presence().unwrap().accepted();
        tokio::time::sleep(Duration::from_millis(2_100)).await;
        assert!(
            rig.helper.presence().unwrap().accepted() > kept,
            "beats keep landing within two intervals"
        );
        let rows = view(&rig.store, now_secs()).unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.online && r.role == Role::Client));
        // The public read names labels, closed words and numbers only.
        let json = serde_json::to_string(&rows).unwrap();
        assert!(!json.contains(&rig.helper.endpoint().id().to_string()));
        assert!(!json.contains("http"));
        assert!(laptop.beacon.sent() >= 2 && phone.beacon.sent() >= 2);
        laptop.stop().await;
        phone.stop().await;
        rig.helper.shutdown().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_beat_from_an_unpaired_key_never_counts() {
    within(async {
        let rig = Rig::new("unpaired").await;
        // An unpaired machine's beacon is closed by the accept rule before a byte.
        let stranger = rig.machine("unpaired-stranger", None, "stranger").await;
        // A paired machine forwards a beat a stranger signed for the paired label: gossip delivers it, and the helper
        // drops it on the signature's key.
        let store = Store::open(&scratch("unpaired-forwarder")).unwrap();
        let key = store.secret_key().unwrap();
        let gateway = rig.helper.dial_addr();
        let (endpoint, _link) = bind_client(plan(&rig.relays), key, gateway.id)
            .await
            .unwrap();
        endpoint.online().await;
        pair(&endpoint, &store, &rig.invitation("laptop"))
            .await
            .unwrap();
        endpoint
            .address_lookup()
            .unwrap()
            .add(MemoryLookup::from_endpoint_info([gateway.clone()]));
        let gossip = presence::gossip(&endpoint, false);
        let topic = topic_for(gateway.id);
        let (sender, _receiver) = gossip
            .subscribe_and_join(topic, vec![gateway.id])
            .await
            .unwrap()
            .split();
        let forged = SecretKey::generate();
        let presence = rig.helper.presence().unwrap();
        while presence.dropped() == 0 && presence.accepted() == 0 {
            let beat = Beat {
                label: "laptop".into(),
                role: Role::Client,
                route: Route::IrohDirect,
                rtt_ms: Some(1),
                sent_at: now_secs(),
            };
            sender
                .broadcast(Bytes::from(seal(&forged, topic, &beat).unwrap()))
                .await
                .unwrap();
            tokio::time::sleep(INTERVAL).await;
        }
        tokio::time::sleep(INTERVAL * 3).await;
        assert_eq!(presence.accepted(), 0, "no beat counted");
        let laptop = rig.row("laptop").unwrap();
        assert!(!laptop.online && laptop.seen_at.is_none(), "{laptop:?}");
        assert!(rig.row("stranger").is_none());
        stranger.stop().await;
        let _left = gossip.shutdown().await;
        endpoint.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_device_stops_showing_online() {
    within(async {
        let rig = Rig::new("revoke").await;
        let laptop = rig.machine("revoke-laptop", Some("laptop"), "laptop").await;
        rig.online("laptop").await;
        let presence = rig.helper.presence().unwrap();
        // Revoke closes its presence connection with the rest, and the view drops it at once.
        assert!(rig.helper.gate().revoke("laptop").unwrap().unwrap() >= 1);
        assert!(rig.row("laptop").is_none());
        let at_revoke = presence.accepted();
        tokio::time::sleep(INTERVAL * 6).await;
        assert_eq!(
            presence.accepted(),
            at_revoke,
            "no beat from a revoked key is kept"
        );
        assert!(rig.row("laptop").is_none());
        laptop.stop().await;
        rig.helper.shutdown().await;
    })
    .await;
}
