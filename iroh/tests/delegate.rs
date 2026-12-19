//! Agent keys over the wire, on one machine
//! through iroh's local test relay on loopback (relay-only, as the other wire tests). Nothing leaves the machine.
//!
//! The REDs: an unpaired ephemeral key with a valid delegation is refused (there was no delegation path); a
//! replayed, expired, restarted or audience-mismatched delegation is admitted; a client row's signature is accepted.
//! Each state root lives under the crate's short relative `.t` folder (never the system temp folder).

use std::any::Any;
use std::collections::BTreeMap;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{ConnectionError, VarInt};
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, RelayMap, SecretKey};
use reach_iroh::attest::AttestPolicy;
use reach_iroh::delegate::{
    delegate, delegate_at, present, revoke_one, Delegated, PresentError, Refusal, EXPIRED,
};
use reach_iroh::helper::{pair_attested, Delegations, Helper, Targets, REVOKED, UNPAIRED};
use reach_iroh::pairing::{now_secs, Grants, Invitation, Role, Store};
use reach_iroh::{bind_with_key, EndpointPlan, IrohRoute, Pipe, Proto};
use tokio::net::TcpListener;

mod support;
use support::SoftAttester;

const DEADLINE: Duration = Duration::from_secs(60);
const CLOSE_WITHIN: Duration = Duration::from_secs(5);

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("d{}-{n}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// One loopback TCP echo behind every protocol, counting the connections it accepted.
async fn counting_echo() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut r, mut w) = tcp.split();
                let _copied = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    (addr, accepted)
}

fn plan(relays: &RelayMap) -> EndpointPlan {
    EndpointPlan {
        relays: relays.clone(),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only: true,
        alpns: Vec::new(),
    }
}

struct Rig {
    _relay: Box<dyn Any + Send>,
    relays: RelayMap,
    helper: Helper,
    store: Store,
    accepted: Arc<AtomicUsize>,
}

/// A paired machine: its key and an endpoint bound with it.
struct Machine {
    key: SecretKey,
    endpoint: Endpoint,
}

impl Rig {
    /// The gateway host: ws, quic (`echo`, `tts`) and tcp (`ssh`) served, all bridged to one counting echo; delegations as
    /// `delegations` says.
    async fn new(name: &str, delegations: Delegations) -> Rig {
        let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let (echo, accepted) = counting_echo().await;
        let store = Store::open(&scratch(name)).unwrap();
        let key = store.secret_key().unwrap();
        let targets = Targets {
            ws: Some(echo),
            ws_socket: None,
            relay: None,
            services: BTreeMap::from([("echo".to_string(), echo), ("tts".to_string(), echo)]),
            tcp: BTreeMap::from([("ssh".to_string(), echo)]),
        };
        let helper = Helper::spawn_delegating(
            store.clone(),
            key,
            plan(&relays),
            targets,
            AttestPolicy::unpinned(),
            delegations,
        )
        .await
        .unwrap();
        helper.endpoint().online().await;
        Rig {
            _relay: Box::new(relay),
            relays,
            helper,
            store,
            accepted,
        }
    }

    async fn on(name: &str) -> Rig {
        Rig::new(
            name,
            Delegations {
                enabled: true,
                ..Delegations::default()
            },
        )
        .await
    }

    /// A machine paired under `label` as `role` with `grants`, its hardware attesting the new key.
    async fn paired(&self, label: &str, role: Role, grants: Grants) -> Machine {
        let store = Store::open(&scratch(label)).unwrap();
        let key = store.secret_key().unwrap();
        let endpoint = bind_with_key(plan(&self.relays), key.clone())
            .await
            .unwrap();
        endpoint.online().await;
        let invitation = Invitation {
            token: self.store.mint_as(label, role, grants, now_secs()).unwrap(),
            gateway: self.helper.dial_addr(),
        };
        let paired =
            pair_attested(&endpoint, &store, &invitation, Some(&SoftAttester::new())).await;
        assert_eq!(paired.unwrap(), label);
        Machine { key, endpoint }
    }

    /// An agent-signer that may delegate `words`.
    async fn signer(&self, label: &str, words: &[&str]) -> Machine {
        let grants = Grants::for_role(Role::AgentSigner)
            .delegating(Role::AgentSigner, words)
            .unwrap();
        self.paired(label, Role::AgentSigner, grants).await
    }

    fn gateway(&self) -> iroh::EndpointId {
        self.helper.endpoint().id()
    }

    /// Bind the delegated key and present its record; returns the agent's endpoint and the helper's answer.
    async fn present(&self, delegated: &Delegated) -> (Endpoint, Result<(), PresentError>) {
        let agent = bind_with_key(plan(&self.relays), delegated.key.clone())
            .await
            .unwrap();
        agent.online().await;
        let answer = present(&agent, self.helper.dial_addr(), &delegated.signed).await;
        (agent, answer)
    }

    fn route(&self, endpoint: &Endpoint) -> IrohRoute {
        IrohRoute::new(endpoint.clone(), self.helper.dial_addr())
    }

    fn seen(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    fn count(&self, label: &str) -> usize {
        self.helper.gate().delegation_counts()[label]
    }
}

async fn within<T>(fut: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, fut)
        .await
        .expect("finished within the deadline")
}

async fn echo(pipe: &mut Pipe, bytes: &[u8]) {
    pipe.send.write_all(bytes).await.unwrap();
    let mut back = vec![0u8; bytes.len()];
    pipe.recv.read_exact(&mut back).await.unwrap();
    assert_eq!(back, bytes);
}

fn refused(answer: Result<(), PresentError>) -> Refusal {
    match answer {
        Err(PresentError::Refused(refusal)) => refusal,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// `proto` is closed at the handshake with `code`, and the bridge's target never sees a connection.
async fn assert_closed_with(
    rig: &Rig,
    route: &IrohRoute,
    proto: Proto,
    service: Option<&str>,
    code: u32,
) {
    let before = rig.seen();
    let opened = match service {
        Some(name) => route.open_named(proto, name).await,
        None => route.open(proto).await,
    };
    match opened {
        Ok(mut pipe) => {
            let _sent = pipe.send.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
            let err = tokio::time::timeout(CLOSE_WITHIN, pipe.conn.closed())
                .await
                .expect("a refused connection is closed at once");
            assert!(
                matches!(&err, ConnectionError::ApplicationClosed(c) if c.error_code == VarInt::from_u32(code)),
                "{proto:?} closed with {err:?}"
            );
        }
        Err(err) => assert!(
            err.detail.contains("closed") || err.detail.contains("unpaired"),
            "{err}"
        ),
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        rig.seen(),
        before,
        "no byte of a refused {proto:?} may reach the bridge"
    );
}

/// Wait for `conn` to close and return its close code.
async fn closed_code(pipe: &Pipe, within: Duration) -> VarInt {
    let err = tokio::time::timeout(within, pipe.conn.closed())
        .await
        .expect("the delegated connection is closed");
    match err {
        ConnectionError::ApplicationClosed(c) => c.error_code,
        other => panic!("closed with {other:?}"),
    }
}

/// The first failing test: an unpaired agent key with a valid delegation is admitted ONCE on its delegated ALPN, its streams
/// reach only the delegated service, and its next connection (the admission spent) is closed as unpaired.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_key_opens_one_connection_once_and_only_its_service() {
    within(async {
        let rig = Rig::on("once").await;
        let signer = rig.signer("ci agents", &["quic:echo", "tcp:ssh"]).await;
        let delegated =
            delegate(&signer.key, rig.gateway(), Proto::Quic, Some("echo"), 300).unwrap();
        let (agent, answer) = rig.present(&delegated).await;
        answer.unwrap();
        assert_eq!(rig.count("ci agents"), 1);
        let route = rig.route(&agent);
        let mut pipe = route.open_service("echo").await.unwrap();
        echo(&mut pipe, b"delegated").await;
        assert_eq!(rig.seen(), 1);
        assert_eq!(
            rig.count("ci agents"),
            1,
            "the live connection still counts"
        );
        // tts is in the helper's table but not in the delegation: reset before it is dialed.
        let mut other = route.open_service("tts").await.unwrap();
        let read = tokio::time::timeout(CLOSE_WITHIN, other.recv.read_to_end(64))
            .await
            .expect("the refused stream ends at once");
        assert!(read.is_err(), "{read:?}");
        assert_eq!(rig.seen(), 1);
        // The admission is spent: a second connection from the same key is unpaired.
        assert_closed_with(&rig, &route, Proto::Quic, Some("echo"), UNPAIRED).await;
        drop(pipe);
        agent.close().await;
        signer.endpoint.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

/// The failing test: a replayed record, another key presenting it, an audience mismatch, a delegation issued before the
/// helper started (a replay across a restart), and one past its lifetime cap are all refused, with their own word.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replayed_restarted_and_misaddressed_delegations_are_refused() {
    within(async {
        let rig = Rig::on("replay").await;
        let signer = rig.signer("ci agents", &["ws"]).await;
        let delegated = delegate(&signer.key, rig.gateway(), Proto::Ws, None, 300).unwrap();
        let (agent, answer) = rig.present(&delegated).await;
        answer.unwrap();
        // The same record again, from the same key: replayed.
        let again = present(&agent, rig.helper.dial_addr(), &delegated.signed).await;
        assert_eq!(refused(again), Refusal::Replayed);
        // Someone else's key presenting the record: not its key.
        let thief = bind_with_key(plan(&rig.relays), SecretKey::generate())
            .await
            .unwrap();
        thief.online().await;
        let stolen = present(&thief, rig.helper.dial_addr(), &delegated.signed).await;
        assert_eq!(refused(stolen), Refusal::Key);
        // Signed for another gateway.
        let elsewhere = delegate(
            &signer.key,
            SecretKey::generate().public(),
            Proto::Ws,
            None,
            300,
        )
        .unwrap();
        assert_eq!(refused(rig.present(&elsewhere).await.1), Refusal::Audience);
        // Issued before this helper started: what a replay after a restart looks like.
        let before = delegate_at(
            &signer.key,
            rig.gateway(),
            Proto::Ws,
            None,
            300,
            now_secs() - 120,
        )
        .unwrap();
        assert_eq!(refused(rig.present(&before).await.1), Refusal::Restarted);
        // A ws delegation the signer was not given tcp for: not covered.
        let ssh = delegate(&signer.key, rig.gateway(), Proto::Tcp, Some("ssh"), 300).unwrap();
        assert_eq!(refused(rig.present(&ssh).await.1), Refusal::Grant);
        // Only the first one is outstanding.
        assert_eq!(rig.count("ci agents"), 1);
        thief.close().await;
        agent.close().await;
        signer.endpoint.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

/// The failing test: a client row's signature, and a brain row's, are refused: only agent-signer rows sign.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_an_agent_signer_row_signs_a_delegation() {
    within(async {
        let rig = Rig::on("signers").await;
        let client = rig
            .paired("laptop", Role::Client, Grants::for_role(Role::Client))
            .await;
        let brain = rig
            .paired("brain host", Role::Brain, Grants::for_role(Role::Brain))
            .await;
        let unpaired = SecretKey::generate();
        for key in [&client.key, &brain.key, &unpaired] {
            let delegated = delegate(key, rig.gateway(), Proto::Ws, None, 300).unwrap();
            let (agent, answer) = rig.present(&delegated).await;
            assert_eq!(refused(answer), Refusal::Signer);
            assert_closed_with(&rig, &rig.route(&agent), Proto::Ws, None, UNPAIRED).await;
            agent.close().await;
        }
        assert!(rig.helper.gate().delegation_counts().is_empty());
        client.endpoint.close().await;
        brain.endpoint.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

/// Revoking the signer closes every live connection it delegated with REVOKED and voids its unspent admissions; the
/// signer may also revoke one delegation by nonce.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoking_the_signer_voids_its_delegations_and_closes_their_connections() {
    within(async {
        let rig = Rig::on("revoke").await;
        let signer = rig.signer("ci agents", &["ws"]).await;
        let live = delegate(&signer.key, rig.gateway(), Proto::Ws, None, 300).unwrap();
        let unspent = delegate(&signer.key, rig.gateway(), Proto::Ws, None, 300).unwrap();
        let by_nonce = delegate(&signer.key, rig.gateway(), Proto::Ws, None, 300).unwrap();
        let (live_agent, answer) = rig.present(&live).await;
        answer.unwrap();
        let (unspent_agent, answer) = rig.present(&unspent).await;
        answer.unwrap();
        let (nonce_agent, answer) = rig.present(&by_nonce).await;
        answer.unwrap();
        let mut pipe = rig.route(&live_agent).open(Proto::Ws).await.unwrap();
        echo(&mut pipe, b"live").await;
        assert_eq!(rig.count("ci agents"), 3);

        // One by nonce, by its own signer only.
        let closed = revoke_one(
            &signer.endpoint,
            rig.helper.dial_addr(),
            &by_nonce.signed.record.nonce,
        )
        .await
        .unwrap();
        assert_eq!(closed, 0);
        assert_closed_with(&rig, &rig.route(&nonce_agent), Proto::Ws, None, UNPAIRED).await;
        assert_eq!(rig.count("ci agents"), 2);

        // The signer itself: its live delegated connection closes with REVOKED, the unspent one is void.
        assert!(rig.helper.gate().revoke("ci agents").unwrap().is_some());
        assert_eq!(
            closed_code(&pipe, CLOSE_WITHIN).await,
            VarInt::from_u32(REVOKED)
        );
        assert_closed_with(&rig, &rig.route(&unspent_agent), Proto::Ws, None, UNPAIRED).await;
        assert!(rig.helper.gate().delegation_counts().is_empty());
        for agent in [live_agent, unspent_agent, nonce_agent] {
            agent.close().await;
        }
        signer.endpoint.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

/// A live delegated connection may outlive its not_after by delegate_max_live and no more: closed with EXPIRED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_delegated_connection_is_closed_at_its_cap() {
    within(async {
        let rig = Rig::new(
            "cap",
            Delegations {
                enabled: true,
                max_live: Duration::from_secs(1),
            },
        )
        .await;
        let signer = rig.signer("ci agents", &["ws"]).await;
        let delegated = delegate(&signer.key, rig.gateway(), Proto::Ws, None, 1).unwrap();
        let (agent, answer) = rig.present(&delegated).await;
        answer.unwrap();
        let mut pipe = rig.route(&agent).open(Proto::Ws).await.unwrap();
        echo(&mut pipe, b"short").await;
        assert_eq!(
            closed_code(&pipe, Duration::from_secs(10)).await,
            VarInt::from_u32(EXPIRED)
        );
        agent.close().await;
        signer.endpoint.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

/// The off switch: with `[reach] delegations = false` the helper does not serve vulpine/delegate/1, so no delegation is
/// accepted and the agent key stays unpaired.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_delegations_off_no_delegation_is_accepted() {
    within(async {
        let rig = Rig::new("off", Delegations::default()).await;
        let signer = rig.signer("ci agents", &["ws"]).await;
        let delegated = delegate(&signer.key, rig.gateway(), Proto::Ws, None, 300).unwrap();
        let (agent, answer) = rig.present(&delegated).await;
        assert!(
            matches!(answer, Err(PresentError::Exchange(_))),
            "{answer:?}"
        );
        assert_closed_with(&rig, &rig.route(&agent), Proto::Ws, None, UNPAIRED).await;
        agent.close().await;
        signer.endpoint.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}
