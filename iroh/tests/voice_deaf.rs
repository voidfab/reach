//! A phone's first dials that stood at `hello_sent` (some launches in ten, with the path log on), reproduced on one
//! machine.
//!
//! The case: the gateway's Mac has two IPv4 addresses on one network (two interfaces). The phone's first datagram goes to
//! both; the helper's connection is made by the copy that arrives first and keeps that copy's destination as its
//! local address; the Mac answers from its primary address whichever was asked, so the phone carries on with that
//! one; and until the handshake is confirmed noq's server drops what arrives on another local address than the
//! connection's (`discarding packet sent to incorrect interface`). When the copy for the other address won, the
//! helper never sees the handshake finish, and the phone, connected, waits out its hello.
//!
//! [`Split`] is that network in one process: a UDP forwarder the phone dials. With [`Mode::Split`] its upstream sends
//! the phone's datagrams to one of the helper's addresses until the helper's first answer has gone back, and to
//! another from then on, always from one upstream socket: the helper sees one peer and two local addresses, as such a
//! host does. [`Mode::Steady`] sends everything to the second address (the control, and what a steered redial
//! amounts to: one address from the first datagram).
//!
//! The two addresses are the loopback interface's own IPv6 pair, `::1` and its link-local `fe80::1` (macOS gives
//! `lo0` both; a LAN address would meet the build hosts' firewall). A machine whose loopback has no
//! link-local address says so and passes.
#![cfg(feature = "voice")]

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::tls::CaTlsConfig;
use iroh::{EndpointAddr, RelayMap, TransportAddr};
use reach_iroh::helper::{pair, Helper, HelperOptions, Targets};
use reach_iroh::pairing::{now_secs, Grants, Invitation, Role, Store};
use reach_iroh::voice::hello_wait::{AnsweredFrom, DEAF_AFTER};
use reach_iroh::voice::{Hello, VoiceError, VoiceSession};
use reach_iroh::{bind_with_key, EndpointPlan};
use tokio::net::{TcpListener, UdpSocket};

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("vf{}-{n}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn plan() -> EndpointPlan {
    EndpointPlan {
        relays: RelayMap::empty(),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only: false,
        alpns: Vec::new(),
    }
}

/// A gateway that accepts any number of loopback WebSocket sessions and says nothing.
async fn quiet_gateway() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                if let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await {
                    use futures_util::StreamExt;
                    while let Some(Ok(_)) = ws.next().await {}
                }
            });
        }
    });
    addr
}

/// The loopback interface's link-local address (`fe80::1` with the interface's scope), found by binding it: None
/// when no interface holds it.
/// Whether every socket the helper bound is on `port`: a pin that was taken falls back to a random port.
fn holds_port(helper: &Helper, port: u16) -> bool {
    let sockets = helper.endpoint().bound_sockets();
    !sockets.is_empty() && sockets.iter().all(|addr| addr.port() == port)
}

/// A helper on a pinned port it holds, and that port. The port is picked by binding and dropping a socket, which only
/// says it was free then: a neighbor can take it before the helper binds it, and then the helper
/// binds a random port, so the next pick is tried.
async fn helper_on_a_free_port(store: &Store, gateway: SocketAddr) -> (Helper, u16) {
    for _ in 0..16 {
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let options = HelperOptions {
            targets: Targets {
                ws: Some(gateway),
                ..Targets::default()
            },
            voice: true,
            port: Some(port),
            ..HelperOptions::default()
        };
        let key = store.secret_key().unwrap();
        let helper = Helper::spawn_opts(store.clone(), key, plan(), options)
            .await
            .unwrap();
        if holds_port(&helper, port) {
            return (helper, port);
        }
        helper.shutdown().await;
    }
    panic!("no UDP port held by the helper in 16 picks");
}

fn loopback_link_local() -> Option<SocketAddrV6> {
    let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    (1..=32u32)
        .map(|scope| SocketAddrV6::new(ip, 0, 0, scope))
        .find(|addr| std::net::UdpSocket::bind(addr).is_ok())
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Every datagram to the helper's `::1`.
    Steady,
    /// To the helper's link-local address until its first answer went back, then to its `::1`.
    Split,
}

/// The forwarder a phone dials in place of the helper.
struct Split {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Split {
    async fn spawn(mode: Mode, other: SocketAddrV6, helper_port: u16) -> Split {
        let front = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = front.local_addr().unwrap();
        // One upstream socket on `::1`: the helper sees one peer whichever of its addresses is written to.
        let up = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
        let first = SocketAddr::V6(SocketAddrV6::new(
            *other.ip(),
            helper_port,
            0,
            other.scope_id(),
        ));
        let rest = SocketAddr::from((Ipv6Addr::LOCALHOST, helper_port));
        let answered = Arc::new(AtomicBool::new(mode == Mode::Steady));
        let task = tokio::spawn(async move {
            let mut phone: Option<SocketAddr> = None;
            let (mut from_phone, mut from_helper) = ([0u8; 2048], [0u8; 2048]);
            loop {
                tokio::select! {
                    got = front.recv_from(&mut from_phone) => {
                        let Ok((n, from)) = got else { return };
                        phone = Some(from);
                        let to = if answered.load(Ordering::Acquire) { rest } else { first };
                        let _sent = up.send_to(&from_phone[..n], to).await;
                    }
                    got = up.recv_from(&mut from_helper) => {
                        let Ok((n, _from)) = got else { return };
                        if let Some(phone) = phone {
                            let _sent = front.send_to(&from_helper[..n], phone).await;
                            answered.store(true, Ordering::Release);
                        }
                    }
                }
            }
        });
        Split { addr, task }
    }
}

struct Rig {
    helper: Helper,
    phone: iroh::SecretKey,
    port: u16,
}

impl Rig {
    /// A helper on a pinned port (every IPv4 address of this machine) and one phone key paired with it over loopback.
    async fn new(name: &str) -> Rig {
        let store = Store::open(&scratch(&format!("{name}-helper"))).unwrap();
        let gateway = quiet_gateway().await;
        let (helper, port) = helper_on_a_free_port(&store, gateway).await;
        let phone_store = Store::open(&scratch(&format!("{name}-phone"))).unwrap();
        let phone = phone_store.secret_key().unwrap();
        let endpoint = bind_with_key(plan(), phone.clone()).await.unwrap();
        let loopback = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let invitation = Invitation {
            token: store
                .mint_as(
                    "phone",
                    Role::Client,
                    Grants::for_role(Role::Client),
                    now_secs(),
                )
                .unwrap(),
            gateway: EndpointAddr::from_parts(
                helper.endpoint().id(),
                [TransportAddr::Ip(loopback)],
            ),
        };
        pair(&endpoint, &phone_store, &invitation).await.unwrap();
        endpoint.close().await;
        Rig {
            helper,
            phone,
            port,
        }
    }

    /// One dial of the helper through a forwarder in `mode`, on an endpoint bound for it: the dial's answer and how
    /// long it took, and the forwarder's address.
    async fn dial(
        &self,
        mode: Mode,
        other: SocketAddrV6,
    ) -> (Result<(), VoiceError>, Duration, SocketAddr) {
        let split = Split::spawn(mode, other, self.port).await;
        let record =
            EndpointAddr::from_parts(self.helper.endpoint().id(), [TransportAddr::Ip(split.addr)]);
        let endpoint = bind_with_key(plan(), self.phone.clone()).await.unwrap();
        let began = Instant::now();
        let dialed = tokio::time::timeout(
            Duration::from_secs(5),
            VoiceSession::dial(&endpoint, record, &Hello::default()),
        )
        .await;
        let took = began.elapsed();
        // Before the fix a split dial stood at the hello for its whole 10 s.
        let outcome = match dialed {
            Ok(dialed) => dialed.map(|session| session.close()),
            Err(_) => Err(VoiceError::Protocol("still dialing after 5 s")),
        };
        endpoint.close().await;
        split.task.abort();
        (outcome, took, split.addr)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dial_the_helper_holds_on_another_address_is_given_up_with_where_it_answers_from() {
    let Some(other) = loopback_link_local() else {
        eprintln!("voice_deaf: this machine's loopback has no link-local address; nothing to split, not run");
        return;
    };
    let rig = Rig::new("deaf").await;

    // The control: every datagram to one address of the helper, through the same forwarder, opens.
    let (steady, _took, _addr) = rig.dial(Mode::Steady, other).await;
    assert_eq!(steady, Ok(()), "a dial that reaches one address opens");

    // The device's lost dial: connected, then nothing the phone sends is acknowledged.
    let (split, took, forwarder) = rig.dial(Mode::Split, other).await;
    assert_eq!(
        split,
        Err(VoiceError::Deaf(AnsweredFrom(forwarder))),
        "the dial is given up as deaf, naming the address the helper answered from"
    );
    assert!(
        took >= DEAF_AFTER && took < DEAF_AFTER + Duration::from_secs(2),
        "given up in {took:?}, not at the hello's 10 s"
    );

    // What the caller does next (phone-core's steered redial): the one address, from the first datagram.
    let (again, _took, _addr) = rig.dial(Mode::Steady, other).await;
    assert_eq!(
        again,
        Ok(()),
        "the helper answers the next dial: the deaf one left nothing behind"
    );

    // The helper's side of the deaf dial: a handshake it never saw finish, counted (and logged) when it gives up.
    let unfinished = || rig.helper.voice_counts().map_or(0, |c| c.unfinished);
    let waited = Instant::now();
    while unfinished() == 0 && waited.elapsed() < Duration::from_secs(60) {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert_eq!(
        unfinished(),
        1,
        "the helper counted the handshake it could not finish"
    );
    rig.helper.shutdown().await;
}
