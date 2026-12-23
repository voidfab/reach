//! The relay against a gateway that stops reading the control stream: packets of new flows go there, and
//! a sender on many ports fills it. The browsers already carried must not wait behind them.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::endpoint::Connection;
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointAddr, RelayMap, SecretKey};
use reach_core::door_relay::{split, Frame, Kind, FLOWS_MAX, PACKET_MAX};
use reach_door_relay::leg::{Leg, Reader};
use reach_door_relay::{DoorRelay, Plan, DOOR_ALPN};
use tokio::net::UdpSocket;

const DEADLINE: Duration = Duration::from_secs(60);

fn plan() -> Plan {
    Plan {
        relays: RelayMap::empty(),
        ca: CaTlsConfig::default(),
        relay_only: false,
    }
}

async fn local() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}

/// A relay and the gateway's end of its session, whose control stream is read only when a test reads it.
struct Rig {
    gateway: Endpoint,
    relay: DoorRelay,
    conn: Connection,
    leg: Arc<Leg>,
    reader: Reader,
}

impl Rig {
    async fn start() -> Rig {
        let gateway = reach_door_relay::bind(plan(), SecretKey::generate())
            .await
            .unwrap();
        gateway.set_alpns(vec![DOOR_ALPN.to_vec()]);
        let at = gateway
            .bound_sockets()
            .into_iter()
            .find(SocketAddr::is_ipv4);
        let addr = EndpointAddr::new(gateway.id()).with_ip_addr(at.unwrap());
        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        let relay = DoorRelay::spawn(
            SecretKey::generate(),
            plan(),
            addr,
            &[(Kind::WebTransport, any), (Kind::WebRtc, any)],
        )
        .await
        .unwrap();
        let conn = gateway.accept().await.unwrap().await.unwrap();
        let (send, recv) = conn.accept_bi().await.unwrap();
        let leg = Leg::new(conn.clone(), send);
        let mut reader = Reader::new(conn.clone(), recv);
        assert!(reader.next().await.unwrap().is_reads_admitted());
        while !relay.connected() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Rig {
            gateway,
            relay,
            conn,
            leg,
            reader,
        }
    }

    /// A browser with an open flow the home door has answered.
    async fn browser(&mut self) -> (UdpSocket, u32) {
        let door = self.relay.local_addr(Kind::WebTransport).unwrap();
        let socket = local().await;
        socket.send_to(b"hello", door).await.unwrap();
        let Some(Frame::Open { flow, .. }) = self.reader.next().await else {
            panic!("the first packet opens a flow");
        };
        assert!(matches!(
            self.reader.next().await,
            Some(Frame::Packet { flow: of, .. }) if of == flow
        ));
        self.leg.carry(flow, b"answer").await;
        let mut buf = [0u8; 16];
        let n = socket.recv(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"answer");
        (socket, flow)
    }

    async fn admit(&self, flow: u32) {
        let before = self.relay.admitted();
        assert!(self.leg.frame(&Frame::Admitted { flow, on: true }).await);
        while self.relay.admitted() == before {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn stop(self) {
        assert!(self.conn.close_reason().is_none());
        self.relay.shutdown().await;
        self.gateway.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_of_new_flows_never_holds_up_a_known_one() {
    let run = async {
        let mut rig = Rig::start().await;
        // One browser, admitted.
        let door = rig.relay.local_addr(Kind::WebTransport).unwrap();
        let (known, kept) = rig.browser().await;
        rig.admit(kept).await;

        // The sender: large packets from a hundred ports, each new again by the time its turn comes round. The control
        // stream is not read, and fills.
        let flood = tokio::spawn(async move {
            let mut sockets = Vec::new();
            for _ in 0..100 {
                sockets.push(local().await);
            }
            let packet = vec![7u8; 1400];
            loop {
                for socket in &sockets {
                    let _sent = socket.send_to(&packet, door).await;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });
        tokio::time::sleep(Duration::from_secs(3)).await;
        let mut heard = 0;
        for _ in 0..100 {
            let _sent = known.send_to(b"still here", door).await;
            let wait = Duration::from_millis(20);
            if let Ok(Ok(whole)) = tokio::time::timeout(wait, rig.conn.read_datagram()).await {
                if split(&whole).is_some_and(|(flow, _)| flow == kept) {
                    heard += 1;
                }
            }
        }
        flood.abort();
        // Its packets arrive through a socket the sender is filling too, so some are lost to the system.
        assert!(
            heard >= 20,
            "{heard} of 100 packets of the known flow arrived"
        );

        // Read on: everything written keeps the wire's rules. A number only grows, a flow is ended before the one that
        // took its place is opened, and never more are open than a gateway holds.
        let (mut last, mut open) = (kept, HashSet::from([kept]));
        let began = Instant::now();
        while began.elapsed() < Duration::from_secs(3) {
            let wait = Duration::from_millis(500);
            let Ok(Some(frame)) = tokio::time::timeout(wait, rig.reader.next()).await else {
                break;
            };
            match frame {
                Frame::Open { flow, .. } => {
                    assert!(flow > last, "{flow} after {last}");
                    last = flow;
                    assert!(open.insert(flow));
                    assert!(open.len() <= FLOWS_MAX);
                    // The browser, and the four one source may hold.
                    assert!(open.len() <= 5, "{} flows open", open.len());
                }
                Frame::Gone { flow } => {
                    assert!(open.remove(&flow), "{flow} was never opened");
                    assert_ne!(flow, kept, "the admitted flow was ended");
                }
                Frame::Packet { .. } => {}
                Frame::Admitted { .. } => panic!("not a relay's to send"),
            }
        }
        assert!(last > kept + 100, "the sender opened flows up to {last}");
        rig.stop().await;
    };
    tokio::time::timeout(DEADLINE, run)
        .await
        .expect("finished within the deadline");
}

/// One unpaired browser sends all it can of what goes on the control stream, and the gateway does not read it. The large
/// packet of an admitted browser, that of another unpaired one, and a newcomer still get through once it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_unpaired_flow_never_fills_a_queue() {
    let run = async {
        // Every browser here is one source, which holds four flows not admitted: a fifth would end one of them.
        let mut rig = Rig::start().await;
        let door = rig.relay.local_addr(Kind::WebTransport).unwrap();
        let (paired, admitted) = rig.browser().await;
        rig.admit(admitted).await;
        let (other, unpaired) = rig.browser().await;
        let (sender, _) = rig.browser().await;

        // Too large for a datagram on any path, until the stream is full and the queue behind it.
        let large = |byte: u8| vec![byte; PACKET_MAX];
        let began = Instant::now();
        while began.elapsed() < Duration::from_secs(2) {
            for _ in 0..16 {
                sender.send_to(&large(7), door).await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        // The same from a flow whose `open` cannot be written: its packets wait behind the `open`.
        let unopened = local().await;
        for _ in 0..200 {
            unopened.send_to(b"waiting", door).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        paired.send_to(&large(1), door).await.unwrap();
        other.send_to(&large(2), door).await.unwrap();
        local().await.send_to(b"newcomer", door).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;

        let mut heard = HashSet::new();
        while let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_secs(1), rig.reader.next()).await
        {
            if let Frame::Packet { flow, bytes } = frame {
                match bytes[0] {
                    1 if flow == admitted => heard.insert("the admitted flow's large packet"),
                    2 if flow == unpaired => heard.insert("another flow's large packet"),
                    _ if bytes == b"newcomer" => heard.insert("a newcomer"),
                    _ => false,
                };
            }
        }
        assert_eq!(heard.len(), 3, "only {heard:?} got through");
        rig.stop().await;
    };
    tokio::time::timeout(DEADLINE, run)
        .await
        .expect("finished within the deadline");
}
