//! `--path-log` sees a real iroh connection's path events, and prints no address.
//!
//! Two endpoints on this host, no relay: the client dials the server's loopback IPv4 socket, one stream echoes. The
//! path log is this test binary's global subscriber (its own process, so no other test shares it); afterwards the log
//! must hold the connection and its direct path, name loopback by class only, and the summary must count the path.

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iroh::tls::CaTlsConfig;
use iroh::{EndpointAddr, RelayMap};
use reach_iroh::{bind, path_log, EndpointPlan};

const ALPN: &[u8] = b"path-log/echo";

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);

impl Write for Buf {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn plan(alpns: Vec<Vec<u8>>) -> EndpointPlan {
    EndpointPlan {
        relays: RelayMap::empty(),
        ca: CaTlsConfig::default(),
        relay_only: false,
        alpns,
    }
}

#[tokio::test]
async fn the_path_log_follows_a_direct_connection_and_names_no_address() {
    let buf = Buf::default();
    path_log::install_writer(Box::new(buf.clone())).expect("the only subscriber in this binary");

    let server = bind(plan(vec![ALPN.to_vec()])).await.unwrap();
    let port = server
        .bound_sockets()
        .into_iter()
        .find(SocketAddr::is_ipv4)
        .expect("an IPv4 socket")
        .port();
    let accepting = server.clone();
    tokio::spawn(async move {
        while let Some(incoming) = accepting.accept().await {
            let Ok(conn) = incoming.await else { continue };
            tokio::spawn(async move {
                if let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let _copied = tokio::io::copy(&mut recv, &mut send).await;
                    let _done = send.finish();
                }
                conn.closed().await;
            });
        }
    });

    let client = bind(plan(Vec::new())).await.unwrap();
    let direct = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let addr = EndpointAddr::new(server.id()).with_ip_addr(direct.into());
    let conn = tokio::time::timeout(Duration::from_secs(30), client.connect(addr, ALPN))
        .await
        .expect("connected in time")
        .expect("connected");
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"ping").await.unwrap();
    send.finish().unwrap();
    let echoed = recv.read_to_end(64).await.unwrap();
    assert_eq!(echoed, b"ping");
    conn.close(0u32.into(), b"done");
    let _closed = tokio::time::timeout(Duration::from_secs(2), client.close()).await;
    let _closed = tokio::time::timeout(Duration::from_secs(2), server.close()).await;

    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    assert!(
        text.contains("_events::conn::"),
        "a connection event:\n{text}"
    );
    assert!(
        text.contains("_events::path::open")
            && text.contains("network_path=Ip(<loopback#1>-><loopback#1>:"),
        "the direct loopback path, by class:\n{text}"
    );
    assert!(!text.contains("127.0.0.1"), "no address:\n{text}");
    for ip in server.addr().ip_addrs().chain(client.addr().ip_addrs()) {
        assert!(
            !text.contains(&ip.ip().to_string()),
            "a direct address leaked:\n{text}"
        );
    }
    let summary = path_log::summary().expect("installed");
    assert!(!summary.contains("paths opened 0 direct"), "{summary}");
}
