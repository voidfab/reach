//! The service registry's conformance test:
//! the gateway host's `ws` listens on a system-picked port (or layer-1 Unix socket), and a paired client's
//! `open ws` still receives the gateway hello with no port number in the client's config or argv.

use std::any::Any;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use iroh::endpoint::{ConnectionError, VarInt};
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, RelayMap};
use reach_core::service::{
    parse_client_request, resolve_target, ServiceLookupError, TargetLocation, TargetSource,
};
use reach_iroh::helper::{pair, Helper, Targets, ROLE, UNPAIRED};
use reach_iroh::pairing::{now_secs, Grants, Invitation, Role, Store};
use reach_iroh::settings::HelperSettings;
use reach_iroh::{bind_with_key, EndpointPlan, IrohRoute};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

const DEADLINE: Duration = Duration::from_secs(60);

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("sr{}-{n}-{name}", std::process::id()));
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
        .expect("service registry conformance test finished within deadline")
}

async fn system_picked_ws_hello() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    assert_ne!(addr.port(), 28780);
    assert_ne!(addr.port(), 8780);
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else {
                    return;
                };
                let hello = r#"{"type":"hello","protocol_version":5,"role":"gateway","source":"system_picked_port"}"#;
                let _sent = ws.send(Message::text(hello)).await;
                let _next = ws.next().await;
            });
        }
    });
    addr
}

async fn spawn_helper_and_paired_client(
    name: &str,
    relays: &RelayMap,
    targets: Targets,
) -> (Helper, Endpoint, IrohRoute, Box<dyn Any + Send>) {
    let (_relays, _url, _relay) = (relays, (), ());
    let store = Store::open(&scratch(name)).unwrap();
    let key = store.secret_key().unwrap();
    let helper = Helper::spawn(store.clone(), key, plan(relays), targets)
        .await
        .unwrap();
    helper.endpoint().online().await;

    let token = store.mint("client", now_secs()).unwrap();
    let invitation = Invitation {
        token,
        gateway: helper.dial_addr(),
    };
    let client_store = Store::open(&scratch(&format!("{name}-client"))).unwrap();
    let client_key = client_store.secret_key().unwrap();
    let client = bind_with_key(plan(relays), client_key).await.unwrap();
    client.online().await;
    assert_eq!(
        pair(&client, &client_store, &invitation).await.unwrap(),
        "client"
    );
    let (_, gateway) = client_store.gateway().unwrap().unwrap();
    let route = IrohRoute::new(client.clone(), gateway);
    (helper, client, route, Box::new(()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ws_on_system_picked_port_and_layer1_socket_answer_hello_with_no_client_port() {
    within(async {
        let (relays, _url, _relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let ws_addr = system_picked_ws_hello().await;

        // Helper has NO helper_ws in config; resolves "ws" via reach_core::service with runtime listener.
        let mut settings = HelperSettings::parse("[reach]\nenabled = true\n").unwrap();
        assert!(settings.ws_from_registry);
        settings.resolve_ws_target(&scratch("state"), Some(ws_addr));
        assert_eq!(settings.targets.ws, Some(ws_addr));

        let (helper, client, route, _) =
            spawn_helper_and_paired_client("ws-picked", &relays, settings.targets).await;

        // Client asks only for the service word "ws" (no port in config or argv).
        let req = parse_client_request("ws").unwrap();
        assert_eq!(req.service_word, "ws");
        let pipe = route.open(req.proto).await.unwrap();
        let stream = tokio::io::join(pipe.recv, pipe.send);
        let (mut ws, resp) = tokio_tungstenite::client_async("ws://gateway.reach.invalid/", stream)
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 101);
        let msg = ws.next().await.unwrap().unwrap();
        let text = msg.into_text().unwrap();
        assert!(text.contains("\"protocol_version\":5"), "{text}");
        assert!(text.contains("\"source\":\"system_picked_port\""), "{text}");
        let _closed = ws.close(None).await;
        client.close().await;
        helper.shutdown().await;

        // Layer-1 Unix socket precedence: gateway-ws.sock wins over fallback and listener.
        let sock_root = scratch("ws-unix-root");
        std::fs::create_dir_all(sock_root.join("sockets")).unwrap();
        let sock_path = sock_root
            .join("sockets")
            .join(reach_core::service::GATEWAY_WS_SOCKET_FILENAME);
        let std_listener = StdUnixListener::bind(&sock_path).unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let tokio_listener = tokio::net::UnixListener::from_std(std_listener).unwrap();
        tokio::spawn(async move {
            while let Ok((unix, _)) = tokio_listener.accept().await {
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(unix).await else {
                        return;
                    };
                    let hello = r#"{"type":"hello","protocol_version":5,"role":"gateway","source":"layer1_unix_socket"}"#;
                    let _sent = ws.send(Message::text(hello)).await;
                    let _next = ws.next().await;
                });
            }
        });

        let mut unix_settings = HelperSettings::parse("[reach]\nenabled = true\n").unwrap();
        unix_settings.resolve_ws_target(&sock_root, Some(ws_addr));
        assert_eq!(unix_settings.targets.ws_socket.as_deref(), Some(sock_path.as_path()));
        assert!(unix_settings.targets.ws.is_none());

        let (helper2, client2, route2, _) =
            spawn_helper_and_paired_client("ws-unix", &relays, unix_settings.targets).await;
        let pipe2 = route2.open(parse_client_request("ws").unwrap().proto).await.unwrap();
        let stream2 = tokio::io::join(pipe2.recv, pipe2.send);
        let (mut ws2, _) = tokio_tungstenite::client_async("ws://gateway.reach.invalid/", stream2)
            .await
            .unwrap();
        let text2 = ws2.next().await.unwrap().unwrap().into_text().unwrap();
        assert!(text2.contains("\"source\":\"layer1_unix_socket\""), "{text2}");
        let _closed = ws2.close(None).await;
        client2.close().await;
        helper2.shutdown().await;

        // Raw port requests are refused on client side.
        for raw in ["8780", "8792", "22201", "28780", "--port=8780", "127.0.0.1:28780"] {
            assert!(
                matches!(parse_client_request(raw), Err(ServiceLookupError::RawPortRefused(_))),
                "{raw}"
            );
        }
        let resolved = resolve_target("ws", None, Some(ws_addr)).unwrap();
        assert_eq!(resolved.source, TargetSource::RuntimeListener);
        assert_eq!(resolved.location, TargetLocation::Loopback(ws_addr));

        // Unpaired or ungranted client is refused at handshake.
        let store_unpaired = Store::open(&scratch("ws-unpaired")).unwrap();
        let helper3 = Helper::spawn(
            store_unpaired.clone(),
            store_unpaired.secret_key().unwrap(),
            plan(&relays),
            Targets {
                ws: Some(ws_addr),
                ..Targets::default()
            },
        )
        .await
        .unwrap();
        helper3.endpoint().online().await;

        let rogue_store = Store::open(&scratch("ws-rogue")).unwrap();
        let rogue = bind_with_key(plan(&relays), rogue_store.secret_key().unwrap())
            .await
            .unwrap();
        rogue.online().await;
        let rogue_route = IrohRoute::new(rogue.clone(), helper3.dial_addr());
        if let Ok(pipe) = rogue_route.open(parse_client_request("ws").unwrap().proto).await {
            let closed = tokio::time::timeout(Duration::from_secs(5), pipe.conn.closed())
                .await
                .expect("unpaired connection closes");
            assert!(
                matches!(&closed, ConnectionError::ApplicationClosed(c) if c.error_code == VarInt::from_u32(UNPAIRED)),
                "{closed:?}"
            );
        }

        let voice_only_store = Store::open(&scratch("ws-voice-only")).unwrap();
        let voice_only_key = voice_only_store.secret_key().unwrap();
        let grants = Grants::from_words(Role::Client, &["voice"]).unwrap();
        let tok = store_unpaired
            .mint_as("voice-only", Role::Client, grants, now_secs())
            .unwrap();
        store_unpaired
            .redeem(&tok, voice_only_key.public(), now_secs())
            .unwrap();
        let limited = bind_with_key(plan(&relays), voice_only_key).await.unwrap();
        limited.online().await;
        let limited_route = IrohRoute::new(limited.clone(), helper3.dial_addr());
        if let Ok(pipe) = limited_route.open(parse_client_request("ws").unwrap().proto).await {
            let closed = tokio::time::timeout(Duration::from_secs(5), pipe.conn.closed())
                .await
                .expect("role-refused connection closes");
            assert!(
                matches!(&closed, ConnectionError::ApplicationClosed(c) if c.error_code == VarInt::from_u32(ROLE)),
                "{closed:?}"
            );
        }

        rogue.close().await;
        limited.close().await;
        helper3.shutdown().await;
    })
    .await;
}
