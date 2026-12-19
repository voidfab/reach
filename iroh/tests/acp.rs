//! `vulpine/acp/1` over reach (bilateral ACP transport, newline-delimited JSON-RPC unchanged).
//!
//! Proves on one machine through iroh's local test relay on loopback (relay-only, `.t` state roots):
//! 1. Paired peer WITH `"acp"` grant dials `vulpine/acp/1` and round-trips an ACP JSON-RPC `initialize`
//!    request/response without mutating payloads (both pluggable handler and stdio child command).
//! 2. Paired peer WITHOUT `"acp"` grant (`Role::Client` restricted grants or `Role::Brain`) and unpaired peers are
//!    refused at handshake/accept before a byte reaches the ACP handler.
//! 3. Idle timeout and clean EOF teardown exit cleanly without hanging tasks.

use std::any::Any;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{ConnectionError, VarInt};
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, RelayMap};
use reach_iroh::acp::{
    AcpError, AcpOptions, AcpPeerHandler, AcpSession, AcpStream, ACP_ALPN, DONE,
};
use reach_iroh::attest::AttestPolicy;
use reach_iroh::helper::{pair_attested, Delegations, Helper, HelperOptions, ROLE, UNPAIRED};
use reach_iroh::pairing::{now_secs, Grants, Invitation, Role, Store};
use reach_iroh::{bind_with_key, ChildCommand, EndpointPlan, IrohRoute};
use tokio::io::{AsyncBufReadExt, BufReader};

mod support;
use support::SoftAttester;

const DEADLINE: Duration = Duration::from_secs(60);
const CLOSE_WITHIN: Duration = Duration::from_secs(5);

// Deliberate non-canonical JSON spacing and key ordering to prove zero payload mutation across the wire.
const INIT_REQ: &[u8] = br#"{"jsonrpc": "2.0",  "id": 1, "method": "initialize", "params": {"protocolVersion": 1, "clientInfo": {"name": "vulpine-acp-test", "version": "1.0"}}}"#;
const INIT_RESP: &[u8] = br#"{"jsonrpc": "2.0",  "id": 1, "result": {"protocolVersion": 1, "agentInfo": {"name": "vulpine-peer", "version": "1.0"}, "note": "untouched"}}"#;

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("acp-{}-{n}-{name}", std::process::id()));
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
        .expect("acp integration test finished within deadline")
}

struct Rig {
    _relay: Box<dyn Any + Send>,
    relays: RelayMap,
    helper: Helper,
    store: Store,
    _dir: PathBuf,
}

impl Rig {
    async fn new(name: &str, acp: AcpOptions) -> Self {
        let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let dir = scratch(name);
        let store = Store::open(&dir).unwrap();
        let key = store.secret_key().unwrap();
        let options = HelperOptions {
            policy: AttestPolicy::unpinned(),
            delegations: Delegations::default(),
            ..HelperOptions::default()
        };
        let helper = Helper::spawn_acp(
            store.clone(),
            key,
            plan(&relays),
            options,
            Default::default(),
            Default::default(),
            acp,
        )
        .await
        .unwrap();
        helper.endpoint().online().await;
        Self {
            _relay: Box::new(relay),
            relays,
            helper,
            store,
            _dir: dir,
        }
    }

    async fn paired(&self, label: &str, role: Role, grants: Grants) -> Endpoint {
        let store = Store::open(&scratch(label)).unwrap();
        let key = store.secret_key().unwrap();
        let endpoint = bind_with_key(plan(&self.relays), key).await.unwrap();
        endpoint.online().await;
        let invitation = Invitation {
            token: self.store.mint_as(label, role, grants, now_secs()).unwrap(),
            gateway: self.helper.dial_addr(),
        };
        let paired =
            pair_attested(&endpoint, &store, &invitation, Some(&SoftAttester::new())).await;
        assert_eq!(paired.unwrap(), label);
        endpoint
    }

    async fn unpaired(&self, label: &str) -> Endpoint {
        let store = Store::open(&scratch(label)).unwrap();
        let key = store.secret_key().unwrap();
        let endpoint = bind_with_key(plan(&self.relays), key).await.unwrap();
        endpoint.online().await;
        endpoint
    }
}

struct DropFlag(Arc<AtomicBool>);
impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn initialize_handler(dropped: Arc<AtomicBool>) -> AcpPeerHandler {
    Arc::new(move |mut stream: AcpStream| {
        let dropped = Arc::clone(&dropped);
        Box::pin(async move {
            let _guard = DropFlag(dropped);
            while let Some(req) = stream
                .recv_frame()
                .await
                .map_err(|err| std::io::Error::other(err.to_string()))?
            {
                assert_eq!(
                    req.as_slice(),
                    INIT_REQ,
                    "ACP request bytes must arrive unmutated"
                );
                stream
                    .send_frame(INIT_RESP)
                    .await
                    .map_err(|err| std::io::Error::other(err.to_string()))?;
            }
            stream
                .finish()
                .map_err(|err| std::io::Error::other(err.to_string()))?;
            Ok(())
        })
    })
}

fn stand_in_acp_script(dir: &Path) -> ChildCommand {
    let script = dir.join("acp-peer.sh");
    let body = format!(
        "#!/bin/sh\nwhile IFS= read -r line; do\n  printf '%s\\n' '{}'\ndone\n",
        std::str::from_utf8(INIT_RESP).unwrap()
    );
    std::fs::write(&script, body).unwrap();
    ChildCommand {
        program: PathBuf::from("/bin/sh"),
        args: vec![std::fs::canonicalize(&script)
            .unwrap()
            .to_string_lossy()
            .into_owned()],
    }
}

async fn assert_acp_refused(endpoint: &Endpoint, rig: &Rig, expected_code: u32, word: &str) {
    let before = rig.helper.acp_counts().unwrap().sessions;
    match AcpSession::dial(endpoint, rig.helper.dial_addr()).await {
        Ok(mut session) => {
            let _sent = session.send_frame(INIT_REQ).await;
            let ended = tokio::time::timeout(CLOSE_WITHIN, session.session().closed())
                .await
                .expect("refused ACP connection closes promptly");
            assert_eq!(
                ended.code,
                Some(expected_code),
                "expected {word}: {ended:?}"
            );
        }
        Err(AcpError::Ended(ended)) => {
            assert_eq!(
                ended.code,
                Some(expected_code),
                "expected {word}: {ended:?}"
            );
        }
        Err(AcpError::Connect(detail)) => {
            assert!(
                detail.contains(word)
                    || detail.contains("closed")
                    || detail.contains("connection lost"),
                "unexpected connect error for {word}: {detail}"
            );
        }
        Err(other) => panic!("unexpected ACP refusal for {word}: {other:?}"),
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        rig.helper.acp_counts().unwrap().sessions,
        before,
        "refused peer must never reach ACP handler"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn paired_client_with_acp_grant_round_trips_initialize_without_mutation() {
    within(async {
        let dropped = Arc::new(AtomicBool::new(false));
        let rig = Rig::new(
            "roundtrip",
            AcpOptions::with_handler(initialize_handler(Arc::clone(&dropped))),
        )
        .await;

        let grants = Grants::from_words(Role::Client, &["acp"]).unwrap();
        let client = rig.paired("acp-client", Role::Client, grants).await;

        let mut session = AcpSession::dial(&client, rig.helper.dial_addr())
            .await
            .unwrap();
        session.send_frame(INIT_REQ).await.unwrap();
        let resp = session.recv_frame().await.unwrap().unwrap();
        assert_eq!(
            resp.as_slice(),
            INIT_RESP,
            "ACP initialize response must arrive unmutated"
        );
        session.finish().unwrap();
        assert_eq!(session.recv_frame().await.unwrap(), None);
        session.close(DONE, b"done");

        // Also exercise IrohRoute::open_acp raw bidirectional stream halves with a stdio child peer.
        let child_rig = Rig::new(
            "roundtrip-child",
            AcpOptions::with_command(stand_in_acp_script(&scratch("acp-script"))),
        )
        .await;
        let child_client = child_rig
            .paired(
                "acp-child-client",
                Role::Client,
                Grants::for_role(Role::Client),
            )
            .await;
        let route = IrohRoute::new(child_client.clone(), child_rig.helper.dial_addr());
        let mut pipe = route.open_acp().await.unwrap();
        pipe.send.write_all(INIT_REQ).await.unwrap();
        pipe.send.write_all(b"\n").await.unwrap();
        pipe.send.finish().unwrap();
        let mut reader = BufReader::new(pipe.recv);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert_eq!(line.trim_end_matches('\n').as_bytes(), INIT_RESP);
        pipe.conn.close(VarInt::from_u32(DONE), b"done");

        let counts = rig.helper.acp_counts().unwrap();
        assert_eq!(counts.sessions, 1);
        assert_eq!(counts.frames_up, 1);
        assert_eq!(counts.frames_down, 1);
        assert_eq!(counts.idle, 0);

        client.close().await;
        child_client.close().await;
        rig.helper.shutdown().await;
        child_rig.helper.shutdown().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn paired_peer_without_acp_grant_and_unpaired_peer_are_refused() {
    within(async {
        let dropped = Arc::new(AtomicBool::new(false));
        let rig = Rig::new(
            "refused",
            AcpOptions::with_handler(initialize_handler(Arc::clone(&dropped))),
        )
        .await;

        let ws_only = Grants::from_words(Role::Client, &["ws"]).unwrap();
        assert!(!ws_only.allows_alpn(ACP_ALPN));
        let client_no_acp = rig.paired("ws-only", Role::Client, ws_only).await;
        let brain = rig
            .paired("brain-peer", Role::Brain, Grants::for_role(Role::Brain))
            .await;
        let rogue = rig.unpaired("rogue-peer").await;

        assert_acp_refused(&client_no_acp, &rig, ROLE, "role").await;
        assert_acp_refused(&brain, &rig, ROLE, "role").await;
        assert_acp_refused(&rogue, &rig, UNPAIRED, "unpaired").await;

        // Also verify raw IrohRoute::open_acp observes ROLE when grant is missing.
        let route = IrohRoute::new(client_no_acp.clone(), rig.helper.dial_addr());
        match route.open_acp().await {
            Ok(mut pipe) => {
                let _sent = pipe.send.write_all(INIT_REQ).await;
                let err = tokio::time::timeout(CLOSE_WITHIN, pipe.conn.closed())
                    .await
                    .expect("role-refused connection closes promptly");
                assert!(
                    matches!(&err, ConnectionError::ApplicationClosed(c) if c.error_code == VarInt::from_u32(ROLE)),
                    "{err:?}"
                );
            }
            Err(err) => assert!(
                err.detail.contains("role")
                    || err.detail.contains("closed")
                    || err.detail.contains("connection lost"),
                "{err}"
            ),
        }

        assert_eq!(rig.helper.acp_counts().unwrap().sessions, 0);
        client_no_acp.close().await;
        brain.close().await;
        rogue.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_timeout_and_clean_eof_teardown_exit_cleanly_without_hanging_tasks() {
    within(async {
        // 1. Clean EOF teardown: client finishes write half, server handler drops cleanly with idle == 0.
        let eof_dropped = Arc::new(AtomicBool::new(false));
        let eof_rig = Rig::new(
            "eof",
            AcpOptions::with_handler(initialize_handler(Arc::clone(&eof_dropped))),
        )
        .await;
        let eof_client = eof_rig
            .paired("eof-client", Role::Client, Grants::for_role(Role::Client))
            .await;
        let mut session = AcpSession::dial(&eof_client, eof_rig.helper.dial_addr())
            .await
            .unwrap();
        session.send_frame(INIT_REQ).await.unwrap();
        assert_eq!(session.recv_frame().await.unwrap().as_deref(), Some(INIT_RESP));
        session.finish().unwrap();
        assert_eq!(session.recv_frame().await.unwrap(), None);
        session.close(DONE, b"done");
        eof_client.close().await;

        tokio::time::timeout(CLOSE_WITHIN, async {
            while !eof_dropped.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("server ACP handler exits promptly on clean EOF");
        assert_eq!(eof_rig.helper.acp_counts().unwrap().idle, 0);
        eof_rig.helper.shutdown().await;

        // 2. Idle timeout: silent client after initial exchange is closed cleanly and handler future is dropped.
        let idle_dropped = Arc::new(AtomicBool::new(false));
        let idle_rig = Rig::new(
            "idle",
            AcpOptions::with_handler(initialize_handler(Arc::clone(&idle_dropped)))
                .idle_timeout(Duration::from_millis(200)),
        )
        .await;
        let idle_client = idle_rig
            .paired("idle-client", Role::Client, Grants::for_role(Role::Client))
            .await;
        let mut session = AcpSession::dial(&idle_client, idle_rig.helper.dial_addr())
            .await
            .unwrap();
        session.send_frame(INIT_REQ).await.unwrap();
        assert_eq!(session.recv_frame().await.unwrap().as_deref(), Some(INIT_RESP));

        let ended = tokio::time::timeout(CLOSE_WITHIN, session.session().closed())
            .await
            .expect("idle session closes within timeout window");
        assert_eq!(ended.code, Some(DONE));
        assert_eq!(ended.reason, "idle");

        tokio::time::timeout(CLOSE_WITHIN, async {
            while !idle_dropped.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("server ACP handler task dropped cleanly on idle timeout");
        assert_eq!(idle_rig.helper.acp_counts().unwrap().idle, 1);

        // 3. Idle timeout when client connects on ACP_ALPN without opening a stream.
        let silent_conn = idle_client
            .connect(idle_rig.helper.dial_addr(), ACP_ALPN)
            .await
            .unwrap();
        let err = tokio::time::timeout(CLOSE_WITHIN, silent_conn.closed())
            .await
            .expect("silent connection without stream closes on idle timeout");
        assert!(
            matches!(&err, ConnectionError::ApplicationClosed(c) if c.error_code == VarInt::from_u32(DONE) && c.reason.as_ref() == b"idle"),
            "{err:?}"
        );
        assert_eq!(idle_rig.helper.acp_counts().unwrap().idle, 2);

        idle_client.close().await;
        idle_rig.helper.shutdown().await;
    })
    .await;
}
