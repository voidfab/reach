//! `vulpine/mcp/1` over the wire, on one machine
//! through iroh's local test relay on loopback (relay-only, as the other reach tests). Nothing leaves the machine.
//!
//! The first failing test: a delegation for `vulpine/ws/1` opens `vulpine/mcp/1` and is admitted; a long-lived client row is
//! admitted (`mcp_session_without_grant_is_closed_before_a_byte`); an oversized frame is read before it is refused
//! (`oversized_frame_resets_before_allocation`). The stand-in MCP server is a small `/bin/sh` script that answers
//! `server/discover` and one `tools/call` by id, and notes each run (its arguments) in a file beside it. Each state root
//! lives under the crate's short relative `.t` folder (never the system temp folder).

use std::any::Any;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use iroh::endpoint::{ConnectionError, VarInt};
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, RelayMap, SecretKey};
use reach_core::frame::{write_len32, FrameReader};
use reach_core::session::{SendPipe, Session};
use reach_iroh::attest::AttestPolicy;
use reach_iroh::delegate::{delegate, delegate_mcp_at, present, present_for, PresentError};
use reach_iroh::helper::{
    pair_attested, Delegations, Helper, HelperOptions, REVOKED, ROLE, UNPAIRED,
};
use reach_iroh::mcp::{Hello, McpError, McpOptions, McpSession, LIMIT, MCP_ALPN};
use reach_iroh::pairing::{now_secs, Grants, Invitation, Role, Store};
use reach_iroh::roles::GrantError;
use reach_iroh::{bind_with_key, ChildCommand, EndpointPlan, Proto};

mod support;
use support::SoftAttester;

const DEADLINE: Duration = Duration::from_secs(60);
const CLOSE_WITHIN: Duration = Duration::from_secs(5);

const STAND_IN: &str = r#"#!/bin/sh
echo "$*" >> "$(dirname "$0")/spawned"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"server/discover"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"supportedVersions":["2026-07-28"],"capabilities":{"tools":{}},"serverInfo":{"name":"stand-in","version":"0"}}}\n' "$id" ;;
    *'"method":"tools/call"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"%s"}],"lease":"%s"}}\n' "$id" "$2" "$6" ;;
    *)
      printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"unknown"}}\n' "${id:-null}" ;;
  esac
done
"#;

const DISCOVER: &str = r#"{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#;
const CALL: &str = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"vulpine_status","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#;

fn scratch(name: &str) -> PathBuf {
    reach_iroh::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("m{}-{n}-{name}", std::process::id()));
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

/// The stand-in MCP server in `dir`, as the helper's `helper_mcp_command`.
fn stand_in(dir: &Path) -> ChildCommand {
    let script = dir.join("stand-in.sh");
    std::fs::write(&script, STAND_IN).unwrap();
    ChildCommand {
        program: PathBuf::from("/bin/sh"),
        args: vec![std::fs::canonicalize(&script)
            .unwrap()
            .to_string_lossy()
            .into_owned()],
    }
}

struct Rig {
    _relay: Box<dyn Any + Send>,
    relays: RelayMap,
    helper: Helper,
    store: Store,
    /// Where the stand-in notes each run.
    spawned: PathBuf,
}

struct Machine {
    key: SecretKey,
    endpoint: Endpoint,
    store: Store,
}

impl Rig {
    /// The gateway host with delegations on and `vulpine/mcp/1` as `mcp` says (its command, when `command`, the stand-in).
    async fn new(name: &str, mcp: McpOptions, command: bool) -> Rig {
        Rig::with(name, mcp, command, Delegations::default().max_live).await
    }

    /// [`Rig::new`] with `delegate_max_live` at `max_live` (a short one makes the shim roll over within a test).
    async fn with(name: &str, mut mcp: McpOptions, command: bool, max_live: Duration) -> Rig {
        let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let dir = scratch(name);
        let tools = dir.join("tools");
        std::fs::create_dir_all(&tools).unwrap();
        if command {
            mcp.command = Some(stand_in(&tools));
        }
        let store = Store::open(&dir).unwrap();
        let key = store.secret_key().unwrap();
        let options = HelperOptions {
            policy: AttestPolicy::unpinned(),
            delegations: Delegations {
                enabled: true,
                max_live,
            },
            ..HelperOptions::default()
        };
        let helper = Helper::spawn_mcp(store.clone(), key, plan(&relays), options, mcp)
            .await
            .unwrap();
        helper.endpoint().online().await;
        Rig {
            _relay: Box::new(relay),
            relays,
            helper,
            store,
            spawned: tools.join("spawned"),
        }
    }

    async fn on(name: &str) -> Rig {
        Rig::new(
            name,
            McpOptions {
                enabled: true,
                ..McpOptions::default()
            },
            true,
        )
        .await
    }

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
        Machine {
            key,
            endpoint,
            store,
        }
    }

    async fn signer(&self, label: &str, words: &[&str]) -> Machine {
        let grants = Grants::for_role(Role::AgentSigner)
            .delegating(Role::AgentSigner, words)
            .unwrap();
        self.paired(label, Role::AgentSigner, grants).await
    }

    /// A fresh agent key for one `kind` session, its delegation presented by `signer` (op 3) before it is bound.
    async fn agent(&self, signer: &Machine, kind: &str) -> Endpoint {
        let delegated = delegate_mcp_at(
            &signer.key,
            self.helper.endpoint().id(),
            kind,
            300,
            now_secs(),
        )
        .unwrap();
        present_for(
            &signer.endpoint,
            self.helper.dial_addr(),
            &delegated.signed,
            false,
        )
        .await
        .unwrap();
        let agent = bind_with_key(plan(&self.relays), delegated.key.clone())
            .await
            .unwrap();
        agent.online().await;
        agent
    }

    /// The signer presents a fresh delegation with op 3 from its own connection, and only then is the
    /// ephemeral key bound and dialed with `hello`. Returns the ephemeral endpoint (kept for the session's life).
    async fn session(
        &self,
        signer: &Machine,
        hello: &Hello,
        rollover: bool,
    ) -> (Endpoint, Result<McpSession, McpError>) {
        let delegated = delegate_mcp_at(
            &signer.key,
            self.helper.endpoint().id(),
            &hello.kind,
            300,
            now_secs(),
        )
        .unwrap();
        present_for(
            &signer.endpoint,
            self.helper.dial_addr(),
            &delegated.signed,
            rollover,
        )
        .await
        .expect("op 3 admits the session's key");
        let agent = bind_with_key(plan(&self.relays), delegated.key)
            .await
            .unwrap();
        agent.online().await;
        let session = self.dial(&agent, hello).await;
        (agent, session)
    }

    async fn dial(&self, agent: &Endpoint, hello: &Hello) -> Result<McpSession, McpError> {
        McpSession::dial(agent, self.helper.dial_addr(), hello).await
    }

    /// The stand-in's runs, one line of arguments each.
    fn runs(&self) -> Vec<String> {
        std::fs::read_to_string(&self.spawned)
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// The stand-in's runs once `n` have noted themselves (a child writes its note after the accept went out).
    async fn wait_runs(&self, n: usize) -> Vec<String> {
        for _ in 0..50 {
            if self.runs().len() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        self.runs()
    }

    fn sessions(&self) -> u64 {
        self.helper.mcp_counts().unwrap().sessions
    }
}

async fn within<T>(fut: impl Future<Output = T>) -> T {
    tokio::time::timeout(DEADLINE, fut)
        .await
        .expect("finished within the deadline")
}

/// `endpoint` opening `vulpine/mcp/1` is closed with `code` at the handshake, before a byte reaches a handler.
async fn closed_before_a_byte(rig: &Rig, endpoint: &Endpoint, code: u32) {
    match endpoint.connect(rig.helper.dial_addr(), MCP_ALPN).await {
        Ok(conn) => {
            if let Ok((mut send, _recv)) = conn.open_bi().await {
                let _sent = send.write_all(b"\0\0\0\x02{}").await;
            }
            let err = tokio::time::timeout(CLOSE_WITHIN, conn.closed())
                .await
                .expect("a refused connection is closed at once");
            assert!(
                matches!(&err, ConnectionError::ApplicationClosed(c) if c.error_code == VarInt::from_u32(code)),
                "closed with {err:?}, not {code}"
            );
        }
        Err(err) => {
            let text = err.to_string();
            assert!(
                text.contains("closed") || text.contains("unpaired") || text.contains("role"),
                "{text}"
            );
        }
    }
}

async fn closed_code(conn: &std::sync::Arc<dyn Session>) -> VarInt {
    let ended = tokio::time::timeout(CLOSE_WITHIN, conn.closed())
        .await
        .expect("the session is closed");
    let code = ended
        .code
        .unwrap_or_else(|| panic!("no application close: {ended}"));
    VarInt::from_u32(code)
}

/// The first failing test: `vulpine/mcp/1` is delegated-only. A delegation for `vulpine/ws/1` does not open it (its
/// admission names another ALPN: unpaired), and no long-lived key does, whatever its row: a client and the agent-signer
/// itself are closed with ROLE. None of them starts the connector.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mcp_session_without_grant_is_closed_before_a_byte() {
    within(async {
        let rig = Rig::on("grant").await;
        let ws_signer = rig.signer("ws agents", &["ws"]).await;
        let delegated = delegate(
            &ws_signer.key,
            rig.helper.endpoint().id(),
            Proto::Ws,
            None,
            300,
        )
        .unwrap();
        let agent = bind_with_key(plan(&rig.relays), delegated.key.clone())
            .await
            .unwrap();
        agent.online().await;
        present(&agent, rig.helper.dial_addr(), &delegated.signed)
            .await
            .unwrap();
        closed_before_a_byte(&rig, &agent, UNPAIRED).await;
        let client = rig
            .paired("desk", Role::Client, Grants::for_role(Role::Client))
            .await;
        closed_before_a_byte(&rig, &client.endpoint, ROLE).await;
        // A row naming mcp itself: refused at mint (no row carries it); were one minted, the gate closes it anyway.
        let asked = Grants::from_words(Role::Client, &["ws", "mcp"]);
        let carrier = match asked {
            Err(err) => {
                assert_eq!(err, GrantError::OutsideRole);
                None
            }
            Ok(grants) => Some(rig.paired("desk mcp", Role::Client, grants).await),
        };
        if let Some(carrier) = &carrier {
            closed_before_a_byte(&rig, &carrier.endpoint, ROLE).await;
        }
        let mcp_signer = rig.signer("studio", &["mcp"]).await;
        closed_before_a_byte(&rig, &mcp_signer.endpoint, ROLE).await;
        // An MCP delegation from a signer that may delegate only ws is refused at presentation.
        let not_covered = delegate_mcp_at(
            &ws_signer.key,
            rig.helper.endpoint().id(),
            "codex",
            300,
            now_secs(),
        )
        .unwrap();
        let other = bind_with_key(plan(&rig.relays), not_covered.key.clone())
            .await
            .unwrap();
        other.online().await;
        assert!(present(&other, rig.helper.dial_addr(), &not_covered.signed)
            .await
            .is_err());
        closed_before_a_byte(&rig, &other, UNPAIRED).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            rig.runs().is_empty(),
            "no refused key may start the connector"
        );
        assert_eq!(rig.sessions(), 0);
        for endpoint in [
            agent,
            other,
            client.endpoint,
            ws_signer.endpoint,
            mcp_signer.endpoint,
        ] {
            endpoint.close().await;
        }
        rig.helper.shutdown().await;
    })
    .await;
}

/// The second failing test: a frame whose header claims more than `max_frame` closes the session with LIMIT at once, read
/// from the header alone (no body is ever sent, so a reader that allocated and read first would wait forever), and the
/// connector is stopped. The spec's line framing, negotiated instead, is held to the same cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversized_frame_resets_before_allocation() {
    within(async {
        let rig = Rig::new(
            "limit",
            McpOptions {
                enabled: true,
                max_frame: 1024,
                ..McpOptions::default()
            },
            true,
        )
        .await;
        let signer = rig.signer("studio", &["mcp"]).await;
        let agent = rig.agent(&signer, "claude-code").await;
        let session = rig.dial(&agent, &Hello::new("claude-code")).await.unwrap();
        assert_eq!(session.accept().max_frame, 1024);
        assert_eq!(session.accept().framing, "len32");
        let (conn, mut send, _recv) = session.into_parts();
        send.write_all(&0xFFFF_FFF0u32.to_be_bytes()).await.unwrap();
        assert_eq!(closed_code(&conn).await, VarInt::from_u32(LIMIT));
        // The spec's framing: a line still open past the cap.
        let agent = rig.agent(&signer, "claude-code").await;
        let mut hello = Hello::new("claude-code");
        hello.framing = vec!["ndjson".into()];
        let session = rig.dial(&agent, &hello).await.unwrap();
        assert_eq!(session.accept().framing, "ndjson");
        let (conn, mut send, _recv) = session.into_parts();
        send.write_all(&[b'x'; 2048]).await.unwrap();
        assert_eq!(closed_code(&conn).await, VarInt::from_u32(LIMIT));
        let counts = rig.helper.mcp_counts().unwrap();
        assert_eq!((counts.sessions, counts.limit, counts.frames_up), (2, 2, 0));
        signer.endpoint.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

/// The loopback round trip: the shim's pipe carries a host's `server/discover` and one `tools/call` to the connector
/// child the helper ran for the session, and their answers back as lines, under either framing. The child's arguments
/// come from the helper's view of the delegation (`agent/<machine>-<kind>`), never from the agent's bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shim_session_carries_discover_and_one_tool_call() {
    within(async {
        let rig = Rig::on("pipe").await;
        let signer = rig.signer("studio", &["mcp"]).await;
        for framing in ["len32", "ndjson"] {
            let agent = rig.agent(&signer, "claude-code").await;
            let mut hello = Hello::new("claude-code");
            hello.label = Some("docs".into());
            hello.framing = vec![framing.into()];
            let session = rig.dial(&agent, &hello).await.unwrap();
            let input = format!("{DISCOVER}\n\n{CALL}\n");
            let mut output = Vec::new();
            let counts = session.pipe(input.as_bytes(), &mut output).await.unwrap();
            assert_eq!(
                (counts.up, counts.down, counts.dropped),
                (2, 2, 0),
                "{framing}"
            );
            let lines: Vec<serde_json::Value> = String::from_utf8(output)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            assert_eq!(lines.len(), 2, "{framing}");
            assert_eq!(lines[0]["id"], 1);
            assert_eq!(lines[0]["result"]["supportedVersions"][0], "2026-07-28");
            assert_eq!(lines[1]["id"], 2);
            assert_eq!(
                lines[1]["result"]["content"][0]["text"],
                "agent/studio-claude-code"
            );
            agent.close().await;
        }
        let runs = rig.runs();
        assert_eq!(runs.len(), 2);
        for run in &runs {
            assert!(
                run.starts_with(
                    "--subject agent/studio-claude-code --label docs on studio --lease "
                ),
                "{run}"
            );
        }
        let counts = rig.helper.mcp_counts().unwrap();
        assert_eq!(
            (counts.sessions, counts.frames_up, counts.frames_down),
            (2, 4, 4)
        );
        signer.endpoint.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

/// A bad hello is refused with its word and starts nothing: the kind differs from the delegation's, a resume secret
/// the helper never handed out, a rollover admission whose hello resumes nothing; and with no
/// `helper_mcp_command`, every hello is refused `gateway`. (The session caps are met at op 3, in
/// `an_mcp_delegation_is_presented_by_its_signer_never_by_its_key`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_hellos_are_refused_with_their_word_and_start_nothing() {
    within(async {
        let rig = Rig::on("hello").await;
        let signer = rig.signer("studio", &["mcp"]).await;
        let refused = |r: Result<McpSession, McpError>| match r {
            Err(McpError::Refused(word)) => word,
            other => panic!("expected a refusal, got {other:?}"),
        };
        let agent = rig.agent(&signer, "claude-code").await;
        assert_eq!(
            refused(rig.dial(&agent, &Hello::new("codex")).await),
            "kind"
        );
        let agent = rig.agent(&signer, "claude-code").await;
        let mut resume = Hello::new("claude-code");
        resume.resume = Some("AAAAAAAAAAAAAAAAAAAAAA".into());
        assert_eq!(refused(rig.dial(&agent, &resume).await), "resume");
        // A rollover needs a live lease of the signer's: with none, op 3 refuses it.
        let roll = delegate_mcp_at(
            &signer.key,
            rig.helper.endpoint().id(),
            "pi",
            300,
            now_secs(),
        )
        .unwrap();
        assert_eq!(
            refusal_word(
                present_for(&signer.endpoint, rig.helper.dial_addr(), &roll.signed, true).await
            ),
            "limit"
        );
        // With one live, a rollover admission whose hello carries no secret is refused `resume`.
        let (held_ep, held) = rig.session(&signer, &Hello::new("codex"), false).await;
        let held = held.unwrap();
        let (roll_ep, rolled) = rig.session(&signer, &Hello::new("codex"), true).await;
        assert_eq!(refused(rolled), "resume");
        assert_eq!(
            rig.wait_runs(1).await.len(),
            1,
            "only the held session started the connector"
        );
        drop(held);
        for endpoint in [held_ep, roll_ep, signer.endpoint] {
            endpoint.close().await;
        }
        rig.helper.shutdown().await;

        let rig = Rig::new(
            "nocmd",
            McpOptions {
                enabled: true,
                ..McpOptions::default()
            },
            false,
        )
        .await;
        let signer = rig.signer("studio", &["mcp"]).await;
        let agent = rig.agent(&signer, "pi").await;
        assert_eq!(
            refused(rig.dial(&agent, &Hello::new("pi")).await),
            "gateway"
        );
        assert_eq!(rig.helper.mcp_counts().unwrap().refused, 1);
        signer.endpoint.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

/// The off switch: `[reach] mcp = false` serves no `vulpine/mcp/1`; a valid MCP delegation still presents (delegations
/// are on), but its dial is refused at the handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mcp_off_serves_no_alpn() {
    within(async {
        let rig = Rig::new("off", McpOptions::default(), true).await;
        assert!(rig.helper.mcp_counts().is_none());
        let signer = rig.signer("studio", &["mcp"]).await;
        let agent = rig.agent(&signer, "claude-code").await;
        assert!(rig.dial(&agent, &Hello::new("claude-code")).await.is_err());
        assert!(rig.runs().is_empty());
        signer.endpoint.close().await;
        rig.helper.shutdown().await;
    })
    .await;
}

/// The word of a refused presentation, whatever the client could read of it.
fn refusal_word(result: Result<(), PresentError>) -> String {
    match result {
        Err(PresentError::Refused(refusal)) => refusal.word().to_string(),
        other => format!("not a refusal: {other:?}"),
    }
}

/// One JSON-RPC `tools/call` with `id`, sent as one frame; its answer read back as one frame.
async fn call_over(
    send: &mut Box<dyn SendPipe>,
    recv: &mut FrameReader,
    id: u64,
) -> serde_json::Value {
    let call = CALL.replace("\"id\":2", &format!("\"id\":{id}"));
    write_len32(send.as_mut(), call.as_bytes(), 65536)
        .await
        .unwrap();
    let frame = tokio::time::timeout(CLOSE_WITHIN, recv.read_len32(65536))
        .await
        .expect("an answer")
        .unwrap()
        .expect("a frame");
    serde_json::from_slice(&frame).unwrap()
}

/// The first failing test: an MCP delegation is presented by its SIGNER from the signer's own,
/// already-allowed connection (op 3), so the session's ephemeral key touches nothing before the helper knows it; the
/// ephemeral key presenting for itself (op 1) is refused `behalf`, op 3 from any key but the record's signer is refused
/// `key`, and the session caps are checked at op 3 (`limit`), before any ephemeral key exists on the wire.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_mcp_delegation_is_presented_by_its_signer_never_by_its_key() {
    within(async {
        let rig = Rig::new(
            "behalf",
            McpOptions {
                enabled: true,
                machine_sessions: 1,
                ..McpOptions::default()
            },
            true,
        )
        .await;
        let signer = rig.signer("studio", &["mcp"]).await;
        let gateway = rig.helper.endpoint().id();
        // The ephemeral key presenting its own MCP delegation: refused, nothing admitted.
        let own = delegate_mcp_at(&signer.key, gateway, "codex", 300, now_secs()).unwrap();
        let own_ep = bind_with_key(plan(&rig.relays), own.key.clone())
            .await
            .unwrap();
        own_ep.online().await;
        assert_eq!(
            refusal_word(present(&own_ep, rig.helper.dial_addr(), &own.signed).await),
            "behalf"
        );
        closed_before_a_byte(&rig, &own_ep, UNPAIRED).await;
        // Op 3 from a key that is not the record's signer (the ephemeral key itself): refused `key`.
        let stolen = delegate_mcp_at(&signer.key, gateway, "codex", 300, now_secs()).unwrap();
        let stolen_ep = bind_with_key(plan(&rig.relays), stolen.key.clone())
            .await
            .unwrap();
        stolen_ep.online().await;
        assert_eq!(
            refusal_word(
                present_for(&stolen_ep, rig.helper.dial_addr(), &stolen.signed, false).await
            ),
            "key"
        );
        // The signer's op 3: the key is admitted before it was ever bound, and its session opens.
        let (agent, held) = rig
            .session(&signer, &Hello::new("claude-code"), false)
            .await;
        let held = held.unwrap();
        // The cap (1 per signer) is met at op 3: refused `limit`, and no ephemeral key was ever bound for it.
        let over = delegate_mcp_at(&signer.key, gateway, "pi", 300, now_secs()).unwrap();
        assert_eq!(
            refusal_word(
                present_for(
                    &signer.endpoint,
                    rig.helper.dial_addr(),
                    &over.signed,
                    false
                )
                .await
            ),
            "limit"
        );
        assert_eq!(
            rig.wait_runs(1).await.len(),
            1,
            "only the admitted session started the connector"
        );
        // The session ends; its place is free again.
        held.session().close(0, b"done");
        agent.close().await;
        let mut freed = false;
        for _ in 0..50 {
            let again = delegate_mcp_at(&signer.key, gateway, "pi", 300, now_secs()).unwrap();
            if present_for(
                &signer.endpoint,
                rig.helper.dial_addr(),
                &again.signed,
                false,
            )
            .await
            .is_ok()
            {
                freed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(freed, "a closed session gives its place back");
        for endpoint in [own_ep, stolen_ep, signer.endpoint] {
            endpoint.close().await;
        }
        rig.helper.shutdown().await;
    })
    .await;
}

/// The second failing test: the accept hands the shim a resume secret; a hello carrying it on a
/// new key (a rollover delegation) moves the lease (the same connector child answers) and returns a fresh secret; the
/// old connection is closed. The secret works once: a second use is refused `resume`, and the lease's live connection
/// is closed REVOKED and the lease ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resume_secret_works_once() {
    within(async {
        let rig = Rig::on("resume").await;
        let signer = rig.signer("studio", &["mcp"]).await;
        let mut hello = Hello::new("claude-code");
        hello.project = Some("AAAAAAAAAAA".into());
        let (first_ep, first) = rig.session(&signer, &hello, false).await;
        let first = first.unwrap();
        let secret = first
            .accept()
            .resume
            .clone()
            .expect("the accept hands out a resume secret");
        let (first_conn, mut first_send, mut first_recv) = first.into_parts();
        let before = call_over(&mut first_send, &mut first_recv, 10).await;
        let lease = before["result"]["lease"].as_str().unwrap().to_string();
        // The rollover: a new key, op 3 marked rollover, the hello carrying the secret.
        let mut roll = hello.clone();
        roll.resume = Some(secret.clone());
        let (second_ep, second) = rig.session(&signer, &roll, true).await;
        let second = second.expect("the resume is honored");
        let fresh = second.accept().resume.clone().expect("a fresh secret");
        assert_ne!(fresh, secret);
        let (second_conn, mut second_send, mut second_recv) = second.into_parts();
        let after = call_over(&mut second_send, &mut second_recv, 11).await;
        assert_eq!(after["id"], 11);
        assert_eq!(
            after["result"]["lease"],
            lease.as_str(),
            "the lease moved with the session"
        );
        // The old connection is let go once its stream is finished.
        first_send.finish().unwrap();
        let old = closed_code(&first_conn).await;
        assert_eq!(
            old,
            VarInt::from_u32(0),
            "the rolled connection closes plainly"
        );
        assert_eq!(
            rig.runs().len(),
            1,
            "one connector child for the whole lease"
        );
        // A second use of the spent secret: refused, and the lease's live connection is closed REVOKED.
        let (third_ep, third) = rig.session(&signer, &roll, true).await;
        match third {
            Err(McpError::Refused(word)) => assert_eq!(word, "resume"),
            other => panic!("a reused secret must be refused, got {other:?}"),
        }
        assert_eq!(closed_code(&second_conn).await, VarInt::from_u32(REVOKED));
        assert_eq!(rig.runs().len(), 1);
        for endpoint in [first_ep, second_ep, third_ep, signer.endpoint] {
            endpoint.close().await;
        }
        rig.helper.shutdown().await;
    })
    .await;
}

/// The failing test: two sessions from one machine run side by side, each with its own lease and connector child, and
/// neither ever reads the other's frames.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_shim_sessions_never_see_each_others_frames() {
    within(async {
        let rig = Rig::on("two").await;
        let signer = rig.signer("studio", &["mcp"]).await;
        let mut one = Hello::new("claude-code");
        one.label = Some("one".into());
        let mut two = Hello::new("claude-code");
        two.label = Some("two".into());
        let (one_ep, a) = rig.session(&signer, &one, false).await;
        let (two_ep, b) = rig.session(&signer, &two, false).await;
        let (_a_conn, mut a_send, mut a_recv) = a.unwrap().into_parts();
        let (_b_conn, mut b_send, mut b_recv) = b.unwrap().into_parts();
        let mut leases = [None, None];
        for round in 0..3u64 {
            for (side, (send, recv)) in [(&mut a_send, &mut a_recv), (&mut b_send, &mut b_recv)]
                .into_iter()
                .enumerate()
            {
                let id = 100 + round * 2 + side as u64;
                let answer = call_over(send, recv, id).await;
                assert_eq!(answer["id"], id, "each session reads only its own answers");
                let lease = answer["result"]["lease"].as_str().unwrap().to_string();
                let kept = leases[side].get_or_insert_with(|| lease.clone());
                assert_eq!(*kept, lease);
            }
        }
        assert_ne!(leases[0], leases[1], "two sessions, two leases");
        let mut runs = rig.runs();
        runs.sort();
        assert_eq!(runs.len(), 2);
        assert!(runs[0].contains("--label one on studio"), "{}", runs[0]);
        assert!(runs[1].contains("--label two on studio"), "{}", runs[1]);
        for endpoint in [one_ep, two_ep, signer.endpoint] {
            endpoint.close().await;
        }
        rig.helper.shutdown().await;
    })
    .await;
}

/// The host's side of a shim run: one `tools/call` with `id` on the shim's stdin, its answer line from its stdout.
async fn ask(
    host_in: &mut tokio::io::DuplexStream,
    answers: &mut tokio::io::Lines<tokio::io::BufReader<tokio::io::DuplexStream>>,
    id: u64,
) -> serde_json::Value {
    use tokio::io::AsyncWriteExt;
    let call = CALL.replace("\"id\":2", &format!("\"id\":{id}"));
    host_in
        .write_all(format!("{call}\n").as_bytes())
        .await
        .unwrap();
    let line = tokio::time::timeout(CLOSE_WITHIN, answers.next_line())
        .await
        .expect("an answer in time")
        .unwrap()
        .expect("an answer line");
    serde_json::from_str(&line).unwrap()
}

/// The failing test: the shim itself (`run_shim` with the real signer dialer) rolls its session over to a new key before
/// the live cap (`delegate_max_live` of 4 s and a 1 s delegation here, so the accept says to roll after about 2 s),
/// and the host's calls before and after the rollover are answered by the same lease's one connector child. The
/// project tag rides to the child.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rollover_keeps_the_lease_across_a_new_key() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    within(async {
        let mcp = McpOptions {
            enabled: true,
            ..McpOptions::default()
        };
        let rig = Rig::with("roll", mcp, true, Duration::from_secs(4)).await;
        let signer = rig.signer("studio", &["mcp"]).await;
        // The shim binds the signer's key for each op 3 itself.
        signer.endpoint.close().await;
        let salt = reach_iroh::mcp_shim::project_salt(signer.store.dir()).unwrap();
        let mut hello = Hello::new("claude-code");
        hello.project = Some(reach_iroh::mcp_shim::project_tag(
            &salt,
            Path::new("/work/vulpine"),
        ));
        let tag = hello.project.clone().unwrap();
        let relays = rig.relays.clone();
        let mut dialer = reach_iroh::mcp_shim::SignerDialer {
            store: signer.store.clone(),
            gateway: rig.helper.dial_addr(),
            plan: Box::new(move || plan(&relays)),
            hello,
            ttl_secs: 1,
        };
        let (mut host_in, shim_in) = tokio::io::duplex(1 << 16);
        let (shim_out, host_out) = tokio::io::duplex(1 << 16);
        let shim = tokio::spawn(async move {
            let timing = reach_iroh::mcp_shim::Timing::default();
            reach_iroh::mcp_shim::run_shim(&mut dialer, BufReader::new(shim_in), shim_out, timing)
                .await
        });
        let mut answers = BufReader::new(host_out).lines();
        let before = ask(&mut host_in, &mut answers, 1).await;
        tokio::time::sleep(Duration::from_millis(3500)).await;
        let after = ask(&mut host_in, &mut answers, 2).await;
        assert_eq!(after["id"], 2);
        assert_eq!(
            before["result"]["lease"], after["result"]["lease"],
            "the same lease answers"
        );
        assert!(
            rig.helper.mcp_counts().unwrap().rolled >= 1,
            "the session rolled over"
        );
        drop(host_in);
        let counts = shim.await.unwrap().unwrap();
        assert!(counts.rolled >= 1);
        assert_eq!((counts.up, counts.down, counts.answered), (2, 2, 0));
        let runs = rig.runs();
        assert_eq!(runs.len(), 1, "one connector child across the rollover");
        assert!(
            runs[0].ends_with(&format!("--project {tag}")),
            "{}",
            runs[0]
        );
        rig.helper.shutdown().await;
    })
    .await;
}
