//! `vulpine-reach`, the reach helper: one program for the gateway's side and the client's.
//!
//! ```text
//! vulpine-reach [--state DIR] serve                 accept reach connections (only when [reach] enabled = true)
//! vulpine-reach [--state DIR] invite --label NAME [--role ROLE] [--grant G]... [--may-delegate D]...
//!                                                   mint a one-use invitation (10 minutes), printed once on stdout;
//!                                                   ROLE is client (default), brain or agent-signer, and each G
//!                                                   narrows the role's grants (ws, relay, quic, quic:SERVICE, acp,
//!                                                   voice, avatar, blobs, mcp, tcp:SERVICE, brain, delegate,
//!                                                   door, hop:LABEL); a tcp, door or hop grant makes
//!                                                   the redeem require a hardware attestation; a new
//!                                                   client gets voice and avatar by default; each D
//!                                                   (agent-signer only) is what its delegations may open (ws, relay,
//!                                                   quic, quic:SERVICE, tcp:SERVICE)
//! vulpine-reach [--state DIR] paired [--json]       the paired labels with paired_at, last_seen, role and grants (no
//!                                                   keys); --json adds `enabled` and `relay` (booleans)
//! vulpine-reach [--state DIR] presence [--json]     each paired label online or not, last seen, route and RTT
//!                                                   from the beats the helper kept (labels only; `paired --json`
//!                                                   rows carry the same under `presence` when it is on)
//! vulpine-reach [--state DIR] beacon                client side: beat to the paired gateway every 15 s
//!                                                   (only when [reach] presence = true)
//! vulpine-reach [--state DIR] paired --downgrade [--yes]
//!                                                   rollback: rewrite paired.json as version 1 (client rows only);
//!                                                   without --yes, say what it would drop and change nothing
//! vulpine-reach [--state DIR] came FROM TO          which paired label a loopback connection came through
//! vulpine-reach [--state DIR] wake-sign             the helper's signature over the wake request on stdin
//! vulpine-reach [--state DIR] nearby [--json]       the reach helpers that advertise themselves on this network
//! vulpine-reach [--state DIR] door pins             the browser doors' signed pins, one line of JSON (public)
//! vulpine-reach [--state DIR] door invite --label NAME [--passkey [--verify]] [--page URL]
//!                                                   a link that pairs one browser, printed once
//! vulpine-reach [--state DIR] door link [--page URL]
//!                                                   the same link with no invitation: it pairs nothing
//! vulpine-reach [--state DIR] door relay pair INVITATION|- [--attest-with PROGRAM]
//!                                                   pair this machine's relay key (`<state>/reach-door-relay/`)
//! vulpine-reach [--state DIR] door relay serve      pass browsers' sealed packets to the paired gateway's doors
//! vulpine-reach [--state DIR] forwarders [--json]   client side: which paired devices may carry this one
//! vulpine-reach [--state DIR] hop pair INVITATION|- [--attest-with PROGRAM]
//!                                                   pair this machine's forwarder key (`<state>/reach-hop/`)
//! vulpine-reach [--state DIR] hop serve             carry the clients its row names to the gateway
//! vulpine-reach [--state DIR] revoke LABEL          remove LABEL's key and close its live connections at once
//! vulpine-reach [--state DIR] seal --sealer yk-hmac|yk-piv|se
//!                                                   seal a FRESH helper key under the sealer (rotation: every
//!                                                   client and the brain re-pair); a plain secret.key is moved aside;
//!                                                   se is this Mac's Secure Enclave (vulpine-enclave)
//! vulpine-reach [--state DIR] migrate --to se|yk-piv|yk-hmac|file
//!                                                   move the key the helper already serves into the
//!                                                   sealer (the plain file removed) or back to the owner-only file
//!                                                   (the envelope moved aside); the EndpointId stays, nothing re-pairs
//! vulpine-reach [--state DIR] custody enrol-piv [--yes]
//!                                                   put a P-256 key in the YubiKey's PIV slot 9d (PIN and
//!                                                   touch policy never; factory management key only; never
//!                                                   overwrites) and record its attestation; without --yes it prints
//!                                                   the steps and touches nothing
//! vulpine-reach [--state DIR] custody doctor [--without KEY]
//!                                                   read the card's 9d slot and the envelope (labels only);
//!                                                   --without names the devices that taking KEY out of [reach]
//!                                                   attest_keys would lock out (exit 1 when there is one)
//! vulpine-reach custody attest [--print-key]        slot 9d signs the pairing statement on stdin (hex);
//!                                                   --print-key prints its public key for [reach] attest_keys
//! vulpine-reach [--state DIR] pair INVITATION|- [--attest-with PROGRAM]
//!                                                   client side: pair with a gateway (`-` reads stdin); PROGRAM (an
//!                                                   absolute path, or builtin:piv for the YubiKey's slot 9d) signs
//!                                                   the pairing with this device's hardware key
//! vulpine-reach [--state DIR] pair - --json         the connect screens' pairing: one JSON line (label, route,
//!                                                   RTT, or the refusal word); never a key, an address or a relay
//! vulpine-reach [--state DIR] forward SERVICE --listen 127.0.0.1:PORT
//!                                                   client side: each local connection to the gateway's SERVICE
//! vulpine-reach [--state DIR] proxy SERVICE         client side: stdin/stdout to the gateway's SERVICE (ssh's
//!                                                   ProxyCommand: `ssh -o ProxyCommand='vulpine-reach proxy ssh' home`)
//! vulpine-reach [--state DIR] brain seal --sealer yk-hmac|yk-piv|se
//!                                                   brain host: seal a FRESH brain key in the brain's own store
//! vulpine-reach [--state DIR] brain migrate --to se|yk-piv|yk-hmac|file
//!                                                   the brain's key, moved like the helper's (kept)
//! vulpine-reach [--state DIR] brain pair INVITATION|- [--attest-with PROGRAM]
//!                                                   pair the brain's key with a gateway's `--role brain` invitation
//!                                                   (attested: a brain row needs it); pins that gateway
//! vulpine-reach [--state DIR] brain serve           serve vulpine/brain/1 to the pinned gateway alone, one
//!                                                   `[reach] brain_command` per session (only when enabled)
//! vulpine-reach brain dial --link 127.0.0.1:PORT [-- ARGS...]
//!                                                   the gateway's shim in place of `pi` ([brain] reach_link):
//!                                                   one launch line, then stdio over the helper's loopback link
//! vulpine-reach [--state DIR] signer pair INVITATION|- [--attest-with PROGRAM]
//!                                                   pair this machine's agent-signer key (its own store,
//!                                                   `<state>/reach-signer/`) with a `--role agent-signer` invitation
//! vulpine-reach [--state DIR] delegate --service S [--ttl SECONDS]
//!                                                   mint a fresh agent key and a delegation signed by the
//!                                                   agent-signer key (S: ws, relay, quic:SERVICE or tcp:SERVICE;
//!                                                   300 s by default, 3600 at most), present it, and carry stdin and
//!                                                   stdout over that ONE connection; the key dies with it
//! vulpine-reach [--state DIR] mcp --kind KIND [--label NAME] [--framing len32|ndjson]
//!                                                   an agent host's MCP server (stdio): one
//!                                                   vulpine/mcp/1 session per run on a delegated key the signer
//!                                                   presents (op 3), rolled over to a new key before its live cap;
//!                                                   newline JSON-RPC piped to the gateway's MCP connector; an
//!                                                   unreachable gateway answered per request (KIND: claude-code,
//!                                                   codex, pi, grok, hermes, other)
//! vulpine-reach [--state DIR] local pair --label NAME
//!                                                   on the gateway's host: pair this host's local client key
//!                                                   (`<state>/reach-local/`) with no network: mint a one-use client
//!                                                   invitation in the helper's store and redeem it over the socket
//! vulpine-reach [--state DIR] local pair INVITATION|-
//!                                                   redeem an `invite` invitation over the same-host socket
//! vulpine-reach [--state DIR] open TARGET           client side: stdin/stdout over one stream to the paired gateway
//!                                                   (TARGET: ws, relay, quic:SERVICE or tcp:SERVICE), with
//!                                                   `reach_path` lines on stderr
//! vulpine-reach [--state DIR] hold                  client side: own this folder's key and its endpoint, and serve
//!                                                   streams to every `open` (`[reach] hold`).
//!                                                   The first `open` starts it; it ends after a minute idle
//! vulpine-reach [--state DIR] probe [--json]        client side: one `ws` stream asked of this folder's holder and
//!                                                   ended at once: whether the way to the
//!                                                   gateway's port is open, by which path and how fast
//! vulpine-reach [--state DIR] route last|keep WORD|forget   client side: the route that won last on this network
//!                                                   (a client that does not link the library asks it)
//! vulpine-reach [--state DIR] voice relay           client side: stdin/stdout are ONE loopback WebSocket session
//!                                                   to the gateway's ws port, carried on vulpine/voice/1 (Opus, the
//!                                                   jitter buffer, the media-stream fallback), else on vulpine/ws/1;
//!                                                   a relay `[reach] voice_command` names it
//! vulpine-reach [--state DIR] blobs share DIR --label NAME
//!                                                   on the gateway's host: the running helper (blobs = true)
//!                                                   copies one pack into its store; the ticket goes to stdout once
//! vulpine-reach [--state DIR] blobs share --preset models [--root DIR] [--requires LEVEL] [--label NAME]
//!                                                   [--vulpine PATH]
//!                                                   on the gateway's host: share the models root, only the files
//!                                                   `vulpine models list` names that are on disk at their pinned size
//! vulpine-reach [--state DIR] blobs fetch TICKET|- --into DIR [--progress-json]
//!                                                   client side (a row granted `blobs`): fetch, verify, export,
//!                                                   resume a cut transfer, and write DIR.blobs-receipt.json;
//!                                                   --progress-json adds JSON progress lines on stderr
//! vulpine-reach [--state DIR] local open TARGET     stdin/stdout over one stream to the same-host helper (TARGET:
//!                                                   ws, relay, quic:SERVICE or tcp:SERVICE); a relay `command` route
//!                                                   can name it (only when [reach] enabled and same_host are true)
//! vulpine-reach [--state DIR] lan-probe [--agent] [--to IP:PORT] [--hold SECONDS] [--json] [--result FILE]
//!                                                   may this signed binary send to the LAN (macOS Local Network)?
//! vulpine-reach [--state DIR] lan-echo serve --port P [--for SECONDS] [--as-agent] [--json] [--result FILE]
//! vulpine-reach [--state DIR] lan-echo ping IP:PORT [--count N] [--wait-ms MS] [--as-agent] [--json]
//!                                [--result FILE]
//!                                                   does plain UDP pass between two machines on port P, each way?
//! vulpine-reach --help | --version                  one verb a line, with where the config and the state are;
//!                                                   opens no store
//! vulpine-reach --path-log VERB ...                 log iroh's path and hole-punching events (redacted) to
//!                                                   stderr; VULPINE_REACH_PATH_LOG=1|FILE does the same (the helper)
//! ```
//!
//! The brain is a mode of this binary rather than a sibling binary: it shares the store, the custody seam and pairing
//! code, and one signed binary is one macOS permission grant for the YubiKey. Its state is its own
//! folder, `<state root>/reach-brain/`, so the brain's key is never the helper's. The agent-signer key is likewise its
//! own folder, `<state root>/reach-signer/` (one key per role), with a plain key file like a client's.
//!
//! State lives in `<state root>/reach/` (see `reach_helper::settings`). Nothing is logged but labels and counts: never
//! a key, an EndpointId, an address or an invitation. Exit codes: 0 done, 1 refused or not found, 2 usage or config,
//! 69 `brain dial` could not reach the brain, 75 `serve` stops to be started again on its own relay,
//! 78 when the helper's sealed key cannot be had: not sealed, a plain key beside it, or the sealer absent (the YubiKey
//! pulled); `serve` never falls back to a plain file.

use std::path::PathBuf;
use std::process::ExitCode;

use reach_helper::brain::brain_store;
use reach_helper::delegate::DEFAULT_TTL_SECS;
use reach_helper::pairing::Store;
use reach_helper::settings::{config_path, state_root, HelperSettings};

const USAGE: &str = "usage: vulpine-reach [--state DIR] serve | invite --label NAME [--role client|brain|agent-signer] [--grant G]... [--may-delegate D]... | paired [--json|--downgrade [--yes]] | wake-sign | came FROM TO | nearby [--json] | door pins | door invite --label NAME [--passkey [--verify]] [--page URL] | door link [--page URL] | door relay pair INVITATION|- [--attest-with PROGRAM] | door relay serve | presence [--json] | beacon | revoke LABEL | seal --sealer yk-hmac|yk-piv|se | migrate --to se|yk-piv|yk-hmac|file | custody enrol-piv [--yes] | custody doctor [--without KEY] | custody attest [--print-key] | pair INVITATION|- [--attest-with PROGRAM] | pair - --json | forward SERVICE --listen 127.0.0.1:PORT | proxy SERVICE | brain seal --sealer yk-hmac|yk-piv|se | brain migrate --to se|yk-piv|yk-hmac|file | brain pair INVITATION|- [--attest-with PROGRAM] | brain serve | brain dial --link 127.0.0.1:PORT [-- ARGS...] | signer pair INVITATION|- [--attest-with PROGRAM] | delegate --service S [--ttl SECONDS] | mcp --kind KIND [--label NAME] [--framing len32|ndjson] | local pair --label NAME | local pair INVITATION|- | local open TARGET | open TARGET | hold | probe [--json] | route last|keep WORD|forget | forwarders [--json] | hop pair INVITATION|- [--attest-with PROGRAM] | hop serve | voice relay | blobs share DIR --label NAME | blobs share --preset models [--root DIR] [--requires LEVEL] [--label NAME] [--vulpine PATH] | blobs fetch TICKET|- --into DIR [--progress-json] | lan-probe [--agent] [--to IP:PORT] [--hold SECONDS] [--json] [--result FILE] | lan-echo serve --port P [--for SECONDS] [--as-agent] [--json] [--result FILE] | lan-echo ping IP:PORT [--count N] [--wait-ms MS] [--as-agent] [--json] [--result FILE]; any verb takes --path-log";

// A crate root resolves `mod` beside itself; the file sits in a folder cargo does not read as another binary.
#[path = "vulpine_reach/allowlist_cli.rs"]
mod allowlist_cli;
#[path = "vulpine_reach/brain_cli.rs"]
mod brain_cli;
#[path = "vulpine_reach/client_cli.rs"]
mod client_cli;
#[path = "vulpine_reach/custody_cli.rs"]
mod custody_cli;
// `blobs share|fetch` need the `blobs` feature (on by default); a build without it refuses the verb.
#[cfg(feature = "blobs")]
#[path = "vulpine_reach/blobs_cli.rs"]
mod blobs_cli;
#[path = "vulpine_reach/delegate_cli.rs"]
mod delegate_cli;
#[path = "vulpine_reach/help_cli.rs"]
mod help_cli;
#[path = "vulpine_reach/hold_cli.rs"]
mod hold_cli;
#[path = "vulpine_reach/hop_cli.rs"]
mod hop_cli;
#[path = "vulpine_reach/invite_cli.rs"]
mod invite_cli;
#[path = "vulpine_reach/lan_cli.rs"]
mod lan_cli;
#[path = "vulpine_reach/lan_echo_cli.rs"]
mod lan_echo_cli;
use invite_cli::{helper_public_id, invite, invite_args};
#[path = "vulpine_reach/came_cli.rs"]
mod came_cli;
#[path = "vulpine_reach/door_cli.rs"]
mod door_cli;
#[path = "vulpine_reach/door_relay_cli.rs"]
mod door_relay_cli;
#[path = "vulpine_reach/local_cli.rs"]
mod local_cli;
#[path = "vulpine_reach/mcp_cli.rs"]
mod mcp_cli;
#[path = "vulpine_reach/nearby_cli.rs"]
mod nearby_cli;
#[path = "vulpine_reach/open_cli.rs"]
mod open_cli;
#[path = "vulpine_reach/paired_cli.rs"]
mod paired_cli;
#[path = "vulpine_reach/route_cli.rs"]
mod route_cli;
#[path = "vulpine_reach/serve_cli.rs"]
mod serve_cli;
#[path = "vulpine_reach/voice_cli.rs"]
mod voice_cli;
#[path = "vulpine_reach/wake_cli.rs"]
mod wake_cli;
// The verbs the dispatch below names, and the client helpers the children reach as `super::`.
use brain_cli::{brain_dial, brain_pair, brain_serve};
use client_cli::{client_endpoint, client_route, forward_cli, pair_cli, pair_with_key, proxy_cli};
use custody_cli::seal;
use delegate_cli::delegate_cli;
use paired_cli::{downgrade, paired, presence_cli, revoke};
use serve_cli::{beacon, serve};

/// The agent-signer key's own folder under the state root (one key per role).
const SIGNER_DIR: &str = "reach-signer";

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

fn home() -> PathBuf {
    env("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn fail(code: u8, message: impl std::fmt::Display) -> ExitCode {
    eprintln!("vulpine-reach: {message}");
    ExitCode::from(code)
}

fn settings() -> Result<HelperSettings, String> {
    let path = config_path(&home(), env);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(format!("{}: {err}", path.display())),
    };
    let mut settings = HelperSettings::parse(&text)?;
    // Every later bind in this process offers the key exchange `[reach] pq` names.
    reach_helper::pq::set_policy(settings.pq);
    // The Admin config overlay's `reach.enabled` wins over the config
    // file's; an unreadable overlay keeps the file's value. One line per process when there is something to say.
    let (_, note) = reach_helper::settings_overlay::apply_from_home(&mut settings, &home());
    static SAID: std::sync::Once = std::sync::Once::new();
    if let Some(note) = note {
        SAID.call_once(|| eprintln!("vulpine-reach: {note}"));
    }
    Ok(settings)
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    // The library reads reach's own names unless told; an installed gateway keeps vulpine's.
    if let Err(now) = reach_helper::names::set(reach_helper::vulpine_names::VULPINE_NAMES) {
        return fail(
            2,
            format!("the reach names were fixed before main set vulpine's: {now:?}"),
        );
    }
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // `--path-log` anywhere, or VULPINE_REACH_PATH_LOG, logs iroh's path events (redacted) for this run.
    let flag = args.iter().any(|a| a == "--path-log");
    args.retain(|a| a != "--path-log");
    if let Some(sink) = reach_helper::path_log::sink_from(
        flag,
        env(reach_helper::vulpine_names::PATH_LOG_ENV).as_deref(),
    ) {
        if let Err(err) = reach_helper::path_log::install(&sink) {
            return fail(2, err);
        }
    }
    let code = run(args).await;
    if let Some(summary) = reach_helper::path_log::summary() {
        eprintln!("vulpine-reach: {summary}");
    }
    code
}

async fn run(mut args: Vec<String>) -> ExitCode {
    let mut state = None;
    if args.first().map(String::as_str) == Some("--state") {
        if args.len() < 2 {
            return fail(2, USAGE);
        }
        state = Some(PathBuf::from(args.remove(1)));
        args.remove(0);
    }
    let root = state.unwrap_or_else(|| state_root(&home(), env));
    let first = args.first().map(String::as_str);
    if let Some(code) = help_cli::answer(first, &config_path(&home(), env), &root) {
        return code;
    }
    if args.first().map(String::as_str) == Some("brain")
        && args.get(1).map(String::as_str) == Some("dial")
    {
        // The gateway's shim touches no store, no key and no config.
        return brain_dial(&args[2..]);
    }
    if args.first().map(String::as_str) == Some("lan-probe") {
        return lan_cli::lan_probe(&root, &args[1..]);
    }
    if args.first().map(String::as_str) == Some("lan-echo") {
        return lan_echo_cli::lan_echo(&root, &args[1..]);
    }
    if args.first().map(String::as_str) == Some("brain") {
        // The brain's own store, never the helper's.
        let store = match brain_store(&root) {
            Ok(store) => store,
            Err(err) => return fail(2, err),
        };
        let words: Vec<&str> = args[1..].iter().map(String::as_str).collect();
        return match words.as_slice() {
            ["serve"] => brain_serve(&store).await,
            ["seal", "--sealer", word] => seal(&store, word, "the brain must pair again"),
            ["migrate", "--to", to] => custody_cli::migrate(&store, to),
            ["pair", invitation] => brain_pair(&store, invitation, None).await,
            ["pair", invitation, "--attest-with", program] => {
                brain_pair(&store, invitation, Some(program)).await
            }
            _ => fail(2, USAGE),
        };
    }
    if args.first().map(String::as_str) == Some("local") {
        // The same-host client's own store (`reach-local/`), never the helper's key.
        let words: Vec<&str> = args[1..].iter().map(String::as_str).collect();
        return match words.as_slice() {
            ["pair", "--label", label] => local_cli::local_pair_here(&root, label).await,
            ["pair", invitation] => local_cli::local_pair(&root, invitation).await,
            ["open", target] => local_cli::local_open(&root, target).await,
            _ => fail(2, USAGE),
        };
    }
    if matches!(
        args.first().map(String::as_str),
        Some("signer" | "delegate" | "mcp")
    ) {
        // The agent-signer's own store, never the client's or the helper's.
        let store = match Store::open_dir(root.join(SIGNER_DIR)) {
            Ok(store) => store,
            Err(err) => return fail(2, err),
        };
        let words: Vec<&str> = args.iter().map(String::as_str).collect();
        return match words.as_slice() {
            ["signer", "pair", invitation] => pair_cli(&store, invitation, None).await,
            ["signer", "pair", invitation, "--attest-with", program] => {
                pair_cli(&store, invitation, Some(program)).await
            }
            ["mcp", rest @ ..] => mcp_cli::mcp(&store, rest).await,
            ["delegate", "--service", service] => {
                delegate_cli(&store, service, &DEFAULT_TTL_SECS.to_string()).await
            }
            ["delegate", "--service", service, "--ttl", ttl]
            | ["delegate", "--ttl", ttl, "--service", service] => {
                delegate_cli(&store, service, ttl).await
            }
            _ => fail(2, USAGE),
        };
    }
    if args.len() >= 2 && args[0] == "door" && args[1] == "relay" {
        // The relay's own store (`reach-door-relay/`), never the client's key.
        let store = match Store::open_dir(root.join(door_relay_cli::RELAY_DIR)) {
            Ok(store) => store,
            Err(err) => return fail(2, err),
        };
        let words: Vec<&str> = args[2..].iter().map(String::as_str).collect();
        return match words.as_slice() {
            ["serve"] => door_relay_cli::serve(store.dir()).await,
            ["pair", invitation] => pair_cli(&store, invitation, None).await,
            ["pair", invitation, "--attest-with", program] => {
                pair_cli(&store, invitation, Some(program)).await
            }
            _ => fail(2, USAGE),
        };
    }
    if args.first().map(String::as_str) == Some("hop") {
        // The forwarder's own store (`reach-hop/`), never the client's key.
        let store = match Store::open_dir(root.join(hop_cli::HOP_DIR)) {
            Ok(store) => store,
            Err(err) => return fail(2, err),
        };
        let words: Vec<&str> = args[1..].iter().map(String::as_str).collect();
        return match words.as_slice() {
            ["serve"] => hop_cli::hop_serve(&store).await,
            ["pair", invitation] => pair_cli(&store, invitation, None).await,
            ["pair", invitation, "--attest-with", program] => {
                pair_cli(&store, invitation, Some(program)).await
            }
            _ => fail(2, USAGE),
        };
    }
    let store = match Store::open(&root) {
        Ok(store) => store,
        Err(err) => return fail(2, err),
    };
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["serve"] => serve(store).await,
        ["forwarders"] => hop_cli::forwarders(&store, false).await,
        ["forwarders", "--json"] => hop_cli::forwarders(&store, true).await,
        ["invite", rest @ ..] => match invite_args(rest) {
            Ok(args) => invite(&store, &args).await,
            Err(err) => fail(2, err),
        },
        ["paired"] => paired(&store, false).await,
        ["paired", "--json"] => paired(&store, true).await,
        ["paired", "--downgrade"] => downgrade(&store, false),
        ["paired", "--downgrade", "--yes"] => downgrade(&store, true),
        ["presence"] => presence_cli(&store, false),
        ["presence", "--json"] => presence_cli(&store, true),
        ["beacon"] => beacon(&store).await,
        ["wake-sign"] => wake_cli::wake_sign(&store).await,
        ["came", from, to] => came_cli::came(&store, from, to).await,
        ["door", "pins"] => door_cli::pins(&store).await,
        ["door", "invite", "--label", label] => {
            door_cli::link(&store, Some(label), None, None).await
        }
        ["door", "invite", "--label", label, "--page", page] => {
            door_cli::link(&store, Some(label), Some(page), None).await
        }
        // The invitation is for a passkey; `--verify` asks for user verification at each connect.
        ["door", "invite", "--label", label, "--passkey"] => {
            door_cli::link(&store, Some(label), None, Some(false)).await
        }
        ["door", "invite", "--label", label, "--passkey", "--verify"] => {
            door_cli::link(&store, Some(label), None, Some(true)).await
        }
        ["door", "invite", "--label", label, "--passkey", "--page", page] => {
            door_cli::link(&store, Some(label), Some(page), Some(false)).await
        }
        ["door", "invite", "--label", label, "--passkey", "--verify", "--page", page] => {
            door_cli::link(&store, Some(label), Some(page), Some(true)).await
        }
        ["door", "link"] => door_cli::link(&store, None, None, None).await,
        ["door", "link", "--page", page] => door_cli::link(&store, None, Some(page), None).await,
        ["nearby"] => nearby_cli::nearby(&store, false).await,
        ["nearby", "--json"] => nearby_cli::nearby(&store, true).await,
        ["revoke", label] => revoke(&store, label).await,
        ["seal", "--sealer", word] => {
            seal(&store, word, "every client and the brain must pair again")
        }
        ["migrate", "--to", to] => custody_cli::migrate(&store, to),
        ["custody", rest @ ..] => custody_cli::custody(&store, rest),
        ["pair", "-", "--json"] => client_cli::pair_json(&store).await,
        ["pair", invitation] => pair_cli(&store, invitation, None).await,
        ["pair", invitation, "--attest-with", program] => {
            pair_cli(&store, invitation, Some(program)).await
        }
        ["forward", service, "--listen", listen] => forward_cli(&store, service, listen).await,
        ["proxy", service] => proxy_cli(&store, service).await,
        ["open", target] => open_cli::open_cli(&store, target).await,
        ["route", rest @ ..] => route_cli::route(&store, rest),
        ["hold"] => hold_cli::hold(&store).await,
        ["probe"] => hold_cli::probe(&store, false).await,
        ["probe", "--json"] => hold_cli::probe(&store, true).await,
        ["voice", "relay"] => voice_cli::voice_relay(&store).await,
        #[cfg(feature = "blobs")]
        ["blobs", rest @ ..] => blobs_cli::blobs(&store, rest).await,
        #[cfg(not(feature = "blobs"))]
        ["blobs", ..] => fail(
            1,
            "blobs: this vulpine-reach was built without the `blobs` feature (cargo --features blobs)",
        ),
        _ => fail(2, USAGE),
    }
}
