//! One brain turn the way
//! the gateway takes it under `[brain] reach_link`, on loopback: the shim (`vulpine-reach brain dial`, the binary the
//! gateway spawns in place of `pi`) -> the helper's loopback `helper_brain` link -> `vulpine/brain/1` -> the brain
//! endpoint (its own sealed key, paired with an attested `--role brain` invitation) -> a stand-in pi.
//!
//! The stand-in pi is a shell script under the crate's short relative `.t` folder: it prints one JSON line naming its
//! argv, its cwd and two environment names, then is `/bin/cat` (a Pi RPC line comes back unchanged). Nothing leaves
//! the machine: iroh's local test relay on loopback. No YubiKey: an in-memory sealer.
//!
//! The timing read is `brain_link_round_trip_timing` (ignored by default; run it with
//! `-- --ignored --nocapture`): a Pi RPC line's round trip through a direct `/bin/cat` child against the same through
//! the whole chain, and the session open (spawn to first echo) of each.

use std::any::Any;
use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use iroh::tls::CaTlsConfig;
use iroh::{RelayMap, SecretKey};
use reach_helper::attest::AttestPolicy;
use reach_helper::brain::{brain_key, brain_store, BrainCommand, BrainEndpoint};
use reach_helper::brain_launch::LaunchMode;
use reach_helper::custody::{CustodyError, Sealer, Secret};
use reach_helper::helper::{pair_attested, Helper, Targets};
use reach_helper::pairing::{now_secs, Grants, Invitation, Role, Store};
use reach_helper::settings::KeyCustody;
use reach_helper::{bind_with_key, EndpointPlan};
use tokio::net::TcpListener;

mod support;
use support::SoftAttester;

const LINE: &str = "{\"type\":\"prompt\",\"message\":\"hello\"}";
const BIN: &str = env!("CARGO_BIN_EXE_vulpine-reach");

fn scratch(name: &str) -> PathBuf {
    // The brain endpoint runs in this process: it reads the launch line's environment under vulpine's names, as the
    // `vulpine-reach` binary does. Every test starts here, before anything reads the names.
    reach_helper::names::set(reach_helper::vulpine_names::VULPINE_NAMES)
        .expect("vulpine's names before any read");
    reach_helper::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("bl{}-{n}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::canonicalize(&dir).unwrap()
}

struct FakeSealer([u8; 32]);

impl Sealer for FakeSealer {
    fn word(&self) -> &'static str {
        "fake"
    }

    fn enroll(&self) -> Result<(Vec<u8>, Secret), CustodyError> {
        let challenge = SecretKey::generate().public().as_bytes().to_vec();
        let secret = self.recover(&challenge)?;
        Ok((challenge, secret))
    }

    fn recover(&self, reference: &[u8]) -> Result<Secret, CustodyError> {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &self.0);
        Ok(Secret::new(
            ring::hmac::sign(&key, reference).as_ref().to_vec(),
        ))
    }
}

/// The stand-in pi: one line naming argv, cwd, `VULPINE_LOADOUT` and `STANDIN_SECRET` (never allowlisted), then cat.
fn stand_in_pi(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("pi");
    std::fs::write(
        &path,
        "#!/bin/sh\nprintf '{\"argv\":\"%s\",\"cwd\":\"%s\",\"loadout\":\"%s\",\"secret\":\"%s\"}\\n' \
         \"$*\" \"$(pwd -P)\" \"${VULPINE_LOADOUT:-none}\" \"${STANDIN_SECRET:-none}\"\nexec /bin/cat\n",
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn plan(relays: &RelayMap, relay_only: bool) -> EndpointPlan {
    EndpointPlan {
        relays: relays.clone(),
        ca: CaTlsConfig::insecure_skip_verify(),
        relay_only,
        alpns: Vec::new(),
    }
}

/// The gateway's helper with its brain link on a loopback port, and a brain host paired with it as `brain host`.
struct Rig {
    _relay: Box<dyn Any + Send>,
    helper: Helper,
    link: SocketAddr,
    brain: BrainEndpoint,
}

impl Rig {
    async fn new(name: &str, command: BrainCommand, relay_only: bool) -> Rig {
        let (relays, _url, relay) = iroh::test_utils::run_relay_server().await.unwrap();
        let root = scratch(name);
        let store = Store::open(&root).unwrap();
        let key = store.secret_key().unwrap();
        let helper = Helper::spawn_with(
            store.clone(),
            key,
            plan(&relays, relay_only),
            Targets::default(),
            AttestPolicy::unpinned(),
        )
        .await
        .unwrap();
        helper.endpoint().online().await;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let link = listener.local_addr().unwrap();
        let _link = helper.serve_brain(listener);

        let brain_store = brain_store(&root).unwrap();
        let sealer = FakeSealer([9; 32]);
        brain_store.seal_fresh(&sealer).unwrap();
        let brain_secret = brain_key(&brain_store, KeyCustody::Sealed, &sealer).unwrap();
        assert_ne!(
            brain_secret.public(),
            helper.endpoint().id(),
            "the brain's own key is not the gateway helper's"
        );
        let pairing = bind_with_key(plan(&relays, true), brain_secret.clone())
            .await
            .unwrap();
        pairing.online().await;
        let invitation = Invitation {
            token: store
                .mint_as(
                    "brain host",
                    Role::Brain,
                    Grants::for_role(Role::Brain),
                    now_secs(),
                )
                .unwrap(),
            gateway: helper.dial_addr(),
        };
        let paired = pair_attested(
            &pairing,
            &brain_store,
            &invitation,
            Some(&SoftAttester::new()),
        )
        .await;
        assert_eq!(paired.unwrap(), "brain host");
        pairing.close().await;
        let (_label, gateway) = brain_store.gateway().unwrap().unwrap();
        let brain =
            BrainEndpoint::spawn(brain_secret, gateway.id, plan(&relays, relay_only), command)
                .await
                .unwrap();
        brain.endpoint().online().await;
        Rig {
            _relay: Box::new(relay),
            helper,
            link,
            brain,
        }
    }

    async fn shutdown(self) {
        self.brain.shutdown().await;
        self.helper.shutdown().await;
    }
}

/// A brain process as the gateway holds one: its stdin, its stdout read line by line.
struct Session {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Session {
    fn spawn(mut command: Command) -> Session {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Session {
            child,
            stdin,
            stdout,
        }
    }

    /// The shim, spawned as the gateway spawns it: `brain dial --link LINK -- ARGS...`, in `cwd`, with two names set.
    fn shim(link: SocketAddr, cwd: &Path, args: &[&str]) -> Session {
        let mut command = Command::new(BIN);
        command
            .args(["brain", "dial", "--link", &link.to_string(), "--"])
            .args(args)
            .current_dir(cwd)
            .env("HOME", cwd)
            .env("VULPINE_LOADOUT", "voice")
            .env("STANDIN_SECRET", "leaked");
        Session::spawn(command)
    }

    fn line(&mut self) -> String {
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        line
    }

    fn round_trip(&mut self) -> Duration {
        let at = Instant::now();
        writeln!(self.stdin, "{LINE}").unwrap();
        self.stdin.flush().unwrap();
        let back = self.line();
        let took = at.elapsed();
        assert_eq!(back.trim_end(), LINE);
        took
    }

    /// Close stdin (pi's shutdown) and wait for the process to exit on its own.
    fn finish(self) -> std::process::ExitStatus {
        let Session {
            mut child, stdin, ..
        } = self;
        drop(stdin);
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "the shim exits at stdin's end");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// The JSON first line the stand-in printed.
fn first_line(session: &mut Session) -> serde_json::Value {
    serde_json::from_str(&session.line()).unwrap()
}

/// A loopback turn: the gateway's pi arguments, cwd and `VULPINE_*` names reach the brain under
/// `brain_launch = "gateway"`, an unlisted name does not, and a Pi RPC line goes and comes back through the chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_turn_through_the_shim_the_link_and_the_brains_own_key() {
    let dir = scratch("turn");
    let command = BrainCommand {
        program: stand_in_pi(&dir),
        args: Vec::new(),
        launch: LaunchMode::Gateway,
    };
    let rig = Rig::new("turn", command, true).await;
    let link = rig.link;
    let workspace = dir.clone();
    let (said, status) = tokio::task::spawn_blocking(move || {
        let mut session = Session::shim(link, &workspace, &["--mode", "rpc", "--model", "m"]);
        let said = first_line(&mut session);
        session.round_trip();
        session.round_trip();
        (said, session.finish())
    })
    .await
    .unwrap();
    assert_eq!(said["argv"], "--mode rpc --model m");
    assert_eq!(said["cwd"], dir.display().to_string());
    assert_eq!(said["loadout"], "voice");
    assert_eq!(said["secret"], "none", "only VULPINE_* names cross");
    assert!(status.success(), "{status:?}");
    assert_eq!(rig.brain.sessions(), 1);
    rig.shutdown().await;
}

/// `brain_launch = "fixed"` (the default): the launch line is dropped; the brain runs its own `brain_args` alone, in
/// its own cwd, and the turn still goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fixed_brain_drops_the_gateways_launch() {
    let dir = scratch("fixed");
    let command = BrainCommand {
        program: stand_in_pi(&dir),
        args: vec!["--mode".into(), "rpc".into()],
        launch: LaunchMode::Fixed,
    };
    let rig = Rig::new("fixed", command, true).await;
    let link = rig.link;
    let workspace = dir.clone();
    let (said, status) = tokio::task::spawn_blocking(move || {
        let mut session = Session::shim(link, &workspace, &["--model", "gateway-picked"]);
        let said = first_line(&mut session);
        session.round_trip();
        (said, session.finish())
    })
    .await
    .unwrap();
    assert_eq!(said["argv"], "--mode rpc");
    assert_eq!(said["loadout"], "none");
    assert_ne!(said["cwd"], dir.display().to_string());
    assert!(status.success(), "{status:?}");
    rig.shutdown().await;
}

/// No helper link on the port: the shim exits 69 at once with its line on stderr (the gateway's close report reads
/// it), and a link outside loopback is refused as usage.
#[test]
fn the_shim_without_a_link_exits_69_and_refuses_a_lan_address() {
    let spare = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = spare.local_addr().unwrap().port();
    drop(spare);
    let out = Command::new(BIN)
        .args(["brain", "dial", "--link", &format!("127.0.0.1:{port}")])
        .env("HOME", ".t")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(69));
    assert!(String::from_utf8_lossy(&out.stderr).contains("brain link"));
    let out = Command::new(BIN)
        .args(["brain", "dial", "--link", "192.0.2.2:8790"])
        .env("HOME", ".t")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let out = Command::new(BIN)
        .args(["brain", "dial", "--link"])
        .env("HOME", ".t")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

fn summary(label: &str, mut samples: Vec<Duration>) {
    samples.sort();
    let us = |d: Duration| d.as_micros();
    let pick = |q: f64| samples[((samples.len() - 1) as f64 * q).round() as usize];
    println!(
        "{label}: n={} p50={}us p95={}us max={}us",
        samples.len(),
        us(pick(0.50)),
        us(pick(0.95)),
        us(*samples.last().unwrap())
    );
}

/// A timing read: one line's round trip and the session open, direct `/bin/cat` against the chain
/// (relay-only through the loopback test relay, and with direct paths allowed).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "timing read; run with --ignored --nocapture"]
async fn brain_link_round_trip_timing() {
    const OPENS: usize = 10;
    const TRIPS: usize = 200;
    let direct = tokio::task::spawn_blocking(|| {
        let mut opens = Vec::new();
        let mut trips = Vec::new();
        for _ in 0..OPENS {
            let at = Instant::now();
            let mut session = Session::spawn(Command::new("/bin/cat"));
            session.round_trip();
            opens.push(at.elapsed());
            for _ in 0..TRIPS / OPENS {
                trips.push(session.round_trip());
            }
            session.finish();
        }
        (opens, trips)
    })
    .await
    .unwrap();
    summary("direct cat: open", direct.0);
    summary("direct cat: line round trip", direct.1);
    for relay_only in [true, false] {
        let dir = scratch("timing");
        let command = BrainCommand {
            program: PathBuf::from("/bin/cat"),
            args: Vec::new(),
            launch: LaunchMode::Gateway,
        };
        let rig = Rig::new("timing", command, relay_only).await;
        let link = rig.link;
        let chain = tokio::task::spawn_blocking(move || {
            let mut opens = Vec::new();
            let mut trips = Vec::new();
            for _ in 0..OPENS {
                let at = Instant::now();
                let mut session = Session::shim(link, &dir, &[]);
                session.round_trip();
                opens.push(at.elapsed());
                for _ in 0..TRIPS / OPENS {
                    trips.push(session.round_trip());
                }
                session.finish();
            }
            (opens, trips)
        })
        .await
        .unwrap();
        let route = if relay_only {
            "relay-only"
        } else {
            "direct allowed"
        };
        summary(&format!("chain ({route}): open"), chain.0);
        summary(&format!("chain ({route}): line round trip"), chain.1);
        rig.shutdown().await;
    }
}
