//! `vulpine-door-relay`, the built binary, against a stand-in gateway.
//!
//! This crate names nothing of the repository but `reach_core`, so the gateway here is a stand-in made of iroh
//! alone: it answers `vulpine/pair/1` with a fixed line and speaks `vulpine/door/1` with this crate's own session
//! code, sending every packet back reversed. The real helper's side is tested in `cli`
//! (`tests/door_relay.rs`, `tests/door_relay_cli.rs`), where the relay runs as a library and under `vulpine-reach`.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::tls::CaTlsConfig;
use iroh::{RelayMap, SecretKey};
use reach_core::alpn::PAIR_ALPN;
use reach_core::attest::{statement, Signed};
use reach_core::door_relay::{Frame, Kind};
use reach_core::hex::hex;
use reach_core::PeerId;
use reach_door_relay::leg::{Leg, Reader};
use reach_door_relay::store::Store;
use reach_door_relay::{Plan, DOOR_ALPN};

const TOKEN: [u8; 32] = [0x5a; 32];

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(".t").join(format!("bin{}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

fn relay(args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vulpine-door-relay"));
    cmd.args(args).env_remove("VULPINE_DOOR_RELAY_DIR");
    cmd
}

fn words(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// What the stand-in heard.
#[derive(Default)]
struct Heard {
    /// Each pairing request's bytes.
    pairs: Vec<Vec<u8>>,
    /// Each flow opened, and each packet carried to the gateway.
    opened: Vec<(u32, Kind)>,
    packets: Vec<(u32, Vec<u8>)>,
}

#[derive(Debug, Clone)]
struct PairStandIn {
    answer: &'static str,
    heard: Arc<Mutex<Heard>>,
}

impl std::fmt::Debug for Heard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Heard(..)")
    }
}

impl ProtocolHandler for PairStandIn {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let Ok((mut send, mut recv)) = conn.accept_bi().await else {
            return Ok(());
        };
        let Ok(bytes) = recv.read_to_end(1024).await else {
            return Ok(());
        };
        self.heard.lock().unwrap().pairs.push(bytes);
        let _sent = send.write_all(self.answer.as_bytes()).await;
        let _done = send.finish();
        conn.closed().await;
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct DoorStandIn {
    heard: Arc<Mutex<Heard>>,
}

impl ProtocolHandler for DoorStandIn {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let Ok((send, recv)) = conn.accept_bi().await else {
            return Ok(());
        };
        let leg = Leg::new(conn.clone(), send);
        let mut reader = Reader::new(conn, recv);
        while let Some(frame) = reader.next().await {
            match frame {
                Frame::Open { flow, kind } => self.heard.lock().unwrap().opened.push((flow, kind)),
                // As a helper from before `admitted` does: a packet of a flow that was never opened is lost.
                Frame::Packet { flow, .. }
                    if !self
                        .heard
                        .lock()
                        .unwrap()
                        .opened
                        .iter()
                        .any(|(open, _)| *open == flow) => {}
                Frame::Packet { flow, bytes } => {
                    self.heard
                        .lock()
                        .unwrap()
                        .packets
                        .push((flow, bytes.clone()));
                    let back: Vec<u8> = bytes.into_iter().rev().collect();
                    leg.carry(flow, &back).await;
                }
                Frame::Gone { .. } | Frame::Admitted { .. } => {}
            }
        }
        Ok(())
    }
}

/// A stand-in gateway on loopback: its router, its key, the invitation that names it, and what it heard.
async fn gateway(answer: &'static str) -> (Router, PeerId, String, Arc<Mutex<Heard>>) {
    let key = SecretKey::generate();
    let id = key.public();
    let plan = Plan {
        relays: RelayMap::empty(),
        ca: CaTlsConfig::default(),
        relay_only: false,
    };
    let endpoint = reach_door_relay::bind(plan, key).await.unwrap();
    let port = endpoint
        .bound_sockets()
        .into_iter()
        .find(SocketAddr::is_ipv4)
        .expect("a loopback socket")
        .port();
    let heard = Arc::new(Mutex::new(Heard::default()));
    let router = Router::builder(endpoint)
        .accept(
            PAIR_ALPN,
            PairStandIn {
                answer,
                heard: heard.clone(),
            },
        )
        .accept(
            DOOR_ALPN,
            DoorStandIn {
                heard: heard.clone(),
            },
        )
        .spawn();
    let invitation = format!("vulpine-reach:2:{}:{id}:127.0.0.1-{port}:", hex(&TOKEN));
    (
        router,
        PeerId::from_bytes(*id.as_bytes()),
        invitation,
        heard,
    )
}

/// A signer program that prints `line`, whatever it is asked: the stand-in for a hardware or cloud key.
fn signer(dir: &Path, name: &str, line: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\ncat >/dev/null\necho '{line}'\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    path.to_str().unwrap().to_string()
}

async fn run(mut cmd: Command) -> Output {
    tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap()
}

fn wait_for(what: &str, deadline: Duration, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < deadline, "waited for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn the_binary_says_what_it_lacks() {
    let dir = scratch("lacks");
    let folder = dir.join("relay");
    let folder = folder.to_str().unwrap();
    let version = relay(&["--version"]).output().unwrap();
    assert_eq!(version.status.code(), Some(0));
    assert!(words(&version).starts_with("vulpine-door-relay "));
    // Asked for, the usage is an answer: stdout, exit 0, and no folder needed or made.
    for ask in ["--help", "-h", "help"] {
        let help = relay(&[ask]).output().unwrap();
        assert_eq!(help.status.code(), Some(0), "{ask}");
        assert!(help.stderr.is_empty(), "{ask}");
        assert!(words(&help).contains("usage: vulpine-door-relay"), "{ask}");
    }
    for bad in [
        vec![],
        vec!["relay"],
        vec!["serve", "--dir"],
        vec!["serve", "--dir", folder, "--doors", "masque"],
        vec!["serve", "--dir", folder, "--webrtc-port", "0"],
        vec!["serve", "--dir", folder, "extra"],
        vec!["pair", "--dir", folder],
    ] {
        let out = relay(&bad).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{bad:?}");
        assert!(words(&out).contains("usage: vulpine-door-relay"), "{bad:?}");
    }
    let unnamed = relay(&["serve"]).output().unwrap();
    assert_eq!(unnamed.status.code(), Some(2));
    assert!(
        words(&unnamed).contains("the relay's folder is not named"),
        "{}",
        words(&unnamed)
    );
    // The folder may be named by the environment instead.
    let unpaired = relay(&["serve"])
        .env("VULPINE_DOOR_RELAY_DIR", folder)
        .output()
        .unwrap();
    assert_eq!(unpaired.status.code(), Some(2));
    assert!(
        words(&unpaired).contains("not paired with a gateway: run `vulpine-door-relay pair -`"),
        "{}",
        words(&unpaired)
    );
    // `id` makes the key on first use and prints its public half, the same each time and the same as the file.
    let id = relay(&["id", "--dir", folder]).output().unwrap();
    assert_eq!(id.status.code(), Some(0), "{}", words(&id));
    let printed = String::from_utf8_lossy(&id.stdout).to_string();
    assert_eq!(printed.trim().len(), 64);
    let again = relay(&["id", "--dir", folder]).output().unwrap();
    assert_eq!(String::from_utf8_lossy(&again.stdout), printed);
    assert_eq!(
        std::fs::read_to_string(Path::new(folder).join("endpoint.id")).unwrap(),
        printed
    );
    assert_eq!(
        relay(&["id", "extra", "--dir", folder])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    let no_invitation = relay(&["pair", "not an invitation", "--dir", folder])
        .output()
        .unwrap();
    assert_eq!(no_invitation.status.code(), Some(2));
    let bare = relay(&["pair", "x", "--attest-with", "signer", "--dir", folder])
        .output()
        .unwrap();
    assert_eq!(bare.status.code(), Some(2));
    assert!(words(&bare).contains("absolute path"), "{}", words(&bare));
}

/// `id --dir` on a folder others can read: a plain refusal, no key written, and the folder as it was.
#[test]
fn the_binary_makes_no_key_in_a_folder_others_can_use() {
    let dir = scratch("open").join("someone-elses");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = relay(&["id", "--dir", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", words(&out));
    assert!(words(&out).contains("it must be 0700"), "{}", words(&out));
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o755);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_binary_pairs_with_its_attestation_and_a_refusal_keeps_nothing() {
    let dir = scratch("pair");
    let folder = dir.join("relay");
    let store = Store::open_dir(folder.clone()).unwrap();
    let relay_id = PeerId::from_bytes(*store.secret_key().unwrap().public().as_bytes());

    // A gateway that refuses: exit 1 with its word, and no gateway is kept.
    let (refusing, _id, invitation, heard) = gateway("no attestation-needed\n").await;
    let out = run({
        let mut cmd = relay(&["pair", &invitation, "--dir", folder.to_str().unwrap()]);
        cmd.stdin(Stdio::null());
        cmd
    })
    .await;
    assert_eq!(out.status.code(), Some(1), "{}", words(&out));
    assert!(
        words(&out).contains("the gateway refused the invitation: attestation-needed"),
        "{}",
        words(&out)
    );
    assert_eq!(
        heard.lock().unwrap().pairs,
        [TOKEN.to_vec()],
        "no attester: the token alone"
    );
    assert!(store.gateway().unwrap().is_none());
    refusing.shutdown().await.unwrap();

    // A gateway that takes it. The signer's answer is a signature over this pairing's statement by a device key.
    let (taking, gateway_id, invitation, heard) = gateway("ok edge relay\n").await;
    let said = statement(&relay_id, &gateway_id, &TOKEN);
    let device = SecretKey::generate();
    let good = format!(
        "ed25519 {} {}",
        hex(device.public().as_bytes()),
        hex(&device.sign(&said).to_bytes())
    );
    let other = format!(
        "ed25519 {} {}",
        hex(device.public().as_bytes()),
        hex(&device.sign(b"another statement").to_bytes())
    );
    // A signer that signed other bytes: nothing is sent.
    let wrong = signer(&dir, "wrong.sh", &other);
    let out = run(relay(&[
        "pair",
        &invitation,
        "--attest-with",
        &wrong,
        "--dir",
        folder.to_str().unwrap(),
    ]))
    .await;
    assert_eq!(out.status.code(), Some(1), "{}", words(&out));
    assert!(words(&out).contains("does not verify"), "{}", words(&out));
    assert!(heard.lock().unwrap().pairs.is_empty());

    // The invitation on standard input, as an operator pipes it.
    let right = signer(&dir, "right.sh", &good);
    let out = tokio::task::spawn_blocking({
        let (folder, invitation) = (folder.clone(), invitation.clone());
        move || {
            use std::io::Write;
            let mut child = relay(&[
                "pair",
                "-",
                "--attest-with",
                &right,
                "--dir",
                folder.to_str().unwrap(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
            writeln!(child.stdin.take().unwrap(), "{invitation}").unwrap();
            child.wait_with_output().unwrap()
        }
    })
    .await
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", words(&out));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "paired as edge relay\n"
    );
    // What reached the gateway: the token, then an attestation that verifies over the statement.
    let sent = heard.lock().unwrap().pairs.clone();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0][..32], TOKEN);
    let signed = Signed::decode(&sent[0][32..]).expect("an attestation behind the token");
    assert!(signed.verifies(&said));
    // The gateway is kept, private, under the label it gave.
    let (label, kept) = store.gateway().unwrap().expect("a gateway");
    assert_eq!(label, "edge relay");
    assert_eq!(kept.id.as_bytes(), gateway_id.as_bytes());
    // Nothing printed names the token or a key.
    for secret in [hex(&TOKEN), gateway_id.to_string(), relay_id.to_string()] {
        assert!(!words(&out).contains(&secret));
    }
    taking.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_binary_passes_a_packet_to_the_gateway_and_its_answer_back() {
    let dir = scratch("serve");
    let folder = dir.join("relay");
    let store = Store::open_dir(folder.clone()).unwrap();
    let (gateway, _id, invitation, heard) = gateway("ok edge relay\n").await;
    let paired = run(relay(&[
        "pair",
        &invitation,
        "--dir",
        folder.to_str().unwrap(),
    ]))
    .await;
    assert_eq!(paired.status.code(), Some(0), "{}", words(&paired));
    assert!(store.gateway().unwrap().is_some());

    let port = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let err_path = dir.join("serve.err");
    let mut child = relay(&[
        "serve",
        "--doors",
        "webrtc",
        "--webrtc-port",
        &port.to_string(),
        "--dir",
        folder.to_str().unwrap(),
    ])
    .stdin(Stdio::null())
    .stderr(std::fs::File::create(&err_path).unwrap())
    .spawn()
    .unwrap();
    let said = {
        let path = err_path.clone();
        move || std::fs::read_to_string(&path).unwrap_or_default()
    };
    let started = tokio::task::spawn_blocking({
        let said = said.clone();
        move || {
            wait_for("the relay's session", Duration::from_secs(20), || {
                said().contains("the gateway took the session")
            })
        }
    })
    .await;
    if started.is_err() {
        let _killed = child.kill();
        panic!(
            "the relay never said the gateway took its session: {}",
            said()
        );
    }
    assert!(
        said().contains("door relay: passing webrtc to the paired gateway"),
        "{}",
        said()
    );

    // A browser's packet, as any UDP sender's: it reaches the gateway as a new flow, and the answer comes back.
    let browser = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    browser
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let sent = b"a sealed packet".to_vec();
    browser.send_to(&sent, (Ipv4Addr::LOCALHOST, port)).unwrap();
    let answer = tokio::task::spawn_blocking(move || {
        let mut buf = [0u8; 2048];
        browser
            .recv_from(&mut buf)
            .map(|(n, from)| (buf[..n].to_vec(), from))
    })
    .await
    .unwrap();
    let (answer, from) = match answer {
        Ok(answer) => answer,
        Err(err) => {
            let _killed = child.kill();
            panic!("no answer came back through the relay ({err}): {}", said());
        }
    };
    assert_eq!(
        from.port(),
        port,
        "the answer comes from the relay's door port"
    );
    assert_eq!(answer, sent.iter().rev().copied().collect::<Vec<u8>>());
    {
        let heard = heard.lock().unwrap();
        assert_eq!(
            heard.opened,
            [(1, Kind::WebRtc)],
            "one flow, for the door listed"
        );
        assert_eq!(heard.packets, [(1, sent)], "the packet arrived untouched");
    }

    // SIGTERM stops it cleanly, and it says what it carried in counts only.
    let pid = child.id().to_string();
    // The shell's own kill: a small Linux image has no kill program.
    let stopped = Command::new("/bin/sh")
        .args(["-c", "kill -TERM \"$1\"", "sh", &pid])
        .status()
        .unwrap();
    assert!(stopped.success());
    let status = tokio::task::spawn_blocking(move || child.wait().unwrap())
        .await
        .unwrap();
    assert_eq!(status.code(), Some(0), "{}", said());
    assert!(
        said().contains(
            "stopped after 1 session(s) to the gateway, 1 packet(s) from browsers and 1 back"
        ),
        "{}",
        said()
    );
    assert!(
        !said().contains("127.0.0.1"),
        "no address is printed: {}",
        said()
    );
    gateway.shutdown().await.unwrap();
}
