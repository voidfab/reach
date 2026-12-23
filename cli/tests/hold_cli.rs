//! The holder at the binary: with `[reach] hold = true` the first `vulpine-reach open`
//! starts the folder's holder, every `open` after it rides the same holder, and a holder that is killed is
//! started again by the next `open`. With the switch off `open` is what it was: no holder, no socket.
//!
//! A `vulpine-reach serve` on a fixed port bridges `ws` to a loopback echo; the client pairs through the helper's
//! direct address (its relay is one nothing answers), as `pairing_lan_cli.rs` does. Loopback only. The fault the
//! holder ends needs a relay and is shown in `reach_iroh`'s `tests/hold.rs`; this file shows the wiring.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const SOON: Duration = Duration::from_secs(30);

fn scratch(name: &str) -> PathBuf {
    reach_helper::client::stand_in::sweep_scratch_once();
    let dir = PathBuf::from(".t").join(format!("hc{}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn reach(state: &Path, config: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vulpine-reach"));
    cmd.arg("--state")
        .arg(state)
        .env("HOME", state)
        .env("VULPINE_CONFIG", config);
    cmd
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _killed = self.0.kill();
        let _waited = self.0.wait();
    }
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < SOON, "waited for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// A loopback TCP echo: the stand-in for the gateway's ws port.
fn echo() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let (mut read, mut write) = (tcp.try_clone().unwrap(), tcp);
                let _copied = std::io::copy(&mut read, &mut write);
            });
        }
    });
    addr
}

fn free_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A `serve` holding the port its config pins and bridging `ws` to `ws`, with `more` lines in its `[reach]`
/// table: the helper, its port, state and config.
fn serve(dir: &Path, ws: std::net::SocketAddr, more: &str) -> (Running, u16, PathBuf, PathBuf) {
    for attempt in 0..16 {
        let port = free_udp_port();
        let state = dir.join(format!("helper-{attempt}"));
        let config = dir.join(format!("reach-{attempt}.toml"));
        std::fs::write(
            &config,
            format!(
                "[reach]\nenabled = true\nhelper_relay_url = \"https://127.0.0.1:9\"\nkey_custody = \"file\"\n\
                 attest = \"off\"\nhelper_port = {port}\nhelper_ws = \"{ws}\"\n{more}"
            ),
        )
        .unwrap();
        let err = dir.join(format!("serve-{attempt}.err"));
        let serving = Running(
            reach(&state, &config)
                .arg("serve")
                .stdout(Stdio::null())
                .stderr(Stdio::from(std::fs::File::create(&err).unwrap()))
                .spawn()
                .unwrap(),
        );
        let ctl = state.join("reach").join("ctl.sock");
        wait_for("the helper's control socket", || ctl.exists());
        if !std::fs::read_to_string(&err)
            .unwrap()
            .contains("helper_port is taken")
        {
            return (serving, port, state, config);
        }
    }
    panic!("no UDP port held by serve in 16 picks");
}

/// The invitation with its address field set to `direct` (version 2), whatever version `invite` minted.
fn with_direct(invitation: &str, direct: &str) -> String {
    let (rest, v2) = match invitation.strip_prefix("vulpine-reach:1:") {
        Some(rest) => (rest, false),
        None => (
            invitation
                .strip_prefix("vulpine-reach:2:")
                .expect("an invitation"),
            true,
        ),
    };
    let mut parts = rest.splitn(3, ':');
    let token = parts.next().unwrap();
    let id = parts.next().unwrap();
    let mut tail = parts.next().unwrap();
    if v2 {
        tail = tail.split_once(':').unwrap().1;
    }
    format!("vulpine-reach:2:{token}:{id}:{direct}:{tail}")
}

/// A client folder paired with a fresh helper whose `ws` is an echo.
fn paired(dir: &Path) -> (Running, PathBuf) {
    paired_to(dir, echo())
}

/// A client folder paired with a fresh helper whose `ws` is `ws`.
fn paired_to(dir: &Path, ws: std::net::SocketAddr) -> (Running, PathBuf) {
    let (serving, client, _helper, _config) = paired_as(dir, ws, "", &[]);
    (serving, client)
}

/// A client folder paired, with `grants` (none: a client's own), to a fresh helper whose `ws` is `ws` and whose
/// `[reach]` table has `more`: the helper, the client folder, and the helper's state and config.
fn paired_as(
    dir: &Path,
    ws: std::net::SocketAddr,
    more: &str,
    grants: &[&str],
) -> (Running, PathBuf, PathBuf, PathBuf) {
    let (serving, port, helper, config) = serve(dir, ws, more);
    let mut invite = reach(&helper, &config);
    invite.args(["invite", "--label", "mac"]);
    for grant in grants {
        invite.args(["--grant", grant]);
    }
    let minted = invite.output().unwrap();
    assert!(
        minted.status.success(),
        "{}",
        String::from_utf8_lossy(&minted.stderr)
    );
    let text = String::from_utf8(minted.stdout).unwrap();
    let invitation = with_direct(text.trim(), &format!("127.0.0.1-{port}"));
    let client = dir.join("client");
    let mut pairing = reach(&client, &dir.join("absent.toml"))
        .args(["pair", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    pairing
        .stdin
        .take()
        .unwrap()
        .write_all(invitation.as_bytes())
        .unwrap();
    let done = pairing.wait_with_output().unwrap();
    assert!(
        done.status.success(),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
    (serving, client, helper, config)
}

/// One `open ws`: the child, its stdin, and its stdout read on a thread so a silent child fails a wait and never
/// hangs the test.
struct Open {
    child: Running,
    stdin: Option<ChildStdin>,
    out: mpsc::Receiver<Vec<u8>>,
}

fn pump(mut stdout: ChildStdout) -> mpsc::Receiver<Vec<u8>> {
    let (send, out) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = stdout.read(&mut buf) {
            if n == 0 || send.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    out
}

fn open_ws(client: &Path, config: &Path) -> Open {
    piped(client, config, &["open", "ws"], Stdio::null())
}

/// One command with its stdin and stdout piped, and its stderr to `err`.
fn piped(client: &Path, config: &Path, args: &[&str], err: Stdio) -> Open {
    let mut child = reach(client, config)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(err)
        .spawn()
        .unwrap();
    let stdin = child.stdin.take();
    let out = pump(child.stdout.take().unwrap());
    Open {
        child: Running(child),
        stdin,
        out,
    }
}

impl Open {
    /// `bytes` come back from the echo.
    fn echoes(&mut self, bytes: &[u8]) -> bool {
        let stdin = self.stdin.as_mut().unwrap();
        if stdin.write_all(bytes).and_then(|()| stdin.flush()).is_err() {
            return false;
        }
        let mut back = Vec::new();
        let start = Instant::now();
        while back.len() < bytes.len() {
            let left = SOON.saturating_sub(start.elapsed());
            match self.out.recv_timeout(left) {
                Ok(chunk) => back.extend_from_slice(&chunk),
                Err(_) => return false,
            }
        }
        back == bytes
    }
}

impl Open {
    /// The exit code, once the process has ended.
    fn ended(&mut self) -> Option<i32> {
        let start = Instant::now();
        loop {
            if let Some(status) = self.child.0.try_wait().unwrap() {
                return status.code();
            }
            assert!(start.elapsed() < SOON, "the open never ended");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// A config with the holder on.
fn hold_on(dir: &Path) -> PathBuf {
    client_config(dir, "")
}

/// A client's config with the holder on and `more` lines in its `[reach]` table.
fn client_config(dir: &Path, more: &str) -> PathBuf {
    let config = dir.join("client.toml");
    std::fs::write(&config, format!("[reach]\nhold = true\n{more}")).unwrap();
    config
}

/// Whether the helper's `presence --json` says `label` is online.
fn online(helper: &Path, config: &Path, label: &str) -> bool {
    let out = reach(helper, config)
        .args(["presence", "--json"])
        .output()
        .unwrap();
    serde_json::from_slice::<serde_json::Value>(&out.stdout)
        .ok()
        .is_some_and(|view| {
            view["presence"].as_array().is_some_and(|rows| {
                rows.iter()
                    .any(|row| row["label"] == label && row["online"] == true)
            })
        })
}

/// Whether a holder answers on `client`'s socket now.
fn answers(client: &Path) -> bool {
    let socket = client.join("reach").join(reach_helper::hold::SOCKET);
    std::os::unix::net::UnixStream::connect(socket).is_ok()
}

fn holder(client: &Path) -> Option<u32> {
    reach_helper::hold::holder_pid(&client.join("reach"))
}

fn stop(pid: u32) {
    let _killed = Command::new("kill").arg(pid.to_string()).status();
}

#[test]
fn the_first_open_starts_the_holder_and_the_next_rides_it() {
    let dir = scratch("held");
    let (_serving, client) = paired(&dir);
    let config = hold_on(&dir);
    let socket = client.join("reach").join(reach_helper::hold::SOCKET);
    assert!(!socket.exists());

    let mut first = open_ws(&client, &config);
    assert!(first.echoes(b"one"), "the first open carried nothing");
    let pid = holder(&client).expect("the first open started no holder");
    assert_ne!(pid, first.child.0.id(), "the open is its own holder");
    assert!(socket.exists(), "the holder has no socket");

    let mut second = open_ws(&client, &config);
    assert!(second.echoes(b"two"), "the second open carried nothing");
    assert_eq!(
        holder(&client),
        Some(pid),
        "the second open started a holder"
    );
    assert!(first.echoes(b"one again"), "the first went deaf");

    // A stream that ends well ends its open with exit 0.
    drop(first.stdin.take());
    assert_eq!(first.ended(), Some(0));

    // The holder is killed: the next open starts another and carries.
    stop(pid);
    wait_for("the killed holder to let the folder go", || {
        reach_helper::hold::claim(&client.join("reach")).is_ok_and(|held| held.is_some())
    });
    let mut third = open_ws(&client, &config);
    assert!(
        third.echoes(b"three"),
        "no open carried after the holder died"
    );
    let again = holder(&client).expect("no holder was started again");
    assert_ne!(again, pid);
    stop(again);
    let _gone = std::fs::remove_dir_all(&dir);
}

#[test]
fn opens_started_together_share_one_holder() {
    let dir = scratch("race");
    let (_serving, client) = paired(&dir);
    let config = hold_on(&dir);
    let mut opens: Vec<Open> = (0..4).map(|_| open_ws(&client, &config)).collect();
    for (n, open) in opens.iter_mut().enumerate() {
        assert!(open.echoes(b"together"), "open {n} carried nothing");
    }
    let pid = holder(&client).expect("no holder was started");
    // Each rode that holder: when it is stopped, each open ends. One with an endpoint of its own would go on.
    stop(pid);
    for (n, open) in opens.iter_mut().enumerate() {
        assert_eq!(open.ended(), Some(1), "open {n} did not ride the holder");
    }
    let _gone = std::fs::remove_dir_all(&dir);
}

/// `proxy` asks the holder too. The row has no `tcp` grant, so its stream is refused: what is shown is who asked.
#[test]
fn proxy_asks_the_holder() {
    let dir = scratch("proxy");
    let (_serving, client) = paired(&dir);
    let config = hold_on(&dir);
    let ran = reach(&client, &config)
        .args(["proxy", "ssh"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(
        ran.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(answers(&client), "proxy started no holder");
    stop(holder(&client).unwrap());
    let _gone = std::fs::remove_dir_all(&dir);
}

/// `forward` starts the holder when it starts, and hands each local connection to it.
#[test]
fn forward_asks_the_holder() {
    let dir = scratch("forward");
    let (_serving, client) = paired(&dir);
    let config = hold_on(&dir);
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let listen = format!("127.0.0.1:{port}");
    let _forwarding = Running(
        reach(&client, &config)
            .args(["forward", "ssh", "--listen", &listen])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_for("forward to start a holder", || answers(&client));
    let mut tcp = None;
    wait_for("forward to listen", || {
        tcp = TcpStream::connect(&listen).ok();
        tcp.is_some()
    });
    // The row has no `tcp` grant: the holder's stream is refused and the local connection is closed.
    let mut tcp = tcp.unwrap();
    tcp.set_read_timeout(Some(SOON)).unwrap();
    let mut byte = [0u8; 1];
    let closed = match tcp.read(&mut byte) {
        Ok(0) => true,
        Err(err) => err.kind() == std::io::ErrorKind::ConnectionReset,
        Ok(_) => false,
    };
    assert!(closed, "the refused connection was left open");
    stop(holder(&client).unwrap());
    let _gone = std::fs::remove_dir_all(&dir);
}

/// One `vulpine-reach probe`: it is bounded by its own wait.
fn probe(client: &Path, config: &Path, more: &[&str]) -> std::process::Output {
    reach(client, config)
        .arg("probe")
        .args(more)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// The probe is a stream asked of the holder. It goes to the gateway's port, starts no holder
/// when one runs, and leaves a live `open` as it was.
#[test]
fn a_probe_goes_to_the_gateways_port_through_the_holder() {
    let dir = scratch("probe");
    let (_serving, client) = paired(&dir);
    let config = hold_on(&dir);
    let mut live = open_ws(&client, &config);
    assert!(live.echoes(b"live"), "open carried nothing");
    let pid = holder(&client).expect("no holder runs");

    let ran = probe(&client, &config, &[]);
    let said = String::from_utf8_lossy(&ran.stdout).to_string();
    assert_eq!(
        ran.status.code(),
        Some(0),
        "{said} {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(said.starts_with("reach_probe ok ms="), "{said}");
    assert!(said.contains(" via=direct"), "{said}");
    assert_eq!(holder(&client), Some(pid), "the probe started a holder");
    assert!(
        live.echoes(b"still live"),
        "the probe disturbed a live open"
    );

    let ran = probe(&client, &config, &["--json"]);
    let line: serde_json::Value = serde_json::from_slice(&ran.stdout).expect("one JSON line");
    assert_eq!(line["ok"], true, "{line}");
    assert_eq!(line["via"], "direct", "{line}");
    assert!(line["ms"].is_u64(), "{line}");
    assert!(line["rtt_ms"].is_u64(), "{line}");
    stop(pid);
    let _gone = std::fs::remove_dir_all(&dir);
}

/// The gateway's port takes no connection: the porter refuses the stream and the probe says which step failed.
#[test]
fn a_probe_says_when_the_gateways_port_is_down() {
    let dir = scratch("down");
    // A port nothing listens on: bound, read, and let go.
    let down = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let (_serving, client) = paired_to(&dir, down);
    let config = hold_on(&dir);
    let ran = probe(&client, &config, &[]);
    let said = String::from_utf8_lossy(&ran.stdout).to_string();
    assert_eq!(ran.status.code(), Some(1), "{said}");
    assert!(
        said.starts_with("reach_probe failed step=stream ms="),
        "{said}"
    );
    let ran = probe(&client, &config, &["--json"]);
    let line: serde_json::Value = serde_json::from_slice(&ran.stdout).expect("one JSON line");
    assert_eq!(line["ok"], false, "{line}");
    assert_eq!(line["step"], "stream", "{line}");
    assert!(line.get("via").is_none(), "{line}");
    if let Some(pid) = holder(&client) {
        stop(pid);
    }
    let _gone = std::fs::remove_dir_all(&dir);
}

/// A probe never binds an endpoint of its own: with the holder off, or on a machine that is not paired, it
/// refuses and starts nothing.
#[test]
fn a_probe_refuses_without_the_holder_or_a_pairing() {
    let dir = scratch("refuse");
    let (_serving, client) = paired(&dir);
    let off = probe(&client, &dir.join("absent.toml"), &[]);
    assert_eq!(off.status.code(), Some(2));
    assert!(off.stdout.is_empty());
    assert!(!client.join("reach").join(reach_helper::hold::LOCK).exists());
    let config = hold_on(&dir);
    let unpaired = probe(&dir.join("nobody"), &config, &[]);
    assert_eq!(unpaired.status.code(), Some(2));
    assert!(unpaired.stdout.is_empty());
    let _gone = std::fs::remove_dir_all(&dir);
}

/// `beacon` binds no endpoint. The folder's holder beats, the gateway sees the device online,
/// and stopping the beacon gives the count of beats.
#[test]
fn beacon_rides_the_holder() {
    let dir = scratch("beacon");
    let (_serving, client, helper, helper_config) =
        paired_as(&dir, echo(), "presence = true\n", &[]);
    let config = client_config(&dir, "presence = true\n");
    let err = dir.join("beacon.err");
    let mut beacon = Running(
        reach(&client, &config)
            .arg("beacon")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(&err).unwrap()))
            .spawn()
            .unwrap(),
    );
    wait_for("beacon to start a holder", || answers(&client));
    wait_for("the gateway to see the device online", || {
        online(&helper, &helper_config, "mac")
    });
    stop(beacon.0.id());
    let start = Instant::now();
    let code = loop {
        if let Some(status) = beacon.0.try_wait().unwrap() {
            break status.code();
        }
        assert!(start.elapsed() < SOON, "the beacon never stopped");
        std::thread::sleep(Duration::from_millis(50));
    };
    let said = std::fs::read_to_string(&err).unwrap();
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("through this folder's holder"), "{said}");
    assert!(said.contains("stopped after"), "{said}");
    stop(holder(&client).unwrap());
    let _gone = std::fs::remove_dir_all(&dir);
}

/// `blobs fetch` binds no endpoint. The folder's holder moves the pack, and the command
/// prints its progress and the receipt's path as it always did.
#[test]
fn blobs_fetch_rides_the_holder() {
    let dir = scratch("fetch");
    let (_serving, client, helper, helper_config) =
        paired_as(&dir, echo(), "blobs = true\n", &["ws", "blobs"]);
    let config = client_config(&dir, "blobs = true\n");
    let pack = dir.join("pack");
    std::fs::create_dir_all(pack.join("voice")).unwrap();
    let model: Vec<u8> = (0..200 * 1024u32).map(|n| (n % 251) as u8).collect();
    std::fs::write(pack.join("voice/model.bin"), &model).unwrap();
    std::fs::write(pack.join("voice/meta.json"), br#"{"fixture":true}"#).unwrap();
    let shared = reach(&helper, &helper_config)
        .args([
            "blobs",
            "share",
            pack.to_str().unwrap(),
            "--label",
            "fixture",
        ])
        .output()
        .unwrap();
    assert!(
        shared.status.success(),
        "{}",
        String::from_utf8_lossy(&shared.stderr)
    );
    let ticket = String::from_utf8(shared.stdout).unwrap();
    let into = dir.join("got");
    let ran = reach(&client, &config)
        .args(["blobs", "fetch", ticket.trim(), "--into"])
        .arg(&into)
        .arg("--progress-json")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&ran.stderr).to_string();
    assert_eq!(ran.status.code(), Some(0), "{said}");
    assert!(answers(&client), "blobs fetch started no holder");
    assert_eq!(std::fs::read(into.join("voice/model.bin")).unwrap(), model);
    assert!(
        String::from_utf8_lossy(&ran.stdout)
            .trim()
            .ends_with("got.blobs-receipt.json"),
        "{}",
        String::from_utf8_lossy(&ran.stdout)
    );
    assert!(said.contains("\"reach_progress\""), "{said}");
    assert!(said.contains("vulpine-reach: fetched fixture"), "{said}");
    stop(holder(&client).unwrap());
    let _gone = std::fs::remove_dir_all(&dir);
}

/// `voice relay` binds no endpoint. It asks the folder's holder for a voice session; this
/// helper serves none, so it is carried on a `ws` stream the holder opens, and says so.
#[test]
fn voice_relay_asks_the_holder_and_falls_back_to_ws_through_it() {
    let dir = scratch("voice");
    let (_serving, client) = paired(&dir);
    let config = client_config(&dir, "voice = true\n");
    let err = dir.join("voice.err");
    let mut relay = piped(
        &client,
        &config,
        &["voice", "relay"],
        Stdio::from(std::fs::File::create(&err).unwrap()),
    );
    assert!(relay.echoes(b"over ws"), "voice relay carried nothing");
    assert!(answers(&client), "voice relay started no holder");
    let said = std::fs::read_to_string(&err).unwrap();
    assert!(said.contains("voice_ready carrier=ws"), "{said}");
    stop(holder(&client).unwrap());
    let _gone = std::fs::remove_dir_all(&dir);
}

#[test]
fn with_the_switch_off_open_starts_no_holder() {
    let dir = scratch("off");
    let (_serving, client) = paired(&dir);
    let mut plain = open_ws(&client, &dir.join("absent.toml"));
    assert!(plain.echoes(b"plain"), "open carried nothing");
    assert!(!client
        .join("reach")
        .join(reach_helper::hold::SOCKET)
        .exists());
    assert!(!client.join("reach").join(reach_helper::hold::LOCK).exists());
    let _gone = std::fs::remove_dir_all(&dir);
}

#[test]
fn hold_on_a_machine_that_is_not_paired_ends_with_exit_2() {
    let dir = scratch("unpaired");
    let ran = reach(&dir.join("client"), &dir.join("absent.toml"))
        .arg("hold")
        .output()
        .unwrap();
    assert_eq!(ran.status.code(), Some(2));
    let _gone = std::fs::remove_dir_all(&dir);
}
