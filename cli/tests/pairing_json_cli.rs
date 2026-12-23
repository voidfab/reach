//! The scripted pairing at the binary: an app's Connect step
//! runs `vulpine-reach pair - --json` with the invitation on stdin and reads
//! one JSON line: the label, the route and the round trip when paired, the refusal word when not. The invitation is
//! one-use, so a second device redeeming it is refused (`unknown`), and text that is not an invitation is refused
//! before anything is dialed. No line carries the invitation, a key, an address or a relay URL.
//!
//! The rig is pairing_lan_cli's: `serve` on a fixed `helper_port` homed on a relay nothing answers (and no fallback,
//! so nothing leaves the machine), the invitation's address field spliced to the helper's loopback port.

use std::io::Write;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

fn scratch(name: &str) -> PathBuf {
    reach_helper::client::stand_in::sweep_scratch_once();
    let dir = PathBuf::from(".t").join(format!("j{}-{name}", std::process::id()));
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

struct Serving(Child);

impl Drop for Serving {
    fn drop(&mut self) {
        let _killed = self.0.kill();
        let _waited = self.0.wait();
    }
}

/// A UDP port free at this moment: a pick only. [`serve_on_a_free_port`] checks the helper holds it.
fn free_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The line the helper prints on stderr when its fixed port is taken: it binds a random port instead.
const PORT_TAKEN: &str = "helper_port is taken";

fn wait_for(what: &str, deadline: Duration, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < deadline, "waited for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A `serve` that holds the port its config pins: the running helper, the port, its state folder and its config.
/// A pick taken before the helper binds it makes the helper bind a random port and say so on stderr; that attempt is
/// stopped and the next pick is tried, each attempt with its own state folder and config.
fn serve_on_a_free_port(
    dir: &Path,
    config_text: impl Fn(u16) -> String,
) -> (Serving, u16, PathBuf, PathBuf) {
    for attempt in 0..16 {
        let port = free_udp_port();
        let state = dir.join(format!("helper-{attempt}"));
        let config = dir.join(format!("reach-{attempt}.toml"));
        std::fs::write(&config, config_text(port)).unwrap();
        let stderr = std::fs::File::create(dir.join(format!("serve-{attempt}.err"))).unwrap();
        let serving = Serving(
            reach(&state, &config)
                .arg("serve")
                .stdout(Stdio::null())
                .stderr(Stdio::from(stderr))
                .spawn()
                .unwrap(),
        );
        let ctl = state.join("reach").join("ctl.sock");
        wait_for(
            "the helper's control socket",
            Duration::from_secs(30),
            || ctl.exists(),
        );
        // The helper prints its taken-port line before it creates the control socket, so it is already there.
        let said = std::fs::read_to_string(dir.join(format!("serve-{attempt}.err"))).unwrap();
        if !said.contains(PORT_TAKEN) {
            return (serving, port, state, config);
        }
        drop(serving);
    }
    panic!("no UDP port held by serve in 16 picks");
}

/// The invitation with its address field set to `direct` (version 2).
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

/// `pair - --json` with `text` on stdin, as the connect screens run it.
fn pair_json(state: &Path, config: &Path, text: &str) -> (Output, serde_json::Value) {
    let mut pairing = reach(state, config)
        .args(["pair", "-", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _written = pairing.stdin.take().unwrap().write_all(text.as_bytes());
    let out = pairing.wait_with_output().unwrap();
    let line = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let value = serde_json::from_str(&line).unwrap_or_else(|_| panic!("one JSON line: {line:?}"));
    (out, value)
}

#[test]
fn the_connect_screens_pairing_says_the_route_once_and_a_used_invitation_is_refused() {
    let dir = scratch("json");
    let no_config = dir.join("absent.toml");
    let (_serving, port, helper, config) = serve_on_a_free_port(&dir, |port| {
        format!(
            "[reach]\nenabled = true\nhelper_relay_url = \"https://127.0.0.1:9\"\nkey_custody = \"file\"\n\
             attest = \"off\"\nhelper_port = {port}\n"
        )
    });
    let minted = reach(&helper, &config)
        .args(["invite", "--label", "laptop"])
        .output()
        .unwrap();
    assert!(
        minted.status.success(),
        "{}",
        String::from_utf8_lossy(&minted.stderr)
    );
    let invitation = with_direct(
        String::from_utf8(minted.stdout).unwrap().trim(),
        &format!("127.0.0.1-{port}"),
    );
    let token = invitation.split(':').nth(2).unwrap().to_string();

    let (out, paired) = pair_json(&dir.join("laptop"), &no_config, &invitation);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(paired["paired"], true, "{paired}");
    assert_eq!(paired["label"], "laptop");
    assert_eq!(paired["route"], "direct", "the loopback address carried it");
    assert!(paired["rtt_ms"].as_u64().is_some(), "{paired}");
    let said = String::from_utf8_lossy(&out.stdout).to_string();
    for secret in [token.as_str(), "127.0.0.1", "https://"] {
        assert!(!said.contains(secret), "{said}");
    }
    assert!(dir.join("laptop/reach/gateway.json").is_file());

    // One use: a second device with the same invitation is refused, and nothing is saved there.
    let (out, refused) = pair_json(&dir.join("other"), &no_config, &invitation);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(
        refused,
        serde_json::json!({ "paired": false, "refused": "unknown" })
    );
    assert!(!dir.join("other/reach/gateway.json").exists());

    // Not an invitation: refused before any dial.
    let (out, refused) = pair_json(&dir.join("other"), &no_config, "hello there");
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(refused["refused"], "not-an-invitation");
    let _gone = std::fs::remove_dir_all(&dir);
}
