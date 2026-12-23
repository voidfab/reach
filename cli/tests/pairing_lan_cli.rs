//! The scripted pairing on a local network, as an app runs it. A `vulpine-reach serve` on a
//! fixed `helper_port`, homed on a relay nothing answers; `invite` mints the invitation the owner shows; the client
//! runs `vulpine-reach pair -` with it on stdin (as the app does) through the helper's direct address alone; then
//! `gateway.json` holds the gateway, `paired --json` lists the label, and with
//! `relay_allowlist = "local"` the helper lists the new key for the relay within one sync. Loopback only: the test
//! splices `127.0.0.1-<port>` into the address field, where `invite` puts the host's private LAN addresses.

use std::io::Write;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn scratch(name: &str) -> PathBuf {
    reach_helper::client::stand_in::sweep_scratch_once();
    let dir = PathBuf::from(".t").join(format!("n{}-{name}", std::process::id()));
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

#[test]
fn the_apps_scripted_pairing_works_over_the_lan_with_the_relay_down() {
    let dir = scratch("lan");
    let client = dir.join("client");
    let no_config = dir.join("absent.toml");
    let (_serving, port, helper, config) = serve_on_a_free_port(&dir, |port| {
        format!(
            "[reach]\nenabled = true\nhelper_relay_url = \"https://127.0.0.1:9\"\nkey_custody = \"file\"\n\
             attest = \"off\"\nhelper_port = {port}\nrelay_allowlist = \"local\"\n"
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
    let text = String::from_utf8(minted.stdout).unwrap();
    let invitation = with_direct(text.trim(), &format!("127.0.0.1-{port}"));

    // As an app runs it: the invitation on stdin, never in argv.
    let mut pairing = reach(&client, &no_config)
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
    let paired = pairing.wait_with_output().unwrap();
    assert!(
        paired.status.success(),
        "{}",
        String::from_utf8_lossy(&paired.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&paired.stdout).trim(),
        "paired as laptop"
    );

    let gateway: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(client.join("reach").join("gateway.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(gateway["label"], "laptop");
    assert_eq!(gateway["direct"], format!("127.0.0.1-{port}"));

    // The owner's list.
    let card = reach(&helper, &config)
        .args(["paired", "--json"])
        .output()
        .unwrap();
    let card: serde_json::Value = serde_json::from_slice(&card.stdout).unwrap();
    assert_eq!(card["paired"][0]["label"], "laptop");

    // The relay allow-list: the helper's own key and the new client's, within one sync.
    let client_id = std::fs::read_to_string(client.join("reach").join("endpoint.id")).unwrap();
    let list = helper.join("reach").join("relay-allowlist.txt");
    wait_for("the allow-list sync", Duration::from_secs(25), || {
        std::fs::read_to_string(&list)
            .map(|text| text.contains(client_id.trim()))
            .unwrap_or(false)
    });
    let listed = std::fs::read_to_string(&list).unwrap();
    assert_eq!(listed.lines().filter(|l| !l.starts_with('#')).count(), 2);
    let _gone = std::fs::remove_dir_all(&dir);
}
