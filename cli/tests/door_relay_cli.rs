//! The relay door at the binary: the `[reach] door_relay` switch and the verbs it gates.
//!
//! A `vulpine-reach serve` with `door_relay = true` on a fixed loopback port, and a relay's `door relay serve`
//! with its key in its own folder. The pairings are written into the stores directly (the pairing exchange has
//! its own tests, and a relay's needs a hardware signature). What the relay carries is `tests/door_relay.rs`.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use iroh::{EndpointAddr, EndpointId, TransportAddr};
use reach_helper::attest::{statement, Attester};
use reach_helper::pairing::{now_secs, Grants, Role, Store};

mod support;
use support::SoftAttester;

fn scratch(name: &str) -> PathBuf {
    reach_helper::client::stand_in::sweep_scratch_once();
    let dir = PathBuf::from(".t").join(format!("rc{}-{name}", std::process::id()));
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

fn wait_for(what: &str, deadline: Duration, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < deadline, "waited for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn said(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

fn free_udp() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A `serve` with `door_relay` as given, holding the UDP port its config pins.
fn serve(dir: &Path, door_relay: bool) -> (Running, u16, PathBuf, PathBuf) {
    for attempt in 0..16 {
        let port = free_udp();
        let state = dir.join(format!("helper-{attempt}"));
        let config = dir.join(format!("helper-{attempt}.toml"));
        let err = dir.join(format!("serve-{attempt}.err"));
        std::fs::write(
            &config,
            format!(
                "[reach]\nenabled = true\nhelper_relay_url = \"https://127.0.0.1:9\"\nkey_custody = \"file\"\n\
                 helper_port = {port}\ndoor_relay = {door_relay}\nattest_keys = \"{pin}\"\n",
                pin = SoftAttester::pinned().pin_hex(),
            ),
        )
        .unwrap();
        let running = Running(
            reach(&state, &config)
                .arg("serve")
                .stdout(Stdio::null())
                .stderr(Stdio::from(std::fs::File::create(&err).unwrap()))
                .spawn()
                .unwrap(),
        );
        let ctl = state.join("reach").join("ctl.sock");
        wait_for(
            "the helper's control socket",
            Duration::from_secs(30),
            || ctl.exists(),
        );
        if !said(&err).contains("helper_port is taken") {
            return (running, port, state, err);
        }
    }
    panic!("no UDP port held by serve in 16 picks");
}

/// Write `key` into the helper's paired list as `label` with `grants`, attested, and return the gateway as the
/// paired device would save it.
fn pair(helper: &Store, port: u16, label: &str, key: EndpointId, grants: &[&str]) -> EndpointAddr {
    let gateway = helper.secret_key().unwrap().public();
    let grants = Grants::from_words(Role::Client, grants).unwrap();
    let token = helper
        .mint_as(label, Role::Client, grants, now_secs())
        .unwrap();
    let stated = statement(key, gateway, &token);
    // Attested by the key the served config pins, so the row is admitted under today's pins.
    let attester = SoftAttester::pinned();
    let signed = attester.attest(&stated).unwrap();
    helper
        .redeem_with(
            &token,
            key,
            &stated,
            Some(&signed),
            &attester.policy(),
            now_secs(),
        )
        .unwrap();
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    EndpointAddr::from_parts(gateway, [TransportAddr::Ip(addr)])
}

/// A relay's `door relay serve` for the gateway at `port`, paired as `label` with `grants`. Its stderr file.
fn relay(
    dir: &Path,
    helper: &Store,
    port: u16,
    label: &str,
    grants: &[&str],
) -> (Running, PathBuf, PathBuf) {
    let state = dir.join(label.replace(' ', "-"));
    let store = Store::open_dir(state.join("reach-door-relay")).unwrap();
    let id = store.secret_key().unwrap().public();
    let gateway = pair(helper, port, label, id, grants);
    store.save_gateway(label, &gateway).unwrap();
    let config = state.join("relay.toml");
    let err = state.join("relay.err");
    for _attempt in 0..16 {
        std::fs::write(
            &config,
            format!(
                "[reach]\ndoor_relay = true\ndoors = [\"webtransport\", \"webrtc\"]\ndoor_port = {}\ndoor_rtc_port = {}\n",
                free_udp(),
                free_udp()
            ),
        )
        .unwrap();
        let running = Running(
            reach(&state, &config)
                .args(["door", "relay", "serve"])
                .stdout(Stdio::null())
                .stderr(Stdio::from(std::fs::File::create(&err).unwrap()))
                .spawn()
                .unwrap(),
        );
        wait_for("the relay's first line", Duration::from_secs(30), || {
            said(&err).ends_with('\n')
        });
        // A picked port is free only until someone else binds it: pick again.
        if !said(&err).contains("address in use") {
            return (running, err, state);
        }
    }
    panic!("no two free UDP ports for the relay in 16 picks");
}

#[test]
fn door_relay_serve_is_off_unless_the_switch_is_on_and_says_what_it_lacks() {
    let dir = scratch("off");
    let config = dir.join("reach.toml");
    let run = |text: &str| {
        std::fs::write(&config, text).unwrap();
        let out = reach(&dir.join("state"), &config)
            .args(["door", "relay", "serve"])
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };
    let (code, words) = run("[reach]\nenabled = true\n");
    assert_eq!(code, Some(0));
    assert!(words.contains("door relay is off"), "{words}");
    // On, with no door listed: nothing to listen for.
    let (code, words) = run("[reach]\ndoor_relay = true\n");
    assert_eq!(code, Some(2));
    assert!(words.contains("lists no door"), "{words}");
    // On, with doors, never paired: it says what to run.
    let (code, words) = run("[reach]\ndoor_relay = true\ndoors = [\"webtransport\"]\n");
    assert_eq!(code, Some(2));
    assert!(words.contains("door relay pair"), "{words}");
}

#[test]
fn a_gateway_with_the_relay_door_on_takes_a_relay_whose_row_grants_door_and_no_other() {
    let dir = scratch("on");
    let (_serving, port, helper_state, serve_err) = serve(&dir, true);
    // The start lines are printed just after the control socket is served: waited for, never read at once.
    wait_for(
        "the helper's door relay line",
        Duration::from_secs(15),
        || said(&serve_err).contains("door relay: serving"),
    );
    // No door is listed on this helper, and it says a relay would carry nothing.
    assert!(
        said(&serve_err).contains("no door is served here"),
        "{}",
        said(&serve_err)
    );
    let helper = Store::open(&helper_state).unwrap();

    let (_relaying, relay_err, relay_state) = relay(&dir, &helper, port, "edge relay", &["door"]);
    wait_for("the relay's verdict line", Duration::from_secs(30), || {
        said(&relay_err).contains("door relay: the gateway")
    });
    let words = said(&relay_err);
    assert!(
        words.contains("door relay: passing webtransport, webrtc to the paired gateway"),
        "{words}"
    );
    assert!(words.contains("the gateway took the session"), "{words}");
    // Its key lives in its own folder, never the client's.
    assert!(relay_state
        .join("reach-door-relay")
        .join("secret.key")
        .exists());
    assert!(!relay_state.join("reach").join("secret.key").exists());
    assert!(
        !said(&serve_err).contains("alpn=door"),
        "the gate refused it: {}",
        said(&serve_err)
    );

    // A relay whose row is an ordinary client's is refused by role, and says the gateway has not taken it.
    let (_other, other_err, _state) = relay(&dir, &helper, port, "a client", &["ws"]);
    wait_for(
        "the second relay's verdict line",
        Duration::from_secs(30),
        || said(&other_err).contains("door relay: the gateway"),
    );
    assert!(
        said(&other_err).contains("has not taken the session"),
        "{}",
        said(&other_err)
    );
    wait_for("the gate's refusal", Duration::from_secs(10), || {
        said(&serve_err).contains("alpn=door admission=role")
    });
}

#[test]
fn a_gateway_with_the_relay_door_off_takes_no_relay() {
    let dir = scratch("unserved");
    let (_serving, port, helper_state, serve_err) = serve(&dir, false);
    let helper = Store::open(&helper_state).unwrap();
    let (_relaying, relay_err, _state) = relay(&dir, &helper, port, "edge relay", &["door"]);
    wait_for("the relay's verdict line", Duration::from_secs(30), || {
        said(&relay_err).contains("door relay: the gateway")
    });
    assert!(
        said(&relay_err).contains("has not taken the session"),
        "{}",
        said(&relay_err)
    );
    // Read last, seconds after the helper printed its start lines.
    assert!(
        said(&serve_err).contains("serving "),
        "{}",
        said(&serve_err)
    );
    assert!(!said(&serve_err).contains("door relay: serving"));
}
