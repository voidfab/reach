//! Reach through a paired device at the binary: the `[reach] hop` switch and the verbs it gates.
//!
//! A `vulpine-reach serve` with `hop = true` on a fixed loopback port, homed on a relay nothing answers; a
//! forwarder's `hop serve` with its key in its own folder; a client's `forwarders`. The two pairings are written
//! into the stores directly (the pairing exchange has its own tests, and a forwarder's needs a hardware signature).
//!
//! Not here: `open TARGET` falling back to a forwarder. That step browses with the system's DNS-SD responder,
//! which a test host may not offer; the library's half of it is `reach_iroh`'s `tests/hop.rs`.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::os::unix::fs::PermissionsExt;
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

/// A `serve` with `hop` as given, holding the UDP port its config pins. A pick that was taken before the helper
/// bound it makes the helper say so; that attempt is dropped and the next pick tried.
fn serve(dir: &Path, hop: bool) -> (Running, u16, PathBuf, PathBuf) {
    for attempt in 0..16 {
        let port = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let state = dir.join(format!("helper-{attempt}"));
        let config = dir.join(format!("helper-{attempt}.toml"));
        let err = dir.join(format!("serve-{attempt}.err"));
        std::fs::write(
            &config,
            format!(
                "[reach]\nenabled = true\nhelper_relay_url = \"https://127.0.0.1:9\"\nkey_custody = \"file\"\n\
                 helper_port = {port}\nhop = {hop}\nattest_keys = \"{pin}\"\n",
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
/// paired device would save it: the helper's key at its loopback port.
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

#[test]
fn hop_serve_is_off_unless_the_switch_is_on() {
    let dir = scratch("off");
    let config = dir.join("reach.toml");
    std::fs::write(&config, "[reach]\nenabled = true\n").unwrap();
    let out = reach(&dir.join("state"), &config)
        .args(["hop", "serve"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("hop is off"), "{stderr}");
    // On, but never paired: it says what to run, and exits 2.
    std::fs::write(&config, "[reach]\nhop = true\n").unwrap();
    let out = reach(&dir.join("state"), &config)
        .args(["hop", "serve"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("hop pair"), "{stderr}");
}

#[test]
fn a_gateway_with_hop_on_serves_a_forwarder_and_tells_a_client_about_it() {
    let dir = scratch("on");
    let (_serving, port, helper_state, serve_err) = serve(&dir, true);
    // The start lines are printed just after the control socket is served: waited for, never read at once.
    wait_for("the helper's hop line", Duration::from_secs(15), || {
        said(&serve_err).contains("hop: serving")
    });
    let helper = Store::open(&helper_state).unwrap();
    let hop_on = dir.join("hop-on.toml");
    std::fs::write(&hop_on, "[reach]\nhop = true\n").unwrap();

    // The forwarder: its key in `<state>/reach-hop/`, never the client folder.
    let mac_state = dir.join("mac");
    let mac = Store::open_dir(mac_state.join("reach-hop")).unwrap();
    let mac_id = mac.secret_key().unwrap().public();
    let gateway = pair(&helper, port, "mac", mac_id, &["hop:phone", "hop:laptop"]);
    mac.save_gateway("mac", &gateway).unwrap();
    let hop_err = dir.join("hop.err");
    let _forwarding = Running(
        reach(&mac_state, &hop_on)
            .args(["hop", "serve"])
            .stdout(Stdio::null())
            .stderr(Stdio::from(std::fs::File::create(&hop_err).unwrap()))
            .spawn()
            .unwrap(),
    );
    wait_for(
        "the forwarder's start line",
        Duration::from_secs(30),
        || said(&hop_err).contains("hop: forwarding to the paired gateway"),
    );
    assert!(!mac_state.join("reach").join("secret.key").exists());
    // Discovery was not listed, and the forwarder says no client can find it.
    assert!(
        said(&hop_err).contains("not advertised"),
        "{}",
        said(&hop_err)
    );

    // The client the forwarder's row names: told about one forwarder, and it keeps the list owner-only.
    let phone_state = dir.join("phone");
    let phone = Store::open(&phone_state).unwrap();
    let phone_id = phone.secret_key().unwrap().public();
    let gateway = pair(&helper, port, "phone", phone_id, &["ws"]);
    phone.save_gateway("phone", &gateway).unwrap();
    let out = reach(&phone_state, &hop_on)
        .args(["forwarders", "--json"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        r#"{"forwarders":1}"#
    );
    let kept = phone_state.join("reach").join("forwarders.json");
    assert_eq!(
        std::fs::metadata(&kept).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(said(&kept).contains(&mac_id.to_string()));
    // No key reaches a line of output.
    for text in [stderr.to_string(), said(&hop_err), said(&serve_err)] {
        assert!(!text.contains(&mac_id.to_string()), "{text}");
        assert!(!text.contains(&phone_id.to_string()), "{text}");
    }

    // With `[reach] hold` on, the question is asked on the folder's holder, which this command
    // starts; the command binds no endpoint with the key the holder owns.
    let laptop_state = dir.join("laptop");
    let laptop = Store::open(&laptop_state).unwrap();
    let laptop_id = laptop.secret_key().unwrap().public();
    let gateway = pair(&helper, port, "laptop", laptop_id, &["ws"]);
    laptop.save_gateway("laptop", &gateway).unwrap();
    let held = dir.join("held.toml");
    std::fs::write(&held, "[reach]\nhop = true\nhold = true\n").unwrap();
    let out = reach(&laptop_state, &held)
        .args(["forwarders", "--json"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    let holder = reach_helper::hold::holder_pid(&laptop_state.join("reach"));
    let answering = std::os::unix::net::UnixStream::connect(
        laptop_state.join("reach").join(reach_helper::hold::SOCKET),
    )
    .is_ok();
    // The holder outlives its command by a minute: stopped here, before anything can fail.
    if let Some(pid) = holder.filter(|_| answering) {
        let _stopped = Command::new("/bin/kill").arg(pid.to_string()).status();
    }
    assert!(out.status.success(), "{stderr}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        r#"{"forwarders":1}"#
    );
    assert!(
        holder.is_some() && answering,
        "the question was not asked of a holder (pid {holder:?}, answering {answering})"
    );
    assert!(said(&laptop_state.join("reach").join("forwarders.json")).contains(&mac_id.to_string()));
    assert!(!stderr.contains(&laptop_id.to_string()), "{stderr}");

    // A client no forwarder names is told of none.
    let tablet_state = dir.join("tablet");
    let tablet = Store::open(&tablet_state).unwrap();
    let tablet_id = tablet.secret_key().unwrap().public();
    let gateway = pair(&helper, port, "tablet", tablet_id, &["ws"]);
    tablet.save_gateway("tablet", &gateway).unwrap();
    let out = reach(&tablet_state, &hop_on)
        .arg("forwarders")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("0 forwarder(s)"));
}

#[test]
fn a_gateway_with_hop_off_answers_no_forwarders_question() {
    let dir = scratch("unserved");
    let (_serving, port, helper_state, serve_err) = serve(&dir, false);
    let helper = Store::open(&helper_state).unwrap();
    let phone_state = dir.join("phone");
    let phone = Store::open(&phone_state).unwrap();
    let gateway = pair(
        &helper,
        port,
        "phone",
        phone.secret_key().unwrap().public(),
        &["ws"],
    );
    phone.save_gateway("phone", &gateway).unwrap();
    let config = dir.join("client.toml");
    std::fs::write(&config, "[reach]\n").unwrap();
    let out = reach(&phone_state, &config)
        .arg("forwarders")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(!phone_state.join("reach").join("forwarders.json").exists());
    // Read last, once the helper has long since printed its start lines.
    assert!(
        said(&serve_err).contains("serving "),
        "{}",
        said(&serve_err)
    );
    assert!(!said(&serve_err).contains("hop: serving"));
}
