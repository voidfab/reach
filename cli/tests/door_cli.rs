//! Through the built binary: `[reach] doors` and `vulpine-reach door pins`.
//!
//! - A build with the `door` feature: `serve` starts the door only when `doors` lists it, and `door pins` prints
//!   the list of certificate hashes signed by the helper's key.
//! - A build without it: `serve` refuses to start when `doors` lists a door, so the key never reads as "on" while
//!   nothing listens.
//!
//! The helper serves this host alone (`same_host`, no relay). Scratch state under the crate's short relative `.t`
//! folder; the door binds a free loopback-reachable UDP port. Nothing leaves the machine.

#[cfg(feature = "door")]
use std::io::Read;
use std::path::{Path, PathBuf};
#[cfg(feature = "door")]
use std::process::Child;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn scratch(name: &str) -> PathBuf {
    reach_helper::client::stand_in::sweep_scratch_once();
    let dir = PathBuf::from(".t").join(format!("dc{}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn config(dir: &Path, extra: &str) -> PathBuf {
    let path = dir.join("reach.toml");
    std::fs::write(
        &path,
        format!(
            "[reach]\nenabled = true\nkey_custody = \"file\"\nsame_host = true\nhelper_port = 0\n{extra}"
        ),
    )
    .unwrap();
    path
}

fn command(dir: &Path, config: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vulpine-reach"));
    cmd.arg("--state")
        .arg(dir.join("state"))
        .env("HOME", dir.join("state"))
        .args(args)
        .env("VULPINE_CONFIG", config);
    cmd
}

fn run(dir: &Path, config: &Path, args: &[&str]) -> Output {
    let mut child = command(dir, config, args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "{args:?} did not finish");
        std::thread::sleep(Duration::from_millis(50));
    }
    child.wait_with_output().unwrap()
}

fn words(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[cfg(not(feature = "door"))]
#[test]
fn a_build_without_the_door_refuses_to_serve_when_a_door_is_listed() {
    let dir = scratch("nodoor");
    let cfg = config(&dir, "doors = [\"webtransport\"]\n");
    let out = run(&dir, &cfg, &["serve"]);
    assert_eq!(out.status.code(), Some(2), "{}", words(&out));
    assert!(
        words(&out).contains("built without the door"),
        "{}",
        words(&out)
    );
    // The WebRTC door is a door too: a build without the feature refuses it the same way.
    let cfg = config(&dir, "doors = [\"webrtc\"]\n");
    let out = run(&dir, &cfg, &["serve"]);
    assert_eq!(out.status.code(), Some(2), "{}", words(&out));
    assert!(
        words(&out).contains("built without the door"),
        "{}",
        words(&out)
    );
    // An unknown door is refused by every build, before anything binds.
    let cfg = config(&dir, "doors = [\"masque\"]\n");
    let out = run(&dir, &cfg, &["serve"]);
    assert_eq!(out.status.code(), Some(2), "{}", words(&out));
    assert!(words(&out).contains("unknown word"), "{}", words(&out));
}

/// `serve`, waited on until its control socket exists.
#[cfg(feature = "door")]
fn serve(dir: &Path, config: &Path) -> Child {
    let mut child = command(dir, config, &["serve"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let socket = dir.join("state/reach/ctl.sock");
    let _stale = std::fs::remove_file(&socket);
    let deadline = Instant::now() + Duration::from_secs(30);
    while !socket.exists() {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("serve exited {status}: {}", said(&mut child));
        }
        assert!(Instant::now() < deadline, "serve never bound its socket");
        std::thread::sleep(Duration::from_millis(50));
    }
    child
}

/// What a stopped `serve` wrote to stderr.
#[cfg(feature = "door")]
fn said(child: &mut Child) -> String {
    let mut err = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    err
}

/// Stop `serve` as launchd does (SIGTERM) and return what it said.
#[cfg(feature = "door")]
fn stop(mut child: Child) -> String {
    let _sent = Command::new("/bin/kill")
        .arg(child.id().to_string())
        .status();
    let deadline = Instant::now() + Duration::from_secs(15);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            child.kill().unwrap();
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _status = child.wait();
    said(&mut child)
}

/// A UDP port nothing holds right now.
#[cfg(feature = "door")]
fn free_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[cfg(feature = "door")]
#[test]
fn the_helper_serves_a_door_only_when_listed_and_prints_its_signed_pins() {
    use reach_core::door::PinsFile;
    use reach_core::PeerId;

    let dir = scratch("pins");

    // No helper runs: a closed word, exit 1.
    let cfg = config(&dir, "");
    let none = run(&dir, &cfg, &["door", "pins"]);
    assert_eq!(none.status.code(), Some(1), "{}", words(&none));
    assert!(words(&none).contains("no_helper"), "{}", words(&none));

    // The default: no door. The helper serves, and says it has none.
    let helper = serve(&dir, &cfg);
    let off = run(&dir, &cfg, &["door", "pins"]);
    assert_eq!(off.status.code(), Some(1), "{}", words(&off));
    assert!(words(&off).contains("door pins: off"), "{}", words(&off));
    let said = stop(helper);
    assert!(!said.contains("door:"), "{said}");

    // Listed: the door is served on the port the config names.
    let port = free_port();
    let cfg = config(
        &dir,
        &format!("doors = [\"webtransport\"]\ndoor_port = {port}\n"),
    );
    let helper = serve(&dir, &cfg);
    let out = run(&dir, &cfg, &["door", "pins"]);
    assert_eq!(out.status.code(), Some(0), "{}", words(&out));
    let json = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let file: PinsFile = serde_json::from_str(&json).expect("one line of JSON");
    let id = std::fs::read_to_string(dir.join("state/reach/endpoint.id")).unwrap();
    let gateway: PeerId = id.trim().parse().unwrap();
    let pins = file
        .vouched(&gateway)
        .expect("signed by the key in endpoint.id");
    assert_eq!(pins.port, port);
    assert_eq!(pins.pins.len(), 2, "the certificate served and the next");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(pins.valid_at(now).len(), 2);
    assert!(
        pins.pins
            .iter()
            .all(|pin| pin.not_after < now + 21 * 86_400),
        "both are short-lived"
    );
    // A link for a browser. Without a page it is refused; with one, it is the page and a fragment that parses,
    // carries the same signed pins, and holds an invitation only when one was asked for.
    use reach_core::door_link::Link;
    let none = run(&dir, &cfg, &["door", "invite", "--label", "browser"]);
    assert_eq!(none.status.code(), Some(2), "{}", words(&none));
    assert!(words(&none).contains("door_page"), "{}", words(&none));
    let page = "https://door.example/";
    let invite = run(
        &dir,
        &cfg,
        &["door", "invite", "--label", "browser", "--page", page],
    );
    assert_eq!(invite.status.code(), Some(0), "{}", words(&invite));
    let printed = String::from_utf8_lossy(&invite.stdout).trim().to_string();
    let fragment = printed
        .strip_prefix("https://door.example/#")
        .expect("the page, then the fragment");
    let link = Link::parse(fragment).expect("a link");
    assert!(link.vouched(), "signed by the gateway the link names");
    assert_eq!(link.pins, pins);
    assert_eq!(link.hosts.last().map(String::as_str), Some("localhost"));
    assert_eq!(
        link.rtc_port, None,
        "no WebRTC door is served, so none is named"
    );
    let token = link.token.expect("an invitation");
    assert_eq!(
        link.passkey, None,
        "an ordinary invitation pairs the page's own key"
    );
    assert_eq!(link.relay, None, "no relay is configured, so none is named");
    let said = String::from_utf8_lossy(&invite.stderr).to_string();
    assert!(said.contains("one-use door link"), "{said}");
    // An invitation for a passkey says so in the link, and is bound to the page's site, so a page
    // at an address is refused before anything is minted.
    let args = |label: &'static str, verify: bool, page: &'static str| {
        let mut args = vec!["door", "invite", "--label", label, "--passkey"];
        if verify {
            args.push("--verify");
        }
        args.extend(["--page", page]);
        args
    };
    for (label, verify) in [("passkey touch", false), ("passkey strict", true)] {
        let out = run(&dir, &cfg, &args(label, verify, page));
        assert_eq!(out.status.code(), Some(0), "{}", words(&out));
        let printed = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let link = Link::parse(printed.strip_prefix("https://door.example/#").unwrap()).unwrap();
        assert!(link.vouched() && link.token.is_some());
        assert_eq!(link.passkey, Some(verify));
        assert!(words(&out).contains("(a passkey"), "{}", words(&out));
    }
    let at_an_address = run(
        &dir,
        &cfg,
        &args("passkey nowhere", false, "https://192.0.2.7/"),
    );
    assert_eq!(
        at_an_address.status.code(),
        Some(2),
        "{}",
        words(&at_an_address)
    );
    assert!(
        words(&at_an_address).contains("a passkey needs a page under a name"),
        "{}",
        words(&at_an_address)
    );
    assert!(
        !said.contains(&reach_core::hex::hex(&token)),
        "the token is on stdout only"
    );
    let refresh = run(&dir, &cfg, &["door", "link", "--page", page]);
    assert_eq!(refresh.status.code(), Some(0), "{}", words(&refresh));
    let printed = String::from_utf8_lossy(&refresh.stdout).trim().to_string();
    let link = Link::parse(printed.split_once('#').unwrap().1).unwrap();
    assert_eq!(link.token, None, "a link with no invitation pairs nothing");
    assert!(link.vouched());
    // A page a browser could not use the door from is refused before anything is minted.
    let cfg_bad = config(
        &scratch("pins-badpage"),
        "doors = [\"webtransport\"]\ndoor_page = \"http://192.0.2.7/\"\n",
    );
    let bad = run(&dir, &cfg_bad, &["door", "link"]);
    assert_eq!(bad.status.code(), Some(2), "{}", words(&bad));

    // A port already held: the helper says so once and serves on without a door.
    let second = scratch("pins2");
    let second_cfg = config(
        &second,
        &format!("doors = [\"webtransport\"]\ndoor_port = {port}\n"),
    );
    let other = serve(&second, &second_cfg);
    let taken = run(&second, &second_cfg, &["door", "pins"]);
    assert!(
        words(&taken).contains("door pins: off"),
        "{}",
        words(&taken)
    );
    let said = stop(other);
    assert!(said.contains("door: not served"), "{said}");
    assert!(
        !said.contains(&port.to_string()),
        "no port in the words: {said}"
    );

    let said = stop(helper);
    assert!(said.contains("door: serving webtransport"), "{said}");
    assert!(said.contains("stopped"), "a clean stop: {said}");

    // A restart serves the certificates it kept: a paired browser's pins still hold.
    let helper = serve(&dir, &cfg);
    let out = run(&dir, &cfg, &["door", "pins"]);
    let again: PinsFile =
        serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(
        again.vouched(&gateway),
        Some(pins),
        "the same pins after a restart"
    );
    stop(helper);
}

/// `doors = ["webtransport", "webrtc"]` serves both, on two ports, under one pins list, and a door
/// link names the WebRTC door's port. `doors = ["webrtc"]` alone serves that door and signs its port.
#[cfg(feature = "door")]
#[test]
fn the_helper_serves_the_webrtc_door_when_listed_and_a_link_names_its_port() {
    use reach_core::door::PinsFile;
    use reach_core::door_link::Link;
    use reach_core::PeerId;

    let dir = scratch("rtc");
    let (port, rtc_port) = (free_port(), free_port());
    let cfg = config(
        &dir,
        &format!(
            "doors = [\"webtransport\", \"webrtc\"]\ndoor_port = {port}\ndoor_rtc_port = {rtc_port}\n\
             door_relay_host = \"relay.example\"\ndoor_relay_port = 9000\ndoor_relay_rtc_port = 9001\n"
        ),
    );
    let helper = serve(&dir, &cfg);
    let out = run(&dir, &cfg, &["door", "pins"]);
    assert_eq!(out.status.code(), Some(0), "{}", words(&out));
    let file: PinsFile = serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim())
        .expect("one line of JSON");
    let id = std::fs::read_to_string(dir.join("state/reach/endpoint.id")).unwrap();
    let gateway: PeerId = id.trim().parse().unwrap();
    let pins = file
        .vouched(&gateway)
        .expect("signed by the key in endpoint.id");
    assert_eq!(
        pins.port, port,
        "the signed port is the WebTransport door's"
    );

    let link = run(
        &dir,
        &cfg,
        &["door", "link", "--page", "https://door.example/"],
    );
    assert_eq!(link.status.code(), Some(0), "{}", words(&link));
    let printed = String::from_utf8_lossy(&link.stdout).trim().to_string();
    let noted = String::from_utf8_lossy(&link.stderr).to_string();
    let link = Link::parse(printed.split_once('#').unwrap().1).expect("a link");
    assert!(link.vouched());
    assert_eq!(link.pins, pins);
    assert_eq!(link.rtc_port, Some(rtc_port));
    // `door_relay_host` puts the relay door in the link, with a port for each door served here.
    assert_eq!(
        link.relay,
        Some(reach_core::door_link::Relay {
            host: "relay.example".to_string(),
            port: 9000,
            rtc_port: Some(9001),
        })
    );
    assert!(noted.contains(", and the relay"), "{noted}");

    // The WebRTC door answers on its port: a first check that names the door gets a reply, and anything else
    // gets none. The check is a STUN binding request with no integrity, which the door must not answer.
    let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    probe
        .set_read_timeout(Some(Duration::from_millis(400)))
        .unwrap();
    let mut unsigned = vec![0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42];
    unsigned.extend_from_slice(&[7u8; 12]);
    probe
        .send_to(&unsigned, ("127.0.0.1", rtc_port))
        .expect("the port is bound");
    let mut buf = [0u8; 64];
    assert!(
        probe.recv_from(&mut buf).is_err(),
        "a check that does not name the door and prove its password is not answered"
    );

    let said = stop(helper);
    assert!(
        said.contains("door: serving webtransport, webrtc"),
        "{said}"
    );
    assert!(said.contains("stopped"), "a clean stop: {said}");

    // The WebRTC door alone: it is served, the pins name its port, and a link names it too.
    let only = scratch("rtc-only");
    let cfg = config(
        &only,
        &format!("doors = [\"webrtc\"]\ndoor_rtc_port = {rtc_port}\n"),
    );
    let helper = serve(&only, &cfg);
    let out = run(&only, &cfg, &["door", "pins"]);
    assert_eq!(out.status.code(), Some(0), "{}", words(&out));
    let file: PinsFile = serde_json::from_str(String::from_utf8_lossy(&out.stdout).trim()).unwrap();
    assert_eq!(file.port, rtc_port);
    let said = stop(helper);
    assert!(said.contains("door: serving webrtc"), "{said}");
    assert!(!said.contains("webtransport"), "{said}");
}
