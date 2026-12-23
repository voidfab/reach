//! The same-host route, end to end through the built binary: `vulpine-reach serve` with `[reach] same_host = true`
//! and no relay serves this host alone; `local pair --label NAME` pairs this host's local client with no network; and
//! `local open ws` carries stdin and stdout over one stream to the helper's ws target, the shape a relay `command`
//! route rides. Before that: the route is refused while `same_host` is off, and
//! an unpaired local client is refused. Scratch state under the crate's short relative `.t` folder (never the system
//! temp folder), a loopback echo as the gateway's ws port; no network.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

fn scratch(name: &str) -> PathBuf {
    reach_helper::client::stand_in::sweep_scratch_once();
    let dir = PathBuf::from(".t").join(format!("hc{}-{name}", std::process::id()));
    let _gone = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A loopback echo: each connection gets its bytes back, then the echo closes.
fn echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for tcp in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut read = tcp.try_clone().unwrap();
                let mut write = tcp;
                let _copied = std::io::copy(&mut read, &mut write);
            });
        }
    });
    port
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

fn run(dir: &Path, config: &Path, args: &[&str], stdin: &[u8]) -> Output {
    let mut child = command(dir, config, args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A child that refuses at once may close its stdin first: its exit code is the check, not this write.
    let _written = child.stdin.take().unwrap().write_all(stdin);
    let deadline = Instant::now() + Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "{args:?} did not finish");
        std::thread::sleep(Duration::from_millis(50));
    }
    child.wait_with_output().unwrap()
}

/// `serve`, waited on until its socket exists.
fn serve(dir: &Path, config: &Path) -> Child {
    let mut child = command(dir, config, &["serve"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let socket = dir.join("state/reach/local.sock");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !socket.exists() {
        if let Some(status) = child.try_wait().unwrap() {
            let mut err = String::new();
            child
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut err)
                .unwrap();
            panic!("serve exited {status}: {err}");
        }
        assert!(Instant::now() < deadline, "serve never bound its socket");
        std::thread::sleep(Duration::from_millis(50));
    }
    child
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn a_local_client_pairs_and_opens_ws_over_the_same_host_socket() {
    let dir = scratch("e2e");
    let config = dir.join("reach.toml");
    let port = echo();
    // `helper_port = 0` keeps the random port (unset now pins 7843, which adds LAN addresses to `invite`).
    let base = format!(
        "[reach]\nenabled = true\nkey_custody = \"file\"\nhelper_ws = \"127.0.0.1:{port}\"\nhelper_port = 0\n"
    );

    // Off: no same-host route.
    std::fs::write(&config, &base).unwrap();
    let off = run(&dir, &config, &["local", "open", "ws"], b"");
    assert_eq!(off.status.code(), Some(2), "{}", stderr(&off));
    assert!(
        stderr(&off).contains("same-host route is off"),
        "{}",
        stderr(&off)
    );
    assert!(
        !dir.join("state/reach-local").exists(),
        "an off route makes no local key"
    );

    std::fs::write(&config, format!("{base}same_host = true\n")).unwrap();
    let mut helper = serve(&dir, &config);

    // Unpaired: refused before anything is carried.
    let unpaired = run(&dir, &config, &["local", "open", "ws"], b"hello");
    assert_eq!(unpaired.status.code(), Some(2), "{}", stderr(&unpaired));
    assert!(
        stderr(&unpaired).contains("not paired"),
        "{}",
        stderr(&unpaired)
    );
    assert!(unpaired.stdout.is_empty());

    // The first local pairing, with no network.
    let paired = run(
        &dir,
        &config,
        &["local", "pair", "--label", "desk-client"],
        b"",
    );
    assert!(paired.status.success(), "{}", stderr(&paired));
    assert_eq!(
        String::from_utf8_lossy(&paired.stdout).trim(),
        "paired as desk-client on this host"
    );

    // One stream to the ws target, stdin up and stdout down.
    let opened = run(
        &dir,
        &config,
        &["local", "open", "ws"],
        b"GET /ws HTTP/1.1\r\n\r\n",
    );
    assert!(opened.status.success(), "{}", stderr(&opened));
    assert_eq!(opened.stdout, b"GET /ws HTTP/1.1\r\n\r\n");

    // An ordinary paired row; keys never printed.
    let listed = run(&dir, &config, &["paired"], b"");
    let text = String::from_utf8_lossy(&listed.stdout);
    assert!(text.starts_with("desk-client\t"), "{text}");
    assert!(text.contains("role=client"), "{text}");

    // With no relay, `invite` mints an invitation only a same-host client can redeem (an empty relay field).
    let invited = run(&dir, &config, &["invite", "--label", "script"], b"");
    assert!(invited.status.success(), "{}", stderr(&invited));
    let invitation = String::from_utf8_lossy(&invited.stdout);
    assert!(
        invitation.trim().starts_with("vulpine-reach:1:") && invitation.trim().ends_with(':'),
        "no relay in a same-host invitation"
    );

    let _killed = helper.kill();
    let _reaped = helper.wait();
    let _gone = std::fs::remove_dir_all(&dir);
}
